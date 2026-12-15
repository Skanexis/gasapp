// SPDX-License-Identifier: Apache-2.0

package org.gasapp.app.net

import android.os.Handler
import android.os.Looper
import java.util.concurrent.Executors
import org.gasapp.app.BuildConfig
import org.gasapp.app.core.Core
import uniffi.gasapp.FfiAppEvent
import uniffi.gasapp.perfAppEvent

/**
 * Один сокет уведомлений на все экраны.
 *
 * # Зачем
 *
 * Прежде каждый экран открывал свой [NotificationSocket] в `onStart`
 * и закрывал в `onStop`. Переход из списка в чат и обратно означал
 * два новых соединения: TLS-рукопожатие, подпись, а через Tor — ещё
 * и новую цепочку. Это секунды без уведомлений на каждом переходе
 * и самая дорогая для батареи работа радио — на пустом месте.
 *
 * Здесь сокет живёт, пока виден хотя бы один экран-подписчик, и
 * переживает переход между экранами.
 *
 * # ⚡ Конверты прямо по сокету
 *
 * Сервер с 1.3 присылает сами конверты. Они расшифровываются и
 * сохраняются здесь же, в потоке сокета, — по порядку прихода, — и
 * экраны получают `fresh = true`: база уже новая, перечитать её, а не
 * спрашивать сервер. Через Tor это минус целый круг запроса на каждое
 * входящее. Подтверждения серверу и квитанции «доставлено» — следом,
 * в фоне: показ их не ждёт.
 *
 * # 🔐 Присутствие
 *
 * Правило прежнее: открытый сокет — признак присутствия, и в фоне он
 * закрыт. Между уходом последнего экрана и закрытием — [LINGER_MS]:
 * ровно столько, чтобы следующий экран успел подписаться. Свёрнутое
 * приложение теряет сокет через полторы секунды, а не мгновенно, —
 * наблюдателю канала это ничего не добавляет.
 *
 * Все методы вызываются из главного потока.
 */
object NotificationHub {

    /** Сколько сокет ждёт следующего экрана после ухода последнего. */
    private const val LINGER_MS = 1_500L

    private val main = Handler(Looper.getMainLooper())

    /**
     * Подписчики. Аргумент — `fresh`: новое уже в базе (пришло по сокету),
     * достаточно перечитать её; `false` — забрать очередь с сервера.
     */
    private val listeners = LinkedHashSet<(Boolean) -> Unit>()

    /**
     * Сетевые доделки после приёма по сокету: подтверждения, квитанции.
     * Один поток — по порядку, и поток сокета их не ждёт.
     */
    private val background = Executors.newSingleThreadExecutor { task ->
        Thread(task, "gasapp-after-receive").apply { isDaemon = true }
    }

    @Volatile
    private var socket: NotificationSocket? = null

    /** Сервер принимает подтверждения приёма кадром сокета (`FfiPushed.socketAcks`). */
    @Volatile
    private var socketAcks = false
    private var socketDevice: String? = null

    private val closeTask = Runnable { closeNow() }

    /** Когда начался последний удавшийся приём очереди (`elapsedRealtime`). */
    private var fetchedAt = 0L

    /** Когда уведомление пришло, а слушать было некому; `0` — не было. */
    private var missedAt = 0L

    /**
     * Можно ли не забирать очередь при показе экрана.
     *
     * Каждый экран при показе спрашивал сервер: открыл чат, вернулся,
     * открыл другой — три подписанных запроса за несколько секунд, и
     * все три почти всегда пустые. Если сокет слушает дольше, чем
     * прошло с последнего приёма, и ни одно уведомление не потеряно,
     * нового на сервере нет: о нём сказал бы сокет.
     *
     * Только в пределах [FRESH_MS]: соединение через Tor умирает и
     * молча, а запрос при показе экрана — страховка от этого.
     */
    fun caughtUp(): Boolean {
        val since = socket?.connectedSince ?: 0L
        val now = android.os.SystemClock.elapsedRealtime()

        // Приём должен начаться после подключения сокета и после
        // последнего потерянного уведомления: только тогда он их покрыл.
        return since != 0L && fetchedAt >= since && fetchedAt > missedAt && now - fetchedAt < FRESH_MS
    }

    /** Очередь забрана; [startedAt] — когда запрос начался (`elapsedRealtime`). */
    fun fetched(startedAt: Long) {
        fetchedAt = startedAt
        // ⚡ Первый приём, начатый после возврата на экран, — замер «сколько
        // ждали новое при входе» (подключение Tor включительно).
        val returned = returnedAt
        if (returned != 0L && startedAt >= returned) {
            returnedAt = 0L
            val waited = android.os.SystemClock.elapsedRealtime() - returned
            runCatching { perfAppEvent(FfiAppEvent.CAUGHT_UP, waited.coerceAtLeast(0L).toULong()) }
        }
    }

    /**
     * Когда приложение вернулось на экран (из фона — [AppVisibility], либо
     * открытием базы — [Core.open]) и очередь ещё не забрана; `0` — забрана.
     * Пишется из потока входа, читается в главном.
     */
    @Volatile
    private var returnedAt = 0L

    /** Приложение снова на экране либо база только что открыта. */
    fun returned() {
        returnedAt = android.os.SystemClock.elapsedRealtime()
    }

    /** Сколько последнему приёму верят без нового запроса. */
    private const val FRESH_MS = 30_000L

    /**
     * Подписывает экран на уведомления о новых конвертах.
     *
     * [listener] вызывается в главном потоке. Тот же объект передаётся
     * в [unsubscribe].
     */
    fun subscribe(listener: (Boolean) -> Unit) {
        main.removeCallbacks(closeTask)
        listeners.add(listener)

        val device = Core.deviceId ?: return

        // Устройство сменилось (другой аккаунт после стирания) —
        // прежний сокет адресован не ему.
        if (socket != null && socketDevice != device) closeNow()

        if (socket == null) open(device)
    }

    private fun open(device: String) {
        socketDevice = device
        socket = NotificationSocket(
            baseUrl = BuildConfig.GASAPP_SERVER_URL,
            deviceId = device,
            onEnvelope = { main.post { dispatch(fresh = false) } },
            onPushed = { json -> receivePushed(device, json) },
        ).also { it.connect() }
    }

    /**
     * Сеть устройства сменилась ([NetworkWatch]): прежний сокет шёл через
     * мёртвую сеть — переоткрыть сразу, а не ждать его пинга (до 35 с), и
     * дать экранам забрать то, что пришло, пока соединения не было.
     */
    fun networkChanged() {
        main.post {
            val device = socketDevice
            if (socket != null && device != null && listeners.isNotEmpty()) {
                closeNow()
                open(device)
            }
            if (listeners.isNotEmpty()) dispatch(fresh = false)
        }
    }

    /** Отписывает экран; без подписчиков сокет закрывается после паузы. */
    fun unsubscribe(listener: (Boolean) -> Unit) {
        listeners.remove(listener)

        if (listeners.isEmpty()) {
            main.removeCallbacks(closeTask)
            main.postDelayed(closeTask, LINGER_MS)
        }
    }

    /**
     * Конверты, присланные по сокету. Поток сокета: обработка по порядку
     * прихода, следующее сообщение сокета ждёт, пока сохранено это.
     */
    private fun receivePushed(device: String, json: String) {
        val startedAt = android.os.SystemClock.elapsedRealtime()
        val pushed = runCatching {
            Core.messenger().receivePushed(device, json, System.currentTimeMillis())
        }.getOrNull()

        if (pushed == null) {
            // Не разобралось или ядро не открыто — обычный приём запросом.
            main.post { dispatch(fresh = false) }
            return
        }

        main.post {
            // Всё ждавшее пришло: экраны при показе сервер не спрашивают.
            if (!pushed.more) fetched(startedAt)
            // Пустая пачка при подключении — показывать нечего; `more` —
            // остальное забрать запросом.
            if (pushed.envelopes > 0u || pushed.more) dispatch(fresh = !pushed.more)
        }

        socketAcks = pushed.socketAcks
        if (pushed.envelopes > 0u) afterReceiving(device)
    }

    /** Идёт сетевое «после приёма» ([afterReceiving]). */
    private val postReceiveRunning = java.util.concurrent.atomic.AtomicBoolean(false)

    /** Пока шло — пришло ещё: пройти снова сразу после. */
    private val postReceiveAgain = java.util.concurrent.atomic.AtomicBoolean(false)

    /**
     * Подтверждение серверу, две галочки собеседнику и доделки — по одному
     * проходу за раз. Прежде каждое входящее ставило своё задание, и серия
     * из сотен сообщений — сотни запросов через Tor, которые толкались с
     * отправкой самого человека за ядро и цепочки. Подтверждения и
     * квитанции копятся в ядре: следующий проход уносит всё накопленное.
     */
    private fun afterReceiving(device: String) {
        postReceiveAgain.set(true)
        if (!postReceiveRunning.compareAndSet(false, true)) return
        background.execute {
            try {
                while (postReceiveAgain.getAndSet(false)) {
                    val messenger = runCatching { Core.messenger() }.getOrNull() ?: break
                    val now = System.currentTimeMillis()
                    // Подтверждение — чтобы сервер не прислал эти же снова:
                    // по сокету, без запроса, если сервер так принимает.
                    if (socketAcks) acknowledgeOverSocket(messenger)
                    // Две галочки собеседнику — за принятое. Раньше
                    // подтверждения запросом: прежде собеседник ждал ещё и его
                    // круг (через Tor — секунды).
                    runCatching { messenger.sendDeliveryReceipts(now) }
                    // Что не ушло по сокету (или сервер прежний) — запросом.
                    runCatching { messenger.flushAcknowledgements(device, now) }
                    runCatching { messenger.afterReceive(now) }
                }
            } finally {
                postReceiveRunning.set(false)
                // Пришло между последней проверкой и снятием отметки.
                if (postReceiveAgain.get()) afterReceiving(device)
            }
        }
    }

    /**
     * Подтверждения приёма кадрами сокета (`{"ack":[…]}`). Кадр не ушёл —
     * подтверждения возвращаются в ядро и уходят запросом следом.
     */
    private fun acknowledgeOverSocket(messenger: uniffi.gasapp.Messenger) {
        val open = socket ?: return
        while (true) {
            val acks = runCatching { messenger.takeSocketAcks() }.getOrNull() ?: return
            if (!open.sendText(acks.frame)) {
                runCatching { messenger.returnSocketAcks(acks.ids) }
                return
            }
        }
    }

    private fun dispatch(fresh: Boolean) {
        if (listeners.isEmpty() && !fresh) missedAt = android.os.SystemClock.elapsedRealtime()

        // Копия: подписчик вправе отписаться из своего же вызова.
        for (listener in listeners.toList()) listener(fresh)
    }

    private fun closeNow() {
        socket?.close()
        socket = null
        socketDevice = null
    }
}
