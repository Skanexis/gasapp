// SPDX-License-Identifier: Apache-2.0

package org.gasapp.app.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Очередь отправки — доставщик (ядро: `queueMessage`, `flushOutbox`).
 *
 * Сообщение записывается в базу сразу, «отправляется», без сети
 * (`ChatActivity.send`). Отсюда очередь уходит по порядку: сразу после
 * записи, после каждого удачного приёма, при появлении сети. Нет сети —
 * повтор сам: секунда, затем всё реже, до минуты (🔋 радио без сети
 * не будится каждые три секунды бесконечно). Любой зов извне — новое
 * сообщение, приём, вернувшаяся сеть — снова сразу и часто. Не ушло
 * за пять минут — ядро ставит «не отправлено», и человек повторяет
 * из меню сообщения.
 *
 * Один проход за раз: зов посреди прохода — ещё один сразу после него.
 */
object Outbox {
    /** Первая пауза перед повтором после сбоя сети. */
    private const val RETRY_MILLIS = 1_000L

    /**
     * Пауза, когда сети ничего не мешало, а очередь не опустела (в переписку
     * доставлял другой проход, серия упёрлась в предел): сразу следом, без
     * роста паузы. Прежде и это ждало 3 с, 6, 12… до минуты — сообщения,
     * написанные подряд, «висели».
     */
    private const val FOLLOW_UP_MILLIS = 300L

    /**
     * Сколько быстрых повторов подряд без доставленного: дальше — обычная
     * растущая пауза (очередь не двигается — крутить её впустую незачем).
     */
    private const val MAX_FOLLOW_UPS = 5
    private var followUps = 0

    /** Потолок паузы между повторами без сети. */
    private const val MAX_RETRY_MILLIS = 60_000L

    /**
     * ⚡ Потолок, пока приложение на экране: на мобильной сети обрывы
     * короткие (сменилась вышка, сигнал пропал на секунды), и пауза в
     * полминуты-минуту после них — «отправка висит». Так же у Telegram
     * (переподключение — не реже раза в 5 с). В фоне — прежняя минута.
     */
    private const val ON_SCREEN_MAX_RETRY_MILLIS = 5_000L

    private val _revision = MutableStateFlow(0)

    /** Растёт, когда очередь что-то доставила или пометила «не отправлено». */
    val revision: StateFlow<Int> = _revision

    /**
     * Сколько проходов идёт сейчас.
     *
     * ⚡ Прежде проход был строго один: пока первое сообщение летело
     * через Tor (секунды), написанное следом ждало его конца и уходило
     * с ним одной серией — собеседник получал пачку. Теперь второй
     * проход уходит сразу; ядро держит в переписке не больше двух серий
     * в пути и одно сообщение двум не отдаёт (`CHAT_SERIES_PARALLEL`).
     */
    private var running = 0

    /**
     * Больше двух — это уже две цепочки Tor на одну переписку, а дальше
     * выигрыша нет: шифрование всё равно идёт по порядку под замком ядра.
     */
    private const val MAX_DRAINS = 2
    private var again = false
    private var retry: Job? = null

    /** Пауза до следующего повтора; растёт, пока очередь не уходит. */
    private var retryDelay = RETRY_MILLIS

    /** Доставить очередь сейчас. Зовётся из главного потока. */
    fun kick() {
        // Зов извне — сеть вернулась, новое сообщение: повторы снова частые.
        retryDelay = RETRY_MILLIS
        followUps = 0
        start()
    }

    private fun start() {
        retry?.cancel()
        retry = null
        if (running >= MAX_DRAINS) {
            again = true
            return
        }
        running++
        AppScope.launch { drain() }
    }

    private suspend fun drain() {
        var needRetry = false
        var followUp = false
        try {
            do {
                again = false
                val report = withContext(Dispatchers.IO) {
                    runCatching { Core.messenger().flushOutbox(System.currentTimeMillis()) }
                }.getOrNull()
                if (report == null) {
                    needRetry = true
                    followUp = false
                    continue
                }
                if (report.sent > 0u || report.failed > 0u) {
                    _revision.value = _revision.value + 1
                }
                if (report.sent > 0u) {
                    retryDelay = RETRY_MILLIS
                    followUps = 0
                    // Копии своим устройствам и сверка журнала — следом, в
                    // фоне: ядро пропускает вперёд следующие отправки.
                    AppScope.launch(Dispatchers.IO) {
                        runCatching { Core.messenger().runPostSend(System.currentTimeMillis()) }
                    }
                }
                needRetry = report.offline || report.remaining > 0u
                followUp = !report.offline && report.remaining > 0u
            } while (again)
        } finally {
            running--
        }
        // 🔋 Сети нет вовсе — повторять незачем: вернувшаяся сеть зовёт
        // kick() сама (NetworkWatch).
        if (needRetry && !org.gasapp.app.net.NetworkWatch.offline) {
            val wait = if (followUp && followUps < MAX_FOLLOW_UPS) {
                followUps++
                FOLLOW_UP_MILLIS
            } else {
                val cap = if (org.gasapp.app.net.AppVisibility.onScreen) ON_SCREEN_MAX_RETRY_MILLIS else MAX_RETRY_MILLIS
                retryDelay.coerceAtMost(cap).also { retryDelay = (it * 2).coerceAtMost(cap) }
            }
            retry = AppScope.launch {
                delay(wait)
                start()
            }
        }
    }
}
