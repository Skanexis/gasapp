// SPDX-License-Identifier: Apache-2.0

package org.gasapp.app.net

import android.content.Context
import android.os.Build
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import uniffi.gasapp.FfiProxy

/**
 * Прокси, через который идёт вся сеть приложения (ADR-024).
 *
 * # Почему одно место на всё
 *
 * 🔐 Прокси обязан действовать и на HTTP, и на сокет уведомлений.
 * Сокет, идущий напрямую при включённом Tor, выдаёт адрес так же, как
 * и запрос, — только незаметнее. Поэтому оба канала берут прокси
 * отсюда, а не держат каждый свою копию настройки.
 *
 * # Три обязательства из `gasapp-net::proxy`
 *
 * 1. **Отказ закрытым.** Прокси передаётся соединению явно, поэтому
 *    при недоступном прокси соединение падает, а не уходит напрямую.
 *    Повреждённая настройка переводит сеть в состояние «закрыто».
 * 2. **DNS через прокси.** Адрес назначения передаётся неразрешённым
 *    (`createUnresolved`): имя сервера уходит прокси, а не в DNS
 *    провайдера.
 * 3. **Все каналы.** См. выше.
 *
 * # ⚠️ Android старше 7.0
 *
 * До Android 7.0 реализация SOCKS в платформе не основана на OpenJDK,
 * и передачу имени хоста прокси (а значит, DNS через прокси) там
 * гарантировать нельзя. Режимы с прокси на таких устройствах закрывают
 * сеть: лучше не подключиться, чем подключиться с утечкой адреса через
 * DNS. Проверено по устройству платформы, а не на устройстве, — это
 * отмечено в плане как открытый пункт.
 */
object NetworkProxy {

    private sealed class State {
        object Direct : State()
        /**
         * Через прокси. [anonymous] — для анонимных запросов: у встроенного
         * Tor это отдельный порт, где каждое соединение идёт своей
         * цепочкой; у внешнего SOCKS5 — тот же прокси.
         */
        data class Through(val proxy: Proxy, val anonymous: Proxy) : State()

        /**
         * Через встроенный Tor. Порты — не снимок, а берутся у
         * [EmbeddedTor] при каждом соединении: сторож блокировки
         * перезапускает Tor с мостами, и порт моста меняется. Со снимком
         * вся сеть до перезапуска приложения стучалась бы в закрытый порт.
         */
        object Embedded : State()
        object Blocked : State()
    }

    /**
     * 🔐 До чтения настройки сеть закрыта.
     *
     * Настройка живёт в зашифрованной базе, и до её открытия режима
     * не знает никто. Прежде здесь стояло «напрямую»: запрос, ушедший
     * до [apply], выдал бы серверу адрес, хотя по умолчанию выбран Tor.
     */
    @Volatile
    private var state: State = State.Blocked

    /** Выбран ли встроенный Tor. */
    @Volatile
    private var tor: Boolean = false

    /** Умеет ли платформа передавать прокси имя хоста (Android 7.0+). */
    val proxySupported: Boolean
        get() = Build.VERSION.SDK_INT >= Build.VERSION_CODES.N

    /** Идёт ли сеть напрямую — сервер видит адрес устройства. */
    val isDirect: Boolean
        get() = state is State.Direct

    /** Идёт ли сеть через прокси: сокет по этому признаку чаще переподключается. */
    val isProxied: Boolean
        get() = state.let { it is State.Through || it is State.Embedded }

    /**
     * Применяет режим, прочитанный из ядра.
     *
     * `null` — режим прочитать не удалось. 🔐 Тогда сеть закрывается:
     * повреждённая запись «Tor» не должна превращаться в «напрямую».
     *
     * Для Tor встроенный Tor запускается здесь же с мостами [bridges]
     * (или перезапускается, если мосты другие): режим без запущенного
     * моста — закрытая сеть. `null` в [bridges] — список мостов
     * прочитать не удалось; 🔐 тогда сеть тоже закрывается: без мостов
     * там, где они нужны, прямая попытка выдала бы Tor провайдеру.
     *
     * Другие режимы останавливают встроенный Tor: незачем держать
     * цепочки, которыми никто не пользуется.
     */
    fun apply(context: Context, mode: FfiProxy?, bridges: List<String>? = emptyList()) {
        tor = mode is FfiProxy.Tor
        state = when (mode) {
            null -> State.Blocked
            is FfiProxy.Direct -> State.Direct
            is FfiProxy.Tor -> {
                val started = bridges?.let { EmbeddedTor.ensureStarted(context, it) } ?: 0
                if (started != 0 && proxySupported) State.Embedded else State.Blocked
            }
            is FfiProxy.Socks5 -> through(mode.host, mode.port.toInt(), mode.port.toInt())
        }

        if (mode != null && mode !is FfiProxy.Tor) {
            EmbeddedTor.stop()
        }

        // Напрямую — мост с TLS, открытым заранее, для анонимных запросов
        // ([DirectFront]); в других режимах он не нужен.
        if (mode is FfiProxy.Direct) DirectFront.ensureStarted(context) else DirectFront.stop()

        // Заранее — только Tor без мостов (см. EmbeddedTor, «Прогрев»).
        EmbeddedTor.rememberPrewarm(context, mode is FfiProxy.Tor && bridges != null && bridges.isEmpty())
    }

    /**
     * Адрес сервера для HTTP и сокета, если TLS ведёт мост встроенного Tor
     * ([EmbeddedTor.frontBase]); `null` — обычный `https` сборки.
     */
    fun frontBase(): String? = if (state is State.Embedded) EmbeddedTor.frontBase() else null

    /** Куда и через что идти запросу: прокси и адрес сервера (`null` — `https` сборки). */
    class Route(val proxy: Proxy, val base: String?)

    /**
     * Маршрут очередного HTTP-запроса — прокси и адрес одним снимком.
     *
     * Напрямую анонимный запрос идёт через мост прямого подключения
     * ([DirectFront]), если он запущен: TLS до сервера открыт заранее, и
     * запросу остаётся один круг. 🔐 Прокси и адрес берутся из одного снимка
     * моста: открытый HTTP на адрес моста без самого моста не уйдёт.
     *
     * @throws IOException сеть закрыта (см. [current]).
     */
    @Throws(IOException::class)
    fun route(anonymous: Boolean, group: UInt = 0u): Route {
        val snapshot = state
        if (snapshot is State.Direct && anonymous) {
            val direct = DirectFront.current()
            if (direct != null) {
                return Route(
                    Proxy(Proxy.Type.SOCKS, InetSocketAddress.createUnresolved(LOCALHOST, direct.port.toInt())),
                    "http://${grouped(direct.frontHost, group)}:${direct.frontPort}",
                )
            }
        }
        val front = if (snapshot is State.Embedded) EmbeddedTor.frontBase() else null
        return Route(current(anonymous), grouped(front, group))
    }

    /**
     * Имя моста с номером группы (`g7.api.gasapp.invalid`): анонимные
     * запросы одного разговора мост ведёт одной цепочкой Tor вместо
     * постройки на каждый (см. `HttpRequest::group` в ядре).
     *
     * 🔐 Номер — только для моста: в запрос он не попадает, и к серверу
     * приложение обращается по настоящему имени.
     */
    private fun grouped(host: String, group: UInt): String =
        if (group == 0u) host else "g$group.$host"

    /** То же для полного адреса моста; `null` — адрес сборки. */
    private fun grouped(base: String?, group: UInt): String? {
        if (base == null || group == 0u) return base
        val uri = java.net.URI(base)
        val host = uri.host ?: return base
        val port = if (uri.port >= 0) ":${uri.port}" else ""
        return "${uri.scheme}://g$group.$host$port"
    }

    /** Идёт ли сеть через встроенный Tor — для индикатора подключения. */
    val viaEmbeddedTor: Boolean
        get() = tor

    /** Как пустить сайт мини-приложения ([webRoute]). */
    sealed class WebRoute {
        /** Напрямую: сайт видит адрес устройства. */
        object Direct : WebRoute()

        /** Через встроенный Tor (свой вход для сайтов). */
        object Tor : WebRoute()

        /** Через SOCKS5 человека. */
        data class Socks(val host: String, val port: Int) : WebRoute()

        /** 🔐 Сеть закрыта — сайт не открывать. */
        object Blocked : WebRoute()
    }

    /**
     * Маршрут сайта мини-приложения — тот же, что у переписки: выбран Tor —
     * через Tor, свой прокси — через него. Сеть закрыта — закрыт и сайт.
     */
    fun webRoute(): WebRoute = when (val current = state) {
        is State.Direct -> WebRoute.Direct
        is State.Embedded -> WebRoute.Tor
        is State.Through -> (current.proxy.address() as? java.net.InetSocketAddress)
            ?.let { WebRoute.Socks(it.hostString, it.port) }
            ?: WebRoute.Blocked
        is State.Blocked -> WebRoute.Blocked
    }

    /**
     * Прокси для очередного соединения.
     *
     * @param anonymous запрос без подписи устройства (sealed sender,
     *   вложения, поиск, журнал ключей). 🔐 Через встроенный Tor он идёт
     *   своей цепочкой — см. `HttpRequest::anonymous` в ядре.
     * @throws IOException сеть закрыта: настройка повреждена либо прокси
     *   не поддерживается платформой.
     */
    @Throws(IOException::class)
    fun current(anonymous: Boolean = false): Proxy = when (val snapshot = state) {
        is State.Direct -> Proxy.NO_PROXY
        is State.Through -> if (anonymous) snapshot.anonymous else snapshot.proxy
        is State.Embedded -> embeddedProxy(anonymous)
        is State.Blocked -> throw IOException("network closed: proxy unavailable")
    }

    /**
     * Прокси встроенного Tor по его текущим портам.
     *
     * 🔐 Не запущен (или нет изолированного порта) — закрыто, а не
     * напрямую: анонимный запрос по общей цепочке связал бы себя
     * с подписанными.
     */
    @Throws(IOException::class)
    private fun embeddedProxy(anonymous: Boolean): Proxy {
        val port = EmbeddedTor.port()
        val isolated = EmbeddedTor.isolatedPort()
        if (port == 0 || isolated == 0) throw IOException("network closed: tor not running")

        return Proxy(Proxy.Type.SOCKS, InetSocketAddress.createUnresolved(LOCALHOST, if (anonymous) isolated else port))
    }

    /**
     * Открывает сокет до `host:port` с учётом прокси.
     *
     * 🔐 При прокси адрес назначения неразрешённый: имя сервера уходит
     * прокси, и DNS на устройстве не выполняется.
     */
    @Throws(IOException::class)
    fun connect(host: String, port: Int, timeoutMs: Int): Socket {
        val proxy = current()

        return if (proxy == Proxy.NO_PROXY) {
            Socket().apply { connect(InetSocketAddress(host, port), timeoutMs) }
        } else {
            Socket(proxy).apply { connect(InetSocketAddress.createUnresolved(host, port), timeoutMs) }
        }
    }

    private fun through(host: String, port: Int, anonymousPort: Int): State =
        if (proxySupported) {
            State.Through(
                Proxy(Proxy.Type.SOCKS, InetSocketAddress.createUnresolved(host, port)),
                Proxy(Proxy.Type.SOCKS, InetSocketAddress.createUnresolved(host, anonymousPort)),
            )
        } else {
            State.Blocked
        }

    /** Адрес моста встроенного Tor: только петля устройства. */
    private const val LOCALHOST = "127.0.0.1"
}
