// SPDX-License-Identifier: Apache-2.0

package org.gasapp.app.net

import android.content.Context
import android.net.Uri
import org.gasapp.app.BuildConfig
import uniffi.gasapp.FfiDirectFront
import uniffi.gasapp.FfiDirectFrontSettings
import uniffi.gasapp.startDirectFront
import uniffi.gasapp.stopDirectFront

/**
 * Мост прямого подключения (`gasapp_tor::DirectFront`): анонимные запросы
 * напрямую — по TLS-соединениям до сервера, открытым заранее.
 *
 * Напрямую анонимный запрос (отправка, квитанция, «печатает») не берёт
 * общее соединение: иначе сервер связал бы его с запросами за подписью.
 * Без моста каждый такой запрос — TCP, TLS и сам запрос, три круга до
 * сервера. Мост открывает соединение с TLS, пока человек набирает текст,
 * и запросу остаётся один круг.
 *
 * 🔐 Как у моста Tor: SOCKS5 на 127.0.0.1 с паролем на запуск, открытый
 * HTTP — только до моста, TLS с пиннингом (пины — из
 * `network_security_config.xml`, [ServerPins]) ведёт мост. Пинов нет
 * (отладочная сборка со своим сервером) — моста нет, анонимные запросы
 * ведёт платформа, как прежде.
 */
object DirectFront {

    @Volatile
    private var running: FfiDirectFront? = null

    /** Запускает мост, если ещё не запущен; `null` — не вышло (пинов нет). */
    @Synchronized
    fun ensureStarted(context: Context): FfiDirectFront? {
        running?.let { return it }
        val server = Uri.parse(BuildConfig.GASAPP_SERVER_URL)
        if (server.scheme != "https") return null
        val host = server.host ?: return null
        val port = if (server.port > 0) server.port else DEFAULT_HTTPS_PORT
        val pins = ServerPins.read(context)
        if (pins.pins.size < 2) return null

        val started = runCatching {
            startDirectFront(
                FfiDirectFrontSettings(
                    serverHost = host,
                    serverPort = port.toUShort(),
                    pins = pins.pins,
                    pinsExpireMillis = pins.expireMillis,
                ),
            )
        }.getOrNull()
        if (started != null) EmbeddedTor.installAuthenticator()
        running = started
        return started
    }

    /** Останавливает мост: выбран Tor или свой прокси. */
    @Synchronized
    fun stop() {
        if (running == null) return
        running = null
        runCatching { stopDirectFront() }
    }

    /** Запущенный мост; `null` — нет. */
    fun current(): FfiDirectFront? = running

    private const val DEFAULT_HTTPS_PORT = 443
}
