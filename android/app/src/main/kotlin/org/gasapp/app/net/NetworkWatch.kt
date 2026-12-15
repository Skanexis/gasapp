// SPDX-License-Identifier: Apache-2.0

package org.gasapp.app.net

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import java.net.Inet6Address
import uniffi.gasapp.torNetworkChanged

/**
 * Смена сети устройства (Wi-Fi ↔ мобильная, новая точка доступа).
 *
 * Соединения прежней сети мертвы, но узнавали об этом поздно: сокет
 * уведомлений — по своему пингу (до 35 с), запросы — по таймауту, а
 * встроенный Tor держал «готовыми» цепочки и потоки, построенные через
 * прежнюю сеть. Теперь при смене сети сразу:
 *
 * * Tor выбрасывает заранее построенное и строит заново ([torNetworkChanged]);
 * * сокет уведомлений переоткрывается, экраны забирают пропущенное
 *   ([NotificationHub.networkChanged]);
 * * очередь отправки уходит сразу ([org.gasapp.app.core.Outbox.kick]).
 *
 * Первое «сеть есть» после запуска — не смена: ничего не делается.
 *
 * ⚡ Смена — и новый адрес той же сети: сотовая сеть при смене вышки или
 * скачке 4G↔5G остаётся той же `Network`, а адрес меняется, и все
 * соединения прежнего адреса мертвы. Прежде это не замечалось вовсе:
 * отправка ждала таймаута, и набранное уходило пачкой.
 */
object NetworkWatch {

    @Volatile
    private var current: Network? = null

    @Volatile
    private var seen = false

    /** Адреса текущей сети ([signatureOf]); `null` — ещё не известны. */
    @Volatile
    private var addresses: String? = null

    /**
     * Сети у телефона нет вовсе (была и пропала). 🔋 Очередь отправки
     * тогда не повторяет попытки: вернувшаяся сеть зовёт её сама.
     * До первого ответа системы — считается, что сеть есть.
     */
    val offline: Boolean
        get() = seen && current == null

    /** Подписка на сеть по умолчанию — один раз, при запуске приложения. */
    fun install(context: Context) {
        val manager = context.getSystemService(ConnectivityManager::class.java) ?: return
        runCatching {
            manager.registerDefaultNetworkCallback(object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    val previous = current
                    current = network
                    if (previous != network) addresses = null
                    if (!seen) {
                        seen = true
                        return
                    }
                    if (previous != network) changed()
                }

                override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) {
                    if (network != current) return
                    val signature = signatureOf(properties)
                    val previous = addresses
                    addresses = signature
                    // Первые адреса сети — не смена (её назвал onAvailable).
                    if (previous != null && previous != signature) changed()
                }

                override fun onLost(network: Network) {
                    if (current == network) current = null
                }
            })
        }
    }

    /**
     * Подпись адресов сети: IPv4 целиком, IPv6 — префиксом /64 (временные
     * адреса IPv6 меняются по расписанию внутри той же сети, и это не
     * смена).
     */
    private fun signatureOf(properties: LinkProperties): String =
        properties.linkAddresses
            .map { it.address }
            .filter { !it.isLinkLocalAddress && !it.isLoopbackAddress }
            .map { address ->
                if (address is Inet6Address) {
                    address.address.take(8).joinToString("") { "%02x".format(it) }
                } else {
                    address.hostAddress.orEmpty()
                }
            }
            .distinct()
            .sorted()
            .joinToString(",")

    private fun changed() {
        runCatching { torNetworkChanged() }
        NotificationHub.networkChanged()
        // Неотправленное — сразу по новой сети, а не к следующему повтору
        // очереди: сеть вернулась, человек ждёт свои сообщения.
        android.os.Handler(android.os.Looper.getMainLooper()).post { org.gasapp.app.core.Outbox.kick() }
    }
}
