// SPDX-License-Identifier: Apache-2.0

package org.gasapp.app.net

import android.content.Context
import android.content.res.XmlResourceParser
import org.gasapp.app.BuildConfig
import org.gasapp.app.R
import org.xmlpull.v1.XmlPullParser

/**
 * Пины сервера — из той же сетевой политики сборки, что применяет платформа
 * (`res/xml/network_security_config.xml`, вариант release), без второй копии.
 *
 * Нужны TLS моста встроенного Tor (`FfiTorSettings.pins`): на маршруте Tor
 * TLS до сервера ведёт мост и открывает его заранее, вместе с потоком, —
 * и проверяет те же пины с тем же сроком действия.
 *
 * Отладочная сборка доверяет локальному тестовому CA, которого нет среди
 * корней Mozilla у моста: там TLS ведёт платформа, как прежде (пусто).
 */
object ServerPins {

    /** Пины (base64 SHA-256 SPKI) и срок набора, мс Unix; `null` — бессрочно. */
    data class Pins(val pins: List<String>, val expireMillis: Long?)

    private val NONE = Pins(emptyList(), null)

    /** Пины релизной политики; в отладочной сборке — пусто. */
    fun read(context: Context): Pins {
        if (BuildConfig.DEBUG) return NONE
        return runCatching {
            context.resources.getXml(R.xml.network_security_config).use(::parse)
        }.getOrDefault(NONE)
    }

    private fun parse(parser: XmlResourceParser): Pins {
        val pins = mutableListOf<String>()
        var expire: Long? = null
        var inPin = false
        while (parser.next() != XmlPullParser.END_DOCUMENT) {
            when (parser.eventType) {
                XmlPullParser.START_TAG -> when (parser.name) {
                    "pin-set" -> expire = parser.getAttributeValue(null, "expiration")?.let(::dayStartMillis)
                    "pin" -> inPin = true
                }
                XmlPullParser.TEXT -> if (inPin) parser.text.trim().takeIf { it.isNotEmpty() }?.let(pins::add)
                XmlPullParser.END_TAG -> if (parser.name == "pin") inPin = false
            }
        }
        return Pins(pins, expire)
    }

    /** `yyyy-MM-dd` → начало дня UTC, мс; не разобралось — `null` (бессрочно не станет: см. ядро). */
    private fun dayStartMillis(text: String): Long? = runCatching {
        java.text.SimpleDateFormat("yyyy-MM-dd", java.util.Locale.US).apply {
            timeZone = java.util.TimeZone.getTimeZone("UTC")
            isLenient = false
        }.parse(text)?.time
    }.getOrNull()
}
