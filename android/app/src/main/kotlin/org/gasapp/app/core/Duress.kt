// SPDX-License-Identifier: Apache-2.0

package org.gasapp.app.core

import android.content.Context
import java.io.File
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * 🔐 PIN под принуждением: второй PIN, который вместо входа тихо
 * стирает всё на телефоне.
 *
 * Для человека, которого заставляют открыть мессенджер (граница,
 * задержание): он вводит этот PIN, приложение стирает переписку, ключи
 * и файлы и открывается как только что установленное. Ничего не
 * выдаёт, что было стирание.
 *
 * # Как хранится
 *
 * Метка `HMAC-SHA-256(Argon2id(PIN, соль), "GASAPP_DURESS_v1")` — из той же
 * растяжки, что ключ базы, поэтому проверка не стоит лишнего Argon2 при
 * входе. Сам PIN и ключ базы из метки не выводятся.
 *
 * ⚠️ Чего это не даёт: защиты от того, кто снял копию файлов телефона до
 * ввода PIN, — копия не стирается. Это мера против принуждения, а не
 * против криминалистики.
 */
object Duress {
    /** Вход PIN-ом под принуждением: всё стёрто. */
    class Triggered : Exception()

    private const val FILE = "duress.tag"
    private val DOMAIN = "GASAPP_DURESS_v1".toByteArray()

    private fun file(context: Context) = File(context.applicationContext.noBackupFilesDir, FILE)

    private fun tag(stretched: ByteArray): ByteArray =
        Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(stretched, "HmacSHA256"))
            doFinal(DOMAIN)
        }

    /** Задан ли PIN под принуждением. */
    fun isSet(context: Context): Boolean = file(context).let { it.exists() && it.length() == 32L }

    /** Совпадает ли растянутый PIN с PIN под принуждением. */
    fun matches(context: Context, stretched: ByteArray): Boolean {
        val stored = runCatching { file(context).readBytes() }.getOrNull() ?: return false
        if (stored.size != 32) return false
        return MessageDigest.isEqual(stored, tag(stretched))
    }

    /** То же по самому PIN (одна растяжка Argon2id). */
    fun matchesPin(context: Context, pin: ByteArray): Boolean {
        if (!isSet(context)) return false
        val stretched = uniffi.gasapp.deriveStorageKey(pin, Core.salt(context))
        return try {
            matches(context, stretched)
        } finally {
            stretched.fill(0)
        }
    }

    /** Задаёт PIN под принуждением. */
    fun set(context: Context, pin: ByteArray) {
        val stretched = uniffi.gasapp.deriveStorageKey(pin, Core.salt(context))
        try {
            DurableFile.write(file(context), tag(stretched))
        } finally {
            stretched.fill(0)
        }
    }

    /** Убирает PIN под принуждением. */
    fun clear(context: Context) {
        runCatching { file(context).delete() }
    }
}
