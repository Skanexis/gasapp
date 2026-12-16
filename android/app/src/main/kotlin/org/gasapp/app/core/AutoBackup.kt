// SPDX-License-Identifier: Apache-2.0

package org.gasapp.app.core

import android.content.Context
import android.os.Build
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

/**
 * Автоматическая копия на сервер GasApp — раз в сутки, сама (аналог
 * `AutoBackup` на iOS).
 *
 * Человек один раз записывает ключ восстановления (или вводит свой), и
 * дальше приложение каждый день кладёт на сервер следующее звено
 * цепочки копий (`Messenger.backupToServer`). На новом телефоне
 * достаточно ввести тот же ключ — переписка скачается с сервера.
 *
 * # 🔐 Где ключ
 *
 * Без ключа ежедневная копия невозможна, поэтому он хранится на телефоне
 * (решение владельца, 2026-12-13): зашифрованным ключом Android Keystore
 * ([BackupKeyVault]),
 * который из оборудования не извлекается, в `noBackupFilesDir` — файл
 * не уезжает в облачную копию Android. Сервер ключа не видит и не знает,
 * чья копия: ячейку открывает секрет, выведенный из ключа.
 *
 * Копия делается, только пока приложение открыто: база заперта PIN, и
 * в фоне открыть её нечем. Раз в сутки при входе — достаточно.
 */
object AutoBackup {

    /** Чем кончилась последняя попытка. */
    enum class Outcome {
        None,
        Saved,

        /**
         * На сервере копия этого ключа с другого телефона, а у этого
         * своей цепочки нет: заменить — только явным решением.
         */
        ExistsElsewhere,
        Failed,
    }

    @Volatile
    var running: Boolean = false
        private set

    @Volatile
    var outcome: Outcome = Outcome.None
        private set

    /** Включена ли копия на сервер (ключ на устройстве). */
    fun enabled(context: Context): Boolean = keyFile(context).exists()

    /** Ключ восстановления — для показа владельцу после PIN. */
    fun storedKey(context: Context): String? = runCatching {
        String(BackupKeyVault.open(keyFile(context).readBytes()), Charsets.UTF_8)
    }.getOrNull()

    /** Когда копия последний раз легла на сервер, мс. */
    fun lastSavedMillis(context: Context): Long? =
        prefs(context).getLong(LAST_SAVED, 0L).takeIf { it > 0L }

    /**
     * Включить с этим ключом. `allowReplace` — этот телефон вправе
     * заменить копию, что уже лежит на сервере (он её только что
     * восстановил, либо человек так решил).
     *
     * @return `false` — Keystore отказал, и копия не включена.
     */
    fun enable(context: Context, key: String, allowReplace: Boolean): Boolean {
        val sealed = runCatching { BackupKeyVault.seal(key.toByteArray(Charsets.UTF_8)) }
            .getOrElse { return false }
        val file = keyFile(context)
        val fresh = File(file.parentFile, "$KEY_FILE.new")
        fresh.writeBytes(sealed)
        if (!fresh.renameTo(file)) {
            file.delete()
            fresh.renameTo(file)
        }
        prefs(context).edit()
            .putBoolean(ALLOW_REPLACE, allowReplace)
            .remove(LAST_SAVED)
            .remove(LAST_TRIED)
            .apply()
        outcome = Outcome.None
        return true
    }

    /**
     * Выключить: ключ уходит с устройства. Копия на сервере остаётся,
     * если её не удалили ([deleteFromServer]).
     *
     * `forgetChain` — следующая копия файлом начнётся полным снимком.
     * 🔴 Прежде она продолжала цепочку, что лежит (или лежала) на сервере:
     * файл-инкремент без серверных звеньев не восстанавливается, и
     * единственная копия, сохранённая человеком, оказывалась бесполезной.
     * Ядро дождётся копии на сервер, если она ещё идёт.
     */
    fun disable(context: Context, forgetChain: Boolean = true) {
        keyFile(context).delete()
        prefs(context).edit().clear().apply()
        BackupKeyVault.destroy()
        outcome = Outcome.None
        if (forgetChain) {
            AppScope.launch(Dispatchers.IO) { runCatching { Core.messenger().forgetBackupChain() } }
        }
    }

    /** 🔐 Стирание аккаунта: ни ключа, ни его следов (база стирается сама). */
    fun forget(context: Context) = disable(context, forgetChain = false)

    /** Копия ждёт [START_DELAY_MILLIS] (главный поток, [AppScope]). */
    private var waiting = false

    /**
     * При входе и возвращении на экран: копия, если пришёл срок, — через
     * [START_DELAY_MILLIS] и только если приложение всё ещё на экране.
     *
     * ⚡ Не в миг входа: тогда приложение забирает новое и поднимает Tor, а
     * копия добавляла бы к этому Argon2id на 256 МиБ и выгрузку по тому же
     * каналу телефона — новое появлялось бы позже. 🔴 Прежде копия
     * начиналась прямо в `onStart` списка чатов; на iOS — через 20 с.
     */
    fun runIfDue(context: Context) {
        val app = context.applicationContext
        if (waiting || !isDue(app)) return
        waiting = true
        AppScope.launch {
            delay(START_DELAY_MILLIS)
            waiting = false
            // За это время копию могли выключить или сделать, а человек —
            // свернуть приложение: следующий вход назначит её снова.
            if (AutoLock.inForeground && isDue(app)) run(app, replace = false)
        }
    }

    /** Включена, не идёт, сутки после удачной и час после неудачной. */
    private fun isDue(app: Context): Boolean {
        if (running || !enabled(app)) return false
        val now = System.currentTimeMillis()
        val prefs = prefs(app)
        val saved = prefs.getLong(LAST_SAVED, 0L)
        if (saved > 0L && now - saved < INTERVAL_MILLIS) return false
        val tried = prefs.getLong(LAST_TRIED, 0L)
        return tried <= 0L || now - tried >= RETRY_MILLIS
    }

    /** Копия сейчас. `replace` — заменить копию с другого телефона. */
    suspend fun run(context: Context, replace: Boolean): Outcome {
        if (running) return outcome
        val app = context.applicationContext
        val key = storedKey(app) ?: return Outcome.Failed
        running = true
        // Копия доводится до конца, даже если экран, что её начал, уже
        // закрыт: иначе отменённая корутина оставила бы `running`
        // навсегда поднятым, а ежедневную копию — навсегда пропущенной.
        return withContext(NonCancellable) {
            try {
                save(app, key, replace)
            } finally {
                running = false
            }
        }
    }

    private suspend fun save(app: Context, key: String, replace: Boolean): Outcome {
        val prefs = prefs(app)
        prefs.edit().putLong(LAST_TRIED, System.currentTimeMillis()).apply()
        val allow = replace || prefs.getBoolean(ALLOW_REPLACE, false)

        // Argon2id с 256 МиБ и загрузка через Tor — не в главном потоке.
        // Замок ядра копия не держит: отправка и приём идут своим ходом.
        val made = withContext(Dispatchers.IO) {
            runCatching {
                Core.messenger().backupToServer(
                    recoveryKey = key,
                    deviceLabel = Build.MODEL,
                    allowReplace = allow,
                    nowMillis = System.currentTimeMillis(),
                )
            }
        }

        outcome = made.fold(
            onSuccess = { result ->
                if (result.stored) {
                    prefs.edit()
                        .putLong(LAST_SAVED, System.currentTimeMillis())
                        // Своя цепочка заведена — заменять чужую незачем.
                        .putBoolean(ALLOW_REPLACE, false)
                        .apply()
                    Outcome.Saved
                } else {
                    Outcome.ExistsElsewhere
                }
            },
            onFailure = { Outcome.Failed },
        )
        return outcome
    }

    /** Сколько занимает копия этого ключа на сервере, байт; нет — `null`. */
    suspend fun serverBytes(context: Context): Long? {
        val key = storedKey(context) ?: return null
        return withContext(Dispatchers.IO) {
            runCatching { Core.messenger().serverBackupInfo(key) }.getOrNull()
                ?.takeIf { it.links > 0u }
                ?.bytes
                ?.toLong()
        }
    }

    /** Удалить копию с сервера и выключить. */
    suspend fun deleteFromServer(context: Context): Boolean {
        val key = storedKey(context) ?: return false
        val deleted = withContext(Dispatchers.IO) {
            runCatching { Core.messenger().deleteServerBackup(key) }.isSuccess
        }
        if (deleted) disable(context)
        return deleted
    }

    private fun keyFile(context: Context) = File(context.noBackupFilesDir, KEY_FILE)

    private fun prefs(context: Context) =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    private const val KEY_FILE = "backup_key.bin"
    private const val PREFS = "auto_backup"
    private const val ALLOW_REPLACE = "allow_replace"
    private const val LAST_SAVED = "last_saved"
    private const val LAST_TRIED = "last_tried"

    /** Раз в сутки; после неудачи — не чаще раза в час. */
    private const val INTERVAL_MILLIS = 24L * 60 * 60 * 1000
    private const val RETRY_MILLIS = 60L * 60 * 1000

    /** Через сколько после входа начинать копию (как на iOS). */
    private const val START_DELAY_MILLIS = 20_000L
}
