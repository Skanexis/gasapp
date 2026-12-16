// SPDX-License-Identifier: Apache-2.0

package org.gasapp.app

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.view.View
import android.widget.ImageView
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.gasapp.app.components.GasAppButton
import org.gasapp.app.components.GasAppDialog
import org.gasapp.app.components.GasAppTextField
import org.gasapp.app.core.AutoBackup
import org.gasapp.app.core.Core
import org.gasapp.app.core.Reauth
import org.gasapp.app.core.SecureWindow
import org.gasapp.app.ui.SettingsRow
import uniffi.gasapp.validateRecoveryKey
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Recovery Center (раздел 12.4 плана).
 *
 * # Главное здесь — автоматическая копия
 *
 * Включить — записать ключ восстановления — и дальше копия на сервер
 * GasApp делается сама, раз в сутки ([AutoBackup]). На новом телефоне
 * достаточно ввести тот же ключ. Копия файлом осталась строкой для тех,
 * кто хранит копии сам.
 *
 * # 🔐 Про ключ
 *
 * Для ежедневной копии ключ хранится на телефоне — зашифрованным ключом
 * Android Keystore (решение владельца, 2026-12-13) — и показывается
 * только после PIN. Сервер ключа не видит и не знает, чья это копия:
 * место копии выводится из ключа, а не из аккаунта.
 */
class RecoveryCenterActivity : AppCompatActivity() {

    /** Сколько копия занимает на сервере — подпись под состоянием. */
    private var serverBytes: Long? = null

    /**
     * Ключ, только что созданный и сверенный на соседнем экране: с ним
     * включается автоматическая копия. Берётся только при первом
     * создании экрана — после поворота intent приходит прежним, и копия
     * включилась бы второй раз.
     */
    private var keyToEnable: String? = null

    /** Копию на сервер начал этот экран — «Сохраняется…» с первого кадра. */
    private var saving = false

    /** Куда сохранить собранный файл копии. */
    private var pendingArchive: ByteArray? = null

    /**
     * Диалог сохранения файла копии.
     *
     * Файл пишет система через SAF: приложение не просит доступа
     * ко всему хранилищу ради одного файла, который выбирает
     * пользователь.
     */
    private val saveArchive = registerForActivityResult(
        androidx.activity.result.contract.ActivityResultContracts
            .StartActivityForResult(),
    ) { result ->
        val uri = result.data?.data

        if (result.resultCode == Activity.RESULT_OK && uri != null) {
            writeArchive(uri)
        } else {
            // Отказ от сохранения — не ошибка, но копия при этом
            // никуда не делась: сказать об этом надо, иначе человек
            // решит, что копия есть.
            pendingArchive = null
            showStatus(getString(R.string.recovery_not_saved))
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        SecureWindow.apply(this)

        setContentView(R.layout.activity_recovery_center)

        if (savedInstanceState == null) keyToEnable = intent?.getStringExtra(EXTRA_RECOVERY_KEY)
        intent?.removeExtra(EXTRA_RECOVERY_KEY)

        findViewById<ImageView>(R.id.recovery_back).setOnClickListener { finish() }

        // 🔐 Новый ключ восстановления — только владельцу (аудит
        // 2026-10-02, A-3): ключ и копия под ним — это аккаунт целиком,
        // переносимый на чужой телефон.
        findViewById<GasAppButton>(R.id.recovery_create).setOnClickListener {
            Reauth.require(this, R.string.reauth_recovery) {
                startActivity(Intent(this, RecoveryKeyActivity::class.java))
            }
        }
        findViewById<GasAppButton>(R.id.recovery_backup_now).setOnClickListener { backupToServerNow() }
        SettingsRow.bind(
            root = findViewById(R.id.recovery_own_key),
            label = R.string.auto_backup_own_key,
            icon = R.drawable.ic_key,
            onClick = ::useOwnKey,
        )
        SettingsRow.bind(
            root = findViewById(R.id.recovery_show_key),
            label = R.string.auto_backup_show_key,
            icon = R.drawable.ic_eye_small,
            onClick = ::showStoredKey,
        )
        SettingsRow.bind(
            root = findViewById(R.id.recovery_file_backup),
            label = R.string.auto_backup_file,
            icon = R.drawable.ic_file,
            onClick = ::backupNow,
        )
        SettingsRow.bind(
            root = findViewById(R.id.recovery_restore),
            label = R.string.recovery_restore,
            icon = R.drawable.ic_database,
            onClick = { startActivity(Intent(this, RestoreActivity::class.java)) },
        )
        SettingsRow.bind(
            root = findViewById(R.id.recovery_new_key),
            label = R.string.recovery_new_key,
            icon = R.drawable.ic_key,
            onClick = ::newKey,
        )
        SettingsRow.bind(
            root = findViewById(R.id.recovery_turn_off),
            label = R.string.auto_backup_turn_off,
            icon = R.drawable.ic_trash,
            destructive = true,
            onClick = ::turnOff,
        )
    }

    override fun onStart() {
        super.onStart()

        // Ключ, только что созданный и сверенный на соседнем экране,
        // приезжает сюда через intent и сразу включает автоматическую
        // копию: первая делается тут же, без второго ввода ключа.
        keyToEnable?.let { key ->
            keyToEnable = null
            turnOn(key, replace = false)
        }

        render()
        refreshServerSize()
        // Ежедневная копия упёрлась в копию другого телефона: сказать
        // здесь, а «Сохранить сейчас» откроет выбор.
        if (AutoBackup.enabled(this) && AutoBackup.outcome == AutoBackup.Outcome.ExistsElsewhere) {
            showStatus(getString(R.string.auto_backup_elsewhere))
        }
        // Ежедневная копия уже идёт (начата при входе в приложение):
        // дождаться её и показать итог, а не застывшее «Сохраняется…».
        if (AutoBackup.running && !saving) {
            lifecycleScope.launch {
                while (AutoBackup.running) kotlinx.coroutines.delay(RUNNING_POLL_MILLIS)
                refreshServerSize()
                render()
            }
        }
    }

    /** Собранный файл копии не переживает экран. */
    override fun onDestroy() {
        pendingArchive = null
        keyToEnable = null

        super.onDestroy()
    }

    private fun render() {
        val auto = AutoBackup.enabled(this)
        val status = runCatching { Core.messenger().backupStatus() }.getOrNull()
        val configured = status?.configured == true

        // Состояние не только цветом (раздел 20.5): значок и слова
        // тоже разные — щит с галочкой у включённой копии, ключ
        // у выключенной.
        val stateColor = androidx.core.content.ContextCompat.getColor(
            this,
            if (auto) R.color.status_ok else R.color.status_warn,
        )
        findViewById<ImageView>(R.id.recovery_state_icon).apply {
            setImageResource(if (auto) R.drawable.ic_shield_check else R.drawable.ic_key)
            imageTintList = android.content.res.ColorStateList.valueOf(stateColor)
            backgroundTintList = android.content.res.ColorStateList.valueOf(
                androidx.core.content.ContextCompat.getColor(
                    this@RecoveryCenterActivity,
                    if (auto) R.color.status_ok_dim else R.color.status_warn_dim,
                ),
            )
        }
        findViewById<TextView>(R.id.recovery_state_title).setText(
            if (auto) R.string.auto_backup_on else R.string.auto_backup_off,
        )

        val running = saving || AutoBackup.running
        findViewById<TextView>(R.id.recovery_last).text = when {
            running -> getString(R.string.auto_backup_saving)
            auto -> listOfNotNull(
                AutoBackup.lastSavedMillis(this)?.let { getString(R.string.recovery_last, formatMoment(it)) }
                    ?: getString(R.string.auto_backup_not_yet),
                serverBytes?.let { getString(R.string.auto_backup_size, formatSize(it)) },
            ).joinToString(" · ")
            else -> when (val at = status?.lastBackupAtMillis) {
                null -> getString(R.string.recovery_never)
                else -> getString(R.string.recovery_last, formatMoment(at))
            }
        }
        findViewById<View>(R.id.recovery_explain).visibility = if (auto) View.GONE else View.VISIBLE

        // Главное действие — одно на экран (UI kit): пока копия выключена —
        // включить её, когда включена — сохранить сейчас.
        findViewById<GasAppButton>(R.id.recovery_create).visibility = if (auto) View.GONE else View.VISIBLE
        findViewById<GasAppButton>(R.id.recovery_backup_now).apply {
            visibility = if (auto) View.VISIBLE else View.GONE
            isLoading = running
        }

        findViewById<View>(R.id.recovery_own_key).visibility = if (auto) View.GONE else View.VISIBLE
        findViewById<View>(R.id.recovery_show_key).visibility = if (auto) View.VISIBLE else View.GONE
        // Копия файлом и копия на сервер ведут одну цепочку звеньев:
        // вперемешку в файлах остались бы дыры. Файлом — пока
        // автоматическая выключена.
        findViewById<View>(R.id.recovery_file_backup).visibility = if (auto) View.GONE else View.VISIBLE
        // Сменить можно только существующий ключ.
        findViewById<View>(R.id.recovery_new_key).visibility = if (configured || auto) View.VISIBLE else View.GONE
        findViewById<View>(R.id.recovery_turn_off).visibility = if (auto) View.VISIBLE else View.GONE
    }

    private fun refreshServerSize() {
        if (!AutoBackup.enabled(this)) return
        lifecycleScope.launch {
            serverBytes = AutoBackup.serverBytes(this@RecoveryCenterActivity)
            render()
        }
    }

    /** Новая цепочка под этим ключом и первая копия сразу. */
    private fun turnOn(key: String, replace: Boolean) {
        lifecycleScope.launch {
            // Прежняя цепочка (копии файлом под другим ключом) забыта:
            // первое звено на сервере будет полным снимком.
            withContext(Dispatchers.IO) { runCatching { Core.messenger().forgetBackupChain() } }
            if (!AutoBackup.enable(this@RecoveryCenterActivity, key, allowReplace = replace)) {
                // Keystore отказал: ключ сохранить негде, и копия
                // не включена — сказать, а не делать вид.
                showStatus(getString(R.string.recovery_failed))
                render()
                return@launch
            }
            report(runSaving(replace), key, first = true)
        }
    }

    private fun backupToServerNow() {
        val key = AutoBackup.storedKey(this) ?: return
        lifecycleScope.launch {
            report(runSaving(replace = false), key, first = false)
        }
    }

    private suspend fun runSaving(replace: Boolean): AutoBackup.Outcome {
        saving = true
        render()
        return try {
            AutoBackup.run(this, replace)
        } finally {
            saving = false
        }
    }

    private suspend fun report(outcome: AutoBackup.Outcome, key: String, first: Boolean) {
        when (outcome) {
            AutoBackup.Outcome.Saved ->
                showStatus(getString(if (first) R.string.auto_backup_enabled_done else R.string.auto_backup_saved))
            AutoBackup.Outcome.ExistsElsewhere -> {
                // Под этим ключом лежит цепочка другого телефона, а своей
                // у этого нет: молча заменять нельзя. Решает человек —
                // восстановить её или заменить (как «Разобраться» на iOS).
                showStatus(getString(R.string.auto_backup_elsewhere))
                showFound(key, AutoBackup.serverBytes(this) ?: 0L)
            }
            AutoBackup.Outcome.Failed ->
                showStatus(getString(if (first) R.string.auto_backup_enabled_offline else R.string.auto_backup_failed))
            AutoBackup.Outcome.None -> Unit
        }
        refreshServerSize()
        render()
    }

    /**
     * Свой ключ: сначала — нет ли под ним копии с другого телефона.
     *
     * 🔐 Только по PIN: иначе тот, кому дали разблокированный телефон,
     * завёл бы копию под своим ключом и унёс переписку.
     */
    private fun useOwnKey() = Reauth.require(this, R.string.reauth_recovery) {
        askForKey(R.string.auto_backup_turn_on) { key ->
            lifecycleScope.launch {
                val found = withContext(Dispatchers.IO) {
                    runCatching { Core.messenger().serverBackupInfo(key) }
                }
                found.onSuccess { info ->
                    if (info.links > 0u) showFound(key, info.bytes.toLong()) else turnOn(key, replace = false)
                }.onFailure { showStatus(getString(R.string.auto_backup_no_connection)) }
            }
        }
    }

    /**
     * Под этим ключом на сервере уже есть копия: восстановить её —
     * или, явно и со второго подтверждения, заменить данными телефона.
     */
    private fun showFound(key: String, bytes: Long) {
        GasAppDialog(this)
            .title(R.string.auto_backup_found_title)
            .message(getString(R.string.auto_backup_found_message, formatSize(bytes)))
            .secondary(R.string.auto_backup_found_replace) { confirmReplace(key) }
            .primary(R.string.auto_backup_found_restore) {
                startActivity(
                    Intent(this, RestoreActivity::class.java)
                        .putExtra(RestoreActivity.EXTRA_PRESET_KEY, key),
                )
            }
            .show()
    }

    private fun confirmReplace(key: String) {
        GasAppDialog(this)
            .title(R.string.auto_backup_replace_title)
            .message(R.string.auto_backup_replace_message)
            .secondary()
            .primary(R.string.auto_backup_replace_confirm, GasAppDialog.Tone.Danger) { turnOn(key, replace = true) }
            .show()
    }

    /** 🔐 Сохранённый ключ — только после PIN и без снимков экрана. */
    private fun showStoredKey() = Reauth.require(this, R.string.reauth_recovery) {
        val key = AutoBackup.storedKey(this) ?: return@require
        val parts = key.split('-')
        val prefix = parts.firstOrNull().orEmpty()
        // Те же строки по три группы, что и на экране создания ключа.
        val wrapped = parts.drop(1)
            .chunked(KEY_GROUPS_PER_LINE)
            .mapIndexed { index, line ->
                if (index == 0) "$prefix-${line.joinToString("-")}" else line.joinToString("-")
            }
            .joinToString("\n")
        val keyView = TextView(this).apply {
            text = wrapped
            typeface = android.graphics.Typeface.MONOSPACE
            textSize = 17f
            setLineSpacing(0f, 1.25f)
            setTextColor(androidx.core.content.ContextCompat.getColor(context, R.color.text_primary))
            setTextIsSelectable(false)
        }
        GasAppDialog(this)
            .title(R.string.recovery_key_title)
            .message(R.string.auto_backup_key_note)
            .content(keyView)
            .primary(R.string.action_close)
            .alwaysSecure()
            .show()
    }

    /** Выключить; второй вопрос — удалить ли копию с сервера. */
    private fun turnOff() {
        GasAppDialog(this)
            .title(R.string.auto_backup_off_title)
            .message(R.string.auto_backup_off_message)
            .secondary(R.string.auto_backup_off_keep) {
                AutoBackup.disable(this)
                serverBytes = null
                showStatus(getString(R.string.auto_backup_turned_off))
                render()
            }
            .primary(R.string.auto_backup_off_delete, GasAppDialog.Tone.Danger) {
                lifecycleScope.launch {
                    val deleted = AutoBackup.deleteFromServer(this@RecoveryCenterActivity)
                    if (deleted) serverBytes = null
                    showStatus(
                        getString(if (deleted) R.string.auto_backup_deleted else R.string.auto_backup_delete_failed),
                    )
                    render()
                }
            }
            .show()
    }

    /**
     * Собирает резервную копию и предлагает сохранить её файлом —
     * для тех, кто хранит копии сам, а не на сервере.
     *
     * 🔐 Копия под введённым ключом — только по PIN: иначе тот, кому
     * дали разблокированный телефон, ввёл бы свой ключ и унёс копию
     * (а с ней и аккаунт).
     */
    private fun backupNow() = Reauth.require(this, R.string.reauth_recovery) {
        askForKey { typed -> runBackup(typed, entered = true) }
    }

    /**
     * Спрашивает ключ восстановления.
     *
     * 🔐 Введённый ключ живёт одну операцию; сохраняется он только
     * явным включением автоматической копии ([AutoBackup.enable]).
     */
    private fun askForKey(
        @androidx.annotation.StringRes action: Int = R.string.recovery_backup_now,
        onEntered: (String) -> Unit,
    ) {
        val input = GasAppTextField(this).apply {
            setHint(R.string.restore_key_hint)
            inputType = android.text.InputType.TYPE_CLASS_TEXT or
                android.text.InputType.TYPE_TEXT_FLAG_CAP_CHARACTERS or
                android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            setTextColor(androidx.core.content.ContextCompat.getColor(context, R.color.text_primary))

            // 🔐 Клавиатура не учится на ключе восстановления, а поле
            // не сохраняет его в состоянии экрана. Прежде поле создавалось
            // без этих флагов: запрет подсказок (NO_SUGGESTIONS) клавиатура
            // вправе не считать запретом обучения, и ключ, открывающий всю
            // копию переписки, мог попасть в её словарь. KeyboardLearningTest
            // этого не видел — он проверяет только поля из разметки.
            imeOptions = android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
            isSaveEnabled = false
        }

        GasAppDialog(this)
            .title(R.string.recovery_key_needed)
            .content(input)
            .secondary()
            .primary(action, closeOnClick = false) { dialog ->
                val entered = input.text.toString()

                // Контрольная сумма проверяется до дорогого Argon2id:
                // опечатку видно мгновенно — в самом диалоге, не теряя
                // набранного.
                if (validateRecoveryKey(entered)) {
                    dialog.dismiss()
                    onEntered(entered)
                } else {
                    input.hasError = true
                    dialog.showError(R.string.restore_key_invalid)
                }
            }
            // 🔐 Всегда, а не по настройке: здесь вводится ключ,
            // открывающий всю копию переписки.
            .alwaysSecure()
            .show()
    }

    private fun runBackup(key: String, entered: Boolean = false) {
        showStatus(getString(R.string.auto_backup_saving))

        lifecycleScope.launch {
            // Argon2id с 256 МиБ памяти и чтение всей базы: главный
            // поток такое не переживёт.
            val outcome = withContext(Dispatchers.IO) {
                runCatching {
                    Core.messenger().createBackup(
                        recoveryKey = key,
                        deviceLabel = android.os.Build.MODEL,
                        nowMillis = System.currentTimeMillis(),
                    )
                }
            }

            outcome.onSuccess { backup ->
                pendingArchive = backup.archive
                showStatus(
                    resources.getQuantityString(
                        R.plurals.recovery_created,
                        backup.recordCount.toInt(),
                        backup.recordCount.toInt(),
                        backup.generation.toInt(),
                    ),
                )
                askWhereToSave(backup.generation.toInt())
            }.onFailure { error ->
                // Введённый ключ не того ряда копий: ядро отказало до
                // сборки файла (см. `BackupService::create`).
                val wrongKey = entered &&
                    error is uniffi.gasapp.FfiException.Core &&
                    error.message.orEmpty().contains("cryptographic")
                showStatus(getString(if (wrongKey) R.string.recovery_wrong_key else R.string.recovery_failed))
            }

            render()
        }
    }

    /** Спрашивает у системы, куда положить файл копии. */
    private fun askWhereToSave(generation: Int) {
        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = ARCHIVE_MIME
            putExtra(Intent.EXTRA_TITLE, archiveName(generation))
        }

        saveArchive.launch(intent)
    }

    /**
     * Пишет файл копии по выбранному пути.
     *
     * 🔐 Содержимое зашифровано: файл можно класть в любое облако.
     * Именно это свойство и есть смысл zero-knowledge backup —
     * хранилищу не нужно доверять.
     */
    private fun writeArchive(uri: Uri) {
        val archive = pendingArchive ?: return

        lifecycleScope.launch {
            val written = withContext(Dispatchers.IO) {
                runCatching {
                    contentResolver.openOutputStream(uri)?.use { it.write(archive) }
                        ?: error("поток не открылся")
                }
            }

            pendingArchive = null

            showStatus(
                if (written.isSuccess) {
                    getString(R.string.recovery_saved)
                } else {
                    getString(R.string.recovery_save_failed)
                },
            )
        }
    }

    /**
     * Смена ключа восстановления.
     *
     * ⚠️ Прежние копии остаются зашифрованными **старым** ключом:
     * перешифровать их приложение не может — они лежат в чужом
     * хранилище. Сказать это надо до, а не после.
     */
    private fun newKey() = Reauth.require(this, R.string.reauth_recovery) {
        GasAppDialog(this)
            .title(R.string.recovery_new_key)
            .message(R.string.recovery_new_key_warning)
            .secondary()
            .primary(R.string.recovery_new_key_confirm) {
                runCatching { Core.messenger().forgetBackupChain() }
                    .onSuccess {
                        // Новый ключ — новая копия на сервере: подтверждение
                        // ключа включит её заново (см. onStart). Цепочка уже
                        // забыта — здесь, до выключения.
                        AutoBackup.disable(this, forgetChain = false)
                        serverBytes = null
                        startActivity(Intent(this, RecoveryKeyActivity::class.java))
                    }
                    .onFailure { showStatus(getString(R.string.recovery_failed)) }

                render()
            }
            .show()
    }

    private fun showStatus(text: String) {
        findViewById<TextView>(R.id.recovery_status).apply {
            this.text = text
            visibility = View.VISIBLE
        }
    }

    private fun formatSize(bytes: Long): String =
        android.text.format.Formatter.formatShortFileSize(this, bytes)

    private fun formatMoment(millis: Long): String =
        SimpleDateFormat("d MMMM, HH:mm", Locale.getDefault()).format(Date(millis))

    private fun archiveName(generation: Int): String {
        val stamp = SimpleDateFormat("yyyy-MM-dd", Locale.US).format(Date())

        return "gasapp-backup-$stamp-$generation.gasappbk"
    }

    companion object {

        /** Ключ восстановления, переданный с экрана его создания. */
        const val EXTRA_RECOVERY_KEY: String = "recovery_key"

        /** Групп ключа в строке — как на экране создания ключа. */
        private const val KEY_GROUPS_PER_LINE = 3

        /** Как часто смотреть, закончилась ли начатая без экрана копия. */
        private const val RUNNING_POLL_MILLIS = 500L

        /**
         * Тип файла копии.
         *
         * `application/octet-stream`, а не свой тип: файл — это шум,
         * и объявлять для него отдельный MIME значило бы помечать
         * его как «резервная копия GasApp» для всякого, кто смотрит
         * на хранилище.
         */
        private const val ARCHIVE_MIME = "application/octet-stream"
    }
}
