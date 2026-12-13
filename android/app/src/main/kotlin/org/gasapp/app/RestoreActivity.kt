// SPDX-License-Identifier: Apache-2.0

package org.gasapp.app

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.text.Editable
import android.text.TextWatcher
import android.view.View
import android.widget.EditText
import android.widget.ImageView
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.gasapp.app.components.GasAppButton
import org.gasapp.app.core.AccountWipe
import org.gasapp.app.core.AutoBackup
import org.gasapp.app.core.Core
import org.gasapp.app.core.SecureWindow
import uniffi.gasapp.validateRecoveryKey

/**
 * Восстановление из резервной копии.
 *
 * # Порядок
 *
 * Обычный путь — только ключ: звенья копии скачиваются с сервера GasApp
 * (`fetchServerBackup`), куда их кладёт автоматическая копия
 * ([AutoBackup]). Файлы — для тех, кто хранил копии сам: выбранные
 * файлы применяются вместо сервера. Кнопка доступна, как только ключ
 * выглядит верным.
 *
 * # 🔐 Про цепочку
 *
 * Файлы применяются в том порядке, в каком выбраны: сначала полный
 * снимок, затем инкременты. Целостность цепочки проверяется в ядре
 * по SHA-256 каждого звена, и разрыв означает отказ **целиком**.
 * Восстановить «сколько получилось» нельзя: человек решил бы,
 * что копия цела, и стёр бы остальное.
 *
 * # Про ключ
 *
 * Контрольная сумма проверяется прямо при вводе — то есть об опечатке
 * сообщается мгновенно, до нескольких секунд Argon2id. Успех проверки
 * означает «строка выглядит как ключ», а не «этот ключ открывает
 * вашу копию»: второе выясняется только попыткой.
 */
class RestoreActivity : AppCompatActivity() {

    /** Выбранные файлы цепочки в порядке применения. */
    private val chosen = mutableListOf<Uri>()

    /**
     * Режим возвращения аккаунта (с экрана регистрации): вместе
     * с перепиской возвращается аккаунт с прежним именем.
     */
    private val recovering by lazy { intent.getBooleanExtra(EXTRA_RECOVER_ACCOUNT, false) }

    /** Аккаунт возвращён: уход с экрана больше не стирает базу. */
    private var recovered = false

    /**
     * Выбор файлов копии.
     *
     * Разрешён множественный выбор: цепочка из снимка и инкрементов
     * лежит несколькими файлами, и просить их по одному значило бы
     * заставить человека повторять диалог столько раз, сколько дней
     * он делал копии.
     */
    private val pickArchives = registerForActivityResult(
        androidx.activity.result.contract.ActivityResultContracts
            .StartActivityForResult(),
    ) { result ->
        if (result.resultCode != Activity.RESULT_OK) return@registerForActivityResult

        chosen.clear()

        val data = result.data
        val clip = data?.clipData

        if (clip != null) {
            for (index in 0 until clip.itemCount) {
                chosen.add(clip.getItemAt(index).uri)
            }
        } else {
            data?.data?.let { chosen.add(it) }
        }

        render()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        SecureWindow.apply(this)

        setContentView(R.layout.activity_restore)

        findViewById<ImageView>(R.id.restore_back).setOnClickListener { leave() }

        // Ключ уже введён на экране копий (нашлась копия под своим
        // ключом) — второй раз набирать 52 символа незачем.
        if (savedInstanceState == null) {
            intent?.getStringExtra(EXTRA_PRESET_KEY)?.let { findViewById<EditText>(R.id.restore_key).setText(it) }
        }
        intent?.removeExtra(EXTRA_PRESET_KEY)

        if (recovering) {
            findViewById<TextView>(R.id.restore_title).setText(R.string.recover_title)
            findViewById<TextView>(R.id.restore_intro).setText(R.string.recover_intro)
        }

        onBackPressedDispatcher.addCallback(
            this,
            object : androidx.activity.OnBackPressedCallback(true) {
                override fun handleOnBackPressed() = leave()
            },
        )
        findViewById<GasAppButton>(R.id.restore_pick).setOnClickListener { pickFiles() }
        findViewById<GasAppButton>(R.id.restore_confirm).setOnClickListener { restore() }

        // Отклик о форме ключа при каждом изменении: контрольная сумма
        // считается мгновенно, и ждать нажатия незачем.
        findViewById<EditText>(R.id.restore_key).addTextChangedListener(
            object : TextWatcher {
                override fun afterTextChanged(s: Editable?) = render()

                override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) = Unit

                override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) = Unit
            },
        )

        render()
    }

    private fun pickFiles() {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
            putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true)
        }

        pickArchives.launch(intent)
    }

    private fun render() {
        val entered = findViewById<EditText>(R.id.restore_key).text.toString()
        val keyLooksValid = entered.isNotBlank() && validateRecoveryKey(entered)

        findViewById<TextView>(R.id.restore_files).text = when (chosen.size) {
            0 -> getString(R.string.restore_no_files)
            else -> getString(R.string.restore_files_chosen, chosen.size)
        }

        findViewById<TextView>(R.id.restore_key_state).setText(
            when {
                entered.isBlank() -> R.string.restore_key_empty
                keyLooksValid -> R.string.restore_key_ok
                // 🔐 Именно контрольная сумма и отсеивает это до
                // дорогого растягивания.
                else -> R.string.restore_key_invalid
            },
        )

        // Файлы не обязательны: без них копия скачивается с сервера.
        findViewById<GasAppButton>(R.id.restore_confirm).isEnabled = keyLooksValid
    }

    private fun restore() {
        val key = findViewById<EditText>(R.id.restore_key).text.toString()
        val button = findViewById<GasAppButton>(R.id.restore_confirm)

        button.isLoading = true
        val fromServer = chosen.isEmpty()
        if (fromServer) showStatus(getString(R.string.restore_downloading))

        lifecycleScope.launch {
            val outcome = withContext(Dispatchers.IO) {
                runCatching {
                    val links = if (fromServer) {
                        try {
                            Core.messenger().fetchServerBackup(key)
                        } catch (failure: Exception) {
                            throw DownloadFailed(failure)
                        }
                    } else {
                        chosen.map { uri ->
                            contentResolver.openInputStream(uri)?.use { it.readBytes() }
                                ?: error("файл не читается")
                        }
                    }
                    // Под этим ключом на сервере пусто: не ошибка ключа и
                    // не разрыв цепочки — сказать прямо, что копии нет.
                    if (links.isEmpty()) return@runCatching null

                    if (recovering) {
                        // 🔐 Аккаунт — с прежним именем, на новой identity:
                        // ключ восстановления аккаунта из копии подписывает
                        // перепривязку (см. `Client::recover_account`).
                        val back = Core.messenger().recoverAccount(
                            recoveryKey = key,
                            links = links,
                            nowMillis = System.currentTimeMillis(),
                        )
                        Core.rememberDevice(back.account.deviceId)
                        Core.maintainPrekeysNow()
                        back.restore
                    } else {
                        Core.messenger().restoreBackup(
                            recoveryKey = key,
                            links = links,
                            nowMillis = System.currentTimeMillis(),
                        )
                    }
                }
            }

            button.isLoading = false

            outcome.onSuccess { restored ->
                if (restored == null) {
                    showStatus(getString(R.string.restore_server_empty))
                    return@onSuccess
                }
                recovered = true
                // Копия пришла с сервера — значит, человек ею и пользуется:
                // ежедневная копия продолжается под тем же ключом. Цепочка
                // на сервере заменяется полным снимком этого телефона.
                if (fromServer) {
                    AutoBackup.enable(this@RestoreActivity, key, allowReplace = true)
                    AutoBackup.runIfDue(this@RestoreActivity)
                }
                showStatus(
                    getString(
                        R.string.restore_done_as_of,
                        restored.applied.toInt(),
                        java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.LONG, java.text.DateFormat.SHORT)
                            .format(java.util.Date(restored.createdAtMillis)),
                    ),
                )

                // 🔐 Объяснение смены ключа безопасности — обязательный
                // шаг, а не любезность: собеседники увидят её как
                // возможную подмену (раздел 12.5).
                if (restored.identityChanged) {
                    startActivity(
                        Intent(this@RestoreActivity, IdentityChangedActivity::class.java)
                            .putExtra(
                                IdentityChangedActivity.EXTRA_APPLIED,
                                restored.applied.toInt(),
                            )
                            .putExtra(IdentityChangedActivity.EXTRA_BACKUP_AT, restored.createdAtMillis),
                    )
                    finish()
                }
            }.onFailure { failure ->
                button.isError = true
                // Не скачалось — значит, нет связи, и ключ тут ни при чём.
                // Дальше причина не уточняется: «не тот ключ» и «цепочка
                // разорвана» различать здесь нечем, а гадать вслух
                // хуже, чем сказать честно.
                showStatus(
                    getString(
                        when {
                            failure is DownloadFailed -> R.string.auto_backup_no_connection
                            recovering -> R.string.recover_failed
                            else -> R.string.restore_failed
                        },
                    ),
                )
            }
        }
    }

    /**
     * Уход с экрана. 🔐 Не завершённое возвращение аккаунта стирает
     * базу: она открыта под новым PIN, но аккаунта в ней нет, и при
     * следующем запуске она выглядела бы аккаунтом.
     */
    private fun leave() {
        if (recovering && !recovered) {
            AccountWipe.wipe(this)
            startActivity(Intent(this, OnboardingActivity::class.java))
        }

        finish()
    }

    private fun showStatus(text: String) {
        findViewById<TextView>(R.id.restore_status).apply {
            this.text = text
            visibility = View.VISIBLE
        }
    }

    /** Копия не скачалась с сервера — нет связи, а не ошибка ключа. */
    private class DownloadFailed(cause: Throwable) : Exception(cause)

    companion object {
        /** Режим возвращения аккаунта: `true` — с экрана регистрации. */
        const val EXTRA_RECOVER_ACCOUNT = "recover_account"

        /** Ключ, уже введённый на экране копий. */
        const val EXTRA_PRESET_KEY = "preset_key"
    }
}
