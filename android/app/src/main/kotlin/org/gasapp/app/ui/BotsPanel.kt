// SPDX-License-Identifier: Apache-2.0

package org.gasapp.app.ui

import android.text.InputType
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.gasapp.app.R
import org.gasapp.app.components.GasAppDialog
import org.gasapp.app.components.GasAppSheet
import org.gasapp.app.components.GasAppTextField
import org.gasapp.app.components.GasAppToast
import org.gasapp.app.core.Core
import org.gasapp.app.core.SecureClipboard
import uniffi.gasapp.FfiBot
import uniffi.gasapp.FfiException

/**
 * Боты владельца: список с состоянием, создание, токен, перенос, удаление.
 *
 * # Что такое бот здесь
 *
 * Отдельный аккаунт, который ведёт программа владельца (`gasapp-bot`).
 * Приложение за бота ничего не делает и ключей его не видит: оно берёт
 * у сервера одноразовый токен, а владелец переносит его туда, где бот
 * будет работать.
 *
 * 🔐 Строка токена хранится в зашифрованной базе, пока действует (час)
 * и не использована, — её можно открыть снова. В буфер она уходит через
 * защищённое копирование; диалог с токеном закрыт от снимков экрана.
 *
 * 🔐 «Показать токен» и перенос — только после PIN ([Reauth]): с токеном
 * переноса тот, кому достался разблокированный телефон, увёл бы бота на
 * свою машину, а прежняя отключилась бы.
 *
 * Новый токен для подключённого бота — **перенос** на новую машину:
 * программа бота заводит новые ключи, прежняя машина отключается, у
 * собеседников меняется ключ бота.
 *
 * @param explainPremium показать, почему ботов завести нельзя.
 */
class BotsPanel(
    private val activity: AppCompatActivity,
    private val explainPremium: () -> Unit,
) {

    /** Список ботов с состоянием и пункт «Создать». */
    fun show() {
        activity.lifecycleScope.launch {
            io { Core.messenger().botList(now()) }
                .onSuccess { bots ->
                    val sheet = GasAppSheet.on(activity, R.string.bots_title)

                    sheet.action(activity.getString(R.string.bots_create), R.drawable.ic_plus) { promptCreate() }

                    for (bot in bots) {
                        sheet.action(rowText(bot), R.drawable.ic_key) { showActions(bot) }
                    }

                    sheet.show()
                }
                .onFailure { toast(R.string.channels_error_network, GasAppToast.Tone.Error) }
        }
    }

    private fun minutes(bot: FfiBot): Int = (((bot.expiresInSecs ?: 0L) + 59L) / 60L).toInt().coerceAtLeast(1)

    private fun rowText(bot: FfiBot): String = when {
        bot.pending -> activity.getString(R.string.bots_row_pending, bot.username, minutes(bot))
        bot.transferring -> activity.getString(R.string.bots_row_moving, bot.username, minutes(bot))
        else -> activity.getString(R.string.bots_row_connected, bot.username)
    }

    /** Действия с ботом: токен, перенос, удаление. */
    private fun showActions(bot: FfiBot) {
        val sheet = GasAppSheet.on(activity, activity.getString(R.string.bots_row, bot.username))
        if (bot.tokenSaved) {
            sheet.action(activity.getString(R.string.bots_show_token), R.drawable.ic_key) {
                org.gasapp.app.core.Reauth.require(activity, R.string.reauth_bot_token) { revealToken(bot) }
            }
        }
        if (bot.pending) {
            sheet.action(activity.getString(R.string.bots_new_token), R.drawable.ic_key) { issue(bot.username, transfer = false) }
        } else {
            sheet.action(activity.getString(R.string.bots_move), R.drawable.ic_send) { confirmMove(bot.username) }
        }
        sheet.action(activity.getString(R.string.bots_delete_action), R.drawable.ic_trash, destructive = true) {
            confirmDelete(bot.username)
        }
        sheet.show()
    }

    private fun promptCreate() {
        val field = GasAppTextField(activity).apply {
            hint = activity.getString(R.string.bots_name_hint)
            maxLines = 1
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
        }

        GasAppDialog(activity)
            .title(R.string.bots_create)
            .message(R.string.bots_help)
            .content(field)
            .secondary()
            .primary(R.string.bots_create_action, closeOnClick = false) { dialog ->
                val name = field.text?.toString().orEmpty().trim().removePrefix("@")

                // Точное правило — у ядра и сервера; здесь только то, что
                // видно сразу.
                if (!name.lowercase().endsWith(BOT_SUFFIX) || name.length <= BOT_SUFFIX.length) {
                    field.hasError = true
                    dialog.showError(R.string.bots_name_invalid)
                    return@primary
                }

                dialog.setBusy(true)

                activity.lifecycleScope.launch {
                    val issued = io { Core.messenger().createBot(name, now()) }

                    dialog.setBusy(false)

                    issued
                        .onSuccess { token ->
                            dialog.dismiss()
                            showToken(name.lowercase(), token, transfer = false)
                        }
                        .onFailure { failure ->
                            when (failure) {
                                is FfiException.PremiumRequired -> {
                                    dialog.dismiss()
                                    explainPremium()
                                }
                                is FfiException.UsernameTaken -> dialog.showError(R.string.bots_name_taken)
                                is FfiException.InvalidArgument -> dialog.showError(R.string.bots_name_invalid)
                                else -> dialog.showError(R.string.bots_error_network)
                            }
                        }
                }
            }
            .show()
    }

    /** Перенос подключённого бота: последствия — до токена. */
    private fun confirmMove(bot: String) {
        GasAppDialog(activity)
            .title(activity.getString(R.string.bots_move_title, bot))
            .message(R.string.bots_move_body)
            .secondary()
            .primary(R.string.bots_move_action, GasAppDialog.Tone.Danger) {
                org.gasapp.app.core.Reauth.require(activity, R.string.reauth_bot_token) { issue(bot, transfer = true) }
            }
            .show()
    }

    /** Новый токен: ждущему боту — взамен прежнего, подключённому — перенос. */
    private fun issue(bot: String, transfer: Boolean) {
        activity.lifecycleScope.launch {
            io { Core.messenger().createBot(bot, now()) }
                .onSuccess { token -> showToken(bot, token, transfer) }
                .onFailure { failure ->
                    if (failure is FfiException.PremiumRequired) explainPremium() else toast(R.string.bots_error_network, GasAppToast.Tone.Error)
                }
        }
    }

    /** Строка токена — из зашифрованной базы этого телефона, без сети. */
    private fun revealToken(bot: FfiBot) {
        activity.lifecycleScope.launch {
            val saved = io { Core.messenger().botToken(bot.username, now()) }.getOrNull()
            if (saved == null) {
                toast(R.string.bots_token_expired, GasAppToast.Tone.Info)
            } else {
                showToken(bot.username, saved, bot.transferring)
            }
        }
    }

    /** 🔐 Токен: без снимков экрана, копирование — защищённое. */
    private fun showToken(name: String, token: String, transfer: Boolean) {
        val body = activity.getString(R.string.bots_token_body, token) +
            if (transfer) "\n\n" + activity.getString(R.string.bots_token_transfer_note) else ""
        GasAppDialog(activity)
            .title(activity.getString(if (transfer) R.string.bots_token_transfer_title else R.string.bots_token_title, name))
            .message(body)
            .alwaysSecure()
            .cancelable(false)
            .secondary(R.string.action_close)
            .primary(R.string.bots_token_copy, closeOnClick = false) {
                SecureClipboard.copySensitive(activity, activity.getString(R.string.bots_title), token)
                if (!SecureClipboard.systemConfirmsCopy) {
                    toast(R.string.bots_token_copied, GasAppToast.Tone.Success)
                }
            }
            .show()
    }

    private fun confirmDelete(bot: String) {
        GasAppDialog(activity)
            .title(activity.getString(R.string.bots_delete_title, bot))
            .message(R.string.bots_delete_body)
            .secondary()
            .primary(R.string.bots_delete_action, GasAppDialog.Tone.Danger, closeOnClick = false) { dialog ->
                dialog.setBusy(true)

                activity.lifecycleScope.launch {
                    val deleted = io { Core.messenger().deleteBot(bot, now()) }

                    dialog.setBusy(false)

                    deleted
                        .onSuccess {
                            dialog.dismiss()
                            toast(R.string.bots_deleted, GasAppToast.Tone.Success)
                        }
                        .onFailure { dialog.showError(R.string.channels_error_network) }
                }
            }
            .show()
    }

    private suspend fun <T> io(block: () -> T): Result<T> = withContext(Dispatchers.IO) { runCatching(block) }

    private fun now(): Long = System.currentTimeMillis()

    private fun toast(text: Int, tone: GasAppToast.Tone) = GasAppToast.show(activity, text, tone)

    private companion object {
        /** Чем кончается имя бота. */
        const val BOT_SUFFIX = "bot"
    }
}
