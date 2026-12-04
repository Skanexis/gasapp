// SPDX-License-Identifier: Apache-2.0

package org.gasapp.app.core

import android.app.Activity
import android.content.Intent
import android.net.Uri
import org.gasapp.app.BuildConfig
import org.gasapp.app.R
import org.gasapp.app.components.GasAppDialog

/**
 * Обязательное обновление: сервер ответил `426` (ядро помнит это —
 * `updateRequired()`). Переписка дальше не идёт, пока приложение не
 * обновлено: сообщения ждут на сервере и придут в новой версии.
 */
object UpdateGate {
    private var shown = false

    fun check(activity: Activity) {
        if (shown || !runCatching { uniffi.gasapp.updateRequired() }.getOrDefault(false)) return
        shown = true
        GasAppDialog(activity)
            .title(R.string.update_required_title)
            .message(R.string.update_required_body)
            .cancelable(false)
            .primary(R.string.update_required_action) {
                shown = false
                val store = Uri.parse("market://details?id=" + activity.packageName)
                val site = Uri.parse(BuildConfig.GASAPP_DOCS_URL.trimEnd('/') + "/download/")
                // APK с сайта (foss) — сразу на сайт. На телефоне с Play
                // Store ссылка market:// не падает, а открывает «приложение
                // не найдено»: до запасного адреса дело не доходило.
                val first = if (BuildConfig.FLAVOR == "foss") site else store
                runCatching { activity.startActivity(Intent(Intent.ACTION_VIEW, first)) }
                    .onFailure { runCatching { activity.startActivity(Intent(Intent.ACTION_VIEW, site)) } }
            }
            .show()
    }
}
