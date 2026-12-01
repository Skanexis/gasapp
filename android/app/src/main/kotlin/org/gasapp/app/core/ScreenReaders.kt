// SPDX-License-Identifier: Apache-2.0

package org.gasapp.app.core

import android.accessibilityservice.AccessibilityServiceInfo
import android.content.Context
import android.content.pm.ApplicationInfo
import android.os.Build
import android.provider.Settings
import android.view.accessibility.AccessibilityManager
import android.view.inputmethod.InputMethodManager

/**
 * 🔐 Кто на этом телефоне может читать переписку в обход приложения.
 *
 * Помешать им Android не даёт — но человек должен знать:
 *
 * * **службы специальных возможностей**, которые не объявили себя
 *   инструментами доступности. Так устроены шпионские программы,
 *   банковские трояны и ИИ-агенты, «управляющие телефоном»: служба видит
 *   текст каждого окна. С Android 14 окна GasApp от них скрыты
 *   (`SecureWindow.hideFromNonToolAccessibility`), до 14 — нет;
 * * **сторонняя клавиатура**: всё набранное проходит через неё, включая
 *   сообщения. Системная клавиатура производителя телефона в счёт не идёт.
 *
 * Только чтение системных списков, без разрешений и без сети.
 */
object ScreenReaders {

    /** Будет ли служба видеть окна GasApp (до Android 14 — да). */
    val servicesSeeGasApp: Boolean
        get() = Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE

    /** Включённые службы специальных возможностей, не инструменты доступности. */
    fun accessibilityServices(context: Context): List<String> = runCatching {
        val manager = context.getSystemService(AccessibilityManager::class.java) ?: return emptyList()
        val pm = context.packageManager
        manager.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
            .filterNot { info ->
                Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && info.isAccessibilityTool
            }
            .map { info ->
                info.resolveInfo?.loadLabel(pm)?.toString()?.takeIf { it.isNotBlank() }
                    ?: info.resolveInfo?.serviceInfo?.packageName.orEmpty()
            }
            .filter { it.isNotBlank() }
            .distinct()
    }.getOrDefault(emptyList())

    /** Текущая клавиатура, если она не системная; `null` — системная или неизвестна. */
    fun thirdPartyKeyboard(context: Context): String? = runCatching {
        val current = Settings.Secure.getString(context.contentResolver, Settings.Secure.DEFAULT_INPUT_METHOD)
            ?: return null
        val manager = context.getSystemService(InputMethodManager::class.java) ?: return null
        val method = manager.enabledInputMethodList.firstOrNull { it.id == current } ?: return null
        val flags = method.serviceInfo.applicationInfo.flags
        val system = flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
        if (system) null else method.loadLabel(context.packageManager).toString()
    }.getOrNull()
}
