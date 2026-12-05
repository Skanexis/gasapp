// SPDX-License-Identifier: Apache-2.0

package org.gasapp.app.net

import android.app.Activity
import android.app.Application
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import uniffi.gasapp.torAppForeground

/**
 * Видно ли приложение — для встроенного Tor ([torAppForeground]).
 *
 * 🔋 Свёрнутому Tor держит малый запас прогретых цепочек и не держит
 * открытых потоков: полный запас перестраивался каждые восемь минут,
 * пока телефон лежал в кармане. Вернули — запас добирается сразу.
 *
 * Свернули — с паузой [AWAY_MS]: переход между экранами (старый
 * остановлен раньше, чем новый показан) — не уход из приложения.
 */
object AppVisibility : Application.ActivityLifecycleCallbacks {
    private const val AWAY_MS = 5_000L

    private val main = Handler(Looper.getMainLooper())
    private var visible = 0
    private var background = false

    private val away = Runnable {
        background = true
        runCatching { torAppForeground(false) }
        // Накопленные замеры скорости — в мониторинг, пока сеть ещё есть.
        PerfReports.sendNow()
        PerfReports.stop()
    }

    fun install(application: Application) {
        application.registerActivityLifecycleCallbacks(this)
    }

    override fun onActivityStarted(activity: Activity) {
        visible++
        main.removeCallbacks(away)
        PerfReports.start()
        if (background) {
            background = false
            runCatching { torAppForeground(true) }
        }
    }

    override fun onActivityStopped(activity: Activity) {
        visible = (visible - 1).coerceAtLeast(0)
        if (visible == 0) main.postDelayed(away, AWAY_MS)
    }

    override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) = Unit
    override fun onActivityResumed(activity: Activity) = Unit
    override fun onActivityPaused(activity: Activity) = Unit
    override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) = Unit
    override fun onActivityDestroyed(activity: Activity) = Unit
}
