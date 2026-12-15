// SPDX-License-Identifier: Apache-2.0

package org.gasapp.app.net

import android.app.Activity
import android.app.Application
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import org.gasapp.app.core.Core
import uniffi.gasapp.FfiAppEvent
import uniffi.gasapp.perfAppEvent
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

    @Volatile
    private var visible = 0

    /** Приложение на экране — хоть одно окно видно. */
    val onScreen: Boolean
        get() = visible > 0
    private var background = false

    /** Когда свернули — чтобы назвать, сколько приложение было свёрнуто. */
    private var awaySince = 0L

    private val away = Runnable {
        background = true
        awaySince = System.currentTimeMillis()
        // Свёрнутое приложение система вправе снять когда угодно, и это не
        // сбой: прогон закрывается здесь (`gasapp-ffi/src/health.rs`).
        noteRunActive(false)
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
            noteRunActive(true)
            if (awaySince > 0L) {
                val away = (System.currentTimeMillis() - awaySince).coerceAtLeast(0L)
                runCatching { perfAppEvent(FfiAppEvent.RESUMED, away.toULong()) }
            }
            // Отсюда — замер «сколько ждали новое при входе» (`NotificationHub`).
            NotificationHub.returned()
            runCatching { torAppForeground(true) }
        }
    }

    /**
     * Прогон на экране или свёрнут — ядру, для мониторинга. Отдельным
     * потоком: пишет в базу.
     */
    private fun noteRunActive(active: Boolean) {
        val messenger = runCatching { Core.messenger() }.getOrNull() ?: return
        Thread {
            runCatching { messenger.noteAppActive(active) }
        }.apply {
            isDaemon = true
            name = "gasapp-run"
        }.start()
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
