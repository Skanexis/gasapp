// SPDX-License-Identifier: Apache-2.0

package org.gasapp.app.net

import android.os.Handler
import android.os.Looper
import org.gasapp.app.BuildConfig
import org.gasapp.app.core.Core
import uniffi.gasapp.FfiAppEvent
import uniffi.gasapp.perfAppEvent

/**
 * Сводки замеров скорости — на сервер мониторинга, пока скорость
 * доводится (решение владельца, 2026-12-05; `gasapp-ffi/src/perf.rs`).
 *
 * Раз в 10 минут, пока приложение на экране, и при уходе в фон
 * ([AppVisibility]) ядро отправляет накопленное одной анонимной сводкой:
 * длительности этапов по маршруту сети (Tor, напрямую, свой прокси).
 * 🔐 Ни аккаунта, ни устройства, ни имён.
 */
object PerfReports {
    private const val EVERY_MS = 10 * 60 * 1000L

    private val main = Handler(Looper.getMainLooper())
    private var running = false

    private val tick = object : Runnable {
        override fun run() {
            sendNow()
            main.postDelayed(this, EVERY_MS)
        }
    }

    /** Приложение на экране: отправлять раз в 10 минут. */
    fun start() {
        if (running) return
        running = true
        main.postDelayed(tick, EVERY_MS)
    }

    /** Свёрнуто: таймер не нужен. */
    fun stop() {
        running = false
        main.removeCallbacks(tick)
    }

    /**
     * Отправить накопленное сейчас — отдельным потоком (сетевой запрос).
     * База заперта — ничего; нет сети — замеры остаются в ядре.
     */
    fun sendNow() {
        val messenger = runCatching { Core.messenger() }.getOrNull() ?: return
        noteMemory()
        val now = System.currentTimeMillis()
        Thread {
            runCatching { messenger.sendPerfReport(BuildConfig.VERSION_NAME, now) }
        }.apply {
            isDaemon = true
            name = "gasapp-perf"
        }.start()
    }

    /**
     * Сколько памяти приложению ещё можно занять, МБ.
     *
     * 🔴 Этим отличается убийство за память от зависшего главного потока:
     * снаружи и то и другое — «приложение крашится».
     */
    private fun noteMemory() {
        val runtime = Runtime.getRuntime()
        val used = (runtime.totalMemory() - runtime.freeMemory()) / (1024 * 1024)
        val left = (runtime.maxMemory() - (runtime.totalMemory() - runtime.freeMemory())) / (1024 * 1024)
        runCatching {
            perfAppEvent(FfiAppEvent.MEMORY_USED, used.coerceAtLeast(0L).toULong())
            perfAppEvent(FfiAppEvent.MEMORY_LEFT, left.coerceAtLeast(0L).toULong())
        }
    }
}
