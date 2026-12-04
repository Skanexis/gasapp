// SPDX-License-Identifier: Apache-2.0

package org.gasapp.app.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Очередь отправки — доставщик (ядро: `queueMessage`, `flushOutbox`).
 *
 * Сообщение записывается в базу сразу, «отправляется», без сети
 * (`ChatActivity.send`). Отсюда очередь уходит по порядку: сразу после
 * записи, после каждого удачного приёма, при появлении сети. Нет сети —
 * повтор сам: 3 секунды, затем всё реже, до минуты (🔋 радио без сети
 * не будится каждые три секунды бесконечно). Любой зов извне — новое
 * сообщение, приём, вернувшаяся сеть — снова сразу и часто. Не ушло
 * за пять минут — ядро ставит «не отправлено», и человек повторяет
 * из меню сообщения.
 *
 * Один проход за раз: зов посреди прохода — ещё один сразу после него.
 */
object Outbox {
    private const val RETRY_MILLIS = 3_000L

    /** Потолок паузы между повторами без сети. */
    private const val MAX_RETRY_MILLIS = 60_000L

    private val _revision = MutableStateFlow(0)

    /** Растёт, когда очередь что-то доставила или пометила «не отправлено». */
    val revision: StateFlow<Int> = _revision

    private var running = false
    private var again = false
    private var retry: Job? = null

    /** Пауза до следующего повтора; растёт, пока очередь не уходит. */
    private var retryDelay = RETRY_MILLIS

    /** Доставить очередь сейчас. Зовётся из главного потока. */
    fun kick() {
        // Зов извне — сеть вернулась, новое сообщение: повторы снова частые.
        retryDelay = RETRY_MILLIS
        start()
    }

    private fun start() {
        retry?.cancel()
        retry = null
        if (running) {
            again = true
            return
        }
        running = true
        AppScope.launch { drain() }
    }

    private suspend fun drain() {
        var needRetry = false
        try {
            do {
                again = false
                val report = withContext(Dispatchers.IO) {
                    runCatching { Core.messenger().flushOutbox(System.currentTimeMillis()) }
                }.getOrNull()
                if (report == null) {
                    needRetry = true
                    continue
                }
                if (report.sent > 0u || report.failed > 0u) {
                    _revision.value = _revision.value + 1
                }
                if (report.sent > 0u) {
                    retryDelay = RETRY_MILLIS
                    // Копии своим устройствам и сверка журнала — следом, в
                    // фоне: ядро пропускает вперёд следующие отправки.
                    AppScope.launch(Dispatchers.IO) {
                        runCatching { Core.messenger().runPostSend(System.currentTimeMillis()) }
                    }
                }
                needRetry = report.offline || report.remaining > 0u
            } while (again)
        } finally {
            running = false
        }
        // 🔋 Сети нет вовсе — повторять незачем: вернувшаяся сеть зовёт
        // kick() сама (NetworkWatch).
        if (needRetry && !org.gasapp.app.net.NetworkWatch.offline) {
            val wait = retryDelay
            retryDelay = (retryDelay * 2).coerceAtMost(MAX_RETRY_MILLIS)
            retry = AppScope.launch {
                delay(wait)
                start()
            }
        }
    }
}
