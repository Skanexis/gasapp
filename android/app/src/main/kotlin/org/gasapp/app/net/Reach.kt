// SPDX-License-Identifier: Apache-2.0

package org.gasapp.app.net

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import uniffi.gasapp.FfiException

/**
 * Действие, задающее состояние, — правка, удаление, реакция, закреп,
 * аватар и имя канала: повтор ничего не удваивает.
 *
 * Ждёт Tor (вернулись из фона: при закрытом маршруте запрос отвергается
 * без сети, и человек видел «Не удалось», хотя через секунды Tor готов)
 * и до трёх попыток — цепочка через Tor рвётся и перестраивается за
 * секунды, как на iOS (`Reach.settle`). Ошибки, которые повтор не
 * исправит, — сразу.
 */
object Reach {
    /** Сколько действие ждёт подключения Tor, прежде чем пробовать. */
    private const val TOR_WAIT_MS = 30_000L

    /** Паузы перед попытками: сразу, 2 с, 6 с. */
    private val RETRY_PAUSES_MS = longArrayOf(0L, 2_000L, 6_000L)

    /**
     * Выполняет [action] в фоне. [wanted] — перед каждой попыткой, в
     * потоке вызвавшего: человек передумал (снял реакцию, закрепил
     * другое) — старое не отправляется, иначе его повтор, позже по
     * времени, перебил бы новое.
     *
     * @return `true` — дошло либо уже не нужно.
     */
    suspend fun settle(wanted: () -> Boolean = { true }, action: () -> Unit): Boolean {
        awaitRoute()
        for (pause in RETRY_PAUSES_MS) {
            if (pause > 0L) delay(pause)
            if (!wanted()) return true
            val failure = withContext(Dispatchers.IO) { runCatching { action() }.exceptionOrNull() }
                ?: return true
            if (!mayRetry(failure)) return false
        }

        return false
    }

    /**
     * Tor ещё подключается (вернулись из фона, открыли ссылку из другого
     * приложения) — дождаться, а не отказать сразу: при закрытом маршруте
     * запрос не уходит вовсе. Для действий, которые повторять нельзя
     * (публикация, пересылка с файлом), — одно это ожидание.
     */
    suspend fun awaitRoute() {
        if (NetworkProxy.viaEmbeddedTor) EmbeddedTor.awaitReady(TOR_WAIT_MS) { }
    }

    /** Повтор не исправит: ключ сменился, запрет, чужой канал, неверный ввод. */
    fun mayRetry(failure: Throwable): Boolean = when (failure) {
        is FfiException.IdentityChanged,
        is FfiException.PeerUnconfirmed,
        is FfiException.AccountRestricted,
        is FfiException.PremiumRequired,
        is FfiException.UsernameTaken,
        is FfiException.InvalidArgument -> false
        else -> true
    }
}
