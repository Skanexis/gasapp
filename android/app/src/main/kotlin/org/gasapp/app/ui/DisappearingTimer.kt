// SPDX-License-Identifier: Apache-2.0

package org.gasapp.app.ui

import android.content.Context
import android.os.Handler
import android.os.Looper
import org.gasapp.app.R

/**
 * Исчезающие сообщения в интерфейсе: сроки, подписи и короткая метка
 * для значка — одни и те же в настройках, в чате и в списке чатов.
 */
object DisappearingTimer {

    private const val MINUTE = 60L
    private const val HOUR = 3_600L
    private const val DAY = 86_400L
    private const val WEEK = 604_800L

    /**
     * Сроки на выбор. Ноль выключает таймер. Набор короткий: длинный
     * список превращает решение о том, сколько живёт переписка,
     * в перебор вариантов.
     */
    val OPTIONS: List<Pair<Int, UInt>> = listOf(
        R.string.disappearing_off to 0u,
        R.string.disappearing_hour to HOUR.toUInt(),
        R.string.disappearing_day to DAY.toUInt(),
        R.string.disappearing_week to WEEK.toUInt(),
    )

    /** Полная подпись срока: «Через сутки»; нестандартный — «Через 3 д». */
    fun label(context: Context, seconds: UInt): String =
        OPTIONS.firstOrNull { it.second == seconds }?.let { context.getString(it.first) }
            ?: context.getString(R.string.disappearing_after, short(context, seconds))

    /**
     * Короткая метка для значка: «1 ч», «1 д», «1 нед». Срок, кратный
     * неделе, — неделями, остальное — крупнейшей целой единицей.
     */
    fun short(context: Context, seconds: UInt): String {
        val total = seconds.toLong()

        return when {
            total >= WEEK && total % WEEK == 0L -> context.getString(R.string.timer_short_weeks, total / WEEK)
            total >= DAY -> context.getString(R.string.timer_short_days, total / DAY)
            total >= HOUR -> context.getString(R.string.timer_short_hours, total / HOUR)
            total >= MINUTE -> context.getString(R.string.timer_short_minutes, total / MINUTE)
            else -> context.getString(R.string.timer_short_seconds, total)
        }
    }
}

/**
 * Перечитывает экран, когда исчезает ближайшее сообщение.
 *
 * Ядро стирает истёкшее перед каждым чтением, но экран, открытый
 * сутки, сам не перечитывается: без этого сообщение с часовым сроком
 * оставалось бы на виду, пока не придёт что-нибудь новое.
 */
class ExpiryWatch(private val reload: () -> Unit) {

    private val handler = Handler(Looper.getMainLooper())
    private val tick = Runnable { reload() }

    /** Ставит перечитывание на [atMillis] (мс Unix); `null` — снимает. Главный поток. */
    fun schedule(atMillis: Long?) {
        handler.removeCallbacks(tick)
        if (atMillis == null) return

        // Небольшой запас: срок сравнивается в ядре со своими часами,
        // и перечитывание чуть раньше срока ничего бы не стёрло.
        val delay = (atMillis - System.currentTimeMillis()).coerceAtLeast(0L) + SLACK_MILLIS
        handler.postDelayed(tick, delay)
    }

    /** Снимает перечитывание: экран ушёл. */
    fun stop() = handler.removeCallbacks(tick)

    private companion object {
        const val SLACK_MILLIS = 500L
    }
}
