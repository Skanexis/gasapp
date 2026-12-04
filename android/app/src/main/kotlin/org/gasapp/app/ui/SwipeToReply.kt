// SPDX-License-Identifier: Apache-2.0

package org.gasapp.app.ui

import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.view.HapticFeedbackConstants
import androidx.core.content.ContextCompat
import androidx.recyclerview.widget.ItemTouchHelper
import androidx.recyclerview.widget.RecyclerView
import org.gasapp.app.R

/**
 * Ответ свайпом: сообщение тянется влево, за ним проступает стрелка;
 * дотянул до порога — лёгкий щелчок, отпустил — ответ на это сообщение.
 *
 * Как в Telegram и на iOS (`SwipeToReply`): в активной переписке ответ
 * через долгое нажатие и меню — три движения вместо одного.
 * Сообщение не уходит с экрана: порог «смахнуть» недостижим, строка
 * всегда возвращается на место.
 */
class SwipeToReply(
    context: Context,
    /** Можно ли ответить на строку в этом месте списка. */
    private val canReply: (Int) -> Boolean,
    /** Ответ на строку в этом месте списка. */
    private val onReply: (Int) -> Unit,
) : ItemTouchHelper.SimpleCallback(0, ItemTouchHelper.LEFT) {

    private val density = context.resources.displayMetrics.density
    private val trigger = TRIGGER_DP * density
    private val maxShift = MAX_SHIFT_DP * density
    private val iconSize = (ICON_DP * density).toInt()
    private val circle = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = ContextCompat.getColor(context, R.color.bg_card)
    }
    private val icon = ContextCompat.getDrawable(context, R.drawable.ic_reply)?.mutate()?.apply {
        setTint(ContextCompat.getColor(context, R.color.accent_base))
    }

    /** Порог пройден в текущем жесте. */
    private var armed = false

    override fun getMovementFlags(recyclerView: RecyclerView, viewHolder: RecyclerView.ViewHolder): Int {
        val position = viewHolder.bindingAdapterPosition
        if (position == RecyclerView.NO_POSITION || !canReply(position)) return 0
        return makeMovementFlags(0, ItemTouchHelper.LEFT)
    }

    override fun onMove(
        recyclerView: RecyclerView,
        viewHolder: RecyclerView.ViewHolder,
        target: RecyclerView.ViewHolder,
    ) = false

    // Строку никогда не смахивает: порог больше ширины, скорость недостижима.
    override fun onSwiped(viewHolder: RecyclerView.ViewHolder, direction: Int) = Unit

    override fun getSwipeThreshold(viewHolder: RecyclerView.ViewHolder) = NEVER

    override fun getSwipeEscapeVelocity(defaultValue: Float) = Float.MAX_VALUE

    override fun onChildDraw(
        canvas: Canvas,
        recyclerView: RecyclerView,
        viewHolder: RecyclerView.ViewHolder,
        dX: Float,
        dY: Float,
        actionState: Int,
        isCurrentlyActive: Boolean,
    ) {
        // Тянется с сопротивлением и не дальше предела.
        val shift = (dX * RESISTANCE).coerceIn(-maxShift, 0f)
        val reached = -shift >= trigger

        if (isCurrentlyActive) {
            if (reached && !armed) {
                armed = true
                viewHolder.itemView.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP)
            } else if (!reached) {
                // Потянул назад — передумал.
                armed = false
            }
        } else if (armed) {
            // Отпустил за порогом: строка едет на место, поле ответа открыто.
            armed = false
            val position = viewHolder.bindingAdapterPosition
            if (position != RecyclerView.NO_POSITION) recyclerView.post { onReply(position) }
        }

        drawArrow(canvas, viewHolder, shift)
        super.onChildDraw(canvas, recyclerView, viewHolder, shift, dY, actionState, isCurrentlyActive)
    }

    /** Стрелка у правого края строки: проступает и растёт к порогу. */
    private fun drawArrow(canvas: Canvas, viewHolder: RecyclerView.ViewHolder, shift: Float) {
        val icon = icon ?: return
        val progress = (-shift / trigger).coerceIn(0f, 1f)
        if (progress <= 0f) return
        val row = viewHolder.itemView
        val radius = iconSize * CIRCLE_SCALE * (0.6f + 0.4f * progress)
        val centerX = row.right - maxShift / 2f
        val centerY = (row.top + row.bottom) / 2f
        val alpha = (progress * 255).toInt()

        circle.alpha = alpha
        canvas.drawCircle(centerX, centerY, radius, circle)
        val half = (iconSize * (0.7f + 0.3f * progress) / 2f).toInt()
        icon.setBounds(
            (centerX - half).toInt(),
            (centerY - half).toInt(),
            (centerX + half).toInt(),
            (centerY + half).toInt(),
        )
        icon.alpha = alpha
        icon.draw(canvas)
    }

    private companion object {
        const val TRIGGER_DP = 56f
        const val MAX_SHIFT_DP = 80f
        const val ICON_DP = 20f
        const val CIRCLE_SCALE = 0.8f
        const val RESISTANCE = 0.55f
        const val NEVER = 2f
    }
}
