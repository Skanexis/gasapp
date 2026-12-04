// SPDX-License-Identifier: Apache-2.0

package org.gasapp.app.components

import android.content.Context
import android.graphics.Canvas
import android.graphics.ColorFilter
import android.graphics.Paint
import android.graphics.PixelFormat
import android.graphics.RadialGradient
import android.graphics.Rect
import android.graphics.Shader
import android.graphics.drawable.Drawable
import androidx.core.content.ContextCompat
import org.gasapp.app.R

/**
 * Тихое небо: фон переписки и ленты канала (DESIGN.md, «Quiet sky»).
 *
 * Не сцена [NightSceneView]: ни луны, ни ельника, ни поляны, ни золотого
 * жетона — только ночное индиго, мягкий отсвет сверху слева, едва тёплый
 * снизу справа и редкие тусклые звёзды. Плоская заливка за пузырями
 * выглядела пустой; сцена отвлекала бы от чтения. То же, что
 * `ChatWallpaper` на iOS.
 *
 * Неподвижно и дёшево: геометрия считается один раз на размер, кадр —
 * заливка, два градиента и десятка четыре точек, без битмапа в памяти
 * (на слабом телефоне полноэкранный битмап — 8 МБ на экран). Фон у
 * RecyclerView не прокручивается вместе с содержимым. Звёзды
 * детерминированы — одно и то же небо при каждом открытии.
 */
class QuietSkyDrawable(context: Context) : Drawable() {

    private val base = ContextCompat.getColor(context, R.color.bg_base)
    private val density = context.resources.displayMetrics.density
    private val glowPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val warmPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val starPaint = Paint(Paint.ANTI_ALIAS_FLAG)

    /** Звёзды тройками: x, y, радиус; цвет — в [starColors]. */
    private var stars = FloatArray(0)
    private var starColors = IntArray(0)

    override fun onBoundsChange(bounds: Rect) {
        super.onBoundsChange(bounds)
        rebuild(bounds.width(), bounds.height())
    }

    private fun rebuild(width: Int, height: Int) {
        if (width <= 0 || height <= 0) return
        // Отсвет индиго сверху слева и едва тёплый снизу справа (как на iOS:
        // 520 и 460 точек, 55 % и 7 %).
        glowPaint.shader = RadialGradient(
            0f, 0f, 520f * density,
            intArrayOf(0x8C2A3490.toInt(), 0x002A3490),
            null, Shader.TileMode.CLAMP,
        )
        warmPaint.shader = RadialGradient(
            width.toFloat(), height.toFloat(), 460f * density,
            intArrayOf(0x12FFCB2E, 0x00FFCB2E),
            null, Shader.TileMode.CLAMP,
        )

        // Звёзды — по сетке с постоянным разбросом, тем же генератором,
        // что на iOS: один узор на обеих платформах.
        var seed = 0x9E3779B97F4A7C15uL
        fun next(): Double {
            seed = seed * 6364136223846793005uL + 1442695040888963407uL
            return (seed shr 11).toDouble() / (1L shl 53).toDouble()
        }
        val positions = ArrayList<Float>()
        val colors = ArrayList<Int>()
        val step = 46f * density
        var y = 0f
        while (y < height) {
            var x = 0f
            while (x < width) {
                if (next() < 0.32) {
                    val radius = (0.5 + next() * 1.1).toFloat() * density
                    positions += x + next().toFloat() * step
                    positions += y + next().toFloat() * step
                    positions += radius
                    val alpha = ((0.10 + next() * 0.22) * 255).toInt()
                    colors += (alpha shl 24) or 0xFFFFFF
                }
                x += step
            }
            y += step
        }
        stars = positions.toFloatArray()
        starColors = colors.toIntArray()
    }

    override fun draw(canvas: Canvas) {
        val bounds = bounds
        if (bounds.width() <= 0 || bounds.height() <= 0) return
        canvas.save()
        canvas.translate(bounds.left.toFloat(), bounds.top.toFloat())
        val width = bounds.width().toFloat()
        val height = bounds.height().toFloat()
        canvas.drawColor(base)
        canvas.drawRect(0f, 0f, width, height, glowPaint)
        canvas.drawRect(0f, 0f, width, height, warmPaint)
        for (index in starColors.indices) {
            starPaint.color = starColors[index]
            canvas.drawCircle(stars[index * 3], stars[index * 3 + 1], stars[index * 3 + 2], starPaint)
        }
        canvas.restore()
    }

    override fun setAlpha(alpha: Int) = Unit

    override fun setColorFilter(colorFilter: ColorFilter?) = Unit

    @Deprecated("Deprecated in Java")
    override fun getOpacity(): Int = PixelFormat.OPAQUE
}
