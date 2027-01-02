package com.github.secretnarwhal.securechats.menu

import android.graphics.Canvas
import android.graphics.ColorFilter
import android.graphics.Paint
import android.graphics.Path
import android.graphics.PixelFormat
import android.graphics.drawable.Drawable

/** The path is made for this size */
private const val SIZE = 24f

/** The same icon as on desktop, because Discord doesn't have one like it. Without [isChecked] it is empty */
class ShieldIcon(color: Int, isChecked: Boolean = true) : Drawable() {
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG).also { it.color = color }
    private val path = Path().apply {
        fillType = Path.FillType.EVEN_ODD
        moveTo(12f, 1.5f)
        lineTo(3.5f, 4.7f)
        rLineTo(0f, 6.6f)
        rCubicTo(0f, 5.2f, 3.6f, 9.6f, 8.5f, 11.2f)
        rCubicTo(4.9f, -1.6f, 8.5f, -6f, 8.5f, -11.2f)
        rLineTo(0f, -6.6f)
        close()
        if (isChecked) addCheck() else addInside()
    }

    private fun Path.addCheck() {
        moveTo(10.8f, 16.2f)
        rLineTo(6f, -6f)
        rLineTo(-1.5f, -1.5f)
        rLineTo(-4.5f, 4.5f)
        rLineTo(-2.1f, -2.1f)
        rLineTo(-1.5f, 1.5f)
        close()
    }

    private fun Path.addInside() {
        moveTo(12f, 3.7f)
        lineTo(5.5f, 6.1f)
        rLineTo(0f, 5.2f)
        rCubicTo(0f, 4.1f, 2.7f, 7.6f, 6.5f, 9.1f)
        rCubicTo(3.8f, -1.5f, 6.5f, -5f, 6.5f, -9.1f)
        rLineTo(0f, -5.2f)
        close()
    }

    override fun draw(canvas: Canvas) {
        val count = canvas.save()
        canvas.translate(bounds.left.toFloat(), bounds.top.toFloat())
        canvas.scale(bounds.width() / SIZE, bounds.height() / SIZE)
        canvas.drawPath(path, paint)
        canvas.restoreToCount(count)
    }

    override fun setAlpha(alpha: Int) {
        paint.alpha = alpha
    }

    override fun setColorFilter(filter: ColorFilter?) {
        paint.colorFilter = filter
    }

    @Deprecated("Android still calls this")
    override fun getOpacity() = PixelFormat.TRANSLUCENT
}
