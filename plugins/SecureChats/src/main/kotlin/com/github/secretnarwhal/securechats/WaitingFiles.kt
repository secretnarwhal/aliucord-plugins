package com.github.secretnarwhal.securechats

import android.content.Context
import android.content.res.ColorStateList
import android.graphics.drawable.GradientDrawable
import android.view.Gravity
import android.view.View
import android.widget.FrameLayout
import android.widget.ProgressBar
import androidx.constraintlayout.widget.ConstraintLayout
import com.aliucord.utils.ReflectUtils
import com.discord.databinding.WidgetChatListAdapterItemAttachmentBinding
import com.discord.utilities.color.ColorCompat
import com.discord.widgets.chat.list.adapter.WidgetChatListAdapterItemAttachment
import com.github.secretnarwhal.securechats.menu.dp
import com.lytefast.flexinput.R
import java.util.Collections
import java.util.WeakHashMap

private const val BOX = "SecureChats loading"
private const val BOX_WIDTH = 240
private const val BOX_HEIGHT = 180
private const val SPINNER_SIZE = 48
private const val CORNER_RADIUS = 8

/** Discord shows other files with the same views later, so everything that is changed here has to be undone */
class WaitingFiles {
    private val changed: MutableSet<WidgetChatListAdapterItemAttachment> = Collections.newSetFromMap(WeakHashMap())

    /** After Discord has drawn it as a file that is called like the text of [waiting] */
    fun show(item: WidgetChatListAdapterItemAttachment, waiting: Waiting?) {
        if (waiting == null && item !in changed) return
        val binding = ReflectUtils.getField(item, "binding") as WidgetChatListAdapterItemAttachmentBinding
        val root = binding.a
        val card = binding.d
        val download = binding.f
        val box = root.findViewWithTag<View>(BOX)

        // It would save the encrypted file
        download.visibility = if (waiting == null) View.VISIBLE else View.GONE
        if (waiting == Waiting.LOADING) {
            card.visibility = View.GONE
            if (box == null) root.addView(createBox(root.context), createLayout(binding.h)) else box.visibility = View.VISIBLE
        } else {
            box?.visibility = View.GONE
        }
        if (waiting == null) changed.remove(item) else changed.add(item)
    }

    fun stop() {
        for (item in changed.toList()) show(item, null)
    }

    /** In the same place as pictures and videos */
    private fun createLayout(media: View) = ConstraintLayout.LayoutParams(media.layoutParams as ConstraintLayout.LayoutParams).apply {
        width = dp(BOX_WIDTH)
        height = dp(BOX_HEIGHT)
    }

    private fun createBox(context: Context) = FrameLayout(context).apply {
        tag = BOX
        contentDescription = Waiting.LOADING.text
        background = GradientDrawable().apply {
            cornerRadius = dp(CORNER_RADIUS).toFloat()
            setColor(ColorCompat.getThemedColor(context, R.b.colorBackgroundSecondary))
        }
        val spinner = ProgressBar(context)
        spinner.indeterminateTintList = ColorStateList.valueOf(ColorCompat.getThemedColor(context, R.b.colorInteractiveNormal))
        addView(spinner, FrameLayout.LayoutParams(dp(SPINNER_SIZE), dp(SPINNER_SIZE), Gravity.CENTER))
    }
}
