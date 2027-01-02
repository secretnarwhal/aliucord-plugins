package com.github.secretnarwhal.securechats.menu

import android.content.Context
import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.view.Gravity
import android.view.Menu as AndroidMenu
import android.view.MenuItem
import android.view.View
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.TextView
import com.aliucord.Logger
import com.aliucord.api.PatcherAPI
import com.aliucord.patcher.Hook
import com.discord.databinding.WidgetHomeBinding
import com.discord.utilities.color.ColorCompat
import com.discord.widgets.home.WidgetHome
import com.discord.widgets.home.WidgetHomeHeaderManager
import com.discord.widgets.home.WidgetHomeModel
import com.github.secretnarwhal.securechats.Chats
import com.github.secretnarwhal.securechats.isPrivate
import com.github.secretnarwhal.securechats.protocol.Attention
import com.github.secretnarwhal.securechats.protocol.describeAttention
import com.lytefast.flexinput.R
import java.lang.ref.WeakReference

private const val TITLE = "Secure chat"
private const val BUTTON_SIZE = 48
private const val ICON_SIZE = 24
private const val BUBBLE_SIZE = 16
private const val BUBBLE_TEXT_SP = 10f
private const val MAX_COUNT = 99

/** The button at the top of DMs and groups. Its bubble says how much the user has to answer in this chat */
class ChatButton(
    private val chats: Chats,
    private val patcher: PatcherAPI,
    private val logger: Logger,
    private val openChat: (channelId: Long) -> Unit,
) {
    private class Shown(val channelId: Long, val item: MenuItem, val button: View, val bubble: TextView)

    /** Only used on the main thread */
    private var shown = WeakReference<Shown>(null)

    fun start() {
        val configure = WidgetHomeHeaderManager::class.java.getDeclaredMethod(
            "configure",
            WidgetHome::class.java,
            WidgetHomeModel::class.java,
            WidgetHomeBinding::class.java,
        )
        patcher.patch(configure, Hook { param ->
            try {
                // Discord makes the menu again each time
                add(param.args[0] as WidgetHome, param.args[1] as WidgetHomeModel)
            } catch (e: Throwable) {
                logger.error("The button couldn't be added", e)
            }
        })
    }

    fun stop() {
        shown.get()?.item?.isVisible = false
    }

    private fun add(home: WidgetHome, model: WidgetHomeModel) {
        val channel = model.channel
        val menu = home.toolbar?.menu
        if (channel == null || menu == null || !isPrivate(channel)) return
        val channelId = model.channelId
        val context = home.toolbar!!.context

        val bubble = createBubble(context)
        val button = createButton(context, bubble)
        button.setOnTap(R.b.selectableItemBackgroundBorderless) { openChat(channelId) }
        val item = menu.add(AndroidMenu.NONE, AndroidMenu.NONE, AndroidMenu.NONE, TITLE)
        item.setShowAsAction(MenuItem.SHOW_AS_ACTION_ALWAYS)
        item.actionView = button
        val next = Shown(channelId, item, button, bubble)
        // Lives as long as the button
        button.tag = next
        shown = WeakReference(next)
        update()
    }

    private fun createButton(context: Context, bubble: TextView) = FrameLayout(context).apply {
        val icon = ImageView(context)
        icon.setImageDrawable(ShieldIcon(ColorCompat.getThemedColor(context, R.b.colorInteractiveNormal)))
        addView(icon, FrameLayout.LayoutParams(dp(ICON_SIZE), dp(ICON_SIZE), Gravity.CENTER))
        val layout = FrameLayout.LayoutParams(WRAP_CONTENT, dp(BUBBLE_SIZE), Gravity.CENTER_HORIZONTAL or Gravity.TOP)
        layout.topMargin = dp(6)
        layout.leftMargin = dp(20)
        addView(bubble, layout)
        minimumWidth = dp(BUTTON_SIZE)
        minimumHeight = dp(BUTTON_SIZE)
    }

    private fun createBubble(context: Context) = TextView(context, null, 0, R.i.UiKit_TextView_Semibold).apply {
        textSize = BUBBLE_TEXT_SP
        gravity = Gravity.CENTER
        includeFontPadding = false
        minWidth = dp(BUBBLE_SIZE)
        setPadding(dp(4), 0, dp(4), 0)
        setTextColor(Color.WHITE)
        background = GradientDrawable().apply {
            cornerRadius = dp(BUBBLE_SIZE) / 2f
            setColor(ColorCompat.getThemedColor(context, R.b.colorStatusDanger))
        }
    }

    fun update() {
        val shown = shown.get() ?: return
        val attention = chats.getAttention(shown.channelId)
        val text = attention?.let { describeAttention(it) }
        shown.button.contentDescription = if (text == null) TITLE else "$TITLE, $text"
        shown.bubble.visibility = if (text == null) View.GONE else View.VISIBLE
        if (attention != null) shown.bubble.text = getText(attention)
    }

    private fun getText(attention: Attention) = when {
        attention.count == 0 -> "!"
        attention.count > MAX_COUNT -> "$MAX_COUNT+"
        else -> attention.count.toString()
    }
}
