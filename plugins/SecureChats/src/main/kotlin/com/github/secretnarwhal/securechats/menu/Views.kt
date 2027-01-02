package com.github.secretnarwhal.securechats.menu

import android.content.Context
import android.content.res.ColorStateList
import android.graphics.Outline
import android.graphics.Typeface
import android.graphics.drawable.Drawable
import android.graphics.drawable.GradientDrawable
import android.text.TextUtils
import android.view.ContextThemeWrapper
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.view.ViewOutlineProvider
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import androidx.core.content.ContextCompat
import com.aliucord.Utils
import com.aliucord.utils.DimenUtils
import com.discord.stores.StoreStream
import com.discord.utilities.color.ColorCompat
import com.discord.utilities.icon.IconUtils
import com.discord.views.CheckedSetting
import com.facebook.drawee.view.SimpleDraweeView
import com.github.secretnarwhal.securechats.protocol.Status
import com.github.secretnarwhal.securechats.protocol.Tone
import com.google.android.material.button.MaterialButton
import com.lytefast.flexinput.R

private const val GAP = 12
private const val TOUCH_SIZE = 48
private const val ROW_HEIGHT = 64
private const val ENTRY_HEIGHT = 48
private const val FACE_SIZE = 40
private const val STATUS_ICON_SIZE = 16
private const val SUMMARY_ICON_SIZE = 32
// Discord's style leaves 6 dp free above and below a button
private const val BUTTON_HEIGHT = 48
private const val BUTTON_GAP = 4
private const val RAW_LINES = 6
private const val CARD_RADIUS = 8f

enum class ButtonStyle(val id: Int) {
    PRIMARY(R.i.UiKit_Material_Button),
    SECONDARY(R.i.UiKit_Material_Button_Secondary),
    DANGER(R.i.UiKit_Material_Button_Red),
}

fun dp(size: Int) = DimenUtils.dpToPx(size)

/** Something that reacts to taps like the parts of Discord. [attribute] is one of Android's two backgrounds for that */
fun View.setOnTap(attribute: Int, onTap: () -> Unit) {
    setBackgroundResource(getThemed(context, attribute))
    setOnClickListener { onTap() }
}

private fun getThemed(context: Context, attribute: Int): Int {
    val values = context.obtainStyledAttributes(intArrayOf(attribute))
    return values.getResourceId(0, 0).also { values.recycle() }
}

/** Adds views to [parent], one below the other */
class Views(private val context: Context, private val parent: ViewGroup) {
    private fun add(view: View, gap: Int = GAP) {
        val layout = LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT)
        layout.bottomMargin = dp(gap)
        parent.addView(view, layout)
    }

    private fun getColor(attribute: Int) = ColorCompat.getThemedColor(context, attribute)

    private fun createText(text: String, style: Int) = TextView(context, null, 0, style).also { it.text = text }

    private fun text(text: String, style: Int) = createText(text, style).also { add(it) }

    fun title(text: String) = text(text, R.i.UiKit_TextView_H2_Bold)

    fun body(text: String) = text(text, R.i.UiKit_TextView)

    fun hint(text: String) = text(text, R.i.UiKit_TextView_Subtext)

    /** Groups what is below it */
    fun section(text: String) {
        val view = createText(text, R.i.UiKit_TextView_Semibold)
        view.setTextColor(getColor(R.b.colorHeaderSecondary))
        view.setPadding(0, dp(GAP), 0, dp(4))
        add(view, 0)
    }

    fun code(lines: List<String>) {
        val view = title(lines.joinToString("\n"))
        view.typeface = Typeface.MONOSPACE
        view.gravity = Gravity.CENTER_HORIZONTAL
    }

    fun fact(label: String, value: String) {
        add(createText(label, R.i.UiKit_TextView_Subtext), 0)
        body(value)
    }

    /** Something for computers, which can be very long */
    fun raw(text: String) {
        val view = hint(text)
        view.typeface = Typeface.MONOSPACE
        view.maxLines = RAW_LINES
        view.ellipsize = TextUtils.TruncateAt.END
    }

    fun switch(text: String, details: String, isOn: Boolean, onChange: (Boolean) -> Unit) {
        val setting = Utils.createCheckedSetting(context, CheckedSetting.ViewType.SWITCH, text, details)
        setting.isChecked = isOn
        setting.setOnCheckedListener { onChange(it) }
        add(setting)
    }

    private fun createButton(text: String, style: ButtonStyle, onPress: () -> Unit): View {
        val button = MaterialButton(ContextThemeWrapper(context, style.id), null, 0)
        button.text = text
        button.minimumHeight = dp(BUTTON_HEIGHT)
        button.setOnClickListener { onPress() }
        return button
    }

    fun button(text: String, style: ButtonStyle = ButtonStyle.PRIMARY, isEnabled: Boolean = true, onPress: () -> Unit) {
        add(createButton(text, style, onPress).also { it.isEnabled = isEnabled }, BUTTON_GAP)
    }

    /** Everything that [build] adds is on a background of its own */
    fun card(build: Views.() -> Unit) {
        val card = LinearLayout(context)
        card.orientation = LinearLayout.VERTICAL
        card.background = GradientDrawable().apply {
            cornerRadius = dp(1) * CARD_RADIUS
            setColor(getColor(R.b.colorBackgroundModifierAccent))
        }
        card.setPadding(dp(16), dp(16), dp(16), dp(16 - GAP))
        Views(context, card).build()
        add(card)
    }

    // Statuses

    private fun getToneColor(tone: Tone) = getColor(
        when (tone) {
            Tone.GOOD -> R.b.colorTextPositive
            Tone.WAITING -> R.b.colorTextWarning
            Tone.QUESTION -> R.b.colorTextBrand
            Tone.WARNING -> R.b.colorTextDanger
            Tone.MUTED -> R.b.colorTextMuted
        },
    )

    private fun getToneIcon(tone: Tone): Drawable? = when (tone) {
        Tone.GOOD -> ShieldIcon(getToneColor(tone))
        Tone.WAITING -> getIcon(R.e.ic_clock_24dp)
        Tone.QUESTION -> getIcon(R.e.ic_plus_dark_a60_24dp)
        Tone.WARNING -> getIcon(R.e.ic_warning_circle_24dp)
        Tone.MUTED -> getIcon(R.e.ic_lock_dark_a60_24dp)
    }

    private fun getIcon(id: Int) = ContextCompat.getDrawable(context, id)

    private fun createIcon(icon: Drawable?, color: Int?) = ImageView(context).also {
        it.setImageDrawable(icon)
        if (color != null) it.imageTintList = ColorStateList.valueOf(color)
        // The text says the same
        it.importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
    }

    private fun createStatus(status: Status): View {
        val icon = createIcon(getToneIcon(status.tone), getToneColor(status.tone))
        val text = createText(status.text, R.i.UiKit_TextView)
        text.setTextColor(getToneColor(status.tone))
        text.setPadding(dp(4), 0, 0, 0)
        return createLine().apply {
            addView(icon, dp(STATUS_ICON_SIZE), dp(STATUS_ICON_SIZE))
            addView(text)
        }
    }

    fun status(status: Status) = add(createStatus(status))

    fun warning(text: String) = status(Status(text, Tone.WARNING))

    /** [isEmpty] is for a chat that isn't encrypted */
    fun summary(title: String, text: String, tone: Tone, isEmpty: Boolean) {
        val icon = if (isEmpty) ShieldIcon(getToneColor(tone), false) else getToneIcon(tone)
        val texts = createColumn()
        texts.addView(createText(title, R.i.UiKit_TextView_H2_Bold))
        texts.addView(createText(text, R.i.UiKit_TextView))
        card {
            add(createLine().apply {
                addView(createIcon(icon, getToneColor(tone)), dp(SUMMARY_ICON_SIZE), dp(SUMMARY_ICON_SIZE))
                addView(texts, LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f).also { it.leftMargin = dp(GAP) })
            })
        }
    }

    /** Opens something. The [details] are red if they say what is wrong */
    fun entry(
        text: String,
        details: String?,
        isWrong: Boolean = false,
        onRemove: (() -> Unit)? = null,
        onOpen: () -> Unit,
    ) {
        val texts = createColumn()
        texts.addView(createText(text, R.i.UiKit_TextView_Semibold))
        if (details != null) {
            val view = createText(details, R.i.UiKit_TextView_Subtext)
            if (isWrong) view.setTextColor(getToneColor(Tone.WARNING))
            texts.addView(view)
        }
        val part = createLine()
        part.minimumHeight = dp(ENTRY_HEIGHT)
        part.addView(texts, LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f))
        part.setOnTap(R.b.selectableItemBackground, onOpen)
        if (onRemove == null) part.addView(createArrow(), dp(STATUS_ICON_SIZE), dp(STATUS_ICON_SIZE))

        val row = createLine()
        row.addView(part, LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f))
        if (onRemove != null) {
            // The icon lines up with the switches
            val layout = LinearLayout.LayoutParams(dp(TOUCH_SIZE), dp(TOUCH_SIZE)).also { it.rightMargin = -dp(GAP) }
            row.addView(createIconButton(R.e.ic_close_grey_24dp, "Remove “$text”", onRemove), layout)
        }
        add(row, 0)
    }

    private fun createArrow() = createIcon(getIcon(R.e.ic_chevron_right_grey_12dp), getColor(R.b.colorTextMuted))

    // People

    private fun createLine() = LinearLayout(context).also { it.gravity = Gravity.CENTER_VERTICAL }

    private fun createColumn() = LinearLayout(context).also { it.orientation = LinearLayout.VERTICAL }

    private fun createFace(userId: Long) = SimpleDraweeView(context).also {
        it.outlineProvider = object : ViewOutlineProvider() {
            override fun getOutline(view: View, outline: Outline) = outline.setOval(0, 0, view.width, view.height)
        }
        it.clipToOutline = true
        it.importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        IconUtils.setIcon(it, StoreStream.getUsers().users[userId])
    }

    private fun createIconButton(icon: Int, label: String, onPress: () -> Unit) =
        createIcon(getIcon(icon), getColor(R.b.colorInteractiveNormal)).also {
            it.scaleType = ImageView.ScaleType.CENTER
            it.importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_YES
            it.contentDescription = label
            it.setOnTap(R.b.selectableItemBackgroundBorderless, onPress)
        }

    /** The top of a page about somebody */
    fun header(userId: Long, title: String, onBack: () -> Unit) {
        // The arrow lines up with the texts below
        val backLayout = LinearLayout.LayoutParams(dp(TOUCH_SIZE), dp(TOUCH_SIZE)).also { it.leftMargin = -dp(GAP) }
        add(createLine().apply {
            addView(createIconButton(R.e.ic_arrow_back_white_24dp, "Back", onBack), backLayout)
            addView(createFace(userId), dp(FACE_SIZE), dp(FACE_SIZE))
            addView(
                createText(title, R.i.UiKit_TextView_H2_Bold),
                LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f).also { it.leftMargin = dp(GAP) },
            )
        })
    }

    /**
     * Somebody in a group. The [button] is next to the part that opens their page, because screen readers don't find
     * buttons in buttons. [onMore] is only for rows with a button that does something else.
     */
    fun person(
        userId: Long,
        name: String,
        status: Status,
        button: PersonButton? = null,
        onMore: (() -> Unit)? = null,
        onOpen: (() -> Unit)? = null,
    ) {
        val nameView = createText(name, R.i.UiKit_TextView_Semibold)
        nameView.maxLines = 1
        nameView.ellipsize = TextUtils.TruncateAt.END
        val texts = createColumn()
        texts.addView(nameView)
        texts.addView(createStatus(status))

        val person = createLine()
        person.minimumHeight = dp(ROW_HEIGHT)
        person.addView(createFace(userId), dp(FACE_SIZE), dp(FACE_SIZE))
        person.addView(texts, LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f).also { it.leftMargin = dp(GAP) })
        person.contentDescription = "$name, ${status.text}"
        if (onOpen != null) {
            person.setOnTap(R.b.selectableItemBackground, onOpen)
            if (button == null) person.addView(createArrow(), dp(STATUS_ICON_SIZE), dp(STATUS_ICON_SIZE))
        }

        val row = createLine()
        row.addView(person, LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f))
        if (button != null) {
            val view = createButton(button.text, button.style, button.onPress)
            view.contentDescription = button.label
            row.addView(view, LinearLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT).also { it.leftMargin = dp(8) })
        }
        if (onMore != null) {
            val more = createIconButton(R.e.ic_more_primary100_24dp, "More about $name", onMore)
            row.addView(more, dp(TOUCH_SIZE), dp(TOUCH_SIZE))
        }
        add(row, 0)
    }
}

/** [label] is for screen readers */
class PersonButton(val text: String, val label: String, val style: ButtonStyle, val onPress: () -> Unit)
