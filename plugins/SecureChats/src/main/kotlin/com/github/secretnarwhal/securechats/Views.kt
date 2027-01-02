package com.github.secretnarwhal.securechats

import android.content.Context
import android.view.View
import android.view.ViewGroup
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.widget.LinearLayout
import android.widget.TextView
import com.aliucord.Logger
import com.aliucord.Utils
import com.aliucord.utils.DimenUtils
import com.aliucord.views.Button
import com.aliucord.views.DangerButton
import com.discord.views.CheckedSetting
import com.github.secretnarwhal.securechats.protocol.Promise
import com.lytefast.flexinput.R

private const val GAP_DP = 12

class Views(private val context: Context, private val parent: ViewGroup, private val logger: Logger) {
    private fun add(view: View) {
        val layout = LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT)
        layout.bottomMargin = DimenUtils.dpToPx(GAP_DP)
        parent.addView(view, layout)
    }

    private fun text(text: String, style: Int) = TextView(context, null, 0, style).also {
        it.text = text
        add(it)
    }

    fun title(text: String) = text(text, R.i.UiKit_TextView_H2_Bold)

    fun body(text: String) = text(text, R.i.UiKit_TextView)

    fun switch(text: String, details: String, isOn: Boolean, onChange: (Boolean) -> Unit) {
        val setting = Utils.createCheckedSetting(context, CheckedSetting.ViewType.SWITCH, text, details)
        setting.isChecked = isOn
        setting.setOnCheckedListener { onChange(it) }
        add(setting)
    }

    fun button(text: String, isDangerous: Boolean = false, onPress: () -> Unit) {
        val button = if (isDangerous) DangerButton(context) else Button(context)
        button.text = text
        button.setOnClickListener { onPress() }
        add(button)
    }

    /** Can't be pressed again while it is still working */
    fun action(text: String, isDangerous: Boolean = false, onPress: () -> Promise<*>) {
        val button = if (isDangerous) DangerButton(context) else Button(context)
        button.text = text
        button.setOnClickListener {
            button.isEnabled = false
            onPress().whenDone({ enable(button) }, { error ->
                logger.error("An action failed", error)
                Utils.showToast("That didn't work. Check your connection and try again")
                enable(button)
            })
        }
        add(button)
    }

    private fun enable(button: View) {
        Utils.mainThread.post { button.isEnabled = true }
    }
}
