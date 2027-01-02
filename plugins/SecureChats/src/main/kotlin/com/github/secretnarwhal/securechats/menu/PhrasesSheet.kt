package com.github.secretnarwhal.securechats.menu

import android.os.Bundle
import android.text.Editable
import android.text.InputType
import android.text.TextWatcher
import android.view.View
import androidx.fragment.app.FragmentManager
import com.aliucord.Utils
import com.aliucord.fragments.InputDialog
import com.aliucord.utils.DimenUtils
import com.aliucord.widgets.BottomSheet
import com.discord.utilities.color.ColorCompat
import com.github.secretnarwhal.securechats.Chats
import com.github.secretnarwhal.securechats.protocol.DEFAULT_PHRASE
import com.github.secretnarwhal.securechats.protocol.MAX_PHRASES
import com.github.secretnarwhal.securechats.protocol.PHRASES_NOT_WORKING
import com.github.secretnarwhal.securechats.protocol.PHRASES_OFF
import com.github.secretnarwhal.securechats.protocol.PHRASES_SHUFFLE
import com.github.secretnarwhal.securechats.protocol.PHRASES_TEXT
import com.github.secretnarwhal.securechats.protocol.PHRASES_TITLE
import com.github.secretnarwhal.securechats.protocol.PHRASE_PLACEHOLDER
import com.github.secretnarwhal.securechats.protocol.SINGLE_NOT_WORKING
import com.github.secretnarwhal.securechats.protocol.cleanPhrase
import com.github.secretnarwhal.securechats.protocol.describeNoPhrase
import com.github.secretnarwhal.securechats.protocol.describePhrases
import com.github.secretnarwhal.securechats.protocol.getPhraseProblem
import com.github.secretnarwhal.securechats.protocol.getValidPhrases
import com.github.secretnarwhal.securechats.protocol.isSingle
import com.lytefast.flexinput.R

private const val TAG = "Phrases"
private const val EXAMPLE = "For example “Gone fishing” or \uD83D\uDC4B"

fun openPhrases(chats: Chats, manager: FragmentManager) {
    if (manager.findFragmentByTag(TAG) == null) PhrasesSheet(chats).show(manager, TAG)
}

/** In the menu of a chat and in the settings */
fun Views.showPhrasesEntry(chats: Chats, onOpen: () -> Unit) = entry(PHRASES_TITLE, describePhrases(chats.phrases), onOpen = onOpen)

private fun Chats.getProblem(phrase: String, others: List<String>): String? {
    val problem = getPhraseProblem(phrase, others)
    val text = cleanPhrase(phrase)
    if (problem != null || !isSingle(text)) return problem
    return if (isWorking(DEFAULT_PHRASE) && !isWorking(text)) SINGLE_NOT_WORKING else null
}

/** The phrases that people without the plugin see */
class PhrasesSheet(private val chats: Chats) : BottomSheet() {
    private val onChange: () -> Unit = {
        Utils.mainThread.post { if (view != null) render() }
    }

    override fun onViewCreated(view: View, bundle: Bundle?) {
        super.onViewCreated(view, bundle)
        setPadding(DimenUtils.defaultPadding)
        render()
        chats.addListener(onChange)
    }

    override fun onDestroyView() {
        chats.removeListener(onChange)
        super.onDestroyView()
    }

    private fun render() {
        clear()
        Views(requireContext(), linearLayout).showPhrases(chats, ::edit)
    }

    /** [index] is the place in the list, or null for a new one */
    private fun edit(index: Int?) {
        val before = chats.phrases.phrases
        val others = before.filterIndexed { i, _ -> i != index }
        val dialog = InputDialog()
            .setTitle(if (index == null) "Add phrase" else "Change phrase")
            .setDescription(EXAMPLE)
            .setPlaceholderText(PHRASE_PLACEHOLDER)
            .setInputType(InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_CAP_SENTENCES)
        dialog.setOnDialogShownListener {
            val input = dialog.inputLayout.editText ?: return@setOnDialogShownListener
            val update = { dialog.showProblem(chats.getProblem(input.text.toString(), others), input.text.isEmpty()) }
            input.setText(if (index == null) "" else before[index])
            input.setSelection(input.text.length)
            input.addTextChangedListener(AfterChange(update))
            update()
        }
        dialog.setOnOkListener {
            val phrase = cleanPhrase(dialog.input)
            dialog.dismiss()
            val changed = if (index == null) before + phrase else before.mapIndexed { i, other -> if (i == index) phrase else other }
            chats.phrases = chats.phrases.copy(phrases = changed)
        }
        dialog.show(parentFragmentManager, TAG + "Input")
    }

    private fun InputDialog.showProblem(problem: String?, isEmpty: Boolean) {
        val isWrong = problem != null && !isEmpty
        body.text = if (isWrong) problem else EXAMPLE
        body.setTextColor(ColorCompat.getThemedColor(body.context, if (isWrong) R.b.colorTextDanger else R.b.colorTextNormal))
        okButton.isEnabled = problem == null
        okButton.alpha = if (problem == null) 1f else DISABLED_ALPHA
    }
}

private const val DISABLED_ALPHA = 0.5f

private class AfterChange(private val onChange: () -> Unit) : TextWatcher {
    override fun beforeTextChanged(text: CharSequence, start: Int, count: Int, after: Int) {}

    override fun onTextChanged(text: CharSequence, start: Int, before: Int, count: Int) {}

    override fun afterTextChanged(text: Editable) = onChange()
}

private fun Views.showPhrases(chats: Chats, onEdit: (index: Int?) -> Unit) {
    val settings = chats.phrases
    val phrases = settings.phrases
    title(PHRASES_TITLE)
    body(PHRASES_TEXT)
    if (settings.isOn && !chats.isWorking(DEFAULT_PHRASE)) {
        warning(PHRASES_NOT_WORKING)
        button("Try again", ButtonStyle.SECONDARY) { chats.tryPhrasesAgain() }
    }
    switch("Use phrases", PHRASES_OFF, settings.isOn) { chats.phrases = chats.phrases.copy(isOn = it) }
    if (!settings.isOn) return

    section("Phrases")
    for ((i, phrase) in phrases.withIndex()) {
        val problem = chats.getProblem(phrase, phrases.take(i))
        val remove = { chats.phrases = settings.copy(phrases = phrases.filterIndexed { place, _ -> place != i }) }
        entry(phrase, problem, problem != null, if (phrases.size > 1) remove else null) { onEdit(i) }
    }
    if (getValidPhrases(phrases).isEmpty()) hint(describeNoPhrase(DEFAULT_PHRASE))
    if (phrases.size < MAX_PHRASES) button("Add phrase", ButtonStyle.SECONDARY) { onEdit(null) }
    if (phrases.size > 1) switch("Shuffle", PHRASES_SHUFFLE, settings.isShuffled) { chats.phrases = chats.phrases.copy(isShuffled = it) }
}
