package com.github.secretnarwhal.securechats.menu

import android.os.Bundle
import android.text.format.Formatter
import android.view.View
import com.aliucord.Utils
import com.aliucord.utils.DimenUtils
import com.aliucord.widgets.BottomSheet
import com.aliucord.wrappers.messages.AttachmentWrapper.Companion.filename
import com.aliucord.wrappers.messages.AttachmentWrapper.Companion.size
import com.discord.models.message.Message
import com.github.secretnarwhal.securechats.Chats
import com.github.secretnarwhal.securechats.Files
import com.github.secretnarwhal.securechats.protocol.Details
import com.github.secretnarwhal.securechats.protocol.Status
import com.github.secretnarwhal.securechats.protocol.Tone
import com.github.secretnarwhal.securechats.protocol.getPhrase
import com.github.secretnarwhal.securechats.protocol.reveal

private const val SEEN = "What Discord sees"

/** How one message is encrypted. The [message] is the one that Discord has */
class DetailsSheet(private val chats: Chats, private val files: Files, private val message: Message) : BottomSheet() {
    override fun onViewCreated(view: View, bundle: Bundle?) {
        super.onViewCreated(view, bundle)
        setPadding(DimenUtils.defaultPadding)
        Views(requireContext(), linearLayout).show()
    }

    private fun Views.show() {
        val text = chats.describe(message)
        val attachments = message.attachments.orEmpty().map { it to files.describe(it) }
        title("Encryption details")
        if (text != null) card { showText(text) }
        for ((attachment, details) in attachments) card {
            showDetails(details)
            section(SEEN)
            body("${attachment.filename}, ${Formatter.formatShortFileSize(context, attachment.size)}")
        }
        if (text?.isOpened == true || attachments.any { it.second.isOpened }) status(chats.describeAuthor(message))
        hint("Discord always sees who wrote a message and when.")
    }

    private fun Views.showText(details: Details) {
        val content = message.content.orEmpty()
        val phrase = getPhrase(content)
        val raw = reveal(content)
        showDetails(details)
        section(SEEN)
        if (phrase != null) {
            body(phrase)
            hint("The encrypted message is hidden in this text, as characters that nobody sees:")
        }
        raw(raw)
        button("Copy raw message", ButtonStyle.SECONDARY) {
            Utils.setClipboard("Raw message", raw)
            Utils.showToast("Copied")
        }
    }

    private fun Views.showDetails(details: Details) {
        status(details.status)
        for (warning in details.warnings) status(Status(warning, Tone.WARNING))
        for (fact in details.facts) body(fact)
    }
}
