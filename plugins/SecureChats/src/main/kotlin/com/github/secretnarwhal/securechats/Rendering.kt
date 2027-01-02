package com.github.secretnarwhal.securechats

import android.content.Context
import android.net.Uri
import android.text.Spanned
import android.text.style.ForegroundColorSpan
import android.text.style.RelativeSizeSpan
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import com.aliucord.Logger
import com.aliucord.api.PatcherAPI
import com.aliucord.patcher.Hook
import com.aliucord.patcher.PreHook
import com.discord.api.message.attachment.MessageAttachment
import com.discord.models.message.Message
import com.discord.utilities.color.ColorCompat
import com.discord.utilities.io.NetworkUtils
import com.discord.utilities.textprocessing.DiscordParser
import com.discord.utilities.textprocessing.MessagePreprocessor
import com.discord.utilities.textprocessing.MessageRenderContext
import com.discord.utilities.view.text.SimpleDraweeSpanTextView
import com.discord.widgets.chat.list.actions.WidgetChatListActions
import com.discord.widgets.chat.list.adapter.WidgetChatListAdapterItemAttachment
import com.discord.widgets.chat.list.adapter.WidgetChatListAdapterItemMessage
import com.discord.widgets.chat.list.entries.AttachmentEntry
import com.discord.widgets.chat.list.entries.ChatListEntry
import com.discord.widgets.chat.list.entries.MessageEntry
import com.discord.widgets.chat.list.utils.EmbeddedMessageParser
import com.facebook.drawee.span.DraweeSpanStringBuilder
import com.github.secretnarwhal.securechats.menu.ShieldIcon
import com.github.secretnarwhal.securechats.menu.dp
import com.github.secretnarwhal.securechats.previews.LinkPreviews
import com.github.secretnarwhal.securechats.previews.createEmbed
import com.github.secretnarwhal.securechats.protocol.DETAILS
import com.github.secretnarwhal.securechats.protocol.joinLabels
import com.lytefast.flexinput.R
import de.robv.android.xposed.XC_MethodHook.MethodHookParam
import java.lang.reflect.Member

private const val LABEL_SIZE = 0.75f
private const val ICON_SIZE = 24
private const val SUPPRESS_EMBEDS = 1L shl 2

/** The parameter of Discord's setting for previews */
private const val RENDER_EMBEDS = 5

/** Shows messages and files decrypted. The stores of Discord keep the encrypted ones */
class Rendering(
    private val chats: Chats,
    private val files: Files,
    private val previews: LinkPreviews,
    private val patcher: PatcherAPI,
    private val logger: Logger,
    private val openDetails: (Message) -> Unit,
) {
    /** What to write under the message that is drawn right now */
    private val label = ThreadLocal<String>()
    private val waitingFiles = WaitingFiles()

    fun start() {
        for (install in listOf(::showMessages, ::showReplies, ::showActions, ::showFiles, ::openFiles, ::showPreviews)) {
            try {
                install()
            } catch (e: Throwable) {
                logger.error("Some messages can't be shown in this version of Discord", e)
            }
        }
    }

    fun stop() = waitingFiles.stop()

    private fun before(method: Member, callback: (MethodHookParam) -> Unit) {
        patcher.patch(
            method,
            PreHook {
                try {
                    callback(it)
                } catch (e: Throwable) {
                    logger.error("A message couldn't be shown", e)
                }
            },
        )
    }

    private fun decrypt(message: Message): Message {
        val text = chats.show(message)?.text ?: return message
        return message.with("content", text)
    }

    private fun showMessages() {
        val processText = WidgetChatListAdapterItemMessage::class.java
            .getDeclaredMethod("processMessageText", SimpleDraweeSpanTextView::class.java, MessageEntry::class.java)
        before(processText) { param ->
            label.remove()
            val entry = param.args[1] as MessageEntry
            val shown = chats.show(entry.message)
            val labels = listOfNotNull(shown?.label) + files.getLabels(entry.message)
            if (labels.isNotEmpty()) label.set(joinLabels(labels))
            if (shown?.text != null) param.args[1] = entry.with("message", entry.message.with("content", shown.text))
        }
        patcher.patch(processText, Hook { label.remove() })

        val parse = DiscordParser::class.java.getDeclaredMethod(
            "parseChannelMessage",
            Context::class.java,
            String::class.java,
            MessageRenderContext::class.java,
            MessagePreprocessor::class.java,
            DiscordParser.ParserOptions::class.java,
            Boolean::class.javaPrimitiveType!!,
        )
        patcher.patch(parse, Hook { param ->
            val text = label.get()
            val result = param.result as DraweeSpanStringBuilder?
            if (text != null && result != null) addLabel(result, text, param.args[0] as Context)
        })
    }

    private fun addLabel(result: DraweeSpanStringBuilder, text: String, context: Context) {
        val start = result.length
        result.append(if (start == 0) text else "\n$text")
        val color = ColorCompat.getThemedColor(context, R.b.colorTextMuted)
        result.setSpan(ForegroundColorSpan(color), start, result.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
        result.setSpan(RelativeSizeSpan(LABEL_SIZE), start, result.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
    }

    private fun showReplies() {
        val data = EmbeddedMessageParser.ParserData::class.java
        before(EmbeddedMessageParser::class.java.getDeclaredMethod("parse", data)) { param ->
            val parserData = param.args[0] as EmbeddedMessageParser.ParserData
            val message = decrypt(parserData.message)
            if (message !== parserData.message) param.args[0] = parserData.with("message", message)
        }
    }

    /** For editing and copying, and for the details */
    private fun showActions() {
        val model = WidgetChatListActions.Model::class.java
        val configure = WidgetChatListActions::class.java.getDeclaredMethod("configureUI", model)
        // Discord only needs the decrypted message
        var original: Message? = null
        before(configure) { param ->
            val actions = param.args[0] as WidgetChatListActions.Model
            original = actions.message
            val message = decrypt(actions.message)
            if (message !== actions.message) param.args[0] = actions.with("message", message).with("messageContent", message.content)
        }
        patcher.patch(configure, Hook { param ->
            val message = original ?: return@Hook
            original = null
            try {
                addDetails(param.thisObject as WidgetChatListActions, message)
            } catch (e: Throwable) {
                logger.error("The details of a message can't be shown", e)
            }
        })
    }

    private fun addDetails(sheet: WidgetChatListActions, message: Message) {
        val list = (sheet.view as ViewGroup? ?: return).getChildAt(0) as ViewGroup
        list.findViewWithTag<View>(DETAILS)?.let { list.removeView(it) }
        if (!chats.hasDetails(message)) return
        val item = TextView(list.context, null, 0, R.i.UiKit_Settings_Item_Icon)
        val icon = ShieldIcon(ColorCompat.getThemedColor(list.context, R.b.colorInteractiveNormal))
        item.tag = DETAILS
        item.text = DETAILS
        icon.setBounds(0, 0, dp(ICON_SIZE), dp(ICON_SIZE))
        item.setCompoundDrawablesRelative(icon, null, null, null)
        item.setOnClickListener {
            sheet.dismiss()
            openDetails(message)
        }
        list.addView(item)
    }

    private fun showFiles() {
        val configure = WidgetChatListAdapterItemAttachment::class.java
            .getDeclaredMethod("onConfigure", Int::class.javaPrimitiveType!!, ChatListEntry::class.java)
        var waiting: Waiting? = null
        before(configure) { param ->
            waiting = null
            val entry = param.args[1] as AttachmentEntry
            val shown = files.show(entry.message, entry.attachment) ?: return@before
            waiting = shown.waiting
            param.args[1] = entry.with("attachment", shown.attachment)
        }
        patcher.patch(configure, Hook { param ->
            try {
                waitingFiles.show(param.thisObject as WidgetChatListAdapterItemAttachment, waiting)
            } catch (e: Throwable) {
                logger.error("A file can't be shown", e)
            }
        })
    }

    private fun openFiles() {
        val navigate = WidgetChatListAdapterItemAttachment.Companion::class.java
            .getDeclaredMethod("navigateToAttachment", Context::class.java, MessageAttachment::class.java)
        before(navigate) { param ->
            if (files.onTap(param.args[1] as MessageAttachment)) param.result = null
        }

        // The download button of the image viewer
        val download = NetworkUtils::class.java.getDeclaredMethod(
            "downloadFile",
            Context::class.java,
            Uri::class.java,
            String::class.java,
            String::class.java,
            Function1::class.java,
            Function1::class.java,
        )
        before(download) { param ->
            val url = (param.args[1] as Uri).toString()
            if (files.save(url)) param.result = null
            val preview = previews.findFile(url) ?: return@before
            files.save(preview.name, preview)
            param.result = null
        }
    }

    private fun showPreviews() {
        val create = ChatListEntry.Companion::class.java.declaredMethods.single { it.name == "createEmbedEntries" }
        before(create) { param ->
            val message = param.args[0] as Message
            val isHidden = param.args[RENDER_EMBEDS] != true || (message.flags ?: 0) and SUPPRESS_EMBEDS != 0L
            if (isHidden || message.hasEmbeds()) return@before
            val text = chats.show(message)?.text ?: return@before
            val embeds = previews.get(text, chats.isEverySiteAllowed).map(::createEmbed)
            // Discord looks for spoilers in the text
            if (embeds.isNotEmpty()) param.args[0] = message.with("content", text).with("embeds", embeds)
        }
    }
}
