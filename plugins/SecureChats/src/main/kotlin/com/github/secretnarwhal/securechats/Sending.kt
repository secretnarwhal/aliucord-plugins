package com.github.secretnarwhal.securechats

import com.aliucord.Logger
import com.aliucord.Utils
import com.aliucord.api.PatcherAPI
import com.aliucord.patcher.Hook
import com.aliucord.utils.ReflectUtils
import com.aliucord.utils.RxUtils
import com.aliucord.utils.RxUtils.subscribe
import com.discord.api.activity.Activity
import com.discord.api.application.Application
import com.discord.api.message.MessageReference
import com.discord.api.message.activity.MessageActivity
import com.discord.api.message.allowedmentions.MessageAllowedMentions
import com.discord.models.message.Message
import com.discord.models.user.User
import com.discord.restapi.PayloadJSON
import com.discord.restapi.RestAPIParams
import com.discord.stores.Dispatcher
import com.discord.stores.StoreChat
import com.discord.stores.StoreMessages
import com.discord.stores.StoreStream
import com.discord.utilities.captcha.CaptchaHelper
import com.discord.utilities.messagesend.MessageResult
import com.discord.utilities.rest.RestAPI
import com.discord.widgets.chat.MessageManager
import com.discord.widgets.chat.input.MessageDraftsRepo
import com.discord.widgets.chat.input.WidgetChatInput
import com.discord.widgets.chat.input.autocomplete.InputAutocomplete
import com.github.secretnarwhal.securechats.protocol.Parts
import com.github.secretnarwhal.securechats.protocol.Promise
import com.github.secretnarwhal.securechats.protocol.getPhrase
import com.github.secretnarwhal.securechats.protocol.isSecureText
import com.github.secretnarwhal.securechats.protocol.parse
import com.lytefast.flexinput.model.Attachment
import de.robv.android.xposed.XC_MethodHook.MethodHookParam
import de.robv.android.xposed.XposedBridge
import okhttp3.MultipartBody
import rx.Emitter
import rx.Observable
import java.lang.reflect.Method
import java.util.Collections

/** What the send button and the keyboard do */
private const val PRESS_SEND = "com.discord.widgets.chat.input.WidgetChatInput\$configureSendListeners\$3"

private const val FAILED = "Not sent: this couldn't be encrypted"
private const val STILL_CHECKING = "The keys of this chat are still being checked. Your message is sent after that"
private const val LEFT_CHAT = "Not sent: you left the chat before its keys were checked"
private const val CHANGED_TEXT = "Not sent: the text changed before the keys of this chat were checked. Send it again"
private const val UNANSWERED_PART = "Not sent completely: Discord didn't answer, so check what arrived"
private const val FAILED_PART = "Not sent completely: tap the message that failed to send it again. This is for what comes after it"
private const val REFUSED_PART = "Not sent completely: Discord refused a part of your message"
private const val ATTACH_AGAIN = ". Attach the files again"
private const val STICKERS = "Stickers can't be encrypted. Discord can see them."
private val LONG = Long::class.javaPrimitiveType!!

/** Encrypts what is sent, and keeps everything back that should be encrypted but isn't */
class Sending(
    private val chats: Chats,
    private val files: Files,
    private val patcher: PatcherAPI,
    private val logger: Logger,
    private val openChat: (channelId: Long) -> Unit,
) {
    /** [original] is what the user gets back if this can't be sent, with everything that comes after it */
    private class Ready(
        val original: String,
        val isFirst: Boolean,
        val text: String,
        val isSecure: Boolean,
        val attachments: List<Attachment<*>>,
        val rest: String?,
    ) {
        fun withText(text: String) = Ready(original, isFirst, text, isSecure, attachments, rest)
    }

    private val withStickers = Collections.synchronizedSet(HashSet<Long>())

    /** Whether all messages and edits of DMs and groups are handled here */
    @Volatile var isReady = false
        private set

    fun start() {
        // If Discord changed something, then whatever still works has to stop messages that aren't encrypted
        val guards = tryAll(::guardTexts, ::guardFiles, ::guardEdits)
        isReady = tryAll(::encryptMessages, ::encryptEdits)
        val hasInput = tryAll(::checkInput)
        tryAll(::waitForKeys, ::keepRefused)
        chats.isBroken = !guards || !isReady || !hasInput
    }

    private fun tryAll(vararg installs: () -> Unit): Boolean {
        var isDone = true
        for (install in installs) {
            try {
                install()
            } catch (e: Throwable) {
                logger.error("This version of Discord isn't supported", e)
                isDone = false
            }
        }
        return isDone
    }

    /** Aliucord ignores exceptions in hooks and runs the original method, which would send the message unencrypted */
    private inline fun refuseOnFailure(param: MethodHookParam, result: (Throwable) -> Any?, block: () -> Unit) {
        try {
            block()
        } catch (e: Throwable) {
            report(e)
            param.result = result(e)
        }
    }

    private fun report(error: Throwable, hint: String = "") {
        if (error !is RefusedException || error.cause != null) logger.error(FAILED, error)
        Utils.showToast(((error as? RefusedException)?.message ?: FAILED) + hint, true)
    }

    // The last checks before something leaves the phone

    private fun check(channelId: Long, content: String?) {
        if (!chats.isSafe(channelId, content)) throw RefusedException(FAILED)
    }

    private fun guardTexts() {
        val method = RestAPI::class.java.getDeclaredMethod("sendMessage", LONG, RestAPIParams.Message::class.java)
        patcher.last(method) { param ->
            refuseOnFailure(param, ::failed) {
                val channelId = param.args[0] as Long
                val message = param.args[1] as RestAPIParams.Message
                check(channelId, message.content)
                noteNonce(channelId, message)
            }
        }
    }

    private fun guardFiles() {
        val method = RestAPI::class.java
            .getDeclaredMethod("sendMessage", LONG, PayloadJSON::class.java, Array<MultipartBody.Part>::class.java)
        patcher.last(method) { param ->
            refuseOnFailure(param, ::failed) {
                val channelId = param.args[0] as Long
                val message = PayloadJSON.`access$getData$p`(param.args[1] as PayloadJSON<*>) as RestAPIParams.Message
                check(channelId, message.content)
                if (chats.isProtected(channelId)) {
                    for (part in param.args[2] as Array<*>) {
                        if (!files.isEncryptedUpload((part as MultipartBody.Part).a.toString())) throw RefusedException(FAILED)
                    }
                }
                noteNonce(channelId, message)
            }
        }
    }

    /** Discord's answer has the same one, so it is clear which message that is about */
    private fun noteNonce(channelId: Long, message: RestAPIParams.Message) {
        val content = message.content
        val nonce = message.nonce
        if (content != null && nonce != null && !isPublic(channelId)) chats.onPosting(channelId, content, nonce)
    }

    private fun guardEdits() {
        val method = RestAPI::class.java.getDeclaredMethod("editMessage", LONG, LONG, RestAPIParams.Message::class.java)
        patcher.last(method) { param ->
            refuseOnFailure(param, ::failed) { check(param.args[0] as Long, (param.args[2] as RestAPIParams.Message).content) }
        }
    }

    private fun failed(error: Throwable): Observable<*> = Observable.x<Any>(error)

    // Encrypting

    /** Everything that sends messages ends up in this function, also the share sheet and failed messages that are sent again */
    private fun encryptMessages() {
        val method = StoreMessages::class.java.getDeclaredMethod(
            "sendMessage",
            LONG,
            User::class.java,
            String::class.java,
            List::class.java,
            List::class.java,
            List::class.java,
            MessageReference::class.java,
            MessageAllowedMentions::class.java,
            Application::class.java,
            Activity::class.java,
            MessageActivity::class.java,
            Long::class.javaObjectType,
            Long::class.javaObjectType,
            Int::class.javaObjectType,
            CaptchaHelper.CaptchaPayload::class.java,
        )
        patcher.last(method) { param ->
            refuseOnFailure(param, ::failed) {
                if (!isPublic(param.args[0] as Long)) param.result = send(method, param.thisObject, param.args.clone())
            }
        }
    }

    private fun send(method: Method, store: Any, args: Array<Any?>): Observable<MessageResult> {
        val channelId = args[0] as Long
        val content = args[2] as String? ?: ""
        @Suppress("UNCHECKED_CAST")
        val attachments = (args[4] as List<Attachment<*>>?).orEmpty()
        if (!(args[5] as List<*>?).isNullOrEmpty() && chats.isEncrypting(channelId) && withStickers.add(channelId)) Utils.showToast(STICKERS)

        // It stays encrypted if encryption is turned off while it waits
        val mustEncrypt = chats.isEncrypting(channelId)
        return Observable.o({ emitter ->
            val parts = MessageParts(method, store, args, attachments, mustEncrypt, emitter)
            chats.sender.send(channelId, content, parts).whenDone({ }, { emitter.onError(it) })
        }, Emitter.BackpressureMode.k)
    }

    /** One message of the user, which can be too long for one of Discord */
    private inner class MessageParts(
        private val method: Method,
        private val store: Any,
        private val args: Array<Any?>,
        private val attachments: List<Attachment<*>>,
        private val mustEncrypt: Boolean,
        private val emitter: Emitter<MessageResult>,
    ) : Parts<Ready> {
        private val channelId = args[0] as Long

        /** A failed message that is sent again stays in the chat, so it is never split */
        private val isNew = args[13] == null

        /** Discord's answer to the part that was sent last */
        @Volatile private var result: MessageResult? = null

        /** Whether the part that was sent last never got to Discord */
        @Volatile private var hasFailed = false

        override fun prepare(text: String, isFirst: Boolean): Promise<Ready> {
            val draft = Draft(channelId, text, attachments.isNotEmpty(), wasEncrypted = mustEncrypt || !isFirst, canSplit = isNew)
            val ready = chats.prepare(draft).then { outgoing ->
                chats.inBackground {
                    // The files always have the same key as the text
                    val key = outgoing.key
                    val sealed = if (key == null || outgoing.rest != null) attachments else files.encrypt(channelId, attachments, key)
                    Ready(text, isFirst, outgoing.text, key != null, sealed, outgoing.rest)
                }
            }
            val hidden = ready.then { prepared ->
                if (!prepared.isSecure) return@then chats.promises.resolved(prepared)
                // A failed message keeps its phrase, and each part of a long one gets its own
                chats.hide(channelId, prepared.text, 0, if (isNew) null else getPhrase(text)).map { prepared.withText(it) }
            }
            return hidden.recover { error ->
                refuse(text, isFirst, error)
                throw error
            }
        }

        override fun getRest(prepared: Ready) = prepared.rest

        override fun post(prepared: Ready, isFirst: Boolean, isLast: Boolean): Promise<Boolean> {
            val answer = chats.promises.create<Boolean>()
            result = null
            Utils.mainThread.post {
                try {
                    val sent = XposedBridge.invokeOriginalMethod(method, store, getArgs(prepared, isLast))
                    @Suppress("UNCHECKED_CAST")
                    (sent as Observable<MessageResult>).subscribe(
                        RxUtils.createActionSubscriber({
                            result = it
                            noteResult(prepared.text, it)
                            if (isLast) emitter.onNext(it)
                            answer.resolve(it is MessageResult.Success)
                        }, { answer.reject(it) }, {
                            if (isLast) emitter.onCompleted()
                            answer.resolve(false)
                        }),
                    )
                } catch (e: Throwable) {
                    hasFailed = true
                    chats.onFailed(channelId, prepared.text, true)
                    if (isLast) refuse(prepared.original, isFirst, e)
                    answer.reject(e)
                }
            }
            return answer
        }

        private fun noteResult(content: String, result: MessageResult) {
            when (result) {
                is MessageResult.Success -> chats.onSent(result.message)
                is MessageResult.UserCancelled, is MessageResult.NoValidContent -> chats.onFailed(channelId, content, true)
                // Discord's queue tries these again, and the captcha comes first
                is MessageResult.RateLimited, is MessageResult.NetworkFailure, is MessageResult.CaptchaRequired -> { }
                else -> chats.onFailed(channelId, content, false)
            }
        }

        /** A reply, stickers and the like belong to the first part, and files to the last one */
        private fun getArgs(ready: Ready, isLast: Boolean): Array<Any?> {
            val next = args.clone()
            next[2] = ready.text
            if (!isLast) next[4] = null else if (attachments.isNotEmpty()) next[4] = ready.attachments
            if (!ready.isFirst) {
                next[5] = Collections.emptyList<Any>()
                for (i in 6..10) next[i] = null
            }
            return next
        }

        /** Discord keeps most messages that failed in the chat, where they can be sent again. Nothing may be sent twice */
        override fun giveBack(prepared: Ready, text: String, rest: String, isUnanswered: Boolean): Throwable {
            val result = result
            val isGone = hasFailed || result is MessageResult.ValidationError || result is MessageResult.UserCancelled ||
                result is MessageResult.NoValidContent
            val error = RefusedException(if (isGone) REFUSED_PART else if (isUnanswered || result == null) UNANSWERED_PART else FAILED_PART)
            refuse(if (isGone) text else rest, isGone && prepared.isFirst, error)
            return error
        }

        /** The text box is empty already when this happens. Discord doesn't keep the files */
        private fun refuse(text: String, hasReply: Boolean, error: Throwable) {
            val mustAttach = isNew && attachments.isNotEmpty() && (error as? RefusedException)?.isAboutFiles != true
            refuse(channelId, error, if (mustAttach) ATTACH_AGAIN else "")
            if (!isNew) return
            giveBack(channelId, text)
            if (hasReply) giveBackReply(channelId, args[6] as MessageReference?, args[7] as MessageAllowedMentions?)
        }
    }

    /** Discord deletes a failed message before it sends it again, so it has to be put back if it can't be sent */
    private fun keepRefused() {
        val method = StoreMessages::class.java.getDeclaredMethod(
            "resendMessage",
            Message::class.java,
            Boolean::class.javaPrimitiveType!!,
            CaptchaHelper.CaptchaPayload::class.java,
        )
        patcher.patch(
            method,
            Hook { param ->
                @Suppress("UNCHECKED_CAST")
                val sent = param.result as Observable<MessageResult>? ?: return@Hook
                val store = param.thisObject as StoreMessages
                val message = param.args[0] as Message
                param.result = Observable.o<MessageResult>({ emitter ->
                    sent.subscribe(
                        RxUtils.createActionSubscriber({ emitter.onNext(it) }, { error ->
                            if (error is RefusedException) putBack(store, message)
                            emitter.onError(error)
                        }, { emitter.onCompleted() }),
                    )
                }, Emitter.BackpressureMode.k)
            },
        )
    }

    private fun putBack(store: StoreMessages, message: Message) {
        try {
            val dispatcher = ReflectUtils.getField(store, "dispatcher") as Dispatcher
            dispatcher.schedule { StoreMessages.`access$handleSendMessageFailure`(store, message) }
        } catch (e: Throwable) {
            logger.error("A message that wasn't sent couldn't be kept", e)
        }
    }

    private fun refuse(channelId: Long, error: Throwable, hint: String = "") {
        report(error, hint)
        if (needsMenu(error.message)) openChat(channelId)
    }

    private fun needsMenu(problem: String?) = problem == BLOCKED || problem == NOT_LET_IN || problem == MUST_ASK

    private fun onMainThread(task: () -> Unit) {
        Utils.mainThread.post {
            try {
                task()
            } catch (e: Throwable) {
                logger.error("What wasn't sent couldn't be given back", e)
            }
        }
    }

    private fun giveBack(channelId: Long, content: String) {
        if (content.isEmpty() || parse(content) != null) return
        onMainThread {
            // Discord shows the draft when the chat is opened again
            val drafts = MessageDraftsRepo.Provider.INSTANCE.get()
            val newer = drafts.getTextChannelInput(channelId)?.toString()?.trim().orEmpty()
            val text = if (newer.isEmpty()) content else "$content\n$newer"
            drafts.setTextChannelInput(channelId, text)
            if (StoreStream.getChannelsSelected().id == channelId) StoreStream.getChat().replaceChatText(text)
        }
    }

    private fun giveBackReply(channelId: Long, reference: MessageReference?, mentions: MessageAllowedMentions?) = onMainThread {
        val replies = (StoreStream.`access$getCollector$cp`().value as StoreStream).`getPendingReplies$app_productionGoogleRelease`()
        val channel = findChannel(channelId)
        val message = reference?.c()?.let { StoreStream.getMessages().getMessage(channelId, it) }
        if (channel != null && message != null && replies.getPendingReply(channelId) == null) {
            val canMention = isGroup(channel) && message.author?.id != getMyId()
            replies.onCreatePendingReply(channel, message, mentions?.b() != false, canMention)
        }
    }

    /** Opens the edit again, because Discord closed it already */
    private fun giveBackEdit(channelId: Long, messageId: Long, content: String) = onMainThread {
        val message = StoreStream.getMessages().getMessage(channelId, messageId)
        if (message != null && StoreStream.getChannelsSelected().id == channelId) {
            StoreStream.getChat().setEditingMessage(StoreChat.EditingMessage(message, content))
        }
    }

    private fun encryptEdits() {
        val method = StoreMessages::class.java
            .getDeclaredMethod("editMessage", LONG, LONG, String::class.java, MessageAllowedMentions::class.java)
        patcher.last(method) { param ->
            refuseOnFailure(param, { null }) {
                val channelId = param.args[1] as Long
                if (!isPublic(channelId)) {
                    edit(method, param.thisObject, param.args.clone(), channelId)
                    param.result = null
                }
            }
        }
    }

    private fun edit(method: Method, store: Any, args: Array<Any?>, channelId: Long) {
        val messageId = args[0] as Long
        val original = StoreStream.getMessages().getMessage(channelId, messageId)?.content.orEmpty()
        val content = args[2] as String
        val draft = Draft(channelId, content, editedId = messageId, wasEncrypted = isSecureText(original))
        val edited = chats.prepare(draft).then { outgoing ->
            if (outgoing.key == null) return@then chats.promises.resolved(outgoing.text)
            chats.hide(channelId, outgoing.text, messageId, getPhrase(original))
        }
        edited.whenDone({ text ->
            args[2] = text
            Utils.mainThread.post {
                try {
                    XposedBridge.invokeOriginalMethod(method, store, args)
                } catch (e: Throwable) {
                    report(e)
                }
            }
        }, { error ->
            refuse(channelId, error)
            giveBackEdit(channelId, messageId, content)
        })
    }

    // Keeps the message in the text box until it can be sent

    /** Chats where the text box waits for the keys. Only used on the main thread */
    private val checking = HashSet<Long>()
    private var isPressedAgain = false

    /** Discord empties the text box as soon as it has the message, so that only happens once the keys are known */
    private fun waitForKeys() {
        val method = Class.forName(PRESS_SEND, false, MessageManager::class.java.classLoader)
            .getDeclaredMethod("invoke", List::class.java, Function1::class.java)
        val getInput = method.declaringClass.getDeclaredField("this$0").apply { isAccessible = true }
        patcher.last(method) { param ->
            if (!isPressedAgain && mustWait(getInput.get(param.thisObject) as WidgetChatInput)) param.result = null
        }
    }

    private fun mustWait(input: WidgetChatInput): Boolean {
        val channelId = StoreStream.getChannelsSelected().id
        if (channelId in checking) {
            Utils.showToast(STILL_CHECKING)
            return true
        }
        // Commands do more than sending a text
        val autocomplete = WidgetChatInput.`access$getAutocomplete$p`(input)
        if (autocomplete != null && InputAutocomplete.`getApplicationCommandData$default`(autocomplete, null, 1, null) != null) return false
        val text = getText(input)
        val checked = chats.check(channelId) ?: return false
        checking.add(channelId)
        val finish = { error: Throwable? ->
            Utils.mainThread.post {
                checking.remove(channelId)
                try {
                    if (error != null) throw error
                    pressAgain(input, channelId, text)
                } catch (e: Throwable) {
                    report(e)
                }
            }
        }
        checked.whenDone({ finish(null) }, { finish(it) })
        return true
    }

    private fun getText(input: WidgetChatInput) = WidgetChatInput.`access$getChatInputEditTextHolder$p`(input)?.text

    private fun pressAgain(input: WidgetChatInput, channelId: Long, text: String?) {
        if (!input.isAdded || input.view == null || StoreStream.getChannelsSelected().id != channelId) throw RefusedException(LEFT_CHAT)
        if (getText(input) != text) throw RefusedException(CHANGED_TEXT)
        val box = WidgetChatInput.`access$getFlexInputFragment$p`(input)
        // It may have something new to wait for, but the box isn't kept any longer
        isPressedAgain = true
        try {
            WidgetChatInput.`access$getFlexInputViewModel$p`(input).onSendButtonClicked(box.o)
        } finally {
            isPressedAgain = false
        }
    }

    private fun checkInput() {
        val send = MessageManager::class.java.getDeclaredMethod(
            "sendMessage",
            String::class.java,
            List::class.java,
            MessageManager.AttachmentsRequest::class.java,
            Long::class.javaObjectType,
            List::class.java,
            Boolean::class.javaPrimitiveType!!,
            Function2::class.java,
            Function2::class.java,
            Function1::class.java,
        )
        patcher.last(send) { param ->
            refuseOnFailure(param, { false }) {
                checkInput(param.args[3] as Long? ?: StoreStream.getChannelsSelected().id, param.args[0] as String? ?: "")
            }
        }

        val edit = MessageManager::class.java
            .getDeclaredMethod("editMessage", LONG, LONG, String::class.java, Function2::class.java, Int::class.javaObjectType)
        patcher.last(edit) { param ->
            refuseOnFailure(param, { false }) { checkInput(param.args[1] as Long, param.args[2] as String? ?: "", true) }
        }
    }

    private fun checkInput(channelId: Long, text: String, isEdit: Boolean = false) {
        val problem = chats.getSendProblem(channelId, text, isEdit) ?: return
        if (needsMenu(problem)) openChat(channelId)
        throw RefusedException(problem)
    }
}
