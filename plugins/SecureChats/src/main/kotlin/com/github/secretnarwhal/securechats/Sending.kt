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
import com.github.secretnarwhal.securechats.protocol.Promise
import com.github.secretnarwhal.securechats.protocol.parse
import com.lytefast.flexinput.model.Attachment
import de.robv.android.xposed.XC_MethodHook.MethodHookParam
import de.robv.android.xposed.XposedBridge
import okhttp3.MultipartBody
import rx.Emitter
import rx.Observable
import java.lang.reflect.Method
import java.util.Collections

private const val FAILED = "Not sent: this couldn't be encrypted"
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
    private class Ready(val text: String, val attachments: List<Attachment<*>>)

    private val withStickers = Collections.synchronizedSet(HashSet<Long>())

    /** Whether all messages and edits of DMs and groups are handled here */
    @Volatile var isReady = false
        private set

    fun start() {
        // If Discord changed something, then whatever still works has to stop messages that aren't encrypted
        val guards = tryAll(::guardTexts, ::guardFiles, ::guardEdits)
        isReady = tryAll(::encryptMessages, ::encryptEdits)
        val hasInput = tryAll(::checkInput)
        tryAll(::keepRefused)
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
            refuseOnFailure(param, ::failed) { check(param.args[0] as Long, (param.args[1] as RestAPIParams.Message).content) }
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
            }
        }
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

        return Observable.o({ emitter ->
            prepare(Draft(channelId, content, attachments.isNotEmpty()), attachments).whenDone({ ready ->
                Utils.mainThread.post {
                    try {
                        args[2] = ready.text
                        if (attachments.isNotEmpty()) args[4] = ready.attachments
                        @Suppress("UNCHECKED_CAST")
                        val sent = XposedBridge.invokeOriginalMethod(method, store, args) as Observable<MessageResult>
                        sent.subscribe(RxUtils.createActionSubscriber({ emitter.onNext(it) }, { emitter.onError(it) }, { emitter.onCompleted() }))
                    } catch (e: Throwable) {
                        refuseMessage(args, content, attachments.isNotEmpty(), e)
                        emitter.onError(e)
                    }
                }
            }, { error ->
                refuseMessage(args, content, attachments.isNotEmpty(), error)
                emitter.onError(error)
            })
        }, Emitter.BackpressureMode.k)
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

    /** The files always have the same key as the text */
    private fun prepare(draft: Draft, attachments: List<Attachment<*>>): Promise<Ready> = chats.prepare(draft).then { outgoing ->
        chats.inBackground {
            val key = outgoing.key
            Ready(outgoing.text, if (key == null) attachments else files.encrypt(draft.channelId, attachments, key))
        }
    }

    /** The text box is empty already when this happens. Discord doesn't keep the files */
    private fun refuseMessage(args: Array<Any?>, content: String, hasFiles: Boolean, error: Throwable) {
        val channelId = args[0] as Long
        // A failed message that is sent again stays in the chat
        val isNew = args[13] == null
        val mustAttach = isNew && hasFiles && (error as? RefusedException)?.isAboutFiles != true
        refuse(channelId, error, if (mustAttach) ATTACH_AGAIN else "")
        if (!isNew) return
        giveBack(channelId, content)
        giveBackReply(channelId, args[6] as MessageReference?, args[7] as MessageAllowedMentions?)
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
        chats.prepare(draft).whenDone({ outgoing ->
            args[2] = outgoing.text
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

    // Keeps the message in the text box if it is clear already that it can't be sent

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
            refuseOnFailure(param, { false }) { checkInput(param.args[1] as Long, param.args[2] as String? ?: "") }
        }
    }

    private fun checkInput(channelId: Long, text: String) {
        val problem = chats.getSendProblem(channelId, text) ?: return
        if (needsMenu(problem)) openChat(channelId)
        throw RefusedException(problem)
    }
}
