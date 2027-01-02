package com.github.secretnarwhal.securechats

import android.content.Context
import android.os.Build
import com.aliucord.Logger
import com.aliucord.Utils
import com.aliucord.api.SettingsAPI
import com.discord.models.message.Message
import com.github.secretnarwhal.securechats.protocol.Attention
import com.github.secretnarwhal.securechats.protocol.DEFAULT_PHRASE
import com.github.secretnarwhal.securechats.protocol.Decrypted
import com.github.secretnarwhal.securechats.protocol.Delivery
import com.github.secretnarwhal.securechats.protocol.DeliveryState
import com.github.secretnarwhal.securechats.protocol.Details
import com.github.secretnarwhal.securechats.protocol.DetailsFile
import com.github.secretnarwhal.securechats.protocol.DetailsInput
import com.github.secretnarwhal.securechats.protocol.DetailsSender
import com.github.secretnarwhal.securechats.protocol.Engine
import com.github.secretnarwhal.securechats.protocol.Event
import com.github.secretnarwhal.securechats.protocol.GroupState
import com.github.secretnarwhal.securechats.protocol.PASSWORD_ONLY
import com.github.secretnarwhal.securechats.protocol.PLAIN
import com.github.secretnarwhal.securechats.protocol.PhraseSettings
import com.github.secretnarwhal.securechats.protocol.Promise
import com.github.secretnarwhal.securechats.protocol.Promises
import com.github.secretnarwhal.securechats.protocol.RawMessage
import com.github.secretnarwhal.securechats.protocol.ReadResult
import com.github.secretnarwhal.securechats.protocol.Sender
import com.github.secretnarwhal.securechats.protocol.describeDetails
import com.github.secretnarwhal.securechats.protocol.getLabel
import com.github.secretnarwhal.securechats.protocol.getProblem
import com.github.secretnarwhal.securechats.protocol.needsAnswer
import com.github.secretnarwhal.securechats.protocol.isSecureText
import com.github.secretnarwhal.securechats.protocol.parse
import com.github.secretnarwhal.securechats.protocol.shorten
import java.util.Collections
import java.util.concurrent.CopyOnWriteArraySet
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.regex.Pattern
import com.discord.api.message.Message as ApiMessage

private const val PREVIEW_EVERY_SITE = "previewEverySite"
private const val USE_PHRASES = "usePhrases"
private const val PHRASES = "phrases"
private const val SHUFFLE_PHRASES = "shufflePhrases"
private const val MIN_ANDROID = Build.VERSION_CODES.M
private const val USER_MESSAGE = 0
private const val REPLY = 19

/** How often it is checked whether somebody is logged in, when Discord sends something right after its start */
private const val LOGIN_CHECKS = 10
private const val LOGIN_DELAY_MS = 500L
/** What EncryptDMs writes */
private val PASSWORD_MESSAGE = Pattern.compile("[A-Za-z0-9_+/=-]{38,}")
private const val MAX_APPROVED = 100

/** Between the saved phrases. The functions of Kotlin for this don't work with Discord's classes */
private val LINE_BREAK = Pattern.compile("\n")

/** The user waits for this, so it is shorter than what Discord's requests can take */
private const val SEND_LIMIT_MS = 15_000L

/** Others may have answered by then */
private const val WANTS_IN_DELAY_MS = 5000L

/** What is shown in place of a message. Without a [text] it stays as it is */
class Shown(val text: String?, val label: String)

/** Has the keys of the account that is logged in */
class Chats(
    private val context: Context,
    private val settings: SettingsAPI,
    private val logger: Logger,
    private val passwords: Passwords,
    openChat: (channelId: Long) -> Unit,
) {
    private inner class Loaded(
        val engine: Engine,
        val platform: DiscordPlatform,
        val files: KeyFiles,
        private val damaged: Set<Long>,
        val isLinkLost: Boolean,
        deliveryState: DeliveryState,
    ) {
        val delivery = Delivery(
            promises,
            DiscordDelivery(platform, files, engine, ::phrases, ::notifyListeners),
            engine.userId,
            deliveryState,
        )
        val outbox = Outbox(engine, executor, passwords, platform::isOff, ::isDamaged, { !isBroken })

        /** Until there are new keys */
        fun isDamaged(channelId: Long) = channelId in damaged && !engine.isSecure(channelId)

        fun stop() {
            engine.stop()
            delivery.stop()
        }

        fun getSecure() = engine.getSecureChannels() + damaged.filter { isDamaged(it) }
    }

    /** Messages that [prepare] encrypted with a password. Nothing else with a password may be sent in a secure chat */
    private val approved: MutableSet<String> = Collections.newSetFromMap(
        Collections.synchronizedMap(
            object : LinkedHashMap<String, Boolean>() {
                override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Boolean>) = size > MAX_APPROVED
            },
        ),
    )

    private val executor = ScheduledThreadPoolExecutor(1, ThreadPoolExecutor.DiscardPolicy())
    private val listeners = CopyOnWriteArraySet<() -> Unit>()

    val promises = Promises(executor)
    val sender = Sender(promises, ::wait)
    private val notices = Notices(logger, openChat)

    /** Groups where the user knows that somebody has another secure chat */
    private val splitNotices = Collections.synchronizedSet(HashSet<Long>())

    @Volatile private var loaded: Loaded? = null
    private var loading: Promise<Loaded>? = null
    private var loadingId = 0L

    @Volatile var hasFailed = false
        private set

    /** Something that is needed for sending doesn't work */
    @Volatile var isBroken = false

    /** Discord can change the account before it tells anybody */
    private val current get() = loaded?.takeIf { it.engine.userId == getMyId() }

    val engine get() = current?.engine

    /** The user has to link the devices again if this doesn't end after a restart */
    val isLinkLost get() = current?.let { it.isLinkLost && !it.engine.hasLinkKey } == true

    /** Otherwise only links to well-known sites have previews */
    var isEverySiteAllowed: Boolean
        get() = settings.getBool(PREVIEW_EVERY_SITE, false)
        set(value) {
            settings.setBool(PREVIEW_EVERY_SITE, value)
            notifyListeners()
        }

    /** What people without the plugin see instead of a message */
    var phrases: PhraseSettings
        get() = PhraseSettings(
            settings.getBool(USE_PHRASES, true),
            LINE_BREAK.split(settings.getString(PHRASES, DEFAULT_PHRASE), -1).toList(),
            settings.getBool(SHUFFLE_PHRASES, false),
        )
        set(value) {
            settings.setBool(USE_PHRASES, value.isOn)
            settings.setString(PHRASES, value.phrases.joinToString("\n"))
            settings.setBool(SHUFFLE_PHRASES, value.isShuffled)
            notifyListeners()
        }

    fun addListener(listener: () -> Unit) {
        listeners.add(listener)
    }

    fun removeListener(listener: () -> Unit) {
        listeners.remove(listener)
    }

    private fun notifyListeners() {
        for (listener in listeners) listener()
    }

    // Loading

    /** Rejects if the keys can't be loaded, so that nothing is sent without them by accident */
    @Synchronized
    private fun load(): Promise<Loaded> {
        val userId = getMyId()
        if (userId == 0L) return Promise<Loaded>(executor).apply { reject(IllegalStateException("Nobody is logged in")) }
        loading?.let { if (loadingId == userId) return it }

        unload()
        val next = Promise<Loaded>(executor)
        loading = next
        loadingId = userId
        executor.execute {
            try {
                val result = read(userId)
                if (!finish(next, result)) throw IllegalStateException("The account changed")
                next.resolve(result)
            } catch (e: Throwable) {
                fail(next, e)
            }
            notifyListeners()
        }
        return next
    }

    private fun read(userId: Long): Loaded {
        if (Build.VERSION.SDK_INT < MIN_ANDROID) throw IllegalStateException("The keys can only be stored since Android 6")
        val files = KeyFiles(context, userId, logger)
        val saved = files.load()
        val platform = DiscordPlatform(executor, files, saved.off, ::onEvent) { logger.error("A secure chat failed", it) }
        val engine = Engine(platform, userId, saved.account, saved.chats)
        engine.subscribe(::notifyListeners)
        return Loaded(engine, platform, files, saved.damaged, saved.isLinkLost, saved.delivery)
    }

    @Synchronized
    private fun finish(promise: Promise<Loaded>, result: Loaded): Boolean {
        if (loading !== promise) {
            result.stop()
            return false
        }
        loaded = result
        hasFailed = false
        return true
    }

    @Synchronized
    private fun fail(promise: Promise<Loaded>, error: Throwable) {
        promise.reject(error)
        if (loading !== promise) return
        logger.error("The keys couldn't be loaded", error)
        // It can be tried again
        loading = null
        hasFailed = true
    }

    fun stop() {
        unload()
        listeners.clear()
        executor.shutdownNow()
    }

    @Synchronized
    fun unload() {
        loaded?.stop()
        loaded = null
        loading = null
        loadingId = 0
        hasFailed = false
    }

    /** Discord's stores only have the account and its chats a moment after it connected. Messages that are sent before wait for it */
    fun onConnected(delayMs: Long) {
        current?.engine?.onReconnected()
        executor.schedule({ load().whenDone(::onConnected) { } }, delayMs, TimeUnit.MILLISECONDS)
    }

    private fun onConnected(loaded: Loaded) {
        loaded.engine.onConnected()
        loaded.delivery.onConnected()
    }

    /** Also works while the keys are still loading. After an error only sending tries it again */
    private fun withLoaded(action: (Loaded) -> Unit) {
        if (!hasFailed) load().whenDone({ action(it) }, { })
    }

    // What happens in the chats

    fun onMessage(channelId: Long, message: RawMessage) = withLoaded {
        if (message.senderId == it.engine.userId) it.platform.addAnswered(channelId)
        it.engine.onMessage(channelId, message)
        it.engine.onShown(channelId, listOf(message))
    }

    fun onLoaded(channelId: Long, messages: List<RawMessage>) = withLoaded {
        if (messages.any { message -> message.senderId == it.engine.userId }) it.platform.addAnswered(channelId)
        it.engine.onShown(channelId, messages)
    }

    /** The phrase that it was hidden in may have arrived without the message, and its sender repaired that */
    fun onEdited(channelId: Long, message: RawMessage) = withLoaded { it.engine.onShown(channelId, listOf(message)) }

    fun onDeleted(channelId: Long, messageId: Long) = withLoaded {
        it.engine.onDeleted(channelId, messageId)
        it.delivery.onDeleted(listOf(messageId))
    }

    fun sync(channelId: Long) = withLoaded { it.engine.sync(channelId).whenDone({ }, { error -> logger.error("A chat couldn't be loaded", error) }) }

    private fun onEvent(channelId: Long, event: Event, memberId: Long?) {
        // There is a key now, so encryption has to be on again
        if (event == Event.ESTABLISHED || event == Event.SECURED) saveOff(channelId, false)
        if (event == Event.WANTS_IN && memberId != null) {
            executor.schedule({ showWantsIn(channelId, memberId) }, WANTS_IN_DELAY_MS, TimeUnit.MILLISECONDS)
        } else {
            notices.show(channelId, event)
        }
    }

    private fun showWantsIn(channelId: Long, memberId: Long) {
        val member = engine?.getGroupView(channelId)?.members?.find { it.id == memberId } ?: return
        if (needsAnswer(member, GroupState.IN) && !isOff(channelId)) notices.show(channelId, Event.WANTS_IN, memberId)
    }

    /** What the user has to answer in this chat */
    fun getAttention(channelId: Long): Attention? = if (isOff(channelId)) null else engine?.getAttention(channelId)

    // Turning encryption off

    fun isOff(channelId: Long) = current?.platform?.isOff(channelId) == true

    fun setOff(channelId: Long, isOff: Boolean) {
        saveOff(channelId, isOff)
        // Meanwhile nobody was asked to let the user in
        if (!isOff) sync(channelId)
    }

    private fun saveOff(channelId: Long, isOff: Boolean) {
        val current = current ?: return
        val platform = current.platform
        synchronized(current) {
            if (platform.isOff(channelId) == isOff) return
            val next = if (isOff) platform.off + channelId else platform.off - channelId
            // Turning it on works anyway
            if (!isOff) platform.off = next
            try {
                current.files.saveOff(next)
                platform.off = next
            } catch (e: Exception) {
                logger.errorToast("This couldn't be saved", e)
            }
        }
        notifyListeners()
    }

    /** Whether messages that are sent here are encrypted */
    fun isEncrypting(channelId: Long): Boolean {
        val current = current ?: return false
        return !current.platform.isOff(channelId) && (current.engine.isSecure(channelId) || current.isDamaged(channelId))
    }

    fun isDamaged(channelId: Long) = current?.isDamaged(channelId) == true

    fun getEncrypting(): List<Long>? = current?.getSecure()?.filter { isEncrypting(it) }

    // Sending

    /** What is wrong already before a message is sent, so that it can stay in the text box. [prepare] decides */
    fun getSendProblem(channelId: Long, text: String, isEdit: Boolean): String? {
        if (isPublic(channelId)) return null
        val current = current
        if (current == null) {
            load()
            return NO_KEYS
        }
        return current.outbox.getProblem(channelId, text, isEdit)
    }

    /**
     * Resolves once it is known whether and how this chat is encrypted, and rejects if that takes too long. Returns null if
     * it is known already. Then [getSendProblem] says whether something can be sent
     */
    fun check(channelId: Long): Promise<*>? {
        val current = current
        if (isPublic(channelId) || isOff(channelId)) return null
        if (current != null && (current.isDamaged(channelId) || current.engine.getProblem(channelId) != null)) return null
        if (current?.engine?.isUpToDate(channelId) == true) return null
        return waitForKeys().then { if (isOff(channelId)) promises.done else withLimit(it, channelId, it.engine.prepareSend(channelId)) }
    }

    fun prepare(draft: Draft): Promise<Outgoing> = waitForKeys().then { loaded ->
        withLimit(loaded, draft.channelId, loaded.outbox.prepare(draft)).map {
            if (it.key == null && passwords.decrypt(it.text) != null) approved.add(it.text)
            if (it.key != null && draft.editedId == 0L) showUnread(loaded.engine, draft.channelId)
            it
        }
    }

    private fun showUnread(engine: Engine, channelId: Long) {
        if (channelId in splitNotices || !engine.getAttention(channelId).isSplit) return
        splitNotices.add(channelId)
        notices.showUnread(channelId)
    }

    private fun <T> withLimit(loaded: Loaded, channelId: Long, promise: Promise<T>): Promise<T> {
        val result = promises.create<T>()
        val fail = { error: Throwable ->
            result.reject(error as? RefusedException ?: RefusedException(loaded.outbox.getLoadProblem(channelId), error))
        }
        promise.whenDone({ result.resolve(it) }, { fail(it) })
        wait(SEND_LIMIT_MS).whenDone({ fail(IllegalStateException("The keys took too long")) }, { })
        return result
    }

    private fun waitForKeys(): Promise<Loaded> = current?.let { promises.resolved(it) } ?: waitForKeys(LOGIN_CHECKS)

    /** Discord sends what was left over right after its start, and deletes it if that fails */
    private fun waitForKeys(checks: Int): Promise<Loaded> {
        if (getMyId() != 0L || checks == 0) return load().recover { throw RefusedException(NO_KEYS, it) }
        return wait(LOGIN_DELAY_MS).then { waitForKeys(checks - 1) }
    }

    private fun wait(ms: Long): Promise<Unit> {
        val result = promises.create<Unit>()
        executor.schedule({ result.resolve(run { }) }, ms, TimeUnit.MILLISECONDS)
        return result
    }

    // Hiding messages in phrases

    /**
     * Resolves with the base64 [text] inside of a phrase, or with its short form if it can't be hidden. [phrase] is the one that
     * it had before
     */
    fun hide(channelId: Long, text: String, editedId: Long, phrase: String?): Promise<String> =
        current?.delivery?.hideText(channelId, text, editedId, phrase) ?: promises.resolved(shorten(text))

    private fun withDelivery(action: (Delivery) -> Unit) {
        val delivery = current?.delivery ?: return
        promises.resolved(delivery).map(action).whenDone({ }, { logger.error("A message couldn't be compared", it) })
    }

    /** Compares it with what was sent, if it is from the user */
    fun onSent(message: ApiMessage) = withDelivery { it.onMessage(message.g(), toSent(message)) }

    fun onPosting(channelId: Long, content: String, nonce: String) = withDelivery { it.onPosting(channelId, content, nonce) }

    fun onFailed(channelId: Long, content: String, isCancelled: Boolean) = withDelivery { it.onFailed(channelId, content, isCancelled) }

    /** Whether messages can be hidden in this phrase, as far as this is known */
    fun isWorking(phrase: String) = current?.delivery?.isWorking(phrase) != false

    fun tryPhrasesAgain() = withDelivery { it.reset() }

    /** Whether this may leave the phone */
    fun isSafe(channelId: Long, content: String?) =
        content.isNullOrEmpty() || parse(content) != null || !isProtected(channelId) || content in approved

    /** Whether nothing may be sent here without encryption */
    fun isProtected(channelId: Long) = !isPublic(channelId) && (current == null || isEncrypting(channelId))

    fun <T> inBackground(task: () -> T): Promise<T> {
        val result = Promise<T>(executor)
        Utils.threadPool.execute {
            try {
                result.resolve(task())
            } catch (e: Throwable) {
                result.reject(e)
            }
        }
        return result
    }

    // Reading

    fun show(message: Message): Shown? {
        val engine = engine ?: return null
        return when (val result = read(engine, message)) {
            is ReadResult.Text -> Shown(result.text, getLabel(result))
            is ReadResult.Failed -> Shown(null, getProblem(result.problem))
            null -> if (engine.isUnexpectedlyPlain(message.channelId, getTime(message))) getPlainLabel(message)?.let { Shown(null, it) } else null
        }
    }

    private fun read(engine: Engine, message: Message) = engine.read(message.channelId, toRaw(message), getTime(message))

    /** Whether somebody could want to know how this message is encrypted */
    fun hasDetails(message: Message): Boolean {
        val channelId = message.channelId
        if (engine == null || isPublic(channelId) || !isWritten(message)) return false
        return isEncrypting(channelId) || isSecureText(message.content.orEmpty()) || message.attachments.orEmpty().any { isSealed(it) }
    }

    fun describe(message: Message, files: List<DetailsFile>, openedFiles: List<Decrypted>): Details? {
        val engine = engine ?: return null
        val channelId = message.channelId
        val content = message.content.orEmpty()
        val senderId = message.author?.id ?: 0
        val result = read(engine, message)
        val main = result as? ReadResult.Text ?: openedFiles.firstOrNull()
        val channel = findChannel(channelId)
        return describeDetails(
            DetailsInput(
                content,
                result,
                result == null && (PASSWORD_MESSAGE.matcher(content).matches() || passwords.decrypt(content) != null),
                files,
                openedFiles,
                DetailsSender(getUserName(senderId), senderId == getMyId(), engine.isVerified(channelId, senderId)),
                main != null && engine.isCurrentKey(channelId, main.keyId),
                if (channel == null || isGroup(channel)) null else getChatName(channelId),
                ::getUserName,
            ),
        )
    }

    /** Not by Discord itself, for example when somebody joins */
    private fun isWritten(message: Message) = message.type == USER_MESSAGE || message.type == REPLY

    private fun getPlainLabel(message: Message): String? {
        if (!isWritten(message)) return null
        val content = message.content.orEmpty()
        if (content.isNotEmpty()) return if (passwords.decrypt(content) == null) PLAIN else PASSWORD_ONLY
        val attachments = message.attachments.orEmpty()
        return if (attachments.isEmpty() || !attachments.all { isSealed(it) }) PLAIN else null
    }
}
