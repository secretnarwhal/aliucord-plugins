package com.github.secretnarwhal.securechats

import android.content.Context
import android.os.Build
import com.aliucord.Logger
import com.aliucord.Utils
import com.aliucord.api.SettingsAPI
import com.discord.models.message.Message
import com.github.secretnarwhal.securechats.protocol.DEFAULT_COVER
import com.github.secretnarwhal.securechats.protocol.Engine
import com.github.secretnarwhal.securechats.protocol.Event
import com.github.secretnarwhal.securechats.protocol.MAX_TEXT_BYTES
import com.github.secretnarwhal.securechats.protocol.PLAIN
import com.github.secretnarwhal.securechats.protocol.Promise
import com.github.secretnarwhal.securechats.protocol.RawMessage
import com.github.secretnarwhal.securechats.protocol.ReadResult
import com.github.secretnarwhal.securechats.protocol.SendKey
import com.github.secretnarwhal.securechats.protocol.getLabel
import com.github.secretnarwhal.securechats.protocol.getProblem
import com.github.secretnarwhal.securechats.protocol.getSendKey
import com.github.secretnarwhal.securechats.protocol.parse
import java.util.concurrent.CopyOnWriteArraySet
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

private const val COVER = "cover"
private const val PREVIEW_EVERY_SITE = "previewEverySite"
private const val MIN_ANDROID = Build.VERSION_CODES.M
private const val USER_MESSAGE = 0
private const val REPLY = 19

/** What is shown in place of a message. Without a [text] it stays as it is */
class Shown(val text: String?, val label: String)

/** Has the keys of the account that is logged in */
class Chats(
    private val context: Context,
    private val settings: SettingsAPI,
    private val logger: Logger,
    private val passwords: Passwords,
) {
    private inner class Loaded(val engine: Engine, val platform: DiscordPlatform, val files: KeyFiles, @Volatile var off: Set<Long>) {
        val outbox = Outbox(engine, executor, passwords, { it in off }, { !isBroken }, { cover })
    }

    private val executor = ScheduledThreadPoolExecutor(1, ThreadPoolExecutor.DiscardPolicy())
    private val listeners = CopyOnWriteArraySet<() -> Unit>()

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

    var cover: String
        get() = settings.getString(COVER, DEFAULT_COVER)
        set(value) = settings.setString(COVER, value)

    /** Otherwise only links to well-known sites have previews */
    var isEverySiteAllowed: Boolean
        get() = settings.getBool(PREVIEW_EVERY_SITE, false)
        set(value) {
            settings.setBool(PREVIEW_EVERY_SITE, value)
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
        val files = KeyFiles(context, userId)
        val saved = files.load()
        val platform = DiscordPlatform(executor, files, ::onEvent) { logger.error("A secure chat failed", it) }
        val engine = Engine(platform, userId, saved.linkKey, saved.chats)
        engine.subscribe(::notifyListeners)
        return Loaded(engine, platform, files, saved.off)
    }

    @Synchronized
    private fun finish(promise: Promise<Loaded>, result: Loaded): Boolean {
        if (loading !== promise) {
            result.engine.stop()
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
        loaded?.engine?.stop()
        loaded = null
        loading = null
        loadingId = 0
        hasFailed = false
    }

    /** Discord's stores only have the account and its chats a moment after it connected */
    fun onConnected(delayMs: Long) {
        executor.schedule({ load().whenDone({ it.engine.onConnected() }, { }) }, delayMs, TimeUnit.MILLISECONDS)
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

    fun onDeleted(channelId: Long, messageId: Long) = withLoaded { it.engine.onDeleted(channelId, messageId) }

    fun sync(channelId: Long) = withLoaded { it.engine.sync(channelId).whenDone({ }, { error -> logger.error("A chat couldn't be loaded", error) }) }

    private fun onEvent(channelId: Long, event: Event) {
        // There is a key now, so encryption has to be on again
        if (event == Event.ESTABLISHED || event == Event.SECURED) setOff(channelId, false)
        val name = getChatName(channelId)
        val notice = when (event) {
            Event.WARNING -> "$name's key changed. Nothing is sent there until you decide, with /secure"
            Event.ASKED -> "$name wants to start a secure chat. Answer with /secure"
            Event.ESTABLISHED -> "New messages with $name are encrypted"
            Event.GROUP_SECURED -> "$name is encrypted now. /secure shows who can't read new messages"
            Event.FAILED -> "A message of the key exchange couldn't be sent. SecureChats tries again later"
            else -> return
        }
        Utils.showToast(notice, true)
    }

    // Turning encryption off

    fun isOff(channelId: Long) = current?.off.orEmpty().contains(channelId)

    fun setOff(channelId: Long, isOff: Boolean) {
        val current = current ?: return
        synchronized(current) {
            if (channelId in current.off == isOff) return
            val next = if (isOff) current.off + channelId else current.off - channelId
            // Turning it on works anyway
            if (!isOff) current.off = next
            try {
                current.files.saveOff(next)
                current.off = next
            } catch (e: Exception) {
                logger.errorToast("This couldn't be saved", e)
            }
        }
        notifyListeners()
    }

    /** Whether messages that are sent here are encrypted */
    fun isEncrypting(channelId: Long): Boolean {
        val current = current ?: return false
        return current.engine.isSecure(channelId) && channelId !in current.off
    }

    fun getEncrypting(): List<Long>? = engine?.getSecureChannels()?.filter { isEncrypting(it) }

    // Sending

    /** What is wrong already before a message is sent, so that it can stay in the text box. [prepare] decides */
    fun getSendProblem(channelId: Long, text: String): String? {
        if (isPublic(channelId)) return null
        val current = current
        if (current == null) {
            load()
            return NO_KEYS
        }
        if (!isEncrypting(channelId)) return null
        if (isBroken) return UNSUPPORTED
        val dm = current.engine.getRecord(channelId)?.dm
        if (dm != null && getSendKey(dm) == SendKey.Blocked) return BLOCKED
        return if (getByteLength(text) > MAX_TEXT_BYTES) TOO_LONG else null
    }

    fun prepare(draft: Draft): Promise<Outgoing> {
        current?.let { return it.outbox.prepare(draft) }
        load()
        return Promise<Outgoing>(executor).apply { reject(RefusedException(NO_KEYS)) }
    }

    /** Whether this may leave the phone. Everything that is encrypted looks like a message of one of the plugins */
    fun isSafe(channelId: Long, content: String?) =
        content.isNullOrEmpty() || parse(content) != null || !isProtected(channelId) || passwords.decrypt(content) != null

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
        val time = getTime(message)
        return when (val result = engine.read(message.channelId, toRaw(message), time)) {
            is ReadResult.Text -> Shown(result.text, getLabel(result.epoch, result.time, result.isOutdated, result.isWrongTime, result.isCopy))
            is ReadResult.Failed -> Shown(null, getProblem(result.problem))
            null -> if (isPlain(message) && engine.isUnexpectedlyPlain(message.channelId, time)) Shown(null, PLAIN) else null
        }
    }

    private fun isPlain(message: Message): Boolean {
        if (message.type != USER_MESSAGE && message.type != REPLY) return false
        val content = message.content.orEmpty()
        if (content.isNotEmpty()) return passwords.decrypt(content) == null
        val attachments = message.attachments.orEmpty()
        return attachments.isEmpty() || !attachments.all { isSealed(it) }
    }
}
