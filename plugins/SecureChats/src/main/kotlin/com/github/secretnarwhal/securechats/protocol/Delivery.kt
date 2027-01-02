package com.github.secretnarwhal.securechats.protocol

import java.text.Normalizer
import java.util.regex.Pattern

// Discord can remove invisible characters, and that can change at any time. So everything that is sent hidden is compared
// with what Discord made of it. If the message isn't in there anymore, it is replaced with the short base64 text at once, and
// the next one is hidden in another way.

/** From Discord's servers, or from an event */
class SentMessage(
    val id: Long,
    /** Null if Discord didn't say it */
    val authorId: Long?,
    val content: String?,
    val nonce: String? = null,
    val mentionIds: List<Long> = emptyList(),
    /** Who wrote the message that this one answers */
    val repliedId: Long? = null,
)

/** Was sent, and nobody knows yet whether it can be read */
class Undelivered(
    val channelId: Long,
    /** As base64 */
    val text: String,
    val content: String,
    val method: String,
    val sentAt: Long,
    /** The last message before it */
    val after: Long,
    var messageId: Long? = null,
    /** What Discord calls it until it has an id */
    var nonce: String? = null,
    /** Discord's app gave up on it. It can still have arrived */
    var hasFailed: Boolean = false,
    /** The user stopped it, so that says nothing about Discord */
    var isCancelled: Boolean = false,
    /** Has to be replaced with the text */
    var isBroken: Boolean = false,
    var withPing: Boolean? = null,
)

/** The longest message that arrived, and the shortest one that didn't */
class MethodState(val worked: Int, val failed: Int? = null)

/** Is saved for each account. There are no keys or readable messages in it */
class DeliveryState(
    var pending: List<Undelivered> = emptyList(),
    var methods: Map<String, MethodState> = emptyMap(),
    var lastPhrase: String? = null,
)

interface DeliveryPlatform {
    fun now(): Long

    fun wait(ms: Long): Promise<Unit>

    /** Must not block while it waits for the disk */
    fun save(state: DeliveryState): Promise<Unit>

    fun fetchAfter(channelId: Long, after: Long, limit: Int): Promise<List<SentMessage>>

    /** Resolves with null if the message was deleted */
    fun fetchMessage(channelId: Long, messageId: Long): Promise<SentMessage?>

    /** Resolves with the changed content. This must not go through what encrypts messages */
    fun edit(channelId: Long, messageId: Long, text: String, withPing: Boolean?): Promise<String?>

    /** Whether the message was deleted, or the user isn't in the chat anymore */
    fun isGone(error: Throwable): Boolean

    fun getLastMessageId(channelId: Long): Long?

    /** Whether the base64 [text] of an own message can be decrypted */
    fun canRead(channelId: Long, text: String, messageId: Long): Boolean

    fun getPhrases(): PhraseSettings

    fun onChange()

    fun onError(error: Throwable)
}

/** Sending doesn't wait any longer for the disk. The message isn't hidden then */
private const val MAX_SAVE_MS = 1000L
private const val FIRST_CHECK_MS = 20_000L
private const val RETRY_MS = 5000L
private const val CONNECTED_MS = 3000L
private const val MAX_CHECK_MS = 60 * 60_000L

/** How far the time of a message can be from when it was sent */
private const val MAX_DELAY_MS = 10 * 60_000L

/** If Discord doesn't say what happened to this many, its events may be different now */
private const val MAX_UNKNOWN = 3
private const val UNKNOWN_MS = 60_000L
private const val PAGE = 100
private const val MAX_PAGES = 10

/** An encrypted message without a text */
private val SHORTEST = toBase64(ByteArray(54))

private val EMOJI_NAME = Pattern.compile("<a?(:[A-Za-z0-9_]+:)[0-9]+>")

private fun isInvisible(code: Int) = code in 0x200b..0x200f || code in 0x2060..0x206f || code == 0x2800 ||
    code in 0xfe00..0xfe0f || code in 0xe0000..0xe01ef || code == 0xdb40

/** What people without the plugin see. Without Nitro, Discord replaces custom emojis with their names */
private fun getVisible(content: String): String {
    val visible = StringBuilder()
    var i = 0
    while (i < content.length) {
        val code = content.codePointAt(i)
        if (!isInvisible(code)) visible.appendCodePoint(code)
        i += Character.charCount(code)
    }
    val text = Normalizer.normalize(EMOJI_NAME.matcher(visible).replaceAll("$1"), Normalizer.Form.NFKC)
    return text.filter { !Character.isWhitespace(it) && !Character.isSpaceChar(it) }
}

private fun isRemainderOf(content: String, sent: String): Boolean {
    val visible = getVisible(content)
    return visible.isNotEmpty() && getVisible(sent).startsWith(visible)
}

/** Whether both have the same key, as far as Discord didn't shorten them. The first 19 bytes are the magic, type, epoch and key id */
private fun hasSameHead(text: String, other: String) = other.startsWith(text.trimEnd('=').dropLast(1).take(24))

private fun getNames(method: Method, phrase: String) =
    if (isSingle(phrase)) listOf(method.name, "${method.name}-single") else listOf(method.name)

/** Everything except for [isWorking] and [stop] has to be called on the thread of the [promises] */
class Delivery(
    private val promises: Promises,
    private val platform: DeliveryPlatform,
    private val userId: Long,
    private val state: DeliveryState = DeliveryState(),
) {
    private val startedAt = platform.now()
    private val repairs = HashMap<Long, Promise<Unit>>()
    private var saving = promises.done
    private var checkId = 0
    private var delay = FIRST_CHECK_MS

    /** Also read by the menu */
    @Volatile private var methods = state.methods

    @Volatile private var isStopped = false

    private fun save(): Promise<Unit> {
        val result = saving.then { platform.save(state) }
        saving = result.recover { }
        return result
    }

    private fun saveLater() = save().whenDone({ }, { platform.onError(it) })

    private fun drop(entry: Undelivered) {
        state.pending = state.pending.filter { it !== entry }
        saveLater()
    }

    // Methods

    private fun setMethods(next: Map<String, MethodState>) {
        methods = next
        state.methods = next
    }

    private fun getWorked(entry: Undelivered) = methods[entry.method]?.worked ?: 0

    /** Long messages may be treated differently, so much shorter ones get another chance */
    private fun isUsable(method: Method, phrase: String, length: Int) = getNames(method, phrase).all { name ->
        val known = methods[name]
        val failed = known?.failed
        failed == null || length <= known.worked || length * 4 <= failed
    }

    /** Whether messages can be hidden in this phrase, as far as this is known */
    fun isWorking(phrase: String) =
        Method.values().any { method -> hide(SHORTEST, phrase, method)?.let { isUsable(method, phrase, it.length) } == true }

    private fun noteResult(entry: Undelivered, hasWorked: Boolean) {
        val length = entry.content.length
        val worked = getWorked(entry)
        val failed = methods[entry.method]?.failed
        val next = if (hasWorked) {
            MethodState(maxOf(worked, length), failed?.takeIf { it > length })
        } else {
            MethodState(if (length > worked) worked else 0, minOf(failed ?: length, length))
        }
        setMethods(methods + (entry.method to next))
        platform.onChange()
    }

    private fun dropUnsent(entry: Undelivered) {
        // Maybe Discord refuses such messages
        if (entry.hasFailed && getWorked(entry) == 0) noteResult(entry, false)
        drop(entry)
    }

    private class Chosen(val content: String, val phrase: String, val method: String)

    private fun choose(text: String, phrases: List<String>): Chosen? {
        for (phrase in phrases) {
            for (method in Method.values()) {
                val content = hide(text, phrase, method) ?: continue
                if (!isUsable(method, phrase, content.length) || reveal(content) != text) continue
                return Chosen(content, phrase, getNames(method, phrase).last())
            }
        }
        return null
    }

    // Comparing

    private fun schedule(ms: Long) {
        val id = ++checkId
        delay = ms
        platform.wait(ms).then { if (isStopped || id != checkId) promises.done else check(id) }.whenDone({ }, { platform.onError(it) })
    }

    /** Replaces a message with its short base64 text. Everybody can read that, because the encrypted bytes are the same */
    private fun repair(entry: Undelivered): Promise<Unit> {
        val messageId = entry.messageId!!
        repairs[messageId]?.let { return it }
        val short = shorten(entry.text)
        val result = platform.edit(entry.channelId, messageId, short, entry.withPing).map { content ->
            check(content == short) { "Discord changed an encrypted message" }
            drop(entry)
        }.recover { error ->
            if (!platform.isGone(error)) throw error
            drop(entry)
        }.always { repairs.remove(messageId) }
        repairs[messageId] = result
        return result
    }

    private fun compare(channelId: Long, message: SentMessage, isFetched: Boolean) {
        val id = message.id
        val content = message.content ?: return
        val entries = state.pending.filter { it.channelId == channelId && (it.messageId == null || it.messageId == id) }
        if (entries.isEmpty() || message.authorId != null && message.authorId != userId) return

        val text = reveal(content)
        val arrived = entries.find { it.text == text }
        if (arrived != null) {
            if (isBare(content)) return dropUnsent(arrived)
            // The servers could still have something else than what they just said, so this is only believed once it was loaded again
            if (isFetched || content.length <= getWorked(arrived)) {
                noteResult(arrived, true)
                return drop(arrived)
            }
            arrived.messageId = id
            saveLater()
            return schedule(RETRY_MS)
        }
        val isSealed = isSecureText(content)
        // From another device, or from before it was edited
        if (isSealed && platform.canRead(channelId, text, id)) return

        val nonce = message.nonce
        fun isRemainder(entry: Undelivered) = message.authorId != null && isAfter(id, entry.after) &&
            (nonce == null || entry.nonce == null) && Math.abs(getTime(id) - entry.sentAt) < MAX_DELAY_MS &&
            isRemainderOf(content, entry.content) && (!isSealed || hasSameHead(text, entry.text))

        val broken = entries.find { it.messageId != null }
            ?: entries.lastOrNull { nonce != null && it.nonce == nonce }
            ?: entries.find { isRemainder(it) }
        if (broken == null || broken.isBroken) return

        broken.messageId = id
        broken.isBroken = true
        if (message.repliedId != null) broken.withPing = message.repliedId in message.mentionIds
        noteResult(broken, false)
        saveLater()
        repair(broken).whenDone({ }, { error ->
            platform.onError(error)
            schedule(RETRY_MS)
        })
    }

    /** Everything in this chat that was sent after the message. Not each of them has an id yet */
    private fun checkNew(channelId: Long, after: Long, page: Int = 1): Promise<Unit> =
        platform.fetchAfter(channelId, after, PAGE).then { messages ->
            val sorted = messages.sortedWith { a, b -> compareIds(a.id, b.id) }
            for (message in sorted) compare(channelId, message, true)
            if (messages.size < PAGE || page >= MAX_PAGES) promises.done else checkNew(channelId, sorted.last().id, page + 1)
        }

    private fun checkMessage(channelId: Long, messageId: Long) = platform.fetchMessage(channelId, messageId).map { message ->
        if (message != null) compare(channelId, message, true) else onDeleted(listOf(messageId))
    }

    private fun checkChat(channelId: Long): Promise<Unit> {
        val entries = state.pending.filter { it.channelId == channelId && !it.isBroken }
        var first: Long? = null
        for (entry in entries) if (entry.messageId == null && (first == null || isAfter(first, entry.after))) first = entry.after
        return promises.each(entries.mapNotNull { it.messageId }) { checkMessage(channelId, it) }
            .then { first?.let { checkNew(channelId, it) } ?: promises.done }
            .map { true }
            .recover { error ->
                val isGone = platform.isGone(error)
                if (!isGone) platform.onError(error)
                isGone
            }
            .map { isKnown ->
                if (isKnown) for (entry in entries) if (entry in state.pending && !entry.isBroken && isUnsent(entry)) dropUnsent(entry)
            }
    }

    /** If it isn't in the chat. While Discord is open it can still be in its queue, or wait for a file */
    private fun isUnsent(entry: Undelivered) =
        entry.hasFailed || entry.isCancelled || entry.sentAt <= startedAt || platform.now() - entry.sentAt > DAY_MS

    private fun check(id: Int): Promise<Unit> =
        promises.each(state.pending.filter { it.isBroken }) { entry -> repair(entry).recover { platform.onError(it) } }
            .then { promises.each(state.pending.map { it.channelId }.distinct()) { checkChat(it) } }
            .map { if (id == checkId && state.pending.isNotEmpty()) schedule(minOf(delay * 2, MAX_CHECK_MS)) }

    private fun isUnsure() = state.pending.count { platform.now() - it.sentAt > UNKNOWN_MS } >= MAX_UNKNOWN

    /**
     * Resolves with what to send instead of the base64 [text], or with its short form if it can't be hidden. Never rejects.
     * [editedId] is 0 for new messages. [phrase] is the one that the message had before
     */
    fun hideText(channelId: Long, text: String, editedId: Long = 0, phrase: String? = null): Promise<String> {
        // Otherwise that could replace the edit
        val repaired = repairs[editedId]?.recover { } ?: promises.done
        return repaired.then { hideNow(channelId, text, editedId, phrase) }.recover {
            platform.onError(it)
            shorten(text)
        }
    }

    private fun hideNow(channelId: Long, text: String, editedId: Long, phrase: String?): Promise<String> {
        // What is sent again or edited doesn't count anymore. What failed has to be checked first, and until then nothing is hidden
        for (entry in state.pending) {
            val isReplaced = if (editedId != 0L) entry.messageId == editedId else entry.messageId == null && !entry.hasFailed && entry.text == text
            if (isReplaced) drop(entry)
        }

        val phrases = platform.getPhrases()
        val isRefused = state.pending.any { it.channelId == channelId && it.hasFailed }
        if (isStopped || !phrases.isOn || !isSecureText(text) || isRefused || isUnsure()) return promises.resolved(shorten(text))
        val kept = phrase?.takeIf { getPhraseProblem(it) == null }
        val chosen = choose(text, listOfNotNull(kept) + getNextPhrases(phrases, state.lastPhrase) + DEFAULT_PHRASE)
            ?: return promises.resolved(shorten(text))

        val after = platform.getLastMessageId(channelId) ?: toSnowflake(platform.now() - MAX_DELAY_MS)
        val entry = Undelivered(channelId, text, chosen.content, chosen.method, platform.now(), after, editedId.takeIf { it != 0L })
        state.pending = state.pending + entry
        if (chosen.phrase != phrase) state.lastPhrase = chosen.phrase
        // If Discord is closed right after this, the message is checked the next time
        return withLimit(save()).map {
            schedule(FIRST_CHECK_MS)
            chosen.content
        }.recover { error ->
            platform.onError(error)
            state.pending = state.pending.filter { it !== entry }
            shorten(text)
        }
    }

    private fun withLimit(saved: Promise<Unit>): Promise<Unit> {
        val result = promises.create<Unit>()
        saved.whenDone({ result.resolve(it) }, { result.reject(it) })
        platform.wait(MAX_SAVE_MS).whenDone({ result.reject(IllegalStateException("Saving took too long")) }, { })
        return result
    }

    // What happens to the messages

    /** Right before it is sent. Discord's answer has the same [nonce] */
    fun onPosting(channelId: Long, content: String, nonce: String) {
        val entry = findUnsent(channelId, content) ?: return
        if (entry.nonce == nonce) return
        entry.nonce = nonce
        saveLater()
    }

    fun onMessage(channelId: Long, message: SentMessage) {
        if (!isStopped) compare(channelId, message, false)
    }

    fun onFailed(channelId: Long, content: String, isCancelled: Boolean) {
        val entry = findUnsent(channelId, content) ?: return
        if (isCancelled) entry.isCancelled = true else entry.hasFailed = true
        saveLater()
    }

    private fun findUnsent(channelId: Long, content: String) =
        if (isStopped) null else state.pending.lastOrNull { it.channelId == channelId && it.content == content && it.messageId == null }

    fun onDeleted(messageIds: List<Long>) {
        for (entry in state.pending) if (entry.messageId in messageIds) drop(entry)
    }

    /** Checks everything that is still unknown */
    fun onConnected() {
        if (state.pending.isNotEmpty()) schedule(CONNECTED_MS)
    }

    /** Tries everything again */
    fun reset() {
        setMethods(emptyMap())
        saveLater()
        platform.onChange()
    }

    fun stop() {
        isStopped = true
    }
}
