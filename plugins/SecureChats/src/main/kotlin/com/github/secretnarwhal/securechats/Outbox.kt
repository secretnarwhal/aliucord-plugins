package com.github.secretnarwhal.securechats

import com.github.secretnarwhal.securechats.protocol.Engine
import com.github.secretnarwhal.securechats.protocol.GroupAction
import com.github.secretnarwhal.securechats.protocol.GroupState
import com.github.secretnarwhal.securechats.protocol.MAX_TEXT_BYTES
import com.github.secretnarwhal.securechats.protocol.MessageKey
import com.github.secretnarwhal.securechats.protocol.Promise
import com.github.secretnarwhal.securechats.protocol.Promises
import com.github.secretnarwhal.securechats.protocol.RawMessage
import com.github.secretnarwhal.securechats.protocol.ReadResult
import com.github.secretnarwhal.securechats.protocol.SendKey
import com.github.secretnarwhal.securechats.protocol.TextPart
import com.github.secretnarwhal.securechats.protocol.describeGroup
import com.github.secretnarwhal.securechats.protocol.parse
import com.github.secretnarwhal.securechats.protocol.reveal
import com.github.secretnarwhal.securechats.protocol.splitFirst
import java.util.concurrent.Executor

const val UNSUPPORTED = "Not sent: SecureChats doesn't work with this version of Discord. Turn off encryption to send"
const val BLOCKED = "Not sent: this chat waits for a new key, or for you to decide about one"
const val NO_KEYS = "Not sent: the keys of this chat couldn't be loaded. Try again in a moment"
const val UNKNOWN_CHAT =
    "Not sent: SecureChats couldn't check whether this chat is encrypted. Check your connection and try again"
const val DAMAGED = "Not sent: the saved keys of this chat are damaged. Use /secure to start again"
const val TOO_LONG = "Not sent: this is too long to encrypt. Split it into shorter messages"
const val NOT_LET_IN = "Not sent: somebody in this group has to let you in first"
const val MUST_ASK = "Not sent: this phone can't read this chat. Ask to be let in"
const val NO_COPY = "Not sent: your phone doesn't have the newest key yet. It is asking the others, so try again in a minute"

/** The message is the one for the user. [isAboutFiles] is whether it says already what to do with them */
class RefusedException(message: String, cause: Throwable? = null, val isAboutFiles: Boolean = false) : Exception(message, cause)

/**
 * [editedId] is 0 for new messages. [wasEncrypted] is whether it is never sent without encryption, for example an edit of
 * a message of a secure chat. [canSplit] is whether a long text can be sent as several messages
 */
class Draft(
    val channelId: Long,
    val text: String,
    val hasFiles: Boolean = false,
    val editedId: Long = 0,
    val wasEncrypted: Boolean = false,
    val canSplit: Boolean = false,
)

/** [key] is for the files, and null if this isn't a secure chat. [rest] is what has to be sent after this */
class Outgoing(val text: String, val key: MessageKey?, val rest: String? = null)

/** The plugin that encrypts with passwords, in chats that aren't secure chats */
interface Passwords {
    /** Returns the same text if there is no password. Throws a [RefusedException] if it can't be sent */
    fun encrypt(draft: Draft): String

    /** Returns null if it isn't encrypted with a password that is known here */
    fun decrypt(text: String): String?
}

/** Whether this is a message of a secure chat, and not of a key exchange */
fun isSecureText(text: String): Boolean {
    val type = parse(text)?.type ?: return false
    return type < 0x10
}

fun getByteLength(text: String) = text.toByteArray().size

/**
 * The only place that decides how a message is encrypted. That happens once for each message, because a chat can become
 * secure at any time. If the two plugins asked separately, a message could be encrypted twice or not at all.
 */
class Outbox(
    private val engine: Engine,
    private val executor: Executor,
    private val passwords: Passwords,
    private val isOff: (channelId: Long) -> Boolean,
    private val isDamaged: (channelId: Long) -> Boolean,
    private val canEncrypt: () -> Boolean,
) {
    /** What is known already before [prepare], so that the message can stay in the text box */
    fun getProblem(channelId: Long, text: String, isEdit: Boolean = false): String? {
        val isDamaged = isDamaged(channelId)
        if (isOff(channelId) || !isDamaged && !engine.isSecure(channelId)) return null
        if (!canEncrypt()) return UNSUPPORTED
        if (isDamaged) return DAMAGED
        val problem = engine.getProblem(channelId)
        if (problem != null) {
            // Reads the newest messages and asks the others for the key, so the next try may work
            engine.prepareSend(channelId)
            return getRefusal(channelId, problem)
        }
        return if (isEdit && getByteLength(text) > MAX_TEXT_BYTES) TOO_LONG else null
    }

    /** Rejects with a [RefusedException] if the message has to be encrypted but can't be */
    fun prepare(draft: Draft): Promise<Outgoing> {
        // Discord sends failed messages again as they are
        val sealed = reopen(draft)
        val wasEncrypted = sealed != null || draft.wasEncrypted
        if (isOff(draft.channelId) && !wasEncrypted) return Promises(executor).done.map { withPassword(draft) }

        if (isDamaged(draft.channelId)) return Promises(executor).rejected(RefusedException(DAMAGED))
        return engine.prepareSend(draft.channelId)
            .recover { throw RefusedException(getLoadProblem(draft.channelId), it) }
            .map { encrypt(draft, sealed, wasEncrypted, it) }
    }

    /** What to say if [prepare] takes too long or fails */
    fun getLoadProblem(channelId: Long) = if (isDamaged(channelId) || engine.isSecure(channelId)) NO_KEYS else UNKNOWN_CHAT

    private fun reopen(draft: Draft): ReadResult.Text? {
        if (!isSecureText(draft.text)) return null
        val message = RawMessage(draft.editedId, engine.userId, draft.text)
        return engine.read(draft.channelId, message, System.currentTimeMillis()) as? ReadResult.Text
    }

    private fun withPassword(draft: Draft): Outgoing {
        // It looks like one of a secure chat, but can't be read
        if (isSecureText(draft.text)) throw RefusedException(NO_KEYS)
        return Outgoing(passwords.encrypt(draft), null)
    }

    private fun encrypt(draft: Draft, sealed: ReadResult.Text?, wasEncrypted: Boolean, result: SendKey): Outgoing = when (result) {
        is SendKey.Key -> {
            if (!canEncrypt()) throw RefusedException(UNSUPPORTED)
            val opened = sealed?.text ?: passwords.decrypt(draft.text)
            val text = opened ?: draft.text
            val next = if (draft.canSplit && opened == null) splitFirst(text, MAX_TEXT_BYTES) else TextPart(text)
            if (getByteLength(next.part) > MAX_TEXT_BYTES) throw RefusedException(TOO_LONG)
            val isReady = text.isEmpty() || sealed?.keyId == result.key.keyId
            // The phrase that it was hidden in stays out, because nobody compares here what Discord makes of it
            val encrypted = if (isReady) reveal(draft.text) else engine.encrypt(draft.channelId, next.part, result.key, draft.editedId)
            Outgoing(encrypted, result.key, next.rest)
        }
        SendKey.None -> if (wasEncrypted) throw RefusedException(NO_KEYS) else withPassword(draft)
        else -> throw RefusedException(getRefusal(draft.channelId, result))
    }

    private fun getRefusal(channelId: Long, problem: SendKey) = when (problem) {
        SendKey.Blocked -> BLOCKED
        SendKey.NotLetIn -> NOT_LET_IN
        SendKey.NoCopy -> {
            val view = engine.getGroupView(channelId)
            when {
                describeGroup(view).action == GroupAction.ASK -> MUST_ASK
                view.state == GroupState.LOST -> NOT_LET_IN
                else -> NO_COPY
            }
        }
        else -> NO_KEYS
    }
}
