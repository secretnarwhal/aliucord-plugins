package com.github.secretnarwhal.securechats.protocol

const val DAY_MS = 24 * 60 * 60 * 1000L
const val ROTATE_AFTER_MS = 7 * DAY_MS
const val ROTATE_AFTER_MESSAGES = 300

/** Somebody who doesn't finish an exchange in this time doesn't keep others from starting one */
private const val EXCHANGE_MS = DAY_MS

/** Answers to inits until one of them is confirmed, and to requests for the same thing */
private const val MAX_ANSWERS = 5
private const val MAX_RESENDS = 3
private const val MAX_REPLIES = 8
private const val MAX_SEEN = 500
private const val MAX_MINE = 50
private const val LATE_MS = 10 * 60 * 1000L

/** A reply of this user, whose key isn't confirmed yet */
data class SentReply(
    val session: Session,
    val bytes: ByteArray,
    val replyHash: String,
    val previous: String,
    val time: Long,
    /** Made by this device. Others come from the user's other devices */
    val isMine: Boolean,
    val isPosted: Boolean,
    /** The user took it back. The partner may have confirmed it already, and then the user has to know */
    val isDeclined: Boolean = false,
    /** Another one should be used. It isn't posted anymore, but it may have been sent just now, and then the partner can confirm it */
    val isReplaced: Boolean = false,
)

/** What the user has to decide about. These are compared with ===, so that a decision is never about another one */
sealed class Offer {
    /** The partner started from the beginning */
    class New(val init: ByteArray, val hash: String) : Offer()

    /** The partner uses a key from before, probably from a backup */
    class Old(val init: ByteArray, val hash: String) : Offer()

    sealed class WithSession(val session: Session) : Offer() {
        /** The same about a newer key */
        abstract fun with(session: Session): WithSession
    }

    /** A linked device of the user has another key, which the user didn't accept here */
    class Device(session: Session) : WithSession(session) {
        override fun with(session: Session) = Device(session)
    }

    /** The partner uses a key that the user accepted and then declined */
    class Confirmed(session: Session) : WithSession(session) {
        override fun with(session: Session) = Confirmed(session)
    }

    /** The partner let the user into a group with another key than before. It needs the confirmation */
    class Answer(session: Session, val confirm: ByteArray) : WithSession(session) {
        override fun with(session: Session) = Answer(session, confirm)
    }

    /** The partner still uses the key from before the user let them into a group with a new one */
    class Previous(session: Session) : WithSession(session) {
        override fun with(session: Session) = Previous(session)
    }

    /** A device of the user that isn't linked made its own key */
    class Unlinked : Offer()
}

data class OldKey(
    override val epoch: Long,
    override val keyId: String,
    override val secret: ByteArray,
    val previous: String,
    /** When it was replaced */
    val until: Long,
    /** The user accepted a new key instead, so it may belong to somebody else */
    val isRevoked: Boolean,
) : MessageKey

class Ready(val session: Session, val confirm: ByteArray)

class OtherInit(val base: String, val time: Long)

data class Answers(val count: Int, val since: Long)

class Approval(val init: String?)

data class Unanswered(val hash: String, val init: ByteArray, val isAsked: Boolean = false)

class LastConfirm(val replyHash: String, val bytes: ByteArray)

/** What is saved for a 1:1 chat. It has to be saved before anything from [getOutbox] is posted */
data class DmState(
    val session: Session? = null,
    /** The key that was used before the one of the session */
    val previous: String = NO_KEY_ID,
    val since: Long = 0,
    val messages: Int = 0,
    val isVerified: Boolean = false,
    /** Whether any device of the user has or had a key. Nothing may be sent without one then */
    val isSecure: Boolean = false,
    /** An own init without a reply */
    val pending: Pending? = null,
    /** An accepted reply, until the confirmation is in the chat. The partner may have it already, so this can't be taken back */
    val ready: Ready? = null,
    /** When another device of the user started an exchange */
    val otherInit: OtherInit? = null,
    /** By the hash of their init */
    val replies: Map<String, SentReply> = emptyMap(),
    /** How many were posted since the last key or in the last day */
    val answers: Answers = Answers(0, 0),
    /** A warning. Nothing can be sent until the user decides */
    val offer: Offer? = null,
    /** The user gave up the current key, for this init or for an own one, and the new one isn't confirmed yet */
    val approval: Approval? = null,
    val history: List<OldKey> = emptyList(),
    /** Hashes of inits that were handled, so they can't be used again */
    val seen: List<String> = emptyList(),
    /** Those since the last key */
    val open: List<String> = emptyList(),
    /** The last init of the partner that couldn't be answered. It is handled again if the partner repeats it or asks */
    val unanswered: Unanswered? = null,
    /** The init of each reply in the chat */
    val replyInits: Map<String, String> = emptyMap(),
    /** Hashes of what this device made */
    val mine: List<String> = emptyList(),
    val lastConfirm: LastConfirm? = null,
    /** A newer key that only a linked device has */
    val missing: String? = null,
    /** The key is from a backup, so it may be an old one. Nothing can be sent until it was replaced */
    val isRestored: Boolean = false,
    /** Messages to post, also again */
    val resend: List<ByteArray> = emptyList(),
    val resent: Map<String, Int> = emptyMap(),
)

enum class Event {
    ESTABLISHED,
    ROTATED,
    WARNING,

    /** A stranger wants to start a secure chat. This is an offer too */
    ASKED,

    /** Another device of the user has a key that isn't here */
    OTHER_DEVICE,

    /** Messages are missing. Ask for them with [getRequests] */
    BEHIND,

    /** Something couldn't be posted */
    FAILED,

    /** From now on nothing may be sent unencrypted here */
    SECURED,

    /** Somebody else encrypted this group */
    GROUP_SECURED,

    /** Somebody wants to join a group that the user can read */
    WANTS_IN,

    /** Somebody let the user into a group */
    LET_IN,
}

class Result(val state: DmState, val events: List<Event>)

private fun unchanged(state: DmState, vararg events: Event) = Result(state, events.toList())

private fun hashBytes(bytes: ByteArray) = toHex(hashReply(bytes))

private fun addMine(state: DmState, bytes: ByteArray) = state.copy(mine = (state.mine + hashBytes(bytes)).takeLast(MAX_MINE))

private fun addHash(hashes: List<String>, hash: String) = if (hash in hashes) hashes else (hashes + hash).takeLast(MAX_SEEN)

private fun addInit(state: DmState, hash: String) = state.copy(seen = addHash(state.seen, hash), open = addHash(state.open, hash))

fun <K, V> lastOf(map: Map<K, V>, count: Int): Map<K, V> {
    val out = LinkedHashMap<K, V>()
    for (entry in map.entries.toList().takeLast(count)) out[entry.key] = entry.value
    return out
}

private fun isStarting(state: DmState) = state.pending != null && isFresh(state.pending.base)

private fun isStartReady(state: DmState) = state.ready != null && isFresh(state.ready.session.base)

private fun toOld(key: MessageKey, previous: String, until: Long, isRevoked: Boolean) =
    OldKey(key.epoch, key.keyId, key.secret, previous, until, isRevoked)

/** Keys that the user didn't want come first, because the others are in the order that they were used in */
private fun addDeclined(history: List<OldKey>, session: Session) =
    listOf(toOld(session, NO_KEY_ID, 0, true)) + history.filter { it.keyId != session.keyId }

private fun toUnanswered(offer: Offer?) = when (offer) {
    is Offer.New -> Unanswered(offer.hash, offer.init)
    is Offer.Old -> Unanswered(offer.hash, offer.init)
    else -> null
}

private fun warn(state: DmState, offer: Offer): Result {
    val old = state.offer
    val next = when {
        old !is Offer.WithSession ->
            state.copy(offer = offer, unanswered = if (old is Offer.New) toUnanswered(old) else state.unanswered)
        // Somebody already uses that key, so this is more important than what comes after it
        offer !is Offer.WithSession -> state.copy(unanswered = toUnanswered(offer) ?: state.unanswered)
        else -> state.copy(offer = offer, history = addDeclined(state.history, old.session))
    }
    return unchanged(next, Event.WARNING)
}

/** Whether a start from the beginning that isn't finished yet goes on */
private enum class Keep {
    NO,
    YES,

    /** Only if its confirmation may be in the chat already */
    READY,
}

/** [isContinued]: the new key was made with the old one. Otherwise the user decided to start from the beginning */
private fun switchTo(
    state: DmState,
    session: Session,
    time: Long,
    now: Long,
    isContinued: Boolean,
    keep: Keep,
    previous: String? = null,
): Result {
    val old = state.session
    val ready = state.ready
    val isBusy = keep == Keep.YES &&
        (state.offer != null || state.approval != null || isStarting(state) || isStartReady(state))

    fun canStay(base: String) = isBusy && isFresh(base)
    val isReadyKept = ready != null &&
        (canStay(ready.session.base) || keep == Keep.READY && isFresh(ready.session.base))
    val replies = state.replies.filterValues { canStay(it.session.base) && it.session.keyId != session.keyId }
    val next = state.copy(
        session = session,
        previous = previous ?: old?.keyId ?: NO_KEY_ID,
        since = now,
        messages = 0,
        isVerified = isContinued && state.isVerified,
        isSecure = true,
        pending = state.pending?.takeIf { canStay(it.base) },
        ready = if (isReadyKept) ready else null,
        lastConfirm = if (ready != null && !isReadyKept) null else state.lastConfirm,
        otherInit = null,
        // Only the last one that the user accepted can still replace a key that was made from the beginning
        replies = if (isContinued) {
            replies
        } else {
            replies.mapValues { (init, reply) ->
                if (toInit(init) == state.approval?.init) reply else reply.copy(isDeclined = true)
            }
        },
        answers = Answers(0, now),
        offer = if (keep == Keep.YES) state.offer else null,
        approval = if (keep == Keep.YES) state.approval else null,
        history = (if (old == null) state.history else state.history + toOld(old, state.previous, time, !isContinued))
            .filter { it.keyId != session.keyId },
        open = if (isBusy) state.open else emptyList(),
        unanswered = if (keep == Keep.NO) null else state.unanswered,
        missing = null,
        isRestored = false,
        resend = emptyList(),
        resent = emptyMap(),
    )
    return unchanged(next, if (isContinued) Event.ROTATED else Event.ESTABLISHED)
}

/** The init in a name of [DmState.replies]. Those of other devices also have the hash of the reply in it */
private fun toInit(name: String) = name.substringBefore(' ')

private fun isKnown(state: DmState, keyId: String) = state.session?.keyId == keyId || state.history.any { it.keyId == keyId }

/** Replies have a root, which has to be gone once their key was replaced */
private fun forgetOldRoots(result: Result): Result {
    val state = result.state
    if (state.replies.values.none { isKnown(state, it.session.keyId) }) return result
    return Result(state.copy(replies = state.replies.filterValues { !isKnown(state, it.session.keyId) }), result.events)
}

/** Where a confirmed key comes from */
private sealed class Source {
    /** An own init */
    object OwnInit : Source()

    class OwnReply(val isDeclined: Boolean) : Source()

    /** The device box of another device of the user */
    class Device(val previous: String, val isConfirmedByPartner: Boolean) : Source()
}

/** Gives the keys of this chat to the linked devices */
fun shareKeys(state: DmState, chat: Chat, random: Random): DmState {
    val linkKey = chat.linkKey ?: return state
    val entries = getEntries(state).takeLast(MAX_ENTRIES)
    val text = createDevicesMessage(linkKey, chat.userId, chat.channelId, entries, random, chat.pairId)
    val bytes = fromBase64(text)
    return addMine(state.copy(resend = state.resend + listOf(bytes)), bytes)
}

/**
 * A confirmation is in the chat. All devices see those in the same order, so they all end up with the same key:
 * it only counts if it replaces the key that is used at that point
 */
private fun commit(
    state: DmState,
    chat: Chat,
    session: Session,
    init: String?,
    messageId: Long,
    now: Long,
    source: Source,
    random: Random,
): Result {
    if (isKnown(state, session.keyId)) return unchanged(state)
    val current = state.session
    val offer = state.offer
    val time = getTime(messageId)

    if (!isFresh(session.base)) {
        if (session.base == current?.keyId) return switchTo(state, session, time, now, true, Keep.YES)
        if (offer is Offer.WithSession && session.base == offer.session.keyId) {
            val history = state.history + toOld(offer.session, NO_KEY_ID, time, false)
            return unchanged(state.copy(offer = offer.with(session), history = history))
        }
        val isBehind = source is Source.Device && !isKnown(state, session.base)
        return if (isBehind) unchanged(state.copy(isSecure = true, missing = session.keyId), Event.BEHIND) else unchanged(state)
    }

    if (source !is Source.Device) {
        if (source is Source.OwnReply && source.isDeclined) {
            val replies = state.replies.filterValues { it.session.keyId != session.keyId }
            return warn(state.copy(replies = replies), Offer.Confirmed(session))
        }
        // The user's own start is newer than what the partner confirmed
        val isKept = source is Source.OwnInit || isStarting(state) || offer != null
        val result = switchTo(state, session, time, now, false, if (isKept) Keep.YES else Keep.NO)
        val approved = result.state.approval?.init
        val next = if (approved != null && approved == init) result.state.copy(approval = null) else result.state
        // The other devices don't know whether the user took it back before this
        return Result(if (current != null) shareKeys(next, chat, random) else next, result.events)
    }

    // Started before the current key was made, by somebody who didn't know about that
    if (init != null && init in state.seen && init !in state.open) return unchanged(state)

    val isAccepted = init != null && state.approval?.init == init
    if (current != null && !isAccepted && (source.isConfirmedByPartner || source.previous != current.keyId)) {
        return warn(state, Offer.Device(session))
    }
    val result = switchTo(state, session, time, now, false, Keep.NO)
    // The user accepted one on another device, but this is about another one
    return if (offer is Offer.New && offer.hash != init) Result(result.state.copy(offer = offer), result.events) else result
}

/**
 * Starts a secure chat, or starts from the beginning if there was one. The key that the user has now is given up,
 * but only once there is a new one. Don't offer this while [DmState.ready] is set
 */
fun start(state: DmState, chat: Chat, random: Random): DmState {
    val pending = createInit(chat, null, random, state.session?.keyId ?: NO_KEY_ID)
    val next = state.copy(
        pending = pending,
        offer = null,
        approval = if (state.isSecure) Approval(null) else null,
        replies = declineReplies(state.replies),
        answers = Answers(0, 0),
    )
    return addMine(addInit(next, toHex(hashInit(pending.init))), pending.init)
}

private fun declineReplies(replies: Map<String, SentReply>) =
    replies.mapValues { (_, reply) -> if (isFresh(reply.session.base)) reply.copy(isDeclined = true) else reply }

private fun isRecent(time: Long, now: Long) = now - time < EXCHANGE_MS

fun shouldRotate(state: DmState, now: Long) =
    state.session != null && state.pending == null && state.ready == null && state.offer == null && state.approval == null &&
        !(state.otherInit != null && isRecent(state.otherInit.time, now)) &&
        state.replies.values.none { !it.isDeclined && isRecent(it.time, now) } &&
        (state.isRestored || now - state.since >= ROTATE_AFTER_MS || state.messages >= ROTATE_AFTER_MESSAGES)

fun rotate(state: DmState, chat: Chat, random: Random): DmState {
    if (state.session == null) return state
    val pending = createInit(chat, state.session, random)
    return addMine(addInit(state.copy(pending = pending), toHex(hashInit(pending.init))), pending.init)
}

private fun answer(state: DmState, chat: Chat, init: Init, now: Long, random: Random): DmState {
    val created = createReply(chat, state.session, init, random)
    val reply = SentReply(
        session = created.session,
        bytes = created.bytes,
        replyHash = hashBytes(created.bytes),
        previous = state.session?.keyId ?: NO_KEY_ID,
        time = now,
        isMine = true,
        isPosted = false,
    )
    // Only the newest one is answered if there are several
    val replies = state.replies.mapValues { (_, it) ->
        if (!it.isPosted && it.session.base == init.base) it.copy(isReplaced = true) else it
    }
    val next = state.copy(
        pending = state.pending?.takeIf { it.base != init.base },
        replies = lastOf(replies + (toHex(init.hash) to reply), MAX_REPLIES),
    )
    return addMine(next, created.bytes)
}

private fun canAnswer(state: DmState, now: Long) = state.answers.count < MAX_ANSWERS || !isRecent(state.answers.since, now)

private fun countAnswer(answers: Answers, now: Long) =
    if (isRecent(answers.since, now)) answers.copy(count = answers.count + 1) else Answers(1, now)

/** The user accepts the new key that they were asked about */
fun accept(state: DmState, chat: Chat, offer: Offer, now: Long, random: Random): DmState {
    if (state.offer !== offer) return state
    val accepted = state.copy(offer = null)
    return when (offer) {
        // They still have the key from before, so somebody else got the new one
        is Offer.Previous -> accepted.copy(approval = null, replies = declineReplies(state.replies))
        is Offer.WithSession -> {
            val next = shareKeys(switchTo(accepted, offer.session, now, now, false, Keep.READY).state, chat, random)
            if (offer is Offer.Answer) addMine(next.copy(resend = next.resend + listOf(offer.confirm)), offer.confirm) else next
        }
        is Offer.New -> {
            val next = accepted.copy(
                replies = declineReplies(state.replies),
                approval = if (state.isSecure) Approval(offer.hash) else null,
                answers = Answers(0, 0),
            )
            answer(next, chat, readInit(offer.init), now, random)
        }
        else -> start(accepted, chat, random)
    }
}

/**
 * The user keeps the current key. Also stops waiting for a new one,
 * but not if the partner may have its confirmation already
 */
fun decline(state: DmState): DmState {
    val offer = state.offer
    // The new one is right, so whoever uses the key from before is somebody else
    if (offer is Offer.Previous) {
        val isCurrent = state.session?.keyId == offer.session.keyId
        return state.copy(
            offer = null,
            session = if (isCurrent) null else state.session,
            isVerified = state.isVerified && !isCurrent,
            history = addDeclined(state.history, offer.session),
        )
    }
    val replies = declineReplies(state.replies)
    val pending = if (isStarting(state)) null else state.pending
    val next = state.copy(offer = null, approval = null, pending = pending, replies = replies)
    if (offer !is Offer.WithSession) return next
    // Others use it, so what they write should stay readable
    return next.copy(
        history = addDeclined(state.history, offer.session),
        replies = replies.filterValues { it.session.keyId != offer.session.keyId },
    )
}

/** [keyId] is that of the code that the user compared */
fun verify(state: DmState, keyId: String) = if (state.session?.keyId == keyId) state.copy(isVerified = true) else state

private fun handleInit(state: DmState, chat: Chat, bytes: ByteArray, messageId: Long, now: Long, random: Random): Result {
    val init = readInit(bytes)
    val hash = toHex(init.hash)
    val isRepeated = state.unanswered?.hash == hash
    if (hash in state.seen && !isRepeated) return unchanged(state)
    val next = addInit(if (isRepeated) state.copy(unanswered = null) else state, hash)
    val session = next.session
    val pending = next.pending

    fun wait(waiting: DmState, events: List<Event> = emptyList()) =
        Result(waiting.copy(unanswered = Unanswered(hash, bytes)), events)

    // The newest init wins. An own one that isn't in the chat yet is newer than this, and then the partner answers that
    val isOlder = pending?.base == init.base && !pending.isPosted || next.ready?.session?.base == init.base

    if (isFresh(init.base)) {
        if (isOlder) return wait(next)
        // The user starts from the beginning too
        if (!next.isSecure && !chat.mustAsk || isStarting(next)) {
            if (!canAnswer(next, now)) return wait(next)
            val approved = next.copy(approval = if (next.isSecure) Approval(hash) else null)
            return unchanged(answer(approved, chat, init, now, random))
        }
        // Throws if the public key is invalid
        createReply(chat, null, init, random)
        val offer = Offer.New(bytes, hash)
        return if (next.isSecure) warn(next, offer) else unchanged(next.copy(offer = offer), Event.ASKED)
    }

    // The partner already uses a key whose confirmation didn't arrive
    val used = next.replies.entries.find { isNextInit(init, it.value.session, chat) }
    if (used != null) {
        val confirmed = commitReply(next, chat, used.key, used.value, messageId, now, random)
        if (confirmed.state.session?.keyId != init.base) return wait(confirmed.state, confirmed.events)
        val repeated = confirmed.state.copy(unanswered = Unanswered(hash, bytes))
        val result = handleInit(repeated, chat, bytes, messageId, now, random)
        return Result(result.state, confirmed.events + result.events)
    }
    if (session == null) return wait(next.copy(isSecure = true), listOf(Event.BEHIND))

    if (init.base == session.keyId) {
        if (!isNextInit(init, session, chat)) return unchanged(next)
        if (isOlder || isStarting(next) || !canAnswer(next, now)) return wait(next)
        return unchanged(answer(next, chat, init, now, random))
    }
    // Probably a device that didn't know about the newest key yet. If it still waits after that, it asks
    if (init.base == next.previous) return wait(next)
    return if (next.history.any { it.keyId == init.base }) {
        warn(next, Offer.Old(bytes, hash))
    } else {
        wait(next, listOf(Event.BEHIND))
    }
}

private fun commitReply(
    state: DmState,
    chat: Chat,
    name: String,
    reply: SentReply,
    messageId: Long,
    now: Long,
    random: Random,
): Result {
    val source = if (reply.isMine) Source.OwnReply(reply.isDeclined) else Source.Device(reply.previous, true)
    return commit(state, chat, reply.session, toInit(name), messageId, now, source, random)
}

private fun handleReply(state: DmState, chat: Chat, bytes: ByteArray, random: Random): Result {
    val init = toHex(readReply(bytes).initHash)
    val next = state.copy(replyInits = lastOf(state.replyInits + (hashBytes(bytes) to init), MAX_MINE))
    val pending = next.pending
    if (pending == null || toHex(hashInit(pending.init)) != init) return unchanged(next)
    val session = acceptReply(chat, next.session, pending, bytes) ?: return unchanged(next)

    val confirm = createConfirm(chat, session, pending.previous, bytes, random)
    val accepted = next.copy(
        pending = null,
        // The confirmation can't be taken back anymore, so nothing has to be approved for it
        approval = if (isFresh(pending.base)) null else next.approval,
        ready = Ready(session, confirm),
        lastConfirm = LastConfirm(hashBytes(bytes), confirm),
    )
    return unchanged(addMine(accepted, confirm))
}

/**
 * For a wish to join a group, which any member can answer. The partner made a new key for it, but there is one already,
 * so the user has to agree to that first
 */
fun offerReply(state: DmState, chat: Chat, pending: Pending, bytes: ByteArray, random: Random): Result {
    val session = acceptReply(chat, null, pending, bytes) ?: return unchanged(state)
    if (isKnown(state, session.keyId) || state.ready?.session?.keyId == session.keyId) return unchanged(state)
    return warn(state, Offer.Answer(session, createConfirm(chat, session, state.session?.keyId ?: NO_KEY_ID, bytes, random)))
}

/**
 * For a group: the partner still uses the key from before the user let them in with a new one. Either somebody else was
 * faster with letting them in, or the one who asked wasn't them. The older key mustn't come back silently, so the user has
 * to decide. Nothing changes before that. [keyId] is that of the key that they used
 */
fun offerPrevious(state: DmState, keyId: String): Result {
    val session = state.session
    val lock = getLockKey(state)
    val isUnused = session?.keyId == keyId && state.replies.values.any { it.isMine && it.session === lock }
    return if (isUnused) warn(state, Offer.Previous(session!!)) else unchanged(state)
}

/** For a group: another device of the user let the partner in with this key, which the user didn't accept here */
fun offerDevice(state: DmState, keyId: String): Result {
    val reply = state.replies.values.find { !it.isMine && it.session.keyId == keyId } ?: return unchanged(state)
    val isNew = isFresh(reply.session.base) && state.session != null && state.offer == null && getLockKey(state)?.keyId != keyId
    return if (isNew) warn(state, Offer.Device(reply.session)) else unchanged(state)
}

/** An own device that isn't linked has a key */
private fun noticeUnlinked(state: DmState, epoch: Long): Result {
    if (state.session != null && epoch == 1L) return warn(state, Offer.Unlinked())
    // That device answered what the user would be asked about here
    val offer = if (state.session == null && state.offer is Offer.New) null else state.offer
    return unchanged(state.copy(isSecure = true, offer = offer), Event.OTHER_DEVICE)
}

/** In [DmState.replyInits]: a reply of an own device that isn't linked */
private const val FOREIGN = "foreign"

private fun handleConfirm(state: DmState, chat: Chat, bytes: ByteArray, messageId: Long, now: Long, random: Random): Result {
    val confirm = readConfirm(bytes)
    val replyHash = toHex(confirm.replyHash)
    val found = state.replies.entries.find { it.value.replyHash == replyHash }
        ?: return if (state.replyInits[replyHash] == FOREIGN) noticeUnlinked(state, confirm.epoch) else unchanged(state)
    if (!isValidConfirm(found.value.session, bytes)) return unchanged(state)
    return commitReply(state, chat, found.key, found.value, messageId, now, random)
}

/** Only what the partner needs to go on. It is the same as before, so others can't learn anything from it */
private fun handleRequest(state: DmState, chat: Chat, bytes: ByteArray, messageId: Long, now: Long, random: Random): Result {
    val request = readRequest(bytes)
    val wantedId = toHex(request.id)
    if (request.wanted == Wanted.CONFIRM) {
        val isLast = state.lastConfirm != null && state.lastConfirm.replyHash.startsWith(wantedId)
        return unchanged(if (isLast) postAgain(state, state.lastConfirm.bytes) else state)
    }
    if (request.wanted != Wanted.REPLY) return unchanged(state)

    val reply = state.replies.entries.find { (init, it) ->
        it.isMine && it.isPosted && !it.isDeclined && init.startsWith(wantedId)
    }
    if (reply != null) return unchanged(postAgain(state, reply.value.bytes))

    val unanswered = state.unanswered?.takeIf { it.hash.startsWith(wantedId) }
    val pending = state.pending
    val base = if (unanswered != null) readInit(unanswered.init).base else pending?.base
    // The partner didn't see that there is a newer init
    val isIgnored = pending != null && pending.isPosted && state.open.any { it.startsWith(wantedId) }
    if (isIgnored && base == pending.base) return unchanged(postAgain(state, pending.init))
    if (state.offer != null || unanswered == null || base == null) return unchanged(state)

    if (isFresh(base) || base != state.previous) return handleInit(state, chat, unanswered.init, messageId, now, random)
    // Maybe they only miss the confirmation. If they still wait after that, they really use the key from before
    if (unanswered.isAsked) {
        return warn(state.copy(unanswered = null), Offer.Old(unanswered.init, unanswered.hash))
    }
    val next = state.copy(unanswered = unanswered.copy(isAsked = true))
    return unchanged(if (state.lastConfirm != null) postAgain(next, state.lastConfirm.bytes) else next)
}

private fun postAgain(state: DmState, bytes: ByteArray): DmState {
    val hash = hashBytes(bytes)
    val count = state.resent[hash] ?: 0
    if (count >= MAX_RESENDS || state.resend.any { isEqual(it, bytes) }) return state
    return state.copy(resend = state.resend + listOf(bytes), resent = lastOf(state.resent + (hash to count + 1), MAX_MINE))
}

/** Call this when a message of this user was deleted */
fun handleDeleted(state: DmState, text: String): DmState {
    val bytes = parse(text)?.bytes ?: return state
    val isNeeded = state.pending != null && state.pending.isPosted && isEqual(state.pending.init, bytes) ||
        state.replies.values.any { it.isMine && it.isPosted && !it.isDeclined && isEqual(it.bytes, bytes) }
    return if (isNeeded) postAgain(state, bytes) else state
}

/** Messages of this user, from this device or another one */
private fun handleOwn(state: DmState, chat: Chat, message: Parsed, messageId: Long, now: Long, random: Random): Result {
    val bytes = message.bytes
    if (hashBytes(bytes) in state.mine) return handleMine(state, chat, message, messageId, now, random)
    return when (message.type) {
        Type.INIT -> unchanged(handleOtherInit(state, bytes, now))
        Type.REPLY -> unchanged(handleOtherReply(state, chat, bytes, now))
        Type.CONFIRM -> handleOtherConfirm(state, chat, bytes, messageId, now, random)
        Type.DEVICES -> {
            val linkKey = chat.linkKey ?: return unchanged(state)
            val entries = openDevicesMessage(bytes, linkKey, chat.userId, chat.channelId, chat.pairId)
            handleDeviceKeys(state, entries, getTime(messageId), now)
        }
        Type.REQUEST -> {
            val request = readRequest(bytes)
            val keyId = toHex(request.id)
            val count = state.resent[keyId] ?: 0
            if (request.wanted != Wanted.DEVICE_KEY || !isKnown(state, keyId) || count >= MAX_RESENDS) return unchanged(state)
            unchanged(shareKeys(state.copy(resent = lastOf(state.resent + (keyId to count + 1), MAX_MINE)), chat, random))
        }
        else -> unchanged(state)
    }
}

/** A message of this device is in the chat */
private fun handleMine(state: DmState, chat: Chat, message: Parsed, messageId: Long, now: Long, random: Random): Result {
    val bytes = message.bytes
    val pending = state.pending
    val ready = state.ready
    val next = state.copy(resend = state.resend.filter { !isEqual(it, bytes) })
    return when {
        pending != null && isEqual(pending.init, bytes) -> unchanged(next.copy(pending = pending.copy(isPosted = true)))
        ready != null && isEqual(ready.confirm, bytes) ->
            commit(next.copy(ready = null), chat, ready.session, null, messageId, now, Source.OwnInit, random)
        message.type == Type.REPLY -> {
            val isNew = state.replies.values.any { !it.isPosted && isEqual(it.bytes, bytes) }
            val replies = state.replies.mapValues { (_, it) ->
                if (isEqual(it.bytes, bytes)) it.copy(isPosted = true, isReplaced = false) else it
            }
            unchanged(next.copy(replies = replies, answers = if (isNew) countAnswer(state.answers, now) else state.answers))
        }
        else -> unchanged(next)
    }
}

private fun handleOtherInit(state: DmState, bytes: ByteArray, now: Long): DmState {
    val init = readInit(bytes)
    val hash = toHex(init.hash)
    if (hash in state.seen) return state
    // The newest init wins, also between own devices
    val isNewer = state.pending != null && state.pending.base == init.base && state.pending.isPosted
    return addInit(state, hash).copy(
        otherInit = OtherInit(init.base, now),
        pending = if (isNewer) null else state.pending,
    )
}

private fun handleOtherReply(state: DmState, chat: Chat, bytes: ByteArray, now: Long): DmState {
    val message = readReply(bytes)
    val init = toHex(message.initHash)
    val replyHash = hashBytes(bytes)
    val box = openDeviceBox(bytes, chat, message.epoch, chat.partnerId)
    val next = state.copy(replyInits = lastOf(state.replyInits + (replyHash to if (box == null) FOREIGN else init), MAX_MINE))
    if (box == null || isKnown(state, box.session.keyId)) return next
    val base = box.session.base
    if (!isFresh(base) && state.history.any { it.keyId == base }) return next

    val replies = state.replies.mapValues { (name, it) -> if (name == init && !it.isPosted) it.copy(isReplaced = true) else it }
    val reply = SentReply(box.session, bytes, replyHash, box.previous, now, isMine = false, isPosted = true)
    return next.copy(replies = lastOf(replies + ("$init $replyHash" to reply), MAX_REPLIES))
}

private fun handleOtherConfirm(state: DmState, chat: Chat, bytes: ByteArray, messageId: Long, now: Long, random: Random): Result {
    val confirm = readConfirm(bytes)
    val box = openDeviceBox(bytes, chat, confirm.epoch, chat.userId)
    if (box == null) {
        // Posted before the devices were linked, and the key came with the codes
        val isCurrent = state.session != null && isValidConfirm(state.session, bytes)
        return if (isCurrent) unchanged(state) else noticeUnlinked(state, confirm.epoch)
    }
    val init = state.replyInits[toHex(confirm.replyHash)]
    return commit(state, chat, box.session, init, messageId, now, Source.Device(box.previous, false), random)
}

/**
 * Handles a hidden message of a 1:1 chat, also those of this device once they are in the chat.
 * Each has to be given once, in the order of their ids. Invalid ones change nothing.
 * Post what [getOutbox] returns only after all messages that are in the chat were handled
 */
fun handle(state: DmState, chat: Chat, message: RawMessage, now: Long, random: Random): Result {
    val parsed = parse(message.text) ?: return unchanged(state)
    val bytes = parsed.bytes
    val id = message.id
    return try {
        when {
            message.senderId == chat.userId -> forgetOldRoots(handleOwn(state, chat, parsed, id, now, random))
            message.senderId != chat.partnerId -> unchanged(state)
            parsed.type == Type.INIT -> forgetOldRoots(handleInit(state, chat, bytes, id, now, random))
            parsed.type == Type.REPLY -> handleReply(state, chat, bytes, random)
            parsed.type == Type.CONFIRM -> forgetOldRoots(handleConfirm(state, chat, bytes, id, now, random))
            parsed.type == Type.REQUEST -> forgetOldRoots(handleRequest(state, chat, bytes, id, now, random))
            else -> unchanged(state)
        }
    } catch (_: Exception) {
        unchanged(state)
    }
}

/** What has to be posted now, in this order. It stays in here until it was handled as a message of the chat */
fun getOutbox(state: DmState): List<ByteArray> {
    val out = ArrayList<ByteArray>()
    if (state.ready != null) out.add(state.ready.confirm)
    for (reply in state.replies.values) {
        if (!reply.isPosted && !reply.isDeclined && !reply.isReplaced) out.add(reply.bytes)
    }
    out.addAll(state.resend)
    // The confirmation has to be first in the chat
    if (state.pending != null && !state.pending.isPosted && state.ready == null) out.add(state.pending.init)
    return out
}

/** What to ask for if the partner was active but something is missing, or a linked device has a newer key */
fun getRequests(state: DmState): List<String> {
    val out = ArrayList<String>()
    if (state.pending != null && state.pending.isPosted) {
        out.add(createRequest(Wanted.REPLY, hashInit(state.pending.init).copyOf(8)))
    }
    for (reply in state.replies.values) {
        val base = reply.session.base
        if (reply.isPosted && !reply.isDeclined && (isFresh(base) || base == state.session?.keyId)) {
            out.add(createRequest(Wanted.CONFIRM, hashReply(reply.bytes).copyOf(8)))
        }
    }
    if (state.missing != null) out.add(createRequest(Wanted.DEVICE_KEY, fromHex(state.missing)))
    return out
}

/** What messages have to be sent with */
sealed class SendKey {
    class Key(val key: MessageKey) : SendKey()

    /** No device of the user ever had a key, so this is a normal chat */
    object None : SendKey()

    /** Nothing can be sent */
    object Blocked : SendKey()

    /** Nobody else was let into the group yet */
    object NoMembers : SendKey()

    /** Somebody has to let the user into the group */
    object NotLetIn : SendKey()

    /** Others were asked for the newest group key */
    object NoCopy : SendKey()
}

fun getSendKey(state: DmState): SendKey = when {
    !state.isSecure -> SendKey.None
    state.session == null || state.offer != null || state.approval != null || isStartReady(state) || state.isRestored ->
        SendKey.Blocked
    else -> SendKey.Key(state.session)
}

/**
 * For two members of a group: the key to lock a group key for the partner with, and the only one that theirs may be locked
 * with. An exchange that only the other side still has to finish is enough, because nobody else can open what is locked with it
 */
fun getLockKey(state: DmState): MessageKey? {
    if (state.offer != null || state.isRestored) return null
    if (state.ready != null && isStartReady(state)) return state.ready.session
    val answered = state.replies.entries.lastOrNull { (init, reply) ->
        isFresh(reply.session.base) && !reply.isDeclined && !reply.isReplaced &&
            (!state.isSecure || state.approval != null && state.approval.init == toInit(init))
    }
    if (answered != null) return answered.value.session
    return (getSendKey(state) as? SendKey.Key)?.key
}

/** Keys that were made with this one, which the partner could be using already because their confirmation is missing here */
fun getNextKeys(state: DmState, key: MessageKey): List<MessageKey> {
    val sessions = listOfNotNull(state.ready?.session) + state.replies.values.filter { !it.isDeclined }.map { it.session }
    return sessions.filter { it.base == key.keyId }
}

/** [isOutdated]: the key was replaced before that message, so somebody else may have written it */
class FoundKey(val key: MessageKey, val isOutdated: Boolean)

/** [time] is when the message was sent or last edited */
fun findKey(state: DmState, keyId: String, time: Long): FoundKey? {
    if (state.session?.keyId == keyId) return FoundKey(state.session, false)
    val reply = state.replies.values.find { it.session.keyId == keyId }
    if (reply != null) return FoundKey(reply.session, reply.isDeclined)
    if (state.offer is Offer.WithSession && state.offer.session.keyId == keyId) return FoundKey(state.offer.session, true)
    val old = state.history.find { it.keyId == keyId } ?: return null
    return FoundKey(old, time > old.until + if (old.isRevoked) 0 else LATE_MS)
}

/**
 * Call this for each message of the partner, and only after it could be decrypted.
 * It shows that they use the key, if the confirmation is missing
 */
fun confirmByUse(state: DmState, chat: Chat, keyId: String, messageId: Long, now: Long, random: Random): Result {
    val found = state.replies.entries.find { it.value.session.keyId == keyId } ?: return unchanged(state)
    return forgetOldRoots(commitReply(state, chat, found.key, found.value, messageId, now, random))
}

/** All keys in the order that they were used in, for linked devices and backups */
fun getEntries(state: DmState): List<Entry> {
    val old = state.history.map { Entry(EntryKind.READ_ONLY, false, it.epoch, it.keyId, it.previous, it.until, it.secret) }
    val session = state.session ?: return old
    return old + Entry(EntryKind.CURRENT, state.isVerified, session.epoch, session.keyId, state.previous, 0, session.root)
}

/**
 * Takes keys from a linked device, or from its QR codes. [time] is that of the message or the codes.
 * This only goes forward from the current key, so old messages can't bring back an old one
 */
fun handleDeviceKeys(state: DmState, entries: List<Entry>, time: Long, now: Long): Result {
    // There was a key, but that device doesn't have it either
    val newest = entries.lastOrNull() ?: return unchanged(state.copy(isSecure = true))

    val old = entries.filter { it.kind == EntryKind.READ_ONLY }.map { entry ->
        val next = entries.find { it.previous == entry.keyId }
        toOld(entry, entry.previous, entry.until, next == null || next.epoch == 1L)
    }

    fun addOld(to: DmState): DmState {
        val missing = old.filter { !isKnown(to, it.keyId) }
        val history = (missing + to.history).sortedWith { a, b -> a.until.compareTo(b.until) }
        return forgetOldRoots(unchanged(to.copy(isSecure = true, history = history))).state
    }
    if (newest.kind != EntryKind.CURRENT) return unchanged(addOld(state))

    val current = state.session
    val offer = state.offer

    fun isReplacedThere(keyId: String) = old.any { it.keyId == keyId }
    if (current?.keyId == newest.keyId) {
        // The user decided for this key on the other device
        val isSettled = offer is Offer.Device && isReplacedThere(offer.session.keyId)
        return unchanged(
            addOld(state.copy(offer = if (isSettled) null else offer, isVerified = state.isVerified || newest.isVerified)),
        )
    }

    val base = if (newest.epoch > 1) newest.previous else NO_KEY_ID
    val session = Session(newest.epoch, newest.keyId, derive(newest.secret, "history"), newest.secret, base, 0)
    if (isKnown(state, newest.keyId)) {
        // The user decided for the other key on both devices at once
        val isSwapped = current != null && isReplacedThere(current.keyId) &&
            state.history.any { it.keyId == newest.keyId && it.isRevoked }
        return if (isSwapped) warn(addOld(state), Offer.Device(session)) else unchanged(addOld(state))
    }

    // From the newest key back to the current one
    val path = arrayListOf(newest)
    while (current != null && path[0].previous != current.keyId) {
        val before = entries.find { it.keyId == path[0].previous }
        if (before == null || before in path) return warn(addOld(state), Offer.Device(session))
        path.add(0, before)
    }
    val isDeclined = path.any { entry -> state.history.any { it.keyId == entry.keyId && it.isRevoked } }
    if (isDeclined) return warn(addOld(state), Offer.Device(session))

    val isContinued = current != null && path.all { it.epoch > 1 }
    val replacedAt = entries.find { it.keyId == current?.keyId }?.until?.takeIf { it != 0L } ?: time
    val keep = if (isContinued) Keep.YES else Keep.NO
    val result = switchTo(state, session, replacedAt, now, isContinued, keep, newest.previous)
    // Whether the other device answered the init that the user is asked about here
    val isAnswered = offer is Offer.New &&
        state.replies.any { (name, reply) -> toInit(name) == offer.hash && path.any { it.keyId == reply.session.keyId } }
    val next = addOld(result.state).copy(
        isVerified = newest.isVerified || result.state.isVerified,
        offer = if (offer is Offer.New && !isAnswered) offer else result.state.offer,
    )
    return Result(next, result.events)
}

/**
 * Takes keys from a backup. Its current key may be an old one that somebody stole,
 * so it isn't verified and only used to get a new one
 */
fun restoreBackup(state: DmState, entries: List<Entry>, time: Long, now: Long): Result {
    val unverified = entries.map { Entry(it.kind, false, it.epoch, it.keyId, it.previous, it.until, it.secret) }
    val result = handleDeviceKeys(state, unverified, time, now)
    if (result.state.session === state.session) return result
    return Result(result.state.copy(isVerified = false, isRestored = true), result.events)
}

/** All keys that the devices of the user could be using now */
fun getKeyIds(state: DmState?): List<String>? {
    val session = state?.session ?: return null
    return (listOf(session, state.ready?.session) + state.replies.values.map { it.session }).filterNotNull().map { it.keyId }
}

// See recover

/** Whether this has nothing newer than [older], which also means that the user didn't decide about a key in the meantime */
fun canGoOn(newer: DmState, older: DmState) = newer.session == null && newer.pending == null && newer.ready == null &&
    newer.approval == null && newer.replies.isEmpty() && newer.offer !is Offer.WithSession &&
    newer.history.all { key ->
        if (key.isRevoked) older.history.any { it.keyId == key.keyId && it.isRevoked } else findKey(older, key.keyId, 0) != null
    }

fun goOn(newer: DmState, older: DmState): DmState {
    // These are handled again, because now there may be a key that they would replace
    val open = listOfNotNull(newer.unanswered?.hash, (newer.offer as? Offer.New)?.hash)
    fun add(hashes: List<String>, added: List<String>) = (hashes + added.filter { it !in open }).distinct().takeLast(MAX_SEEN)
    return older.copy(
        isSecure = older.isSecure || newer.isSecure,
        seen = add(older.seen, newer.seen),
        open = add(older.open, newer.open),
    )
}

fun addOlderKeys(newer: DmState, older: DmState, now: Long): DmState {
    val isReplaced = newer.session != null
    val last = older.session?.let { toOld(it, older.previous, if (isReplaced) newer.since else now, isReplaced) }
    val unused = listOfNotNull((older.offer as? Offer.WithSession)?.session, older.ready?.session) +
        older.replies.values.map { it.session }
    val missing = (older.history + listOfNotNull(last) + unused.map { toOld(it, NO_KEY_ID, 0, false) })
        .distinctBy { it.keyId }
        .filter { findKey(newer, it.keyId, 0) == null }
    return newer.copy(
        isSecure = older.isSecure || newer.isSecure,
        history = (missing + newer.history).sortedWith { a, b -> a.until.compareTo(b.until) },
        seen = (older.seen + newer.seen).distinct().takeLast(MAX_SEEN),
    )
}
