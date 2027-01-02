package com.github.secretnarwhal.securechats.protocol

import java.util.Collections
import java.util.WeakHashMap
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList

// Connects the protocol to a chat app: loads what was missed, saves, posts and asks for what is missing

/** The user let somebody in, but saw another wish to join than the newest one. That could come from somebody else */
const val ASKED_AGAIN = "They asked again in the meantime"

/** Messages can arrive in another order than that of their ids */
private const val SETTLE_MS = 1000L
private const val REQUEST_DELAY_MS = 10_000L

/** Others give a copy of the group key by themselves */
private const val GROUP_REQUEST_DELAY_MS = 30_000L
private const val REQUEST_INTERVAL_MS = 60_000L
private const val SHARE_DELAY_MS = 3000L
private const val MAX_REQUESTS = 3
private const val MAX_POSTED = 10
private const val MAX_TRACKED = 50
private const val MAX_NONCES = 1000
private const val PAGE = 100
private const val RETRY_MS = 15_000L
private const val MAX_RETRIES = 8

/** How often something is posted without ever being in the chat after that */
private const val MAX_UNSEEN_POSTS = 3

/** Exchanges with members that somebody else let in, at the same time */
private const val MAX_INTRODUCTIONS = 3

/** If the answer never came */
private const val RESTART_MS = DAY_MS
private const val MAX_JOINS = 3
private const val MAX_PROOFS = 8

/** Waiting for a copy normally ends by itself. After this the user can ask to be let in again */
private const val ASK_AGAIN_MS = 60 * 60 * 1000L

/** If nobody let the user in until then, maybe nobody has the key anymore */
private const val NO_ANSWER_MS = DAY_MS

/** The private keys of a wish to join are deleted after this, if nobody let the user in */
private const val MAX_JOIN_MS = 30 * DAY_MS

/** Replies of one member to a wish to join */
private const val MAX_JOIN_ANSWERS = 3

/** How far back a device looks for the start of a secure chat in a group that it doesn't know yet */
private const val MAX_START_MESSAGES = 1000

/** Chats that this device doesn't know yet are checked for what came while Discord was closed */
private const val MAX_NEW_CHATS = 25
private const val NEW_CHAT_MS = 30 * DAY_MS

/** Old keys in QR codes. More would take too long to scan */
private const val MAX_QR_KEYS = 400

/** A linked device that has no key yet finds one in the messages of this time, because keys are replaced every week */
private const val CATCH_UP_MS = ROTATE_AFTER_MS + DAY_MS

/** When messages got a short form. Versions before 1.2.3 skip those, so after an update this device reads everything since then again */
private val SHORT_SINCE = toSnowflake(1_798_848_000_000)
const val WRONG_TIME_MS = 10 * 60 * 1000L

/** Hidden messages that were edited don't count, see [RawMessage] */
private fun parseRaw(message: RawMessage) = parse(message.text)?.takeUnless { message.isEdited && it.type >= 0x10 }

private fun toGroupKey(entry: Entry) =
    GroupKey(entry.epoch, entry.keyId, entry.secret, entry.until, if (entry.isShared) 0 else null)

/**
 * Everything that returns a [Promise] can be called from any thread, and so can [read], [openFile], [isSecure],
 * [isUnexpectedlyPlain], [getRecord], [getGroupView] and [getAttention].
 * The work is done on the thread of the platform's executor
 */
class Engine(
    private val platform: Platform,
    val userId: Long,
    account: Account,
    saved: Map<Long, ChatRecord>,
) {
    private class Runtime(var queue: Promise<Unit>) {
        @Volatile var isSynced = false

        @Volatile var isScheduled = false

        @Volatile var isSyncing = false
        var isChecking = false

        /** How often loading or posting failed since it last worked */
        var failures = 0

        /** When each was posted, null until then. They are removed once they are in the chat */
        val inFlight = LinkedHashMap<String, Long?>()

        /** How often each was posted since it was last in the chat */
        val posts = HashMap<String, Int>()
        var lastSeen: Long? = null

        /** Group keys made here that didn't show up in the chat */
        var unseenKeys = 0

        /** Waits for other members that could give away copies of the group key */
        var isSharing = false

        /** Waits for other members that could make a key without somebody who left */
        var isReplacing = false

        /** Looks for a secure chat even if the last messages have nothing of one */
        var isSearching = false

        @Volatile var isSearched = false

        /** The keys of the only secure chat in a group that is seen for the first time, see [findChat] */
        var start: List<String>? = null
    }

    /** The key with a member that counts here, and whether an unlinked device has it */
    private class MemberKey(val key: MessageKey, val isUnsafe: Boolean)

    private class SecureDm(val id: Long, val dm: DmState)

    private class JoinAnswer(val id: Long, val text: String, val key: Session, val pending: Pending)

    private class Missing(
        val text: String,
        /** Somebody who was active after something was posted should have answered it. Not for what several people or devices can answer */
        val isForPartner: Boolean = false,
        val active: Long? = null,
    )

    private class ReadKey(val key: MessageKey, val isOutdated: Boolean, val sharedBy: Long? = null)

    private val records: MutableMap<Long, ChatRecord> = ConcurrentHashMap(saved.mapValues { (_, record) -> reopen(record) })

    /** The last message of each chat that came while this was running */
    private val live = HashMap<Long, Long>()
    private val runtimes: MutableMap<Long, Runtime> = ConcurrentHashMap()
    private val listeners = CopyOnWriteArrayList<() -> Unit>()
    private val nonces = LinkedHashMap<String, Long>()

    /** Shared keys that fit a message */
    private val proven = Collections.synchronizedSet(Collections.newSetFromMap(WeakHashMap<ByteArray, Boolean>()))
    private val promises = Promises(platform.executor)
    val random = platform.random

    @Volatile private var linkKey = account.linkKey
    private var checked = account.checked
    private var searched = account.searched

    @Volatile private var isStopped = false

    private val done get() = promises.done

    private fun now() = platform.now()

    private fun fail(message: String): Promise<Unit> = promises.rejected(IllegalStateException(message))

    private fun checkRunning() = check(!isStopped) { "Stopped" }

    /** Older versions skipped some messages, so those are read again */
    private fun reopen(record: ChatRecord): ChatRecord {
        var cursor = record.cursor
        if (cursor != null && !record.readsShort && isAfter(cursor, SHORT_SINCE)) cursor = SHORT_SINCE
        // Version 1.1 didn't notice who left and came back
        if (cursor != null && record.group?.legacyIds != null) cursor = toSnowflake(getTime(cursor) - CATCH_UP_MS)
        return record.copy(cursor = cursor, readsShort = true)
    }

    private fun getRuntime(channelId: Long) = runtimes[channelId] ?: Runtime(done).also { runtimes[channelId] = it }

    private fun recordOf(channelId: Long) = records[channelId] ?: ChatRecord()

    private fun getOtherIds(channelId: Long) = platform.getChannel(channelId)?.userIds.orEmpty()

    private fun getUserIds(channelId: Long) = getOtherIds(channelId) + userId

    private fun getGroup(channelId: Long) = recordOf(channelId).group ?: GroupChat()

    private fun getPair(channelId: Long, memberId: Long) = getGroup(channelId).pairs[memberId] ?: Pair()

    /** [memberId] is for the keys that two members of a group only use for that */
    private fun getState(channelId: Long, memberId: Long? = null) =
        if (memberId != null) getPair(channelId, memberId).dm else recordOf(channelId).dm ?: DmState()

    private fun setRecord(channelId: Long, record: ChatRecord) {
        records[channelId] = record
        for (listener in listeners) listener()
    }

    private inline fun change(channelId: Long, update: ChatRecord.() -> ChatRecord) =
        setRecord(channelId, recordOf(channelId).update())

    private inline fun changeGroup(channelId: Long, update: GroupChat.() -> GroupChat) {
        val group = getGroup(channelId).update()
        change(channelId) { copy(group = group) }
    }

    private inline fun changePair(channelId: Long, memberId: Long, update: Pair.() -> Pair) {
        val pair = getPair(channelId, memberId).update()
        changeGroup(channelId) { copy(pairs = pairs + (memberId to pair)) }
    }

    private fun setState(channelId: Long, dm: DmState, memberId: Long? = null) =
        if (memberId != null) changePair(channelId, memberId) { copy(dm = dm) } else change(channelId) { copy(dm = dm) }

    /** Also if the user closed the DM, otherwise a changed key would look like a new person in groups */
    private fun getDm(partnerId: Long) =
        platform.getDm(partnerId) ?: records.entries.find { it.value.dm != null && it.value.partnerId == partnerId }?.key

    private fun isGroup(channelId: Long) = platform.getChannel(channelId)?.isGroup ?: (records[channelId]?.group != null)

    // Another engine can have the same keys after this one was stopped
    private fun save(channelId: Long): Promise<Unit> {
        if (isStopped) return fail("Stopped")
        val channel = platform.getChannel(channelId)
        if (channel != null && !channel.isGroup) change(channelId) { copy(partnerId = channel.userIds[0]) }
        if (isSecure(channelId) && recordOf(channelId).secureSince == null) {
            change(channelId) { copy(secureSince = now()) }
            platform.onEvent(channelId, Event.SECURED)
        }
        return platform.saveChat(channelId, recordOf(channelId))
    }

    /** Whether nothing may be sent in this chat without a key */
    fun isSecure(channelId: Long) = recordOf(channelId).isSecure

    /** Runs one after the other for each chat */
    private fun <T> enqueue(channelId: Long, task: () -> Promise<T>): Promise<T> {
        val runtime = getRuntime(channelId)
        val result = runtime.queue.then { task() }
        runtime.queue = result.map { }.recover { }
        return result
    }

    private fun inBackground(promise: Promise<*>) = promise.whenDone({ }, { if (!isStopped) platform.onError(it) })

    private fun getChat(channelId: Long, partnerId: Long) =
        Chat(channelId, userId, partnerId, linkKey, platform.mustAsk(channelId, partnerId))

    private fun getPairChat(channelId: Long, partnerId: Long) = Chat(channelId, userId, partnerId, linkKey, isPair = true)

    private fun isSafeAgain(unsafe: List<String>?, dm: DmState?) =
        unsafe != null && dm?.session != null && dm.session.keyId !in unsafe

    private fun onEvents(channelId: Long, partnerId: Long, hadKey: Boolean, events: List<Event>) {
        for (event in events) platform.onEvent(channelId, event)
        val record = recordOf(channelId)
        val isSafeAgain = isSafeAgain(record.unsafe, record.dm)
        if (isSafeAgain) change(channelId) { copy(unsafe = null) }
        for (id in records.keys.toList()) {
            if (getGroup(id).pairs.containsKey(partnerId) && endReplaced(id, partnerId)) scheduleSync(id)
        }
        if (Event.ESTABLISHED !in events && !isSafeAgain) return
        for (id in records.keys.toList()) {
            if (recordOf(id).group == null || partnerId !in getOtherIds(id)) continue
            // Somebody else may have had the key before
            if (hadKey) changeGroup(id) { copy(isStale = true) }
            scheduleSync(id)
        }
    }

    // Groups

    /** They got a key after they asked */
    private fun forgetAsked(channelId: Long, memberId: Long) = changeGroup(channelId) { copy(asked = asked - memberId) }

    private fun onPairEvents(channelId: Long, memberId: Long, hadKey: Boolean, events: List<Event>) {
        if (Event.WARNING in events) platform.onEvent(channelId, Event.WARNING, memberId)
        val pair = getPair(channelId, memberId)
        val isSafeAgain = isSafeAgain(pair.unsafe, pair.dm)
        if (isSafeAgain) changePair(channelId, memberId) { copy(unsafe = null) }
        if (Event.ESTABLISHED in events) forgetAsked(channelId, memberId)
        // Somebody else may have had the key before
        if (isSafeAgain || hadKey && Event.ESTABLISHED in events) changeGroup(channelId) { copy(isStale = true) }
    }

    private fun getDmKeyId(memberId: Long) = getDm(memberId)?.let { records[it]?.dm?.session?.keyId }

    /**
     * Once the 1:1 chat starts from the beginning, it counts again instead of the key that replaced it here. Whoever had that
     * one may not have the next group key. If whoever has the replaced key only goes on with it, the user has to decide who
     * of the two is real
     */
    private fun endReplaced(channelId: Long, memberId: Long): Boolean {
        val pair = getPair(channelId, memberId)
        val dm = pair.dm
        val session = getDm(memberId)?.let { records[it]?.dm?.session }
        if (pair.replacesDm == null || session == null || pair.replacesDm == session.keyId || dm.offer != null) return false
        if (isFresh(session.base) || getLockKey(dm) == null) {
            changePair(channelId, memberId) { copy(replacesDm = null) }
        } else {
            changePair(channelId, memberId) { copy(replacesDm = session.keyId, dm = dm.copy(offer = Offer.Previous(session))) }
            onPairEvents(channelId, memberId, true, listOf(Event.WARNING))
        }
        changeGroup(channelId) { copy(isStale = true) }
        return true
    }

    /** The 1:1 chat with a member, if it has a key. Then only that one counts, otherwise its warnings could be avoided in a group */
    private fun getSecureDm(channelId: Long, memberId: Long): SecureDm? {
        val id = getDm(memberId) ?: return null
        val dm = records[id]?.dm?.takeIf { it.session != null } ?: return null
        return if (getPair(channelId, memberId).replacesDm == null) SecureDm(id, dm) else null
    }

    private fun getMemberDm(channelId: Long, memberId: Long) =
        getSecureDm(channelId, memberId)?.dm ?: getState(channelId, memberId)

    private fun getMemberKey(channelId: Long, memberId: Long): MemberKey? {
        val secure = getSecureDm(channelId, memberId)
        val key = if (secure != null) (getSendKey(secure.dm) as? SendKey.Key)?.key else getLockKey(getState(channelId, memberId))
        val unsafe = if (secure != null) records[secure.id]?.unsafe else getPair(channelId, memberId).unsafe
        return key?.let { MemberKey(it, it.keyId in unsafe.orEmpty()) }
    }

    /** The key that group keys are locked with for a member */
    private fun getLock(channelId: Long, memberId: Long) = getMemberKey(channelId, memberId)?.takeIf { !it.isUnsafe }?.key

    /** The keys that a member can have if they are still the same person on the same device. Nothing that was given up */
    private fun getSharedKeys(channelId: Long, memberId: Long): List<MessageKey> {
        val found = getMemberKey(channelId, memberId) ?: return emptyList()
        return getNextKeys(getMemberDm(channelId, memberId), found.key) + found.key
    }

    private fun getLocks(channelId: Long, memberIds: List<Long>): Map<Long, MessageKey> {
        val locks = LinkedHashMap<Long, MessageKey>()
        for (id in memberIds) if (id != userId) getLock(channelId, id)?.let { locks[id] = it }
        return locks
    }

    /**
     * What a member answered to the user's wish to join. Discord can make that up, so it is only good for the group key that
     * lets the user in. After that the wish is over, and everybody else has to show a proof
     */
    private fun getJoinAnswers(channelId: Long, memberId: Long): List<JoinAnswer> {
        val join = getGroup(channelId).join ?: return emptyList()
        return join.answers.filter { it.memberId == memberId }.mapNotNull { answer ->
            val bytes = parse(answer.text)?.bytes ?: return@mapNotNull null
            val initHash = readReply(bytes).initHash
            val answered = join.pending.find { isEqual(hashInit(it.init), initHash) }
            val key = answered?.let { acceptReply(getPairChat(channelId, memberId), null, it, bytes) }
            if (key == null) null else JoinAnswer(answer.id, answer.text, key, answered)
        }
    }

    private fun findDmKey(channelId: Long, memberId: Long, keyId: String, time: Long): DmKey? {
        val current = getLock(channelId, memberId)
        if (current?.keyId == keyId) return DmKey(current, true)
        if (getSecureDm(channelId, memberId) == null) {
            val answer = getJoinAnswers(channelId, memberId).find { it.key.keyId == keyId }
            if (answer != null) return DmKey(answer.key, true)
        }
        val states = listOf(getDm(memberId)?.let { records[it]?.dm }, getState(channelId, memberId))
        // Not with one that was replaced before this, or that the user didn't accept: somebody else could have it
        val found = states.mapNotNull { state -> state?.let { findKey(it, keyId, time) } }.find { !it.isOutdated }
        return found?.let { DmKey(it.key, false) }
    }

    /** The user has this group key from the member, so the key of the two that it was locked with is real too */
    private fun confirmMember(channelId: Long, memberId: Long, lock: String, messageId: Long, answer: JoinAnswer?) {
        val before = getState(channelId, memberId)
        val chat = getPairChat(channelId, memberId)
        val result = if (answer != null) {
            val pending = before.copy(pending = answer.pending.copy(isPosted = true))
            handle(pending, chat, RawMessage(answer.id, memberId, answer.text), now(), random)
        } else {
            confirmByUse(before, chat, lock, messageId, now(), random)
        }
        if (result.state === before) return
        setState(channelId, result.state, memberId)
        onPairEvents(channelId, memberId, before.session != null, result.events)
    }

    /**
     * A member or another device of the user showed that they use this key. Until the user decided, this device locks nothing
     * for them, so neither key gets the next group key from here
     */
    private fun noticeKey(channelId: Long, memberId: Long, keyId: String, offer: (DmState, String) -> Result) {
        if (getSecureDm(channelId, memberId) != null) return
        val result = offer(getState(channelId, memberId), keyId)
        if (result.events.isEmpty()) return
        setState(channelId, result.state, memberId)
        changeGroup(channelId) { copy(isStale = true) }
        onPairEvents(channelId, memberId, true, result.events)
    }

    /** [isChosen]: the user chose the chat of this key, which was in the chat before */
    private fun handleGroupKeyMessage(channelId: Long, raw: RawMessage, userIds: List<Long>, isChosen: Boolean = false) {
        val parsed = parse(raw.text) ?: return
        val senderId = raw.senderId
        val message = readGroupKey(parsed.bytes, parsed.type, channelId, senderId)
        val keyId = message.keyId
        val isShare = parsed.type == Type.GROUP_SHARE || isChosen
        val runtime = getRuntime(channelId)
        val time = getTime(raw.id)
        val made = getGroup(channelId).made.find { it.keyId == keyId }
        if (made != null) runtime.unseenKeys = 0

        val lock = message.wraps.find { it.recipientId == userId }?.dmKeyId
        val answer = getJoinAnswers(channelId, senderId).find { it.key.keyId == lock }
        val opened = made?.let { Opened(it, true) }
            ?: openLinkedKey(getGroup(channelId), message)
            ?: openGroupKey(message, userId) { memberId, dmKeyId -> findDmKey(channelId, memberId, dmKeyId, time) }
        val group = getGroup(channelId)
        val saved = RawMessage(raw.id, senderId, raw.text)
        val context = KeyContext(userId, time, now(), saved, userIds, runtime.start.orEmpty())
        val handled = if (isShare) handleGroupShare(group, message, opened, context) else handleGroupKey(group, message, opened, context)
        val next = if (handled !== group || isShare) updateLacking(handled, message, isShare && !isChosen) else group
        if (next === group) return
        val wasClear = getGroupState(channelId) != GroupState.CHOOSE
        changeGroup(channelId) { next }
        if (wasClear && getGroupState(channelId) == GroupState.CHOOSE) platform.onEvent(channelId, Event.WARNING, senderId)

        // Discord can repeat older messages, so this is only about a key that counts from now on
        val isNews = (next.next?.keyId ?: next.current?.keyId) == keyId && (isShare || keyId !in group.seen)
        if (isNews && senderId != userId && lock != null && opened != null && !opened.isCurrent) {
            noticeKey(channelId, senderId, lock, ::offerPrevious)
        }
        if (isNews && senderId == userId && made == null) {
            for (wrap in message.wraps) noticeKey(channelId, wrap.recipientId, wrap.dmKeyId, ::offerDevice)
        }
        if (next.current == null || next.current === group.current) return
        if (group.current == null || !isReader(group, userId)) {
            // It could have been turned off for the time without a key
            if (recordOf(channelId).secureSince != null) platform.onEvent(channelId, Event.SECURED)
            if (group.join != null && made == null) platform.onEvent(channelId, Event.LET_IN)
        }

        // The message with the confirmation may have been deleted, but this shows that they have the key
        if (senderId != userId && lock != null && opened?.isCurrent == true && getSecureDm(channelId, senderId) == null) {
            confirmMember(channelId, senderId, lock, raw.id, answer)
        }

        // These needed a copy of the group key
        for ((memberId, pair) in getGroup(channelId).pairs) {
            val waiting = pair.waiting ?: continue
            changePair(channelId, memberId) { copy(waiting = null) }
            val bytes = parse(waiting.text)?.bytes
            if (pair.dm.session == null && pair.dm.pending == null && bytes != null) handlePair(channelId, waiting, bytes, userIds)
        }
    }

    private fun handlePair(channelId: Long, message: RawMessage, messageBytes: ByteArray, userIds: List<Long>) {
        val id = message.id
        val senderId = message.senderId
        val isOwn = senderId == userId
        val content = readPair(messageBytes, senderId)
        val type = content.type
        val bytes = content.bytes
        if (!isOwn && (content.partnerId != userId || senderId !in userIds)) return
        val memberId = if (isOwn) content.partnerId else senderId
        val group = getGroup(channelId)
        if (group.importedUntil != null && !isAfter(id, group.importedUntil)) return
        var pair = getPair(channelId, memberId)

        val init = if (isOwn) null else getProvenInit(type, bytes)
        if (init != null) {
            // Only the 1:1 chat can change a key that was made there
            if (getSecureDm(channelId, memberId) != null) return
            val proofKeyId = content.proof?.let { checkProof(group, it, senderId, userId, bytes) }
            if (type == Type.INIT) {
                if (proofKeyId == null) {
                    val canWait = content.proof != null && (group.next != null || group.current == null)
                    if (canWait) changePair(channelId, memberId) { copy(waiting = RawMessage(id, senderId, message.text)) }
                    return
                }
                pair = pair.copy(proofs = lastOf(pair.proofs + (init to proofKeyId), MAX_PROOFS), waiting = null)
            } else {
                val join = group.join
                val pending = join?.pending?.find { toHex(hashInit(it.init)) == init }
                if (if (init in pair.proofs) proofKeyId == null else pending == null) return
                if (pending != null && (pair.dm.session != null || pair.dm.ready != null)) {
                    val result = offerReply(pair.dm, getPairChat(channelId, memberId), pending, bytes, random)
                    setState(channelId, result.state, memberId)
                    return onPairEvents(channelId, memberId, true, result.events)
                }
                if (join != null && pending != null) {
                    val (own, others) = join.answers.partition { it.memberId == memberId }
                    val answers = (own + Answer(memberId, toText(bytes), id)).takeLast(MAX_JOIN_ANSWERS)
                    return changeGroup(channelId) { copy(join = join.copy(answers = others + answers)) }
                }
            }
        }

        val result = handle(pair.dm, getPairChat(channelId, memberId), RawMessage(id, senderId, toText(bytes)), now(), random)
        val isNeeded = isOwn && (type == Type.INIT || type == Type.REPLY)
        val posted = if (isNeeded) lastOf(pair.posted + (id to toBase64(bytes)), MAX_POSTED) else pair.posted
        changePair(channelId, memberId) { pair.copy(dm = result.state, posted = posted) }
        onPairEvents(channelId, memberId, pair.dm.session != null, result.events)
    }

    private fun handleJoin(channelId: Long, message: RawMessage, bytes: ByteArray, userIds: List<Long>) {
        val id = message.id
        val senderId = message.senderId
        val group = getGroup(channelId)
        if (senderId == userId) {
            val join = group.join ?: return
            if (isEqual(join.bytes, bytes)) changeGroup(channelId) { copy(join = join.copy(messageId = id)) }
            return
        }
        val join = readJoin(bytes)
        if (senderId !in userIds || join.hash in group.seenJoins) return
        // Throws if the public key is invalid, because then nobody could be let in with it
        createReply(getPairChat(channelId, senderId), null, readInit(join.init), random)
        changeGroup(channelId) {
            copy(
                seenJoins = (seenJoins + join.hash).takeLast(MAX_TRACKED * 2),
                // They gave up the one that they started, but the user still has to know about it
                others = others.filter { it.makerId != senderId || it.isUndecided },
            )
        }
        val hasKey = hasJoinKey(join, channelId, senderId, userId, getSharedKeys(channelId, senderId))
        val dmId = if (getPair(channelId, senderId).replacesDm != null) getDm(senderId) else null
        val dmKey = dmId?.let { records[it]?.dm?.session }
        val hasDmKey = dmKey != null && hasJoinKey(join, channelId, senderId, userId, listOf(dmKey))
        val canAnswer = isActive(group, userId)
        val before = group.asked[senderId]
        // Then they only miss a copy. But if somebody else asked as them, this takes the place of that
        if (isReader(group, senderId) && hasKey && canAnswer && before == null) {
            return changeGroup(channelId) { copy(lacking = addId(lacking, senderId)) }
        }
        val isIgnored = before?.isIgnored == true
        val isAnnounced = before?.isAnnounced == true
        val isNews = canAnswer && !isIgnored && !isAnnounced
        val asked = Asked(join.init, join.hash, id, hasKey, hasDmKey, isIgnored, isAnnounced || isNews)
        changeGroup(channelId) { copy(asked = this.asked + (senderId to asked)) }
        if (isNews) platform.onEvent(channelId, Event.WANTS_IN, senderId)
    }

    private fun handleHistory(channelId: Long, message: RawMessage, bytes: ByteArray) {
        val history = readHistory(bytes)
        val group = getGroup(channelId)
        val senderId = message.senderId
        if (senderId == userId) {
            val change = group.changes[history.recipientId] ?: return
            changeGroup(channelId) { copy(changes = changes + (history.recipientId to change.copy(isShared = true))) }
        } else if (history.recipientId == userId && senderId in group.current?.allowedIds.orEmpty() && isReader(group, senderId)) {
            val found = findDmKey(channelId, senderId, history.dmKeyId, getTime(message.id))
            if (found?.isCurrent != true) return
            changeGroup(channelId) { addSharedKeys(group, openHistory(history, channelId, senderId, found.key)) }
        }
    }

    private fun addLinkedKeys(channelId: Long, entries: List<Entry>) {
        val (groupEntries, readable) = entries.partition { it.kind == EntryKind.GROUP }
        val before = getGroup(channelId)
        changeGroup(channelId) { addGroupKeys(before, readable.map { toGroupKey(it) }) }
        val next = before.next
        // Discord can repeat an older message of the other device
        val own = groupEntries.firstOrNull()
        if (own == null || isReplaced(before, own.keyId)) return
        val isNeeded = (before.current == null || next != null) && before.linked?.keyId != own.keyId
        if (!isNeeded || next?.head != null && next.keyId != own.keyId) return
        changeGroup(channelId) { copy(linked = LinkedKey(own.keyId, own.secret)) }

        val known = if (next?.head != null) next else before.others.find { it.keyId == own.keyId }?.newest
        if (known?.head == null || known.creatorId == null) return
        val message = GroupKeyMessage(
            epoch = known.epoch,
            keyId = known.keyId,
            replaces = NO_KEY_ID,
            allowedIds = known.allowedIds.orEmpty(),
            creatorId = known.creatorId,
            senderId = userId,
            channelId = channelId,
            head = known.head,
            wraps = emptyList(),
        )
        val group = getGroup(channelId)
        val context = KeyContext(userId, known.time, now(), userIds = getUserIds(channelId))
        changeGroup(channelId) { handleGroupShare(group, message, openLinkedKey(group, message), context) }
    }

    private fun handleGroupMessage(channelId: Long, message: RawMessage, userIds: List<Long>) {
        val senderId = message.senderId
        val isKnown = recordOf(channelId).group != null
        if (isKnown && message.movedIds != null) {
            return changeGroup(channelId) { handleMoved(this, message.movedIds, userId, userIds) }
        }
        val parsed = parseRaw(message) ?: return
        val bytes = parsed.bytes
        val linkKey = linkKey
        val isOwn = senderId == userId
        if (isKnown && !isOwn && senderId in userIds) changeGroup(channelId) { copy(withPlugin = addId(withPlugin, senderId)) }

        when (parsed.type) {
            Type.GROUP_KEY, Type.GROUP_SHARE -> handleGroupKeyMessage(channelId, message, userIds)
            Type.PAIR -> handlePair(channelId, message, bytes, userIds)
            Type.JOIN -> if (isKnown) handleJoin(channelId, message, bytes, userIds)
            Type.GROUP_HISTORY -> if (isKnown) handleHistory(channelId, message, bytes)
            Type.TEXT -> if (isKnown && !isOwn) handleGroupText(channelId, message, bytes)
            Type.DEVICES -> if (isOwn && linkKey != null) {
                addLinkedKeys(channelId, openDevicesMessage(bytes, linkKey, userId, channelId))
            }
            Type.REQUEST -> handleGroupRequest(channelId, senderId, readRequest(bytes))
        }
    }

    private fun handleGroupText(channelId: Long, message: RawMessage, bytes: ByteArray) {
        val senderId = message.senderId
        val text = readText(bytes)
        changeGroup(channelId) { handleUnknownKey(this, text, senderId, getTime(message.id), now()) }
        val group = getGroup(channelId)
        val current = group.current ?: return
        if (senderId !in group.asked || text.keyId != current.keyId || !isReader(group, senderId)) return
        decryptText(bytes, current, Place(channelId, senderId), message.id)
        forgetAsked(channelId, senderId)
    }

    private fun handleGroupRequest(channelId: Long, senderId: Long, request: Request) {
        val group = getGroup(channelId)
        val wantedId = toHex(request.id)
        if (senderId == userId) {
            if (request.wanted == Wanted.DEVICE_KEY) inBackground(enqueue(channelId) { answerDevice(channelId, wantedId) })
            return
        }
        val isNewest = (group.next?.keyId ?: group.current?.keyId) == wantedId
        if (request.wanted != Wanted.GROUP_KEY || !isNewest || !isReader(group, senderId)) return
        changeGroup(channelId) { copy(lacking = addId(lacking, senderId)) }
    }

    private fun countAnswer(channelId: Long, name: String): Boolean {
        val requests = recordOf(channelId).requests
        val count = requests[name]?.count ?: 0
        if (count >= MAX_REQUESTS) return false
        change(channelId) { copy(requests = lastOf(requests + (name to Tries(0, count + 1, now())), MAX_TRACKED)) }
        return true
    }

    private fun getCopies(channelId: Long): Map<Long, MessageKey> {
        val group = getGroup(channelId)
        val userIds = getOtherIds(channelId)
        if (!isActive(group, userId)) return emptyMap()
        return getLocks(channelId, group.lacking.filter { it in userIds && isReader(group, it) })
    }

    private fun getShareName(key: MessageKey, memberId: Long) = "share ${key.keyId} $memberId"

    /** Gives copies to those whose key the sender of the group key didn't know. Members wait for each other, so that only one does it */
    private fun shareCopies(channelId: Long) {
        val runtime = getRuntime(channelId)
        val current = getGroup(channelId).current ?: return
        val copies = getCopies(channelId)
        if (runtime.isSharing || copies.isEmpty()) return
        runtime.isSharing = true
        val requests = recordOf(channelId).requests
        // They may not have the key of an answer that they didn't confirm, because somebody else let them in first.
        // And if they ask again, they couldn't use the copy from this device
        val isLast = copies.keys.any { isWaiting(channelId, it) || getShareName(current, it) in requests }
        val turn = current.allowedIds.indexOf(userId) + if (isLast) current.allowedIds.size else 0
        val sharing = platform.wait(turn * SHARE_DELAY_MS + SETTLE_MS).then {
            runtime.isSharing = false
            promises.all(getGroup(channelId).lacking.map { syncDm(it) })
        }.then { enqueue(channelId) { syncNow(channelId).then { shareNow(channelId) } } }
        inBackground(sharing)
    }

    private fun shareNow(channelId: Long): Promise<Unit> {
        val current = getGroup(channelId).current
        val wanted = getCopies(channelId)
        val copies = if (current == null) emptyMap() else wanted.filterKeys { countAnswer(channelId, getShareName(current, it)) }
        changeGroup(channelId) { copy(lacking = lacking.filter { it !in wanted }) }
        if (current == null || copies.isEmpty()) return done
        return save(channelId).then { post(channelId, shareGroupKey(channelId, userId, current, copies)) }
    }

    /** A linked device asked. It gets the key in one message, and who was let in in another one */
    private fun answerDevice(channelId: Long, keyId: String): Promise<Unit> {
        val group = getGroup(channelId)
        val current = group.current
        if (group.next != null || current == null || current.keyId != keyId || !countAnswer(channelId, "device $keyId")) return done
        return save(channelId)
            .then { postGroupKeys(channelId) }
            .then { post(channelId, shareGroupKey(channelId, userId, current, emptyMap())) }
    }

    private fun noteActive(channelId: Long, message: RawMessage) {
        val isPair = records[channelId]?.group?.pairs?.containsKey(message.senderId) == true
        if (isPair) changePair(channelId, message.senderId) { copy(active = message.id) }
    }

    /** Asks to be let in. That has a public key, so whoever lets the user in can lock the group key for them right away */
    private fun makeJoin(channelId: Long, isWish: Boolean) {
        val group = getGroup(channelId)
        val join = group.join
        val keyId = group.next?.keyId ?: group.current?.keyId ?: group.keys.lastOrNull()?.keyId ?: NO_KEY_ID
        val pending = createInit(Chat(channelId, userId, 0), null, random)
        val next = Join(
            pending = (join?.pending.orEmpty() + pending).takeLast(MAX_JOINS),
            time = now(),
            since = join?.since ?: now(),
            answers = join?.answers.orEmpty(),
            count = if (isWish) 1 else (join?.count ?: 0) + 1,
            bytes = createJoin(channelId, userId, keyId, pending.init, getLocks(channelId, getOtherIds(channelId))),
            keyId = keyId,
        )
        changeGroup(channelId) { copy(join = next) }
    }

    /**
     * Somebody who was removed doesn't ask by themselves, and neither does a device whose user is already in with another one,
     * or that doesn't know which chat to ask
     */
    private fun shouldJoin(channelId: Long): Boolean {
        val group = getGroup(channelId)
        val join = group.join
        val next = group.next
        if (group.isUnclear || next?.allowedIds == null || platform.isOff(channelId)) return false
        if (join != null && join.count >= MAX_JOINS || group.current != null) return false
        val isIn = isReader(group, userId)
        // They used a key that this device lost
        return if (join != null) isIn && next.isLocked && join.keyId != next.keyId else !isIn
    }

    private fun tidyGroup(channelId: Long, memberIds: List<Long>) {
        val group = recordOf(channelId).group ?: return
        val isJoinOver = group.join != null && now() - group.join.time >= MAX_JOIN_MS
        changeGroup(channelId) {
            copy(
                asked = asked.filterKeys { it in memberIds },
                changes = changes.filterKeys { it in memberIds },
                join = if (isJoinOver) join?.copy(pending = emptyList(), answers = emptyList()) else join,
            )
        }
        for (memberId in group.pairs.keys) endReplaced(channelId, memberId)
        if (shouldJoin(channelId)) makeJoin(channelId, false)
    }

    private fun syncDm(partnerId: Long): Promise<Unit> {
        val channelId = getDm(partnerId)
        if (channelId == null || records[channelId]?.dm == null || getRuntime(channelId).isSynced) return done
        return enqueue(channelId) { syncNow(channelId) }
    }

    private fun syncDms(partnerIds: List<Long>) = promises.all(partnerIds.map { syncDm(it) })

    // Reading the chat

    private fun handleDmMessage(channelId: Long, chat: Chat, message: RawMessage) {
        val parsed = parseRaw(message) ?: return
        val isOwn = message.senderId == userId
        if (!isOwn && message.senderId != chat.partnerId) return
        if (!isOwn) change(channelId) { copy(hasPlugin = true) }
        val state = getState(channelId)
        val hadKey = state.session != null

        if (parsed.type == Type.TEXT) {
            if (isOwn) return
            val keyId = readText(parsed.bytes).keyId
            val found = findKey(state, keyId, getTime(message.id)) ?: return
            decryptText(parsed.bytes, found.key, Place(channelId, message.senderId), message.id)
            val result = confirmByUse(state, chat, keyId, message.id, now(), random)
            if (result.state === state) return
            change(channelId) { copy(dm = result.state) }
            onEvents(channelId, chat.partnerId, hadKey, result.events)
            return
        }
        if (parsed.type < 0x10) return

        val result = handle(state, chat, message, now(), random)
        val isNeeded = isOwn && (parsed.type == Type.INIT || parsed.type == Type.REPLY)
        change(channelId) {
            val all = if (isNeeded) lastOf(posted + (message.id to toBase64(parsed.bytes)), MAX_POSTED) else posted
            copy(dm = result.state, posted = all)
        }
        onEvents(channelId, chat.partnerId, hadKey, result.events)
    }

    private fun fetchAll(channelId: Long, after: Long?, found: List<RawMessage> = emptyList()): Promise<List<RawMessage>> =
        platform.fetch(channelId, after, PAGE).then { page ->
            val sorted = page.filter { isAfter(it.id, after) }.sortedWith { a, b -> compareIds(a.id, b.id) }
            val all = found + sorted
            if (after == null || page.size < PAGE || sorted.isEmpty()) {
                promises.resolved(all)
            } else {
                fetchAll(channelId, sorted.last().id, all)
            }
        }

    /** Without a list nobody knows who is in, so this looks for the start of the secure chat */
    private fun isNewGroup(channelId: Long): Boolean {
        val group = recordOf(channelId).group
        return isGroup(channelId) && (group == null || getList(group) == null && group.linked == null && !group.isUnclear)
    }

    /** [isCut]: there are older messages that weren't loaded */
    private class Start(val messages: List<RawMessage>, val isCut: Boolean)

    private fun fetchStart(channelId: Long, found: List<RawMessage> = emptyList()): Promise<Start> {
        val oldest = found.firstOrNull()?.id
        return platform.fetch(channelId, null, PAGE, oldest).then { page ->
            val older = page.filter { oldest == null || isAfter(oldest, it.id) }.sortedWith { a, b -> compareIds(a.id, b.id) }
            val messages = older + found
            val isEncrypted = recordOf(channelId).unknownKeyId != null || messages.any { parseRaw(it) != null }
            val isDone = older.isEmpty() || page.size < PAGE
            val isNeeded = isEncrypted ||
                !isDone && getRuntime(channelId).isSearching && isAfter(messages[0].id, searched[channelId])
            val isCut = !isDone && messages.size >= MAX_START_MESSAGES
            if (isDone || isCut || !isNeeded) promises.resolved(Start(messages, isCut)) else fetchStart(channelId, messages)
        }
    }

    private fun load(channelId: Long): Promise<List<RawMessage>> {
        if (!isNewGroup(channelId)) return fetchAll(channelId, recordOf(channelId).cursor)
        return fetchStart(channelId).map { loaded ->
            val messages = loaded.messages
            // Whoever wrote that much could have made the only chat in there
            val start = if (loaded.isCut) null else findChat(messages, channelId, getUserIds(channelId))
            getRuntime(channelId).start = start
            val isEncrypted = messages.any { parseRaw(it)?.type.let { type -> type == Type.TEXT || type == Type.GROUP_KEY } }
            if (start == null && isEncrypted) changeGroup(channelId) { copy(isSecure = true, isUnclear = true) }
            messages
        }
    }

    /**
     * A device that doesn't know a group looks for a secure chat in there before the first unencrypted message, because the last
     * messages can all be unencrypted. That is done once for each group, and after that only for newer messages
     */
    private fun search(channelId: Long): Promise<Unit> {
        val runtime = getRuntime(channelId)
        val channel = platform.getChannel(channelId)
        val isKnown = records[channelId]?.group?.isSecure == true
        if (channel?.isGroup != true || runtime.isSearched || isKnown || platform.isOff(channelId)) return done
        runtime.isSearching = true
        return syncNow(channelId).always { runtime.isSearching = false }.then {
            runtime.isSearched = true
            val last = channel.lastMessageId
            if (isSecure(channelId) || last == null || searched[channelId] == last) return@then done
            searched = searched + (channelId to last)
            saveAccount()
        }
    }

    /** Only call this inside of [enqueue] */
    private fun syncNow(channelId: Long): Promise<Unit> {
        if (isStopped) return fail("Stopped")
        val channel = platform.getChannel(channelId) ?: return done
        val runtime = getRuntime(channelId)
        runtime.isScheduled = false
        runtime.isSyncing = true
        // Until this worked, the cursor may not move past what is loaded here
        runtime.isSynced = false
        val wasSecure = isSecure(channelId)
        val startedAt = now()

        val result = Promise<Unit>(platform.executor)
        load(channelId).then { messages ->
            syncDms(getSenders(channelId, channel, messages)).then {
                checkRunning()
                handleMessages(channelId, channel, messages, startedAt)
                finishSync(channelId, wasSecure)
            }
        }.whenDone(
            {
                runtime.isSyncing = false
                result.resolve(it)
            },
            {
                runtime.isSyncing = false
                // Something important could be in what wasn't loaded
                runtime.isSynced = false
                retryLater(channelId)
                result.reject(it)
            },
        )
        return result
    }

    /** Group keys are locked with the keys of 1:1 chats, so those have to be up to date */
    private fun getSenders(channelId: Long, channel: Channel, messages: List<RawMessage>): List<Long> {
        val hidden = messages.filter { isHidden(it.text) }
        return when {
            !channel.isGroup -> emptyList()
            // A wish to join shows the keys with all members
            recordOf(channelId).group?.current == null && hidden.isNotEmpty() -> channel.userIds
            else -> hidden.map { it.senderId }.distinct()
        }
    }

    private fun handleMessages(channelId: Long, channel: Channel, messages: List<RawMessage>, startedAt: Long) {
        val runtime = getRuntime(channelId)
        val chat = if (channel.isGroup) null else getChat(channelId, channel.userIds[0])
        for (message in messages) {
            val plain = toPlain(message.text)
            runtime.inFlight.remove(plain)
            runtime.posts.remove(plain)
            try {
                if (chat != null) {
                    handleDmMessage(channelId, chat, message)
                } else {
                    handleGroupMessage(channelId, message, channel.userIds + userId)
                }
            } catch (_: Exception) {
                // Invalid messages change nothing
            }
            change(channelId) { copy(cursor = message.id, active = if (message.senderId == userId) active else message.id) }
            noteActive(channelId, message)
        }
        runtime.start = null
        // Those that should be there by now were deleted
        val inFlight = runtime.inFlight.values.iterator()
        while (inFlight.hasNext()) {
            val time = inFlight.next()
            if (time != null && startedAt - time >= SETTLE_MS) inFlight.remove()
        }
        settleUnknownKey(channelId)
        if (channel.isGroup) tidyGroup(channelId, channel.userIds)
        runtime.isSynced = true
    }

    private fun finishSync(channelId: Long, wasSecure: Boolean): Promise<Unit> {
        val record = recordOf(channelId)
        if (record.dm == null && record.group == null) {
            // Nothing happened here yet, so there is nothing to remember
            records.remove(channelId)
            return done
        }
        val isNew = record.group?.isSecure == true && !wasSecure && record.group.current?.creatorId != userId
        if (isNew) platform.onEvent(channelId, Event.GROUP_SECURED)
        return save(channelId).then { flush(channelId) }.then { applyChanges(channelId) }.then {
            shareCopies(channelId)
            replaceKey(channelId)
            ask(channelId)
        }
    }

    /** If the key wasn't in the chat either, only another device of the user can have it */
    private fun settleUnknownKey(channelId: Long) {
        val unknownKeyId = recordOf(channelId).unknownKeyId ?: return
        change(channelId) { copy(unknownKeyId = null) }
        if (isSecure(channelId) || getKeys(channelId, unknownKeyId, now()).isNotEmpty()) return
        if (!isGroup(channelId)) return change(channelId) { copy(dm = (dm ?: DmState()).copy(isSecure = true)) }
        changeGroup(channelId) { copy(isSecure = true, isUnclear = true, next = next ?: NextKey(0, unknownKeyId, now(), now())) }
    }

    private fun retryLater(channelId: Long) {
        val runtime = getRuntime(channelId)
        if (runtime.failures < MAX_RETRIES) scheduleSync(channelId, RETRY_MS shl minOf(runtime.failures++, 5))
    }

    private fun syncSoon(channelId: Long): Promise<Unit> {
        // Messages that are sent in the meantime have to wait for this
        if (!isStopped) getRuntime(channelId).isScheduled = true
        return enqueue(channelId) { syncNow(channelId) }
    }

    fun sync(channelId: Long) = promises.start { syncSoon(channelId) }

    private fun scheduleSync(channelId: Long, delay: Long = SETTLE_MS) {
        val runtime = getRuntime(channelId)
        if (runtime.isScheduled || isStopped) return
        runtime.isScheduled = true
        inBackground(platform.wait(delay).then { if (runtime.isScheduled) syncSoon(channelId) else done })
    }

    // Posting

    private fun toPlain(text: String) = parse(text)?.let { toBase64(it.bytes) } ?: text

    /** The state has to be saved before this */
    private fun post(channelId: Long, text: String): Promise<Unit> {
        val runtime = getRuntime(channelId)
        val count = runtime.posts[text] ?: 0
        if (isStopped || runtime.inFlight.containsKey(text) || count >= MAX_UNSEEN_POSTS) return done
        runtime.inFlight[text] = null
        val result = Promise<Unit>(platform.executor)
        platform.post(channelId, shorten(text)).whenDone(
            {
                runtime.inFlight[text] = now()
                runtime.posts[text] = count + 1
                scheduleSync(channelId)
                result.resolve(it)
            },
            {
                runtime.inFlight.remove(text)
                result.reject(it)
            },
        )
        return result
    }

    private fun isUnsafe(dm: DmState?, unsafe: List<String>?) =
        unsafe != null && dm?.session != null && dm.session.keyId in unsafe &&
            dm.pending == null && dm.ready == null && dm.offer == null && dm.approval == null

    /** The texts of hidden messages that have to be in the chat */
    private fun getTexts(channelId: Long): List<String> {
        val record = recordOf(channelId)
        if (record.dm != null) return getOutbox(record.dm).map { toText(it) }
        val group = record.group ?: return emptyList()
        val userIds = getOtherIds(channelId)
        val texts = ArrayList<String>()
        if (group.join != null && group.join.pending.isNotEmpty() && group.join.messageId == null) texts.add(toText(group.join.bytes))
        for ((memberId, pair) in group.pairs) {
            if (memberId in userIds) getOutbox(pair.dm).mapNotNullTo(texts) { toPairText(group, memberId, pair, it) }
        }
        return texts
    }

    private fun toPairText(group: GroupChat, memberId: Long, pair: Pair, bytes: ByteArray): String? {
        val proofKeyId = getProvenInit(bytes[MAGIC.size].toInt() and 0xff, bytes)?.let { pair.proofs[it] }
            ?: return createPair(userId, memberId, bytes)
        // Somebody who was removed since then could have made it
        val key = if (proofKeyId in group.proofKeys) group.keys.find { it.keyId == proofKeyId } else null
        return key?.let { createPair(userId, memberId, bytes, it) }
    }

    private fun flush(channelId: Long): Promise<Unit> {
        val runtime = getRuntime(channelId)
        val record = recordOf(channelId)
        if (isUnsafe(record.dm, record.unsafe)) return rotateNow(channelId)
        val memberId = record.group?.pairs.orEmpty().entries.find { isUnsafe(it.value.dm, it.value.unsafe) }?.key
        if (memberId != null) return rotateNow(channelId, memberId)
        return promises.each(getTexts(channelId)) { post(channelId, it) }.map { runtime.failures = 0 }.recover {
            platform.onError(it)
            if (runtime.failures == 0) platform.onEvent(channelId, Event.FAILED)
            retryLater(channelId)
        }
    }

    private fun changeDm(channelId: Long, memberId: Long?, change: (DmState, Chat) -> DmState): Promise<Unit> {
        val channel = platform.getChannel(channelId)
        if (channel == null || channel.isGroup != (memberId != null)) return fail("Not a DM")
        val partnerId = memberId ?: channel.userIds[0]
        val chat = if (memberId != null) getPairChat(channelId, memberId) else getChat(channelId, partnerId)
        val before = getState(channelId, memberId)
        val dm = change(before, chat)
        if (dm === before) return done
        setState(channelId, dm, memberId)
        if (dm.session !== before.session) notifyEvents(channelId, memberId, partnerId, before.session != null, listOf(Event.ESTABLISHED))
        return save(channelId).then { flush(channelId) }
    }

    private fun notifyEvents(channelId: Long, memberId: Long?, partnerId: Long, hadKey: Boolean, events: List<Event>) =
        if (memberId != null) onPairEvents(channelId, memberId, hadKey, events) else onEvents(channelId, partnerId, hadKey, events)

    private fun rotateNow(channelId: Long, memberId: Long? = null) =
        changeDm(channelId, memberId) { state, chat -> rotate(state, chat, random) }

    private fun rotateIfDue(channelId: Long, memberId: Long? = null) =
        if (shouldRotate(getState(channelId, memberId), now())) rotateNow(channelId, memberId) else done

    /** The chat has to be up to date before the user's decision counts */
    private fun decide(channelId: Long, memberId: Long?, change: (DmState, Chat) -> DmState) = promises.start {
        enqueue(channelId) {
            syncNow(channelId).then { changeDm(channelId, memberId, change) }.then { applyChanges(channelId) }.map {
                // Somebody may have waited for the user's answer to get a copy
                if (memberId != null) shareCopies(channelId)
            }
        }
    }

    // Asking for what is missing

    private fun isForPartner(text: String) = readRequest(fromBase64(text)).wanted != Wanted.DEVICE_KEY

    private fun getMissing(channelId: Long): List<Missing> {
        val record = recordOf(channelId)
        if (record.dm != null) {
            return getRequests(record.dm).map { Missing(it, isForPartner(it), if (record.hasPlugin) record.active else null) }
        }
        val group = record.group?.takeIf { it.isSecure } ?: return emptyList()
        val userIds = getOtherIds(channelId)
        val missing = ArrayList<Missing>()
        for ((memberId, pair) in group.pairs) {
            if (memberId !in userIds) continue
            getRequests(pair.dm).mapTo(missing) {
                Missing(createPair(userId, memberId, fromBase64(it)), isForPartner(it), pair.active)
            }
        }

        val next = group.next
        if (getList(group) == null) {
            // Another device of the user may know which chat it is
            if (linkKey == null) return missing
            val wanted = listOfNotNull(group.linked?.keyId ?: next?.keyId) + group.others.map { it.keyId }
            return missing + wanted.map { Missing(createRequest(Wanted.DEVICE_KEY, fromHex(it))) }
        }
        if (next == null || !isReader(group, userId)) return missing
        val fromDevice = createRequest(Wanted.DEVICE_KEY, fromHex(next.keyId))
        val isDeviceAsked = linkKey == null || (record.requests[fromDevice]?.count ?: 0) > 0
        if (linkKey != null) missing.add(Missing(fromDevice))
        if (isDeviceAsked && getLocks(channelId, userIds).isNotEmpty()) {
            missing.add(Missing(createRequest(Wanted.GROUP_KEY, fromHex(next.keyId))))
        }
        return missing
    }

    private fun getDue(channelId: Long): List<String> {
        val requests = recordOf(channelId).requests
        return getMissing(channelId).filter {
            val tries = requests[it.text]
            if (tries == null || tries.count >= MAX_REQUESTS || now() - tries.time < REQUEST_INTERVAL_MS) return@filter false
            !it.isForPartner || it.active != null && isAfter(it.active, tries.since)
        }.map { it.text }
    }

    private fun ask(channelId: Long): Promise<Unit> {
        val record = recordOf(channelId)
        val added = getMissing(channelId).map { it.text }.filter { it !in record.requests }
        if (added.isNotEmpty()) {
            val all = record.requests + added.associateWith { Tries(record.cursor ?: 0, 0, 0) }
            change(channelId) { copy(requests = lastOf(all, MAX_TRACKED)) }
        }
        val runtime = getRuntime(channelId)
        if (getDue(channelId).isNotEmpty() && !runtime.isChecking) {
            runtime.isChecking = true
            val group = record.group
            val delay = when {
                // Linked devices know right away what is missing, and nobody else knows that a copy can't be opened
                group?.linked != null -> 0
                group?.next?.isLocked == true -> SETTLE_MS
                group?.next != null -> GROUP_REQUEST_DELAY_MS
                else -> REQUEST_DELAY_MS
            }
            val asking = platform.wait(delay).then { enqueue(channelId) { syncNow(channelId).then { askNow(channelId) } } }
            inBackground(asking.always { runtime.isChecking = false })
        }
        return if (added.isEmpty()) done else save(channelId)
    }

    private fun askNow(channelId: Long): Promise<Unit> {
        val due = getDue(channelId)
        if (due.isEmpty() || isStopped) return done
        // If the partner never got it, it has to be posted again instead
        val ids = if (isGroup(channelId)) {
            getGroup(channelId).pairs.values.filter { it.active != null && getRequests(it.dm).isNotEmpty() }.flatMap { it.posted.keys }
        } else {
            recordOf(channelId).posted.keys.toList()
        }
        return promises.all(ids.map { platform.exists(channelId, it) }).then { exist ->
            val deleted = ids.filterIndexed { i, _ -> !exist[i] }
            if (deleted.isNotEmpty()) return@then repost(channelId, deleted)
            change(channelId) {
                copy(
                    requests = requests.mapValues { (text, tries) ->
                        if (text in due) tries.copy(count = tries.count + 1, time = now()) else tries
                    },
                )
            }
            save(channelId).then { promises.each(due) { post(channelId, it) } }.map { }
        }
    }

    private fun repost(channelId: Long, ids: List<Long>): Promise<Unit> {
        fun update(dm: DmState, posted: Map<Long, String>) =
            ids.fold(dm) { state, id -> posted[id]?.let { handleDeleted(state, it) } ?: state }

        val record = recordOf(channelId)
        if (record.group != null) {
            changeGroup(channelId) {
                copy(
                    pairs = pairs.mapValues { (_, pair) ->
                        pair.copy(dm = update(pair.dm, pair.posted), posted = pair.posted.filterKeys { it !in ids })
                    },
                    join = if (join?.messageId in ids) join?.copy(messageId = null) else join,
                )
            }
        } else {
            change(channelId) { copy(dm = dm?.let { update(it, posted) }, posted = posted.filterKeys { it !in ids }) }
        }
        return save(channelId).then { flush(channelId) }
    }

    private fun isPostedHere(channelId: Long, messageId: Long): Boolean {
        val record = records[channelId] ?: return false
        val group = record.group
        return messageId in record.posted ||
            group != null && (group.join?.messageId == messageId || group.pairs.values.any { messageId in it.posted })
    }

    // Sending

    private fun count(channelId: Long, memberId: Long? = null) {
        if (recordOf(channelId).group != null && memberId == null) return changeGroup(channelId) { copy(messages = messages + 1) }
        val dm = getState(channelId, memberId)
        setState(channelId, dm.copy(messages = dm.messages + 1), memberId)
    }

    private fun isInFlight(channelId: Long, type: Int) = getRuntime(channelId).inFlight.keys.any { parse(it)?.type == type }

    /** Members who have the newest key but are out or not in the Discord group anymore */
    private fun getLeft(channelId: Long): List<Long> {
        val group = getGroup(channelId)
        val userIds = platform.getChannel(channelId)?.userIds ?: return emptyList()
        if (!isActive(group, userId)) return emptyList()
        return group.current?.allowedIds.orEmpty().filter { it != userId && (it in group.out || it !in userIds) }
    }

    /** What the user decided that isn't part of a key yet */
    private fun getOpenChanges(channelId: Long) = getGroup(channelId).changes.filter { (memberId, change) ->
        change.keyId == null && (!change.isLetIn || getLock(channelId, memberId) != null)
    }

    private fun getNewList(channelId: Long, userIds: List<Long>): List<Long>? {
        val group = getGroup(channelId)
        val allowed = getAllowed(group, userId, userIds + userId, now()) ?: return null
        val list = getList(group).orEmpty()
        // Letting in somebody who is on the list needs a key without them first. Otherwise nobody else could see that it is a new decision
        return getOpenChanges(channelId).entries.fold(allowed) { ids, (memberId, change) ->
            if (change.isLetIn && memberId !in list) addId(ids, memberId) else ids.filter { it != memberId }
        }
    }

    /** [isStart]: without the key from before. If the user gives up another chat for this one, it has to count here whatever others do */
    private fun makeGroupKey(channelId: Long, allowedIds: List<Long>, isStart: Boolean = false): Promise<Unit> {
        val userIds = platform.getChannel(channelId)?.userIds ?: return fail("This chat isn't loaded")
        if (userIds.size >= MAX_MEMBERS) return fail("Too many members")
        val runtime = getRuntime(channelId)
        if (runtime.unseenKeys >= MAX_UNSEEN_POSTS) return fail("The new group key isn't in the chat")
        runtime.unseenKeys++

        val locks = getLocks(channelId, allowedIds)
        val group = getGroup(channelId)
        val replaces = if (isStart) null else getReplaced(group)
        val created = createGroupKey(channelId, userId, userIds, allowedIds, locks, replaces, random)
        val session = created.session
        val ofPairs = ArrayList<Long>()
        for (memberId in locks.keys) {
            val dmId = getSecureDm(channelId, memberId)?.id
            if (dmId == null) {
                count(channelId, memberId)
                ofPairs.add(memberId)
            } else {
                count(dmId)
                inBackground(enqueue(dmId) { if (shouldRotate(getState(dmId), now())) rotateNow(dmId) else save(dmId) })
            }
        }
        val isOther = isStart && (group.isUnclear || group.next != null || group.current != null)
        changeGroup(channelId) { copy(made = (made + session).takeLast(MAX_REQUESTS), restart = if (isOther) session.keyId else null) }
        // Linked devices can't open the copies for others, so they get it like this
        val forDevices = linkKey?.let {
            val key = GroupKey(session.epoch, session.keyId, session.secret, 0)
            createDevicesMessage(it, userId, channelId, getGroupEntries(listOf(key), session), random)
        }
        return save(channelId)
            .then { post(channelId, created.text) }
            .then { if (forDevices != null) post(channelId, forDevices) else done }
            .map {
                val due = ofPairs.filter { shouldRotate(getState(channelId, it), now()) }
                if (due.isNotEmpty()) inBackground(enqueue(channelId) { promises.each(due) { rotateIfDue(channelId, it) } })
            }
    }

    /**
     * Nobody who is in could give this device a copy of the newest key, or open one that it makes. Only asking to be let in again
     * helps. Somebody who didn't confirm an answer may never have used it
     */
    private fun isStuck(channelId: Long): Boolean {
        val group = getGroup(channelId)
        val usable = getList(group).orEmpty().filter { canFollow(group, it) && !isWaiting(channelId, it) }
        return group.next != null && getLocks(channelId, usable).isEmpty()
    }

    private fun settle(channelId: Long) = platform.wait(SETTLE_MS).then { syncNow(channelId) }

    /** Why this device can't make or use a key for the group, as far as it knows now */
    private fun getGroupProblem(channelId: Long, userIds: List<Long>): SendKey? {
        val group = getGroup(channelId)
        if (getGroupState(channelId) == GroupState.CHOOSE) return SendKey.Blocked
        if (getNewList(channelId, userIds) == null) {
            val isIn = if (getList(group) != null) isReader(group, userId) else group.linked != null
            return if (isIn) SendKey.NoCopy else SendKey.NotLetIn
        }
        return if (isStuck(channelId)) SendKey.NoCopy else null
    }

    private fun prepareGroup(channelId: Long, attempts: Int = 3): Promise<SendKey> {
        val userIds = platform.getChannel(channelId)?.userIds
        check(userIds != null) { "This chat isn't loaded" }
        return syncDms(userIds).then {
            val problem = getGroupProblem(channelId, userIds)
            if (problem != null) return@then promises.resolved(problem)
            val group = getGroup(channelId)
            // This can be only the user. Whoever is let in later can get the older messages too
            val allowed = getNewList(channelId, userIds)!!
            val current = group.current
            val isDue = now() - group.since >= ROTATE_AFTER_MS || group.messages >= ROTATE_AFTER_MESSAGES
            val isSame = current != null && allowed.containsAll(current.allowedIds) &&
                current.memberIds.size == userIds.size + 1 && current.memberIds.containsAll(userIds)
            if (current != null && group.next == null && !group.isStale && !isDue && isSame && getOpenChanges(channelId).isEmpty()) {
                return@then promises.resolved(SendKey.Key(current))
            }
            check(attempts > 0) { "The new group key isn't in the chat" }
            (if (isInFlight(channelId, Type.GROUP_KEY)) done else makeGroupKey(channelId, allowed))
                .then { settle(channelId) }
                .then { prepareGroup(channelId, attempts - 1) }
        }
    }

    /**
     * The first key of a group, where everybody is in that the user has a key with.
     * Or a new start for somebody who isn't in, which the others can ask to join
     */
    private fun startGroup(channelId: Long, wasSecure: Boolean): Promise<Unit> {
        val userIds = platform.getChannel(channelId)?.userIds ?: return fail("This chat isn't loaded")
        return syncDms(userIds).then {
            val group = getGroup(channelId)
            if (group.next == null && isReader(group, userId)) return@then prepareGroup(channelId).map { }
            // Somebody else was faster, so now this is about joining them
            if (!wasSecure && isSecure(channelId)) return@then done
            // The others think that the user can read this chat
            check(canStart(channelId)) { "The user is in this chat already, and can ask to be let in with this device" }
            getRuntime(channelId).unseenKeys = 0
            // If there was a secure chat here before, somebody could have been removed from it
            val allowedIds = if (wasSecure) emptyList() else getLocks(channelId, userIds).keys.toList()
            makeGroupKey(channelId, listOf(userId) + allowedIds, true).then { settle(channelId) }.map {
                check(recordOf(channelId).group?.isSecure == true) { "The group key isn't in the chat" }
            }
        }
    }

    /**
     * Somebody who left or was removed can read until there is a new key, so this doesn't wait for the next message.
     * Like with copies, only one member does it
     */
    private fun replaceKey(channelId: Long) {
        val runtime = getRuntime(channelId)
        val left = getLeft(channelId)
        if (runtime.isReplacing || left.isEmpty()) return
        runtime.isReplacing = true
        val turn = getGroup(channelId).current?.allowedIds.orEmpty().filter { it !in left }.indexOf(userId)
        // Linked devices have the same turn
        val delay = turn * SHARE_DELAY_MS + SETTLE_MS + if (linkKey != null) (random(1)[0].toInt() and 0xff) * 10L else 0
        val replacing = platform.wait(delay).then { enqueue(channelId) { syncNow(channelId).then { replaceNow(channelId) } } }
        inBackground(replacing.always { runtime.isReplacing = false })
    }

    private fun replaceNow(channelId: Long): Promise<Unit> {
        val allowed = platform.getChannel(channelId)?.let { getNewList(channelId, it.userIds) }
        val isMade = isInFlight(channelId, Type.GROUP_KEY) || getRuntime(channelId).unseenKeys >= MAX_UNSEEN_POSTS
        return if (allowed == null || getLeft(channelId).isEmpty() || isMade) done else makeGroupKey(channelId, allowed)
    }

    /** Members that somebody else let in, and that the user has no key with yet */
    private fun getStrangers(channelId: Long): List<Long> {
        val userIds = getOtherIds(channelId)
        val group = getGroup(channelId)
        val current = group.current
        if (current == null || !isActive(group, userId) || current.keyId !in group.proofKeys) return emptyList()

        fun isBusy(memberId: Long): Boolean {
            val pair = group.pairs[memberId] ?: return false
            val dm = pair.dm
            if (pair.waiting != null || dm.offer != null || dm.ready != null) return true
            val proofKeyId = dm.pending?.takeIf { isFresh(it.base) }?.let { pair.proofs[toHex(hashInit(it.init))] }
            return proofKeyId != null && proofKeyId in group.proofKeys && now() - pair.startedAt < RESTART_MS
        }
        val strangers = current.allowedIds.filter {
            it in userIds && isReader(group, it) && getMemberKey(channelId, it) == null && getSecureDm(channelId, it) == null
        }
        val free = strangers.filter { !isBusy(it) }
        return free.take(maxOf(MAX_INTRODUCTIONS - strangers.size + free.size, 0))
    }

    private fun introduce(channelId: Long): Promise<Unit> {
        val keyId = getGroup(channelId).current?.keyId
        val strangers = getStrangers(channelId)
        if (keyId == null || strangers.isEmpty()) return done
        for (memberId in strangers) {
            val dm = start(getState(channelId, memberId), getPairChat(channelId, memberId), random)
            val init = dm.pending?.init ?: continue
            changePair(channelId, memberId) {
                copy(dm = dm, startedAt = now(), proofs = lastOf(proofs + (toHex(hashInit(init)) to keyId), MAX_PROOFS))
            }
        }
        return save(channelId).then { flush(channelId) }
    }

    private fun shareHistory(channelId: Long): Promise<Unit> {
        val group = getGroup(channelId)
        val current = group.current
        if (current == null || !isActive(group, userId) || isInFlight(channelId, Type.GROUP_HISTORY)) return done
        for ((memberId, change) in group.changes) {
            if (change.keyId != current.keyId || !change.withHistory || change.isShared) continue
            val lock = getLock(channelId, memberId) ?: continue
            val older = group.keys.filter { it.until != 0L }
            if (older.isEmpty() || !countAnswer(channelId, "history $memberId ${current.keyId}")) {
                changeGroup(channelId) { copy(changes = changes + (memberId to change.copy(isShared = true))) }
                return save(channelId).then { shareHistory(channelId) }
            }
            return save(channelId).then { post(channelId, createHistory(channelId, userId, memberId, lock, older, random)) }
        }
        return done
    }

    /** Makes what the user decided about members part of the chat, also if somebody else made a key that doesn't know about it */
    private fun applyChanges(channelId: Long): Promise<Unit> {
        val channel = platform.getChannel(channelId)?.takeIf { it.isGroup } ?: return done
        if (getGroup(channelId).changes.isEmpty() || isInFlight(channelId, Type.GROUP_KEY)) return done
        val allowed = getNewList(channelId, channel.userIds)
        val applying = if (getOpenChanges(channelId).isEmpty()) {
            shareHistory(channelId)
        } else {
            if (allowed == null || isStuck(channelId) || getRuntime(channelId).unseenKeys >= MAX_UNSEEN_POSTS) return done
            makeGroupKey(channelId, allowed)
        }
        return applying.recover {
            platform.onError(it)
            retryLater(channelId)
        }
    }

    private fun decideMember(channelId: Long, memberId: Long, getChange: () -> Change) = promises.start {
        syncDms(getOtherIds(channelId)).then {
            enqueue(channelId) {
                syncNow(channelId).then {
                    check(isActive(getGroup(channelId), userId)) { "The user isn't in this group" }
                    val change = getChange()
                    getRuntime(channelId).unseenKeys = 0
                    changeGroup(channelId) { copy(changes = changes + (memberId to change)) }
                    save(channelId).then { flush(channelId) }.then { applyChanges(channelId) }
                }
            }
        }
    }

    /**
     * Whether letting them in makes a new key with the one in their wish. Also if an exchange with them was started,
     * because without a group key they can't answer that
     */
    private fun needsNewKey(channelId: Long, memberId: Long): Boolean {
        val asked = getGroup(channelId).asked[memberId] ?: return false
        if (!asked.hasKey) return true
        return getLock(channelId, memberId) == null && getSecureDm(channelId, memberId) == null &&
            getState(channelId, memberId).offer == null
    }

    /**
     * Nobody has to be online for this: the wish to join has a public key, and the answer to it is enough to lock the group key.
     * [wish] is the one that the user saw, because another one could come from somebody else
     */
    fun letIn(channelId: Long, memberId: Long, withHistory: Boolean, wish: String? = null): Promise<Unit> {
        val seen = wish ?: getGroup(channelId).asked[memberId]?.hash
        return decideMember(channelId, memberId) {
            val asked = getGroup(channelId).asked[memberId]
            check(asked?.hash == seen) { ASKED_AGAIN }
            if (asked?.hasDmKey == true) {
                // They don't use the one that the user let in instead
                changePair(channelId, memberId) { copy(replacesDm = null) }
            } else if (asked != null && needsNewKey(channelId, memberId)) {
                val chat = getPairChat(channelId, memberId)
                val message = RawMessage(asked.messageId, memberId, toText(asked.init))
                var state = handle(getState(channelId, memberId), chat, message, now(), random).state
                val offer = state.offer
                if (offer is Offer.New && offer.hash == asked.hash) state = accept(state, chat, offer, now(), random)
                changePair(channelId, memberId) { copy(dm = state, replacesDm = getDmKeyId(memberId)) }
            }
            checkNotNull(getLock(channelId, memberId)) { "There is no key with this member" }
            Change(isLetIn = true, withHistory = withHistory)
        }
    }

    // What the user sees

    private fun getExchange(channelId: Long, memberId: Long): Exchange? {
        val secure = getSecureDm(channelId, memberId)
        if (secure != null) return Exchange(secure.id, null, secure.dm)
        return recordOf(channelId).group?.pairs?.get(memberId)?.let { Exchange(channelId, memberId, it.dm) }
    }

    /** Codes are only about the key that group keys are locked with. It can be a newer one than that of the session, until they confirm it */
    private fun canCompare(channelId: Long, memberId: Long): Boolean {
        val keyId = getExchange(channelId, memberId)?.dm?.session?.keyId
        return keyId != null && getLock(channelId, memberId)?.keyId == keyId
    }

    /** Somebody else could pretend to be them with a new key */
    private fun hadKey(channelId: Long, memberId: Long) =
        listOf(getDm(memberId)?.let { records[it]?.dm }, getState(channelId, memberId)).any {
            it != null && (it.session != null || it.history.isNotEmpty() || it.replies.isNotEmpty())
        }

    private fun getMemberState(channelId: Long, memberId: Long): MemberState {
        val group = getGroup(channelId)
        val change = group.changes[memberId]
        val asked = group.asked[memberId]
        val isIn = isReader(group, memberId)
        return when {
            change != null && change.keyId == null -> if (change.isLetIn) MemberState.JOINING else MemberState.LEAVING
            asked != null && !asked.isIgnored ->
                if (needsNewKey(channelId, memberId) && hadKey(channelId, memberId)) MemberState.ASKS_AGAIN else MemberState.ASKS
            // If it's stale, somebody else may still have the group key
            isIn && group.next != null && !(group.current != null && canFollow(group, memberId)) -> MemberState.LISTED
            isIn -> {
                val isVerified = canCompare(channelId, memberId) && getExchange(channelId, memberId)?.dm?.isVerified == true
                if (!group.isStale && isVerified) MemberState.VERIFIED else MemberState.IN
            }
            asked != null -> MemberState.IGNORED
            memberId in group.withPlugin || getLock(channelId, memberId) != null ||
                getDm(memberId)?.let { records[it]?.hasPlugin } == true -> MemberState.PLUGIN
            else -> MemberState.NONE
        }
    }

    /** They didn't confirm the answer to their wish to join yet */
    private fun isWaiting(channelId: Long, memberId: Long): Boolean {
        val keyId = getLock(channelId, memberId)?.keyId ?: return false
        return getExchange(channelId, memberId)?.dm?.replies.orEmpty().values.any { it.isMine && it.session.keyId == keyId }
    }

    private fun getGroupState(channelId: Long): GroupState {
        val group = getGroup(channelId)
        val next = group.next
        // They may still be finishing an exchange
        val canWait = group.current != null && next != null && now() - next.since < COPY_WAIT_MS
        return when {
            !group.isSecure -> GroupState.NONE
            getList(group) == null ->
                if (group.linked != null) GroupState.NO_COPY else if (group.isUnclear) GroupState.OUT else GroupState.LOST
            !isReader(group, userId) -> if (group.current != null) GroupState.REMOVED else GroupState.OUT
            mustChoose(group) -> GroupState.CHOOSE
            next == null -> GroupState.IN
            else -> if (canWait || !isStuck(channelId)) GroupState.NO_COPY else GroupState.LOST
        }
    }

    /** Whoever has the key for this device may never be online again, so the user doesn't have to wait for it */
    private fun canAsk(channelId: Long): Boolean {
        val next = getGroup(channelId).next
        return when (getGroupState(channelId)) {
            GroupState.OUT, GroupState.REMOVED, GroupState.LOST -> true
            GroupState.NO_COPY -> next?.allowedIds != null && now() - next.since >= ASK_AGAIN_MS
            else -> false
        }
    }

    /**
     * Somebody who is in one of the chats already would only make one that the others don't see,
     * unless nobody in there has the key anymore
     */
    private fun canStart(channelId: Long): Boolean {
        val group = getGroup(channelId)
        val isIn = isReader(group, userId) || getOthers(channelId).any { userId in it.allowedIds }
        return !isIn || !isActive(group, userId) && group.join != null && now() - group.join.since >= NO_ANSWER_MS
    }

    private fun getOthers(channelId: Long): List<OtherChat> {
        val group = getGroup(channelId)
        val userIds = getUserIds(channelId)

        // Nobody else is in the one that the user only started
        fun isLeft(chat: OtherChat) = chat.allowedIds.size == 1 && group.keys.any { it.keyId == chat.keyId }
        if (getGroupState(channelId) == GroupState.CHOOSE) return group.others.filter { it.isUndecided }
        return group.others.filter { it.makerId in userIds && !isReader(group, it.makerId) && !isLeft(it) }
    }

    fun getGroupView(channelId: Long): GroupView {
        val group = getGroup(channelId)
        val userIds = getOtherIds(channelId)
        val list = getList(group)
        val state = getGroupState(channelId)

        fun inGroup(ids: List<Long>) = ids.filter { it == userId || it in userIds }
        return GroupView(
            state = state,
            canAsk = canAsk(channelId),
            hasAsked = group.join?.pending.orEmpty().isNotEmpty(),
            hasChat = list != null && state != GroupState.CHOOSE,
            canStart = canStart(channelId),
            others = getOthers(channelId).map { OtherView(it.keyId, it.makerId, inGroup(it.allowedIds)) },
            memberIds = inGroup(list.orEmpty()),
            members = userIds.map { id ->
                val key = getMemberKey(channelId, id)
                Member(
                    id = id,
                    state = getMemberState(channelId, id),
                    exchange = getExchange(channelId, id),
                    canLetIn = isActive(group, userId) && (needsNewKey(channelId, id) || getLock(channelId, id) != null),
                    wish = group.asked[id]?.hash,
                    isWaiting = isWaiting(channelId, id),
                    isConnected = key != null,
                    isUnsafe = key?.isUnsafe == true,
                    canCompare = canCompare(channelId, id),
                )
            },
        )
    }

    fun getAttention(channelId: Long): Attention {
        val record = recordOf(channelId)
        val group = record.group ?: return Attention(0, record.dm?.offer != null)
        val userIds = getOtherIds(channelId)
        val waiting = userIds.count { id ->
            val asked = group.asked[id]
            val change = group.changes[id]
            asked != null && !asked.isIgnored && !(change != null && change.keyId == null)
        }
        val hasWarning = getGroupState(channelId) == GroupState.CHOOSE ||
            group.isSecure && userIds.any { getExchange(channelId, it)?.dm?.offer != null }
        val canAnswer = isActive(group, userId)
        return Attention(if (canAnswer) waiting else 0, hasWarning, canAnswer && getGroupView(channelId).isSplit)
    }

    /** Finds what came in chats that this device doesn't know yet, for example a group that was encrypted while Discord was closed */
    private fun checkNewChats(): Promise<Unit> {
        val oldest = toSnowflake(now() - NEW_CHAT_MS)
        val since = checked?.takeIf { isAfter(it, oldest) } ?: oldest
        val found = LinkedHashMap<Long, Long>()
        for (id in platform.getChannelIds()) {
            val last = platform.getChannel(id)?.lastMessageId ?: continue
            if (!records.containsKey(id) && isAfter(last, since) && live[id] != last) found[id] = last
            if (found.size == MAX_NEW_CHATS) break
        }
        if (found.isEmpty() || isStopped) return done
        val newest = found.values.fold(since) { id, last -> if (isAfter(last, id)) last else id }
        return promises.each(found.keys.toList()) { id -> syncSoon(id).then { platform.wait(SETTLE_MS) } }.then {
            if (isStopped) return@then done
            checked = newest
            saveAccount()
        }
    }

    /** Whether somebody writes with a key that this device should have */
    private fun isNewKey(record: ChatRecord, text: String): Boolean {
        val message = readTextKey(text) ?: return false
        if (record.dm != null) return record.dm.replies.values.any { it.session.keyId == message.keyId }
        val current = record.group?.current ?: return false
        return message.epoch > current.epoch && message.keyId !in record.group.seen
    }

    /** What [prepareSend] would refuse right now. It may know more after it read the newest messages */
    fun getProblem(channelId: Long): SendKey? {
        val channel = platform.getChannel(channelId)
        if (channel?.isGroup != true) return SendKey.Blocked.takeIf { getSendKey(getState(channelId)) == it }
        return if (isSecure(channelId)) getGroupProblem(channelId, channel.userIds) else null
    }

    /** Whether [prepareSend] knows the key already, so that nobody has to wait for it */
    fun isUpToDate(channelId: Long): Boolean {
        val channel = platform.getChannel(channelId)
        val runtime = runtimes[channelId]
        if (channel == null || isStopped || runtime?.isScheduled == true || runtime?.isSyncing == true) return false
        if (isSecure(channelId) || records.containsKey(channelId)) return runtime?.isSynced == true
        return !channel.isGroup || runtime?.isSearched == true
    }

    /** The key to send with. It makes sure that the chat is up to date, and starts a new exchange if it is time for one */
    fun prepareSend(channelId: Long): Promise<SendKey> = promises.start {
        val runtime = getRuntime(channelId)
        val channel = platform.getChannel(channelId)
        if (channel == null) {
            check(!isSecure(channelId)) { "This chat isn't loaded" }
            return@start promises.resolved(SendKey.None)
        }
        val mustSearch = channel.isGroup && !runtime.isSearched && !isSecure(channelId) && !platform.isOff(channelId)
        if (!records.containsKey(channelId) && !mustSearch && !runtime.isScheduled && !runtime.isSyncing) {
            return@start promises.resolved(SendKey.None)
        }
        enqueue(channelId) {
            (if (mustSearch) search(channelId) else done)
                .then { if (runtime.isSynced && !runtime.isScheduled) done else syncNow(channelId) }
                .then {
                    if (!channel.isGroup) return@then promises.resolved(getSendKey(getState(channelId)))
                    runtime.unseenKeys = 0
                    if (recordOf(channelId).group?.isSecure == true) prepareGroup(channelId) else promises.resolved(SendKey.None)
                }.map { key ->
                    checkRunning()
                    // The message doesn't have to wait for this
                    if (key is SendKey.Key) keepUp(channelId, channel.isGroup)
                    key
                }
        }
    }

    private fun keepUp(channelId: Long, isGroup: Boolean) {
        if (isGroup) {
            if (getStrangers(channelId).isNotEmpty()) inBackground(enqueue(channelId) { introduce(channelId) })
        } else if (shouldRotate(getState(channelId), now())) {
            inBackground(enqueue(channelId) { rotateIfDue(channelId) })
        }
    }

    private fun countSent(channelId: Long) = inBackground(
        promises.start {
            count(channelId)
            enqueue(channelId) { save(channelId) }
        },
    )

    /** Encrypts for a key from [prepareSend]. [editedId] is 0 for new messages */
    fun encrypt(channelId: Long, text: String, key: MessageKey, editedId: Long = 0): String {
        countSent(channelId)
        return encryptText(text, now(), key, Place(channelId, userId), random, editedId)
    }

    fun startFile(channelId: Long, key: MessageKey): FileKey {
        countSent(channelId)
        return startFile(key, Place(channelId, userId))
    }

    // Reading messages

    /**
     * What members shared can be wrong, so there can be several keys with one id. First the one that a message was decrypted with.
     * [time] is when the message was sent or last edited
     */
    private fun getKeys(channelId: Long, keyId: String, time: Long): List<ReadKey> {
        val record = recordOf(channelId)
        if (record.dm != null) return listOfNotNull(findKey(record.dm, keyId, time)?.let { ReadKey(it.key, it.isOutdated) })
        val (first, others) = record.group?.keys.orEmpty().filter { it.keyId == keyId }.partition { it.secret in proven }
        return (first + others).map { ReadKey(it, it.until > 0 && time > it.until + WRONG_TIME_MS, it.sharedBy) }
    }

    /** [time] is when it was sent or last edited. Returns null if the text isn't a message of this version */
    fun read(channelId: Long, message: RawMessage, time: Long): ReadResult? {
        val parsed = parse(message.text) ?: return null
        if (parsed.type >= 0x10) return ReadResult.Failed(Problem.HIDDEN)
        if (parsed.type != Type.TEXT) return ReadResult.Failed(Problem.NEWER)
        return try {
            val sealed = readText(parsed.bytes)
            val keys = getKeys(channelId, sealed.keyId, time)
            if (keys.isEmpty()) return ReadResult.Failed(Problem.MISSING)
            for (found in keys) {
                val result = tryDecrypt(parsed.bytes, found.key, Place(channelId, message.senderId), message.id) ?: continue
                if (found.sharedBy != null) proven.add(found.key.secret)
                return ReadResult.Text(
                    text = result.text,
                    time = result.time,
                    epoch = sealed.epoch,
                    keyId = sealed.keyId,
                    isOutdated = found.isOutdated,
                    isWrongTime = time - result.time > WRONG_TIME_MS || result.time - time > WRONG_TIME_MS,
                    isCopy = isCopy(toHex(sealed.sealed.copyOf(NONCE_BYTES)), message),
                    sharedBy = found.sharedBy,
                )
            }
            ReadResult.Failed(Problem.INVALID)
        } catch (_: Exception) {
            ReadResult.Failed(Problem.INVALID)
        }
    }

    private fun tryDecrypt(bytes: ByteArray, key: MessageKey, place: Place, messageId: Long) = try {
        decryptText(bytes, key, place, messageId)
    } catch (_: Exception) {
        null
    }

    private fun isCopy(nonce: String, message: RawMessage) = synchronized(nonces) {
        val first = nonces[nonce]
        if (first == null || isAfter(first, message.id)) nonces[nonce] = message.id
        if (nonces.size > MAX_NONCES) nonces.remove(nonces.keys.first())
        // Own messages have another id until they are sent
        message.senderId != userId && first != null && isAfter(message.id, first)
    }

    /** [head] are the first bytes of the file. Returns null if it isn't of this version */
    fun openFile(channelId: Long, senderId: Long, head: ByteArray, time: Long): OpenedFile? {
        val header = readFileHeader(head) ?: return null
        val found = getKeys(channelId, header.keyId, time).firstOrNull() ?: return OpenedFile(null, header.epoch, header.keyId, false, null)
        return OpenedFile(startFile(found.key, Place(channelId, senderId)), header.epoch, header.keyId, found.isOutdated, found.sharedBy)
    }

    /** Whether the user compared codes with this person. Those of a group are about everybody in it */
    fun isVerified(channelId: Long, memberId: Long) = if (isGroup(channelId)) {
        getGroupView(channelId).members.any { it.id == memberId && it.state == MemberState.VERIFIED }
    } else {
        records[channelId]?.dm?.isVerified == true
    }

    /** Whether new messages are encrypted with this key. Groups verify people, whatever key they use */
    fun isCurrentKey(channelId: Long, keyId: String) = isGroup(channelId) || records[channelId]?.dm?.session?.keyId == keyId

    /** Whether an unencrypted message of this time should have been encrypted */
    fun isUnexpectedlyPlain(channelId: Long, time: Long): Boolean {
        val record = recordOf(channelId)
        return record.isSecure && record.secureSince != null && time > record.secureSince
    }

    // Own devices

    val hasLinkKey get() = linkKey != null

    private fun saveAccount() = platform.saveAccount(Account(linkKey, checked, searched))

    private fun setLinkKey(key: ByteArray): Promise<Unit> {
        linkKey = key
        return saveAccount()
    }

    /** Makes sure that there is a key for the user's devices */
    fun prepareLink() = promises.start { if (linkKey == null) setLinkKey(random(32)) else done }

    /** Without some old keys if it is for QR codes, because those have to be scanned quickly */
    fun getTransfer(isForQr: Boolean = false): Promise<Transfer> = promises.start {
        val chats = records.entries.flatMap { (channelId, record) -> getTransferChats(channelId, record) }
        val count = if (isForQr && chats.isNotEmpty()) maxOf(MAX_QR_KEYS / chats.size, 1) else Int.MAX_VALUE
        val limited = chats.map { TransferChat(it.channelId, it.partnerId, it.entries.takeLast(count)) }
        promises.resolved(Transfer(linkKey, userId, now(), limited))
    }

    private fun getTransferChats(channelId: Long, record: ChatRecord): List<TransferChat> {
        if (record.dm?.isSecure == true) {
            val partnerId = platform.getChannel(channelId)?.userIds?.firstOrNull() ?: record.partnerId ?: return emptyList()
            return listOf(TransferChat(channelId, partnerId, getEntries(record.dm)))
        }
        val group = record.group?.takeIf { it.isSecure } ?: return emptyList()
        val entries = getGroupEntries(group.keys, if (group.next == null) group.current else null)
        val pairs = group.pairs.filterValues { it.dm.isSecure }.map { (partnerId, pair) ->
            TransferChat(channelId, partnerId, getEntries(pair.dm))
        }
        return listOf(TransferChat(channelId, 0, entries)) + pairs
    }

    private fun toEntry(key: GroupKey) = Entry(
        kind = EntryKind.READ_ONLY,
        isVerified = false,
        epoch = key.epoch,
        keyId = key.keyId,
        previous = NO_KEY_ID,
        until = if (key.until == 0L) now() else key.until,
        secret = key.secret,
        isShared = key.sharedBy != null,
    )

    /** [current] is only for devices that can send with it */
    private fun getGroupEntries(keys: List<GroupKey>, current: GroupSession?): List<Entry> {
        val readable = keys.map { toEntry(it) }
        if (current == null) return readable
        return readable + Entry(EntryKind.GROUP, false, current.epoch, current.keyId, NO_KEY_ID, 0, current.key)
    }

    private fun postGroupKeys(channelId: Long): Promise<Unit> {
        val group = getGroup(channelId)
        val linkKey = linkKey
        if (group.keys.isEmpty() || linkKey == null) return done
        val entries = getGroupEntries(group.keys, if (group.next == null) group.current else null).takeLast(MAX_ENTRIES)
        return post(channelId, createDevicesMessage(linkKey, userId, channelId, entries, random))
    }

    /** Takes the keys of QR codes or a backup. The user has to agree to this first */
    fun importTransfer(transfer: Transfer): Promise<Unit> = promises.start {
        check(transfer.userId == userId) { "These keys are from another account" }
        val isBackup = transfer.linkKey == null
        (if (transfer.linkKey == null) done else setLinkKey(transfer.linkKey))
            .then { promises.all(transfer.chats.map { enqueue(it.channelId) { importChat(transfer, it, isBackup) } }) }
            .map {
                if (!isBackup) shareOthers(transfer)
                // A key from a backup is replaced right away
                for (channelId in transfer.chats.map { it.channelId }.distinct()) {
                    inBackground(syncSoon(channelId).then { rotateRestored(channelId) })
                }
            }
    }

    private fun rotateRestored(channelId: Long): Promise<Unit> {
        val memberIds = if (isGroup(channelId)) getGroup(channelId).pairs.keys.toList() else listOf(null)
        return promises.each(memberIds.filter { getState(channelId, it).isRestored }) { memberId ->
            enqueue(channelId) { rotateIfDue(channelId, memberId) }
        }.map { }
    }

    private fun importChat(transfer: Transfer, chat: TransferChat, isBackup: Boolean): Promise<Unit> {
        val channelId = chat.channelId
        val partnerId = chat.partnerId
        // What came before is part of the transfer. The other device's clock can be ahead, and then messages would be skipped
        val until = toSnowflake(minOf(transfer.time, now()))
        val last = platform.getChannel(channelId)?.lastMessageId
        val cursor = if (last != null && isAfter(until, last)) last else until
        val isNew = !records.containsKey(channelId)
        if (isNew) change(channelId) { copy(cursor = cursor) }
        if (partnerId == 0L) {
            // Who wants to join isn't part of it
            if (isNew && !isBackup) {
                change(channelId) {
                    copy(cursor = toSnowflake(getTime(cursor) - CATCH_UP_MS), group = GroupChat(importedUntil = cursor))
                }
            }
            // An old backup would bring back an old key
            addLinkedKeys(channelId, if (isBackup) chat.entries.filter { it.kind != EntryKind.GROUP } else chat.entries)
        } else {
            val memberId = if (isPairOf(transfer, chat)) partnerId else null
            val before = getState(channelId, memberId)
            val result = if (isBackup) {
                restoreBackup(before, chat.entries, transfer.time, now())
            } else {
                handleDeviceKeys(before, chat.entries, transfer.time, now())
            }
            setState(channelId, result.state, memberId)
            if (memberId == null) change(channelId) { copy(partnerId = partnerId) }
            notifyEvents(channelId, memberId, partnerId, before.session != null, result.events)
        }
        return save(channelId)
    }

    /** Gives the other device the keys that only this one has */
    private fun shareOthers(transfer: Transfer) {
        val known = transfer.chats.flatMap { chat -> chat.entries.map { chat.channelId to it.keyId } }.toSet()
        for ((channelId, record) in records) {
            fun isMissing(keys: List<MessageKey>) = keys.any { (channelId to it.keyId) !in known }

            fun share(memberId: Long?) = inBackground(
                enqueue(channelId) { changeDm(channelId, memberId) { state, chat -> shareKeys(state, chat, random) } },
            )
            if (record.dm != null && isMissing(getEntries(record.dm))) share(null)
            val group = record.group ?: continue
            if (isMissing(group.keys)) inBackground(enqueue(channelId) { postGroupKeys(channelId) })
            for ((memberId, pair) in group.pairs) if (isMissing(getEntries(pair.dm))) share(memberId)
        }
    }

    /** Other devices can read everything until all keys were replaced */
    fun unlinkDevices(): Promise<Unit> = promises.start {
        setLinkKey(random(32)).then {
            promises.all(
                records.keys.toList().map { channelId ->
                    enqueue(channelId) {
                        // Without a key it is still saved that there was this, see recover
                        if (recordOf(channelId).dm != null) change(channelId) { copy(unsafe = getKeyIds(dm).orEmpty()) }
                        if (recordOf(channelId).group != null) {
                            changeGroup(channelId) {
                                copy(isStale = true, pairs = pairs.mapValues { (_, pair) -> pair.copy(unsafe = getKeyIds(pair.dm)) })
                            }
                        }
                        save(channelId).then { flush(channelId) }
                    }
                },
            )
        }.map { }
    }

    // What the app tells

    /** Call this with everything that is shown. Somebody who writes encrypted here has a key that this device may have missed */
    fun onShown(channelId: Long, messages: List<RawMessage>) = inBackground(
        promises.start {
            val channel = platform.getChannel(channelId)
            if (channel != null && !isSecure(channelId)) checkShown(channelId, channel, messages)
            done
        },
    )

    private fun checkShown(channelId: Long, channel: Channel, messages: List<RawMessage>) {
        val runtime = getRuntime(channelId)
        if (!runtime.isSearched) inBackground(enqueue(channelId) { search(channelId) })
        // Somebody started while Discord was closed, and this chat wasn't checked because that was long ago
        val isNew = !records.containsKey(channelId) && !runtime.isSynced
        if (isNew && messages.any { isHidden(it.text) }) scheduleSync(channelId)

        val unknownKeyId = messages.mapNotNull { readTextKey(it.text)?.keyId }.find { getKeys(channelId, it, now()).isEmpty() } ?: return
        if (!records.containsKey(channelId) && linkKey != null) {
            val last = channel.lastMessageId ?: messages[0].id
            change(channelId) { copy(cursor = toSnowflake(getTime(last) - CATCH_UP_MS)) }
        }
        // The start of the secure chat may just not be loaded yet
        change(channelId) { copy(unknownKeyId = unknownKeyId) }
        scheduleSync(channelId)
    }

    private fun readTextKey(text: String): SealedText? {
        val message = parse(text)?.takeIf { it.type == Type.TEXT } ?: return null
        return try {
            readText(message.bytes)
        } catch (_: ProtocolException) {
            null
        }
    }

    /** Messages that are sent now. Those that were missed are loaded with [sync] */
    fun onMessage(channelId: Long, message: RawMessage) = inBackground(
        promises.start {
            handleNew(channelId, message)
            done
        },
    )

    private fun handleNew(channelId: Long, message: RawMessage) {
        val record = records[channelId]
        val runtime = getRuntime(channelId)
        val type = parseRaw(message)?.type
        live[channelId] = message.id
        if (message.movedIds != null) {
            if (record?.group != null) scheduleSync(channelId)
            return
        }
        if (type == null && record == null) return
        if (record != null && message.senderId != userId) {
            change(channelId) { copy(active = message.id) }
            noteActive(channelId, message)
            if (type == null || type < 0x10) count(channelId)
            if (runtime.isSynced) inBackground(ask(channelId))
        }
        if (type != null && (type >= 0x10 || record != null && isNewKey(record, message.text))) return scheduleSync(channelId)

        // Later there is less to load
        if (record == null || !runtime.isSynced || runtime.isScheduled) return
        val lastSeen = runtime.lastSeen
        if (lastSeen != null && getTime(message.id) - getTime(lastSeen) < REQUEST_INTERVAL_MS) return
        if (lastSeen != null && isAfter(lastSeen, record.cursor)) change(channelId) { copy(cursor = lastSeen) }
        runtime.lastSeen = message.id
        inBackground(enqueue(channelId) { if (records.containsKey(channelId)) save(channelId) else done })
    }

    fun onDeleted(channelId: Long, messageId: Long) = inBackground(
        promises.start {
            if (isPostedHere(channelId, messageId)) enqueue(channelId) { repost(channelId, listOf(messageId)) } else done
        },
    )

    /** Something may have been missed. Until [onConnected], whatever is sent loads its chat first */
    fun onReconnected() = inBackground(
        promises.start {
            for (runtime in runtimes.values) {
                runtime.isSynced = false
                runtime.isSearched = false
            }
            done
        },
    )

    /** Call this after each connection, because messages could have been missed */
    fun onConnected(): Promise<Unit> = promises.start {
        for (runtime in runtimes.values) {
            runtime.isSynced = false
            runtime.isSearched = false
            runtime.failures = 0
            runtime.posts.clear()
            runtime.unseenKeys = 0
        }
        val changed = records.keys.filter { mustSync(it, recordOf(it)) }
        promises.each(changed) { channelId -> syncSoon(channelId).recover { platform.onError(it) } }.map { inBackground(checkNewChats()) }
    }

    private fun mustSync(channelId: Long, record: ChatRecord): Boolean {
        val group = record.group
        val isOpen = group != null && (
            group.join?.pending.orEmpty().isNotEmpty() || group.next != null || getLeft(channelId).isNotEmpty() ||
                group.pairs.values.any { it.unsafe != null } || group.changes.values.any { it.keyId == null }
        )
        if (record.unsafe != null || isOpen || getTexts(channelId).isNotEmpty()) return true
        val last = platform.getChannel(channelId)?.lastMessageId
        return last != null && isAfter(last, record.cursor)
    }

    // What the user decides

    fun start(channelId: Long): Promise<Unit> = promises.start {
        if (platform.getChannel(channelId)?.isGroup != true) {
            return@start decide(channelId, null) { state, chat -> if (state.ready != null) state else start(state, chat, random) }
        }
        val wasSecure = isSecure(channelId)
        enqueue(channelId) { syncNow(channelId).then { startGroup(channelId, wasSecure) } }
    }

    /** [memberId] is for the keys that are only for this group, see [Member.exchange] */
    fun accept(channelId: Long, offer: Offer, memberId: Long? = null) =
        decide(channelId, memberId) { state, chat ->
            // The 1:1 chat is the real one, so it counts here again
            if (memberId != null && offer is Offer.Previous && state.offer === offer) {
                changePair(channelId, memberId) { copy(replacesDm = null) }
            }
            accept(state, chat, offer, now(), random)
        }

    /** [offer] is what the user saw, if there was one */
    fun decline(channelId: Long, offer: Offer?, memberId: Long? = null) =
        decide(channelId, memberId) { state, _ -> if (state.offer === offer) decline(state) else state }

    fun verify(channelId: Long, keyId: String, memberId: Long? = null) = decide(channelId, memberId) { state, chat ->
        val next = verify(state, keyId)
        if (next === state) state else shareKeys(next, chat, random)
    }

    fun ignore(channelId: Long, memberId: Long): Promise<Unit> = promises.start {
        enqueue(channelId) {
            val asked = getGroup(channelId).asked[memberId] ?: return@enqueue done
            changeGroup(channelId) { copy(asked = this.asked + (memberId to asked.copy(isIgnored = true))) }
            save(channelId)
        }
    }

    /** They keep what they could read before */
    fun removeMember(channelId: Long, memberId: Long) = decideMember(channelId, memberId) { Change(isLetIn = false) }

    /**
     * Only needed if this device was removed or lost its keys, or if there are several chats. Otherwise this happens by itself.
     * [otherId] is for another chat than the one that is followed now, see [GroupView.others].
     * The user has to choose that one and nothing else
     */
    fun askToJoin(channelId: Long, otherId: String? = null): Promise<Unit> = promises.start {
        enqueue(channelId) {
            syncNow(channelId).then {
                val group = getGroup(channelId)
                val other = group.others.find { it.keyId == otherId }
                check(otherId == null || other != null) { "That secure chat changed in the meantime" }
                if (other == null && !canAsk(channelId)) return@then done
                changeGroup(channelId) { if (other != null) chooseChat(group, other, now()) else stopReading(group, now()) }
                if (other?.message != null) handleGroupKeyMessage(channelId, other.message, getUserIds(channelId), true)
                if (getGroup(channelId).current == null) makeJoin(channelId, true)
                save(channelId).then { flush(channelId) }.then { ask(channelId) }
            }
        }
    }

    /** The answer to [GroupState.CHOOSE]. [otherIds] are the chats that the user saw then */
    fun stay(channelId: Long, otherIds: List<String>): Promise<Unit> = promises.start {
        enqueue(channelId) {
            changeGroup(channelId) { stayInChat(this, otherIds) }
            save(channelId)
        }
    }

    fun getRecord(channelId: Long): ChatRecord? = records[channelId]

    fun getSecureChannels(): List<Long> = records.entries.filter { it.value.isSecure }.map { it.key }

    /** Called on the thread of the executor after each change */
    fun subscribe(listener: () -> Unit) {
        listeners.add(listener)
    }

    fun stop() {
        isStopped = true
        listeners.clear()
    }
}
