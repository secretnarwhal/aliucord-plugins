package com.github.secretnarwhal.securechats.protocol

import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executor

// Connects the protocol to a chat app: loads what was missed, saves, posts and asks for what is missing

/** Messages can arrive in another order than that of their ids */
private const val SETTLE_MS = 1000L
private const val REQUEST_DELAY_MS = 10_000L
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

/** Old keys in QR codes. More would take too long to scan */
private const val MAX_QR_KEYS = 400

/** A linked device that has no key yet finds one in the messages of this time, because keys are replaced every week */
private const val CATCH_UP_MS = ROTATE_AFTER_MS + DAY_MS
const val WRONG_TIME_MS = 10 * 60 * 1000L

/** [userIds] are the others, [lastMessageId] is null if there is none */
class Channel(val isGroup: Boolean, val userIds: List<Long>, val lastMessageId: Long?)

interface Platform {
    /** Has to have a single thread */
    val executor: Executor
    val random: Random

    fun now(): Long

    fun wait(ms: Long): Promise<Unit>

    fun saveChat(channelId: Long, chat: ChatRecord): Promise<Unit>

    fun saveLinkKey(linkKey: ByteArray): Promise<Unit>

    fun post(channelId: Long, text: String): Promise<Unit>

    /** The oldest messages after an id, or the newest ones without one */
    fun fetch(channelId: Long, after: Long?, limit: Int): Promise<List<RawMessage>>

    fun exists(channelId: Long, messageId: Long): Promise<Boolean>

    /** Returns null for everything that isn't a DM or group DM */
    fun getChannel(channelId: Long): Channel?

    fun getDm(userId: Long): Long?

    /** Whether the user has to agree before a first secure chat with this person */
    fun mustAsk(channelId: Long, partnerId: Long): Boolean

    fun onEvent(channelId: Long, event: Event)

    fun onError(error: Throwable)
}

data class GroupKey(
    override val epoch: Long,
    override val keyId: String,
    override val secret: ByteArray,
    /** When it was replaced, 0 for the current one */
    val until: Long,
) : MessageKey

data class GroupChat(
    val state: GroupState? = null,
    val keys: List<GroupKey> = emptyList(),
    /** Made here, but not in the chat yet */
    val made: List<GroupSession> = emptyList(),
    val isSecure: Boolean = false,
    /** Somebody who shouldn't have the current key could have it */
    val isStale: Boolean = false,
    val since: Long = 0,
    val messages: Int = 0,
)

/** How often something was asked for. [since] is the last message before that */
data class Asked(val since: Long, val count: Int, val time: Long)

data class ChatRecord(
    val dm: DmState? = null,
    val group: GroupChat? = null,
    /** Everything up to this message was handled */
    val cursor: Long? = null,
    /** Own messages that the partner needs, by id */
    val posted: Map<Long, String> = emptyMap(),
    val requests: Map<String, Asked> = emptyMap(),
    /** The last message of somebody else */
    val active: Long? = null,
    val hasPlugin: Boolean = false,
    /** Keys that an unlinked device has */
    val unsafe: List<String>? = null,
    /** When this device learned that the chat is encrypted */
    val secureSince: Long? = null,
    /** Somebody wrote with this key, and it isn't known yet whether this device just missed it */
    val unknownKeyId: String? = null,
) {
    val isSecure get() = dm?.isSecure == true || group?.isSecure == true
}

enum class Problem { MISSING, INVALID, NEWER, HIDDEN }

sealed class ReadResult {
    class Text(
        val text: String,
        val time: Long,
        val epoch: Long,
        val keyId: String,
        val isOutdated: Boolean,
        val isWrongTime: Boolean,
        val isCopy: Boolean,
    ) : ReadResult()

    class Failed(val problem: Problem) : ReadResult()
}

/** What is needed to decrypt a file. [key] is null if this device doesn't have it */
class OpenedFile(val key: FileKey?, val epoch: Long, val isOutdated: Boolean)

/**
 * Everything that returns a [Promise] can be called from any thread, and so can [read], [openFile], [isSecure],
 * [isUnexpectedlyPlain] and [getRecord]. The work is done on the thread of the platform's executor
 */
class Engine(
    private val platform: Platform,
    val userId: Long,
    @Volatile private var linkKey: ByteArray?,
    saved: Map<Long, ChatRecord>,
) {
    private class Runtime(var queue: Promise<Unit>) {
        var isSynced = false
        var isScheduled = false
        var isSyncing = false
        var isChecking = false

        /** How often loading or posting failed since it last worked */
        var failures = 0

        /** When each was posted, null until then. They are removed once they are in the chat */
        val inFlight = HashMap<String, Long?>()

        /** How often each was posted since it was last in the chat */
        val posts = HashMap<String, Int>()
        var lastSeen: Long? = null
    }

    private val records: MutableMap<Long, ChatRecord> = ConcurrentHashMap(saved)
    private val runtimes = HashMap<Long, Runtime>()
    private val listeners = CopyOnWriteArrayList<() -> Unit>()
    private val nonces = LinkedHashMap<String, Long>()
    private val promises = Promises(platform.executor)
    val random = platform.random

    @Volatile private var isStopped = false

    private val done get() = promises.done

    private fun now() = platform.now()

    private fun fail(message: String) = promises.rejected<Nothing>(IllegalStateException(message))

    private fun checkRunning() = check(!isStopped) { "Stopped" }

    private fun getRuntime(channelId: Long) = runtimes[channelId] ?: Runtime(done).also { runtimes[channelId] = it }

    private fun recordOf(channelId: Long) = records[channelId] ?: ChatRecord()

    private fun getState(channelId: Long) = recordOf(channelId).dm ?: DmState()

    private fun setRecord(channelId: Long, record: ChatRecord) {
        records[channelId] = record
        for (listener in listeners) listener()
    }

    private inline fun change(channelId: Long, update: ChatRecord.() -> ChatRecord) =
        setRecord(channelId, recordOf(channelId).update())

    // Another engine can have the same keys after this one was stopped
    private fun save(channelId: Long): Promise<Unit> {
        if (isStopped) return fail("Stopped").then { done }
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

    private fun onEvents(channelId: Long, partnerId: Long, hadKey: Boolean, events: List<Event>) {
        for (event in events) platform.onEvent(channelId, event)
        val record = recordOf(channelId)
        val keyId = record.dm?.session?.keyId
        val isSafeAgain = record.unsafe != null && keyId != null && keyId !in record.unsafe
        if (isSafeAgain) change(channelId) { copy(unsafe = null) }
        if (Event.ESTABLISHED !in events && !isSafeAgain) return
        for (id in records.keys.toList()) {
            val group = recordOf(id).group ?: continue
            if (platform.getChannel(id)?.userIds?.contains(partnerId) != true) continue
            // Somebody else may have had the key before
            if (hadKey) change(id) { copy(group = group.copy(isStale = true)) }
            scheduleSync(id)
        }
    }

    // Groups

    private fun findDmKey(partnerId: Long, keyId: String, time: Long): DmKey? {
        val state = platform.getDm(partnerId)?.let { records[it]?.dm } ?: return null
        val found = findKey(state, keyId, time) ?: return null
        val current = getSendKey(state)
        return DmKey(found.key, current is SendKey.Key && current.key.keyId == keyId)
    }

    private fun addGroupKeys(group: GroupChat, keys: List<GroupKey>): GroupChat {
        val all = ArrayList(group.keys)
        for (key in keys) if (all.none { it.keyId == key.keyId }) all.add(key)
        return group.copy(keys = all, isSecure = true)
    }

    private fun handleGroupMessage(channelId: Long, raw: RawMessage, userIds: List<Long>) {
        val message = parse(raw.text) ?: return
        val group = recordOf(channelId).group ?: GroupChat()
        val linkKey = linkKey
        val isOwn = raw.senderId == userId
        when {
            message.type == Type.GROUP_KEY || message.type == Type.GROUP_SHARE -> {
                val next = handleGroupKeyMessage(channelId, raw, message, group, userIds)
                change(channelId) { copy(group = next) }
            }
            message.type == Type.DEVICES && isOwn && linkKey != null -> {
                val entries = openDevicesMessage(message.bytes, linkKey, userId, channelId)
                change(channelId) { copy(group = addGroupKeys(group, entries.map { toGroupKey(it) })) }
            }
            message.type == Type.REQUEST && !isOwn -> {
                val request = readRequest(message.bytes)
                if (request.wanted == Wanted.GROUP_KEY) {
                    inBackground(shareLater(channelId, raw.senderId, toHex(request.id), raw.id))
                }
            }
        }
    }

    private fun handleGroupKeyMessage(
        channelId: Long,
        raw: RawMessage,
        message: Parsed,
        before: GroupChat,
        userIds: List<Long>,
    ): GroupChat {
        val time = getTime(raw.id)
        val key = readGroupKey(message.bytes, message.type, channelId, raw.senderId)
        val session = before.made.find { it.keyId == key.keyId }
            ?: openGroupKey(key, userId) { partnerId, keyId -> findDmKey(partnerId, keyId, time) }
        val state = handleGroupKey(before.state, key, session, message.type == Type.GROUP_SHARE, userIds)
        var group = before
        if (state?.keyId != before.state?.keyId) {
            group = group.copy(
                keys = group.keys.map { if (it.until != 0L) it else it.copy(until = time) },
                since = now(),
                messages = 0,
                isStale = false,
            )
        }
        // Somebody encrypts this group, even if there is no copy for this device
        group = group.copy(
            state = state,
            isSecure = group.isSecure || state != null,
            made = group.made.filter { it.keyId != key.keyId },
        )
        if (session == null || raw.senderId !in userIds) return group
        val until = if (state?.keyId == session.keyId) 0 else time
        return addGroupKeys(group, listOf(GroupKey(session.epoch, session.keyId, session.secret, until)))
    }

    private fun toGroupKey(entry: Entry) = GroupKey(entry.epoch, entry.keyId, entry.secret, entry.until)

    private fun getDmKeys(userIds: List<Long>): Map<Long, MessageKey> {
        val dmKeys = LinkedHashMap<Long, MessageKey>()
        for (id in userIds) {
            val key = platform.getDm(id)?.let { getSendKey(getState(it)) }
            if (key is SendKey.Key) dmKeys[id] = key.key
        }
        return dmKeys
    }

    /** Members wait for each other, so that only one answers */
    private fun shareLater(channelId: Long, recipientId: Long, keyId: String, requestId: Long): Promise<Unit> {
        val session = recordOf(channelId).group?.state?.session
        if (session == null || session.keyId != keyId || recipientId !in session.memberIds) return done
        if (now() - getTime(requestId) > REQUEST_INTERVAL_MS) return done
        return platform.wait(session.memberIds.indexOf(userId) * SHARE_DELAY_MS)
            .then { syncDm(recipientId) }
            .then { enqueue(channelId) { syncNow(channelId).then { shareNow(channelId, recipientId, keyId, requestId) } } }
    }

    private fun shareNow(channelId: Long, recipientId: Long, keyId: String, requestId: Long): Promise<Unit> {
        val name = "share $keyId $recipientId"
        val record = recordOf(channelId)
        val current = record.group?.state?.session
        val dmKeys = getDmKeys(listOf(recipientId))
        val count = record.requests[name]?.count ?: 0
        if (current == null || current.keyId != keyId || recipientId in current.readerIds && count > 0) return done
        if (dmKeys.isEmpty() || count >= MAX_REQUESTS) return done
        if (platform.getChannel(channelId)?.userIds?.contains(recipientId) != true) return done
        change(channelId) { copy(requests = lastOf(requests + (name to Asked(requestId, count + 1, now())), MAX_TRACKED)) }
        return save(channelId).then { post(channelId, shareGroupKey(channelId, userId, current, dmKeys)) }
    }

    private fun syncDm(partnerId: Long): Promise<Unit> {
        val channelId = platform.getDm(partnerId)
        if (channelId == null || records[channelId]?.dm == null || getRuntime(channelId).isSynced) return done
        return enqueue(channelId) { syncNow(channelId) }
    }

    // Reading the chat

    private fun handleDmMessage(channelId: Long, chat: Chat, message: RawMessage) {
        val parsed = parse(message.text) ?: return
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

    /** Only call this inside of [enqueue] */
    private fun syncNow(channelId: Long): Promise<Unit> {
        checkRunning()
        val channel = platform.getChannel(channelId) ?: return done
        val runtime = getRuntime(channelId)
        runtime.isScheduled = false
        runtime.isSyncing = true
        // Until this worked, the cursor may not move past what is loaded here
        runtime.isSynced = false
        val wasSecure = isSecure(channelId)
        val startedAt = now()

        val result = Promise<Unit>(platform.executor)
        fetchAll(channelId, recordOf(channelId).cursor).then { messages ->
            // Group keys are locked with the keys of 1:1 chats, so those have to be up to date
            val senders = if (channel.isGroup) messages.filter { isHidden(it.text) }.map { it.senderId }.distinct() else emptyList()
            promises.all(senders.map { syncDm(it) }).then {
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
        }
        // Those that should be there by now were deleted
        val inFlight = runtime.inFlight.values.iterator()
        while (inFlight.hasNext()) {
            val time = inFlight.next()
            if (time != null && startedAt - time >= SETTLE_MS) inFlight.remove()
        }
        settleUnknownKey(channelId)
        runtime.isSynced = true
    }

    private fun finishSync(channelId: Long, wasSecure: Boolean): Promise<Unit> {
        val record = recordOf(channelId)
        if (record.dm == null && record.group == null) {
            // Nothing happened here yet, so there is nothing to remember
            records.remove(channelId)
            return done
        }
        if (record.group?.isSecure == true && !wasSecure) platform.onEvent(channelId, Event.GROUP_SECURED)
        return save(channelId).then { flush(channelId) }.then { ask(channelId) }
    }

    /** If the key wasn't in the chat either, only another device of the user can have it */
    private fun settleUnknownKey(channelId: Long) {
        val unknownKeyId = recordOf(channelId).unknownKeyId ?: return
        change(channelId) { copy(unknownKeyId = null) }
        if (isSecure(channelId) || getKey(channelId, unknownKeyId, now()) != null) return
        change(channelId) {
            if (platform.getChannel(channelId)?.isGroup == true) {
                copy(group = (group ?: GroupChat()).copy(isSecure = true))
            } else {
                copy(dm = (dm ?: DmState()).copy(isSecure = true))
            }
        }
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
        platform.post(channelId, text).whenDone(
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

    private fun flush(channelId: Long): Promise<Unit> {
        val record = recordOf(channelId)
        val runtime = getRuntime(channelId)
        val dm = record.dm
        if (dm == null) {
            runtime.failures = 0
            return done
        }
        val isIdle = dm.pending == null && dm.ready == null && dm.offer == null && dm.approval == null
        if (isIdle && dm.session != null && record.unsafe?.contains(dm.session.keyId) == true) return rotateNow(channelId)
        return promises.each(getOutbox(dm)) { post(channelId, toText(it)) }.map { runtime.failures = 0 }.recover {
            platform.onError(it)
            if (runtime.failures == 0) platform.onEvent(channelId, Event.FAILED)
            retryLater(channelId)
        }
    }

    private fun changeDm(channelId: Long, change: (DmState, Chat) -> DmState): Promise<Unit> {
        val channel = platform.getChannel(channelId)
        check(channel != null && !channel.isGroup) { "Not a DM" }
        val chat = getChat(channelId, channel.userIds[0])
        val before = getState(channelId)
        val dm = change(before, chat)
        if (dm === before) return done
        change(channelId) { copy(dm = dm) }
        if (dm.session !== before.session) {
            onEvents(channelId, chat.partnerId, before.session != null, listOf(Event.ESTABLISHED))
        }
        return save(channelId).then { flush(channelId) }
    }

    private fun rotateNow(channelId: Long) = changeDm(channelId) { state, chat -> rotate(state, chat, random) }

    private fun rotateIfDue(channelId: Long) = if (shouldRotate(getState(channelId), now())) rotateNow(channelId) else done

    /** The chat has to be up to date before the user's decision counts */
    private fun decide(channelId: Long, change: (DmState, Chat) -> DmState) = promises.start {
        enqueue(channelId) { syncNow(channelId).then { changeDm(channelId, change) } }
    }

    // Asking for what is missing

    private fun getMissing(channelId: Long): List<String> {
        val record = recordOf(channelId)
        if (record.dm != null) return getRequests(record.dm)
        val state = record.group?.state ?: return emptyList()
        if (state.keyId.isEmpty() || state.session?.canSend == true || userId !in state.memberIds) return emptyList()
        if (getDmKeys(platform.getChannel(channelId)?.userIds.orEmpty()).isEmpty()) return emptyList()
        return listOf(createRequest(Wanted.GROUP_KEY, fromHex(state.keyId)))
    }

    /** Somebody who was active after something was posted should have answered it */
    private fun getDue(channelId: Long): List<String> {
        val record = recordOf(channelId)
        return getMissing(channelId).filter { text ->
            val asked = record.requests[text] ?: return@filter false
            if (asked.count >= MAX_REQUESTS || now() - asked.time < REQUEST_INTERVAL_MS) return@filter false
            val isForPartner = record.dm != null && readRequest(fromBase64(text)).wanted != Wanted.DEVICE_KEY
            !isForPartner || record.hasPlugin && record.active != null && isAfter(record.active, asked.since)
        }
    }

    private fun ask(channelId: Long): Promise<Unit> {
        val record = recordOf(channelId)
        val added = getMissing(channelId).filter { it !in record.requests }
        if (added.isNotEmpty()) {
            val all = record.requests + added.associateWith { Asked(record.cursor ?: 0, 0, 0) }
            change(channelId) { copy(requests = lastOf(all, MAX_TRACKED)) }
        }
        val runtime = getRuntime(channelId)
        if (getDue(channelId).isNotEmpty() && !runtime.isChecking) {
            runtime.isChecking = true
            val asking = platform.wait(REQUEST_DELAY_MS)
                .then { enqueue(channelId) { syncNow(channelId).then { askNow(channelId) } } }
            asking.whenDone({ runtime.isChecking = false }, { runtime.isChecking = false })
            inBackground(asking)
        }
        return if (added.isEmpty()) done else save(channelId)
    }

    private fun askNow(channelId: Long): Promise<Unit> {
        val due = getDue(channelId)
        if (due.isEmpty() || isStopped) return done
        // If the partner never got it, it has to be posted again instead
        val ids = recordOf(channelId).posted.keys.toList()
        return promises.all(ids.map { platform.exists(channelId, it) }).then { exist ->
            val deleted = ids.filterIndexed { i, _ -> !exist[i] }
            if (deleted.isNotEmpty()) return@then repost(channelId, deleted)
            change(channelId) {
                copy(
                    requests = requests.mapValues { (text, asked) ->
                        if (text in due) asked.copy(count = asked.count + 1, time = now()) else asked
                    },
                )
            }
            save(channelId).then { promises.each(due) { post(channelId, it) } }.map { }
        }
    }

    private fun repost(channelId: Long, ids: List<Long>): Promise<Unit> {
        val record = recordOf(channelId)
        var dm = record.dm
        for (id in ids) {
            val text = record.posted[id]
            if (dm != null && text != null) dm = handleDeleted(dm, text)
        }
        setRecord(channelId, record.copy(posted = record.posted.filterKeys { it !in ids }, dm = dm))
        return save(channelId).then { flush(channelId) }
    }

    // Sending

    private fun count(channelId: Long) = change(channelId) {
        copy(
            dm = dm?.copy(messages = dm.messages + 1),
            group = if (dm != null) group else group?.copy(messages = group.messages + 1),
        )
    }

    private fun getReadyGroupKey(channelId: Long, userIds: List<Long>): GroupSession? {
        val group = recordOf(channelId).group ?: return null
        val isDue = now() - group.since >= ROTATE_AFTER_MS || group.messages >= ROTATE_AFTER_MESSAGES
        return if (group.isStale || isDue) null else getGroupSendKey(group.state, userIds + userId)
    }

    private fun prepareGroup(channelId: Long, attempts: Int = 3): Promise<SendKey> {
        val userIds = platform.getChannel(channelId)?.userIds ?: return fail("This chat isn't loaded").then { promises.resolved(SendKey.Blocked) }
        val ready = getReadyGroupKey(channelId, userIds)
        if (ready != null) return promises.resolved(SendKey.Key(ready))
        check(attempts > 0) { "The new group key isn't in the chat" }
        check(userIds.size < MAX_MEMBERS) { "Too many members" }

        return promises.all(userIds.map { syncDm(it) }).then {
            val dmKeys = getDmKeys(userIds)
            if (dmKeys.isEmpty()) return@then promises.resolved(SendKey.NoMembers)
            for (member in dmKeys.keys) {
                val dm = platform.getDm(member) ?: continue
                count(dm)
                inBackground(enqueue(dm) { if (shouldRotate(getState(dm), now())) rotateNow(dm) else save(dm) })
            }

            val created = createGroupKey(channelId, userId, userIds, dmKeys, recordOf(channelId).group?.state, random)
            change(channelId) {
                val before = group ?: GroupChat()
                copy(group = before.copy(made = (before.made + created.session).takeLast(MAX_REQUESTS)))
            }
            save(channelId)
                .then { post(channelId, created.text) }
                .then { platform.wait(SETTLE_MS) }
                .then { syncNow(channelId) }
                .then { prepareGroup(channelId, attempts - 1) }
        }
    }

    /** The key to send with. It makes sure that the chat is up to date, and starts a new exchange if it is time for one */
    fun prepareSend(channelId: Long): Promise<SendKey> = promises.start {
        val runtime = getRuntime(channelId)
        val channel = platform.getChannel(channelId)
        if (channel == null) {
            check(!isSecure(channelId)) { "This chat isn't loaded" }
            return@start promises.resolved(SendKey.None)
        }
        if (!records.containsKey(channelId) && !runtime.isScheduled && !runtime.isSyncing) {
            return@start promises.resolved(SendKey.None)
        }
        enqueue(channelId) {
            (if (runtime.isSynced && !runtime.isScheduled) done else syncNow(channelId)).then {
                when {
                    !channel.isGroup -> promises.resolved(getSendKey(getState(channelId)))
                    recordOf(channelId).group?.isSecure == true -> prepareGroup(channelId)
                    else -> promises.resolved(SendKey.None)
                }
            }.then { key ->
                checkRunning()
                val isDue = !channel.isGroup && key is SendKey.Key && shouldRotate(getState(channelId), now())
                // The message doesn't have to wait for this
                if (isDue) inBackground(enqueue(channelId) { rotateIfDue(channelId) })
                promises.resolved(key)
            }
        }
    }

    private fun countSent(channelId: Long) = inBackground(
        promises.start {
            count(channelId)
            save(channelId)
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

    private fun getKey(channelId: Long, keyId: String, time: Long): FoundKey? {
        val record = recordOf(channelId)
        if (record.dm != null) return findKey(record.dm, keyId, time)
        val key = record.group?.keys?.find { it.keyId == keyId } ?: return null
        return FoundKey(key, key.until > 0 && time > key.until + WRONG_TIME_MS)
    }

    /** [time] is when it was sent or last edited. Returns null if the text isn't a message of this version */
    fun read(channelId: Long, message: RawMessage, time: Long): ReadResult? {
        val parsed = parse(message.text) ?: return null
        if (parsed.type >= 0x10) return ReadResult.Failed(Problem.HIDDEN)
        if (parsed.type != Type.TEXT) return ReadResult.Failed(Problem.NEWER)
        return try {
            val sealed = readText(parsed.bytes)
            val found = getKey(channelId, sealed.keyId, time) ?: return ReadResult.Failed(Problem.MISSING)
            val result = decryptText(parsed.bytes, found.key, Place(channelId, message.senderId), message.id)
            ReadResult.Text(
                text = result.text,
                time = result.time,
                epoch = sealed.epoch,
                keyId = sealed.keyId,
                isOutdated = found.isOutdated,
                isWrongTime = time - result.time > WRONG_TIME_MS || result.time - time > WRONG_TIME_MS,
                isCopy = isCopy(toHex(sealed.sealed.copyOf(NONCE_BYTES)), message),
            )
        } catch (_: Exception) {
            ReadResult.Failed(Problem.INVALID)
        }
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
        val found = getKey(channelId, header.keyId, time) ?: return OpenedFile(null, header.epoch, false)
        return OpenedFile(startFile(found.key, Place(channelId, senderId)), header.epoch, found.isOutdated)
    }

    /** Whether an unencrypted message of this time should have been encrypted */
    fun isUnexpectedlyPlain(channelId: Long, time: Long): Boolean {
        val record = recordOf(channelId)
        return record.isSecure && record.secureSince != null && time > record.secureSince
    }

    // Own devices

    val hasLinkKey get() = linkKey != null

    private fun setLinkKey(key: ByteArray): Promise<Unit> {
        linkKey = key
        return platform.saveLinkKey(key)
    }

    /** Makes sure that there is a key for the user's devices */
    fun prepareLink() = promises.start { if (linkKey == null) setLinkKey(random(32)) else done }

    /** Without some old keys if it is for QR codes, because those have to be scanned quickly */
    fun getTransfer(isForQr: Boolean = false): Promise<Transfer> = promises.start {
        val chats = getTransferChats()
        val count = if (isForQr && chats.isNotEmpty()) maxOf(MAX_QR_KEYS / chats.size, 1) else Int.MAX_VALUE
        val limited = chats.map { TransferChat(it.channelId, it.partnerId, it.entries.takeLast(count)) }
        promises.resolved(Transfer(linkKey, userId, now(), limited))
    }

    private fun getTransferChats(): List<TransferChat> {
        val chats = ArrayList<TransferChat>()
        for ((channelId, record) in records) {
            if (record.dm?.isSecure == true) {
                val partnerId = platform.getChannel(channelId)?.userIds?.firstOrNull() ?: continue
                chats.add(TransferChat(channelId, partnerId, getEntries(record.dm)))
            } else if (record.group?.isSecure == true) {
                chats.add(TransferChat(channelId, 0, record.group.keys.map { toEntry(it) }))
            }
        }
        return chats
    }

    private fun toEntry(key: GroupKey): Entry {
        val until = if (key.until == 0L) now() else key.until
        return Entry(EntryKind.READ_ONLY, false, key.epoch, key.keyId, NO_KEY_ID, until, key.secret)
    }

    private fun postGroupKeys(channelId: Long): Promise<Unit> {
        val keys = recordOf(channelId).group?.keys.orEmpty()
        val linkKey = linkKey
        if (keys.isEmpty() || linkKey == null) return done
        val entries = keys.takeLast(MAX_ENTRIES).map { toEntry(it) }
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
                for (chat in transfer.chats) {
                    if (chat.partnerId == 0L) continue
                    inBackground(
                        syncSoon(chat.channelId).then {
                            if (getState(chat.channelId).isRestored) enqueue(chat.channelId) { rotateIfDue(chat.channelId) } else done
                        },
                    )
                }
            }
    }

    private fun importChat(transfer: Transfer, chat: TransferChat, isBackup: Boolean): Promise<Unit> {
        val channelId = chat.channelId
        // What came before is part of the transfer. The other device's clock can be ahead, and then messages would be skipped
        val until = toSnowflake(minOf(transfer.time, now()))
        val last = platform.getChannel(channelId)?.lastMessageId
        if (!records.containsKey(channelId)) {
            change(channelId) { copy(cursor = if (last != null && isAfter(until, last)) last else until) }
        }
        if (chat.partnerId == 0L) {
            change(channelId) {
                copy(group = addGroupKeys(group ?: GroupChat(), chat.entries.map { toGroupKey(it) }).copy(isStale = true))
            }
        } else {
            val before = getState(channelId)
            val result = if (isBackup) {
                restoreBackup(before, chat.entries, transfer.time, now())
            } else {
                handleDeviceKeys(before, chat.entries, transfer.time, now())
            }
            change(channelId) { copy(dm = result.state) }
            onEvents(channelId, chat.partnerId, before.session != null, result.events)
        }
        return save(channelId)
    }

    /** Gives the other device the keys that only this one has */
    private fun shareOthers(transfer: Transfer) {
        val known = transfer.chats.associate { chat -> chat.channelId to chat.entries.map { it.keyId } }
        for ((channelId, record) in records) {
            val keyIds = record.dm?.let { dm -> getEntries(dm).map { it.keyId } }.orEmpty() +
                record.group?.keys.orEmpty().map { it.keyId }
            if (keyIds.all { it in known[channelId].orEmpty() }) continue
            inBackground(
                enqueue(channelId) {
                    if (recordOf(channelId).dm == null) {
                        postGroupKeys(channelId)
                    } else {
                        changeDm(channelId) { state, chat -> shareKeys(state, chat, random) }
                    }
                },
            )
        }
    }

    /** Other devices can read everything until all keys were replaced */
    fun unlinkDevices(): Promise<Unit> = promises.start {
        setLinkKey(random(32)).then {
            promises.all(
                records.keys.toList().map { channelId ->
                    enqueue(channelId) {
                        change(channelId) { copy(group = group?.copy(isStale = true), unsafe = getKeyIds(dm) ?: unsafe) }
                        save(channelId).then { flush(channelId) }
                    }
                },
            )
        }.map { }
    }

    private fun getKeyIds(dm: DmState?): List<String>? {
        val session = dm?.session ?: return null
        return (listOf(session, dm.ready?.session) + dm.replies.values.map { it.session }).filterNotNull().map { it.keyId }
    }

    // What the app tells

    /** Call this with everything that is shown. Somebody who writes encrypted here has a key that this device may have missed */
    fun onShown(channelId: Long, messages: List<RawMessage>) = inBackground(
        promises.start {
            val channel = platform.getChannel(channelId)
            if (channel != null && !isSecure(channelId)) findUnknownKey(channelId, channel, messages)
            done
        },
    )

    private fun findUnknownKey(channelId: Long, channel: Channel, messages: List<RawMessage>) {
        val unknownKeyId = messages.mapNotNull { getTextKeyId(it.text) }.find { getKey(channelId, it, now()) == null } ?: return
        if (!records.containsKey(channelId) && linkKey != null) {
            val last = channel.lastMessageId ?: messages[0].id
            change(channelId) { copy(cursor = toSnowflake(getTime(last) - CATCH_UP_MS)) }
        }
        // The start of the secure chat may just not be loaded yet
        change(channelId) { copy(unknownKeyId = unknownKeyId) }
        scheduleSync(channelId)
    }

    private fun getTextKeyId(text: String): String? {
        val message = parse(text)?.takeIf { it.type == Type.TEXT } ?: return null
        return try {
            readText(message.bytes).keyId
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
        val type = parse(message.text)?.type
        if (type == null && record == null) return
        if (record != null && message.senderId != userId) {
            change(channelId) { copy(active = message.id) }
            if (type == null || type < 0x10) count(channelId)
            if (runtime.isSynced) inBackground(ask(channelId))
        }
        val keyId = getTextKeyId(message.text)
        val isConfirmation = keyId != null && record?.dm?.replies.orEmpty().values.any { it.session.keyId == keyId }
        if (type != null && type >= 0x10 || isConfirmation) return scheduleSync(channelId)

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
            val isNeeded = records[channelId]?.posted?.containsKey(messageId) == true
            if (isNeeded) enqueue(channelId) { repost(channelId, listOf(messageId)) } else done
        },
    )

    /** Call this after each connection, because messages could have been missed */
    /** Something may have been missed. Until [onConnected], whatever is sent loads its chat first */
    fun onReconnected() = inBackground(
        promises.start {
            for (runtime in runtimes.values) runtime.isSynced = false
            done
        },
    )

    fun onConnected(): Promise<Unit> = promises.start {
        for (runtime in runtimes.values) {
            runtime.isSynced = false
            runtime.failures = 0
            runtime.posts.clear()
        }
        val changed = records.entries.filter { (channelId, record) ->
            val last = platform.getChannel(channelId)?.lastMessageId
            record.unsafe != null || record.dm != null && getOutbox(record.dm).isNotEmpty() ||
                last != null && isAfter(last, record.cursor)
        }.map { it.key }
        promises.each(changed) { channelId -> syncSoon(channelId).recover { platform.onError(it) } }.map { }
    }

    // What the user decides

    /** For a group, the result says whether there is anybody to encrypt for */
    fun start(channelId: Long): Promise<SendKey> = promises.start {
        if (platform.getChannel(channelId)?.isGroup != true) {
            return@start decide(channelId) { state, chat -> if (state.ready != null) state else start(state, chat, random) }
                .map { SendKey.Blocked }
        }
        enqueue(channelId) {
            syncNow(channelId).then {
                val before = recordOf(channelId).group ?: GroupChat()
                change(channelId) { copy(group = before.copy(isSecure = true)) }
                prepareGroup(channelId).map { key ->
                    if (key !is SendKey.Key && !before.isSecure) change(channelId) { copy(group = before) }
                    key
                }
            }
        }
    }

    fun accept(channelId: Long, offer: Offer) =
        decide(channelId) { state, chat -> accept(state, chat, offer, now(), random) }

    /** [offer] is what the user saw, if there was one */
    fun decline(channelId: Long, offer: Offer?) =
        decide(channelId) { state, _ -> if (state.offer === offer) decline(state) else state }

    fun verify(channelId: Long, keyId: String) = decide(channelId) { state, chat ->
        val next = verify(state, keyId)
        if (next === state) state else shareKeys(next, chat, random)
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
