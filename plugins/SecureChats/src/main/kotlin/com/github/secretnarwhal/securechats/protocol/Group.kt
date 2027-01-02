package com.github.secretnarwhal.securechats.protocol

import javax.crypto.Cipher

// Group keys: who may read, and which key counts. Like Dm.kt this has no network code

private const val SEALED_KEY_BYTES = 48

/** More don't fit in one message */
const val MAX_MEMBERS = 20

/** Of GROUP_HISTORY */
const val MAX_HISTORY = 28
private const val COMMITMENT_BYTES = 32
private const val MAX_SEEN = 500
private const val MAX_KEYS = 1000

/** So that somebody who shares keys can't fill the disk */
private const val MAX_SHARED_KEYS = 200
private const val MAX_PROOF_KEYS = 10

/** People who aren't in anymore, and the keys since then */
private const val MAX_OUT = 200
private const val MAX_KEYS_SINCE = 50

/** The numbers are only for people, the order in the chat decides */
const val MAX_EPOCH = 1L shl 31

/** So that nobody can use up the numbers. Some keys can be missing because their message was deleted */
private const val MAX_EPOCH_STEP = 1000

/** Every key is only used once */
private val NONCE = ByteArray(NONCE_BYTES)

/** How long somebody who can't open the newest key waits for a copy, if it lets in people that this device doesn't know about */
const val COPY_WAIT_MS = 60_000L

/** What everybody can see of a group key */
private class Head(
    val epoch: Long,
    /** The id of the key that it replaces */
    val replaces: String,
    val commitment: ByteArray,
    /** Sorted by id */
    val memberIds: List<Long>,
    /** Members that were let in, so they can read */
    val allowedIds: List<Long>,
)

class GroupSession(
    override val epoch: Long,
    override val keyId: String,
    override val secret: ByteArray,
    val replaces: String,
    val memberIds: List<Long>,
    val allowedIds: List<Long>,
    val creatorId: Long,
    /** To give a copy to those that don't have one */
    val key: ByteArray,
    val head: ByteArray,
) : MessageKey

/** A newer key than the current one that can't be used here (yet). Nothing can be sent with the current one then */
data class NextKey(
    val epoch: Long,
    val keyId: String,
    val time: Long,
    /** When this device saw it */
    val since: Long,
    val creatorId: Long? = null,
    /** Missing if there was only a text with this key */
    val head: ByteArray? = null,
    /** Nobody knows whether this list is real until there is a copy of the key */
    val allowedIds: List<Long>? = null,
    /** There is a copy for this user, but with a key that this device doesn't have */
    val isLocked: Boolean = false,
)

/**
 * Who is in a secure chat. This follows only from messages that everybody can see, in their order, so all devices that read
 * the same messages know the same, no matter when they read them and which keys they have
 */
private class Roster(
    /** Missing for the last key of version 1.1 */
    val keyId: String?,
    /** The list of the newest key */
    val allowedIds: List<Long>,
    /**
     * Who was removed or left, and the keys since then. If they are in a newer list, its maker decided that again,
     * except if the key replaces one from before they were out. Then the maker didn't know about it yet
     */
    val out: Map<Long, List<String>>,
    /** Ids of all keys so far. Another one that is replaced was deleted from the chat, and its maker knew more than this device */
    val seen: List<String>,
)

/** Another secure chat in the same group. Only the user can decide to go there */
data class OtherChat(
    val newest: NextKey,
    /** Who says that these people are in */
    val makerId: Long,
    val out: Map<Long, List<String>>,
    val seen: List<String>,
    /** The message with this key. Missing if this device used that chat before */
    val message: RawMessage? = null,
    /**
     * It goes on from a key that this device never saw. So the chat that the user follows may have become this one:
     * somebody who was removed could have deleted the key that let in its maker. Once the user is in, nothing may be sent
     * before they decided
     */
    val isUndecided: Boolean = false,
) {
    val keyId get() = newest.keyId
    val epoch get() = newest.epoch
    val allowedIds get() = newest.allowedIds.orEmpty()
}

private fun rosterOf(chat: OtherChat) = Roster(chat.keyId, chat.allowedIds, chat.out, chat.seen)

data class GroupKey(
    override val epoch: Long,
    override val keyId: String,
    override val secret: ByteArray,
    /** When it was replaced, 0 for the current one */
    val until: Long,
    /** Who gave it to this user with the older messages. 0 if only another device of the user knows */
    val sharedBy: Long? = null,
) : MessageKey

/** Somebody wants to join */
data class Asked(
    val init: ByteArray,
    val hash: String,
    val messageId: Long,
    /** They still have the key with this user. Otherwise it's a new device, or somebody else */
    val hasKey: Boolean,
    /** It showed the key of the 1:1 chat, which the user replaced for this group, see [Pair.replacesDm] */
    val hasDmKey: Boolean = false,
    val isIgnored: Boolean = false,
    /** The user was told, so another wish of the same person is nothing new */
    val isAnnounced: Boolean = false,
)

/** What the user decided about a member */
data class Change(
    val isLetIn: Boolean,
    val withHistory: Boolean = false,
    /** The key that it is part of, once that was the current one */
    val keyId: String? = null,
    /** The older keys are in the chat */
    val isShared: Boolean = false,
)

/** An exchange with one member, for this group only */
data class Pair(
    val dm: DmState = DmState(),
    /** The group key of the proof of each init that had one */
    val proofs: Map<String, String> = emptyMap(),
    /** Own messages that the partner needs, by id */
    val posted: Map<Long, String> = emptyMap(),
    /** When this device last started an exchange by itself */
    val startedAt: Long = 0,
    /** The last message of the partner */
    val active: Long? = null,
    /** An init that can't be checked before there is a copy of the group key */
    val waiting: RawMessage? = null,
    /** The user accepted this one instead of this key of the 1:1 chat, which the partner lost. It ends once the 1:1 chat has another key */
    val replacesDm: String? = null,
    /** Keys that an unlinked device has. Nothing is locked with them */
    val unsafe: List<String>? = null,
)

/** A reply that isn't used for anything until its sender also lets the user in */
class Answer(val memberId: Long, val text: String, val id: Long)

/** This user's own wish to join */
data class Join(
    /** The private keys that members can answer with. Gone once the user is in, or after a month */
    val pending: List<Pending>,
    /** When the newest one was made, and when the user first asked */
    val time: Long,
    val since: Long,
    val answers: List<Answer>,
    val count: Int,
    /** The newest message, and its id once it is in the chat */
    val bytes: ByteArray,
    val keyId: String,
    val messageId: Long? = null,
)

/** From a linked device, until there is the rest of it */
class LinkedKey(val keyId: String, val key: ByteArray)

data class GroupChat(
    val current: GroupSession? = null,
    val next: NextKey? = null,
    val keys: List<GroupKey> = emptyList(),
    /** Made here, but not in the chat yet */
    val made: List<GroupSession> = emptyList(),
    /** Ids of all keys so far, so that repeating an old one doesn't bring it back */
    val seen: List<String> = emptyList(),
    /** Hashes of the wishes to join so far */
    val seenJoins: List<String> = emptyList(),
    /** Keys that only people who are in have. Proofs are made with these, so there are none as long as somebody else has the newest key */
    val proofKeys: List<String> = emptyList(),
    val linked: LinkedKey? = null,
    /** What came from a linked device has all exchanges with members up to this message */
    val importedUntil: Long? = null,
    val pairs: Map<Long, Pair> = emptyMap(),
    val asked: Map<Long, Asked> = emptyMap(),
    val changes: Map<Long, Change> = emptyMap(),
    /** Who was let in, but has no copy of the newest key that they can open. Whoever can gives them one */
    val lacking: List<Long> = emptyList(),
    /** See [Roster] */
    val out: Map<Long, List<String>> = emptyMap(),
    /** Who was out at some point since the current key. Only a newer key that this device can open shows that somebody really let them in again */
    val doubted: List<Long> = emptyList(),
    /** Members that were seen using this plugin */
    val withPlugin: List<Long> = emptyList(),
    val join: Join? = null,
    /** Started by people who aren't in this one */
    val others: List<OtherChat> = emptyList(),
    /** Makers of chats that the user already decided about, so nobody can keep on asking */
    val decidedIds: List<Long> = emptyList(),
    /** There are keys, but it isn't clear which chat the others use. So none is followed before the user chose one */
    val isUnclear: Boolean = false,
    /** The user wants to start from the beginning with this key, whatever the others use */
    val restart: String? = null,
    /** Who could read with the last key of version 1.1, which had no list */
    val legacyIds: List<Long>? = null,
    val isSecure: Boolean = false,
    /** Somebody who shouldn't have the current key could have it */
    val isStale: Boolean = false,
    val since: Long = 0,
    val messages: Int = 0,
)

/** Takes what versions before 1.2 saved. [readerIds] could read the newest key, and are missing if this device couldn't */
fun upgradeGroup(keys: List<GroupKey>, isSecure: Boolean, seen: List<String>, readerIds: List<Long>?, userId: Long) =
    GroupChat(keys = keys, isSecure = isSecure, seen = seen, legacyIds = readerIds?.let { addId(it, userId) })

private fun sortIds(ids: List<Long>) = ids.distinct().sortedWith { a, b -> compareIds(a, b) }

fun <T> addId(ids: List<T>, added: T) = if (added in ids) ids else ids + added

private fun <T> addIds(ids: List<T>, added: List<T>?) = (ids + added.orEmpty()).distinct()

/** The newest list that is known, also if this device can't open its key. Null if no chat is followed yet */
fun getList(group: GroupChat): List<Long>? = group.next?.allowedIds ?: group.current?.allowedIds ?: group.legacyIds

private fun isIn(allowedIds: List<Long>, out: Map<Long, List<String>>, memberId: Long) = memberId in allowedIds && memberId !in out

/** The newest list decides about everything that somebody sends, and nobody is in again without a new decision */
fun isReader(group: GroupChat, memberId: Long) = isIn(getList(group).orEmpty(), group.out, memberId)

/** What this device can't check isn't enough to use a key from somebody, or to let them in with an own one */
private fun isTrusted(group: GroupChat, memberId: Long) =
    group.current == null || memberId in group.current.allowedIds && memberId !in group.doubted

fun canFollow(group: GroupChat, memberId: Long) = isReader(group, memberId) && isTrusted(group, memberId)

/** Whether the user has to decide first if this is still the right chat, see [OtherChat.isUndecided] */
fun mustChoose(group: GroupChat) = group.others.any { it.isUndecided }

/** Whether this device has the newest key and the user is in */
fun isActive(group: GroupChat, userId: Long) =
    group.current != null && group.next == null && isReader(group, userId) && !mustChoose(group)

// GROUP_KEY and GROUP_SHARE

/** A group key that is locked with [dmKeyId], a 1:1 or pair key */
class Wrap(val recipientId: Long, val dmKeyId: String, val sealed: ByteArray)

private fun hashHead(channelId: Long, creatorId: Long, head: ByteArray) =
    hash("group", uint(2, 2), uint(3, 1), id(channelId), id(creatorId), head)

private fun wrapCipher(mode: Int, dmKey: MessageKey, groupHash: ByteArray, fromId: Long, toId: Long) =
    aesGcm(mode, derive(dmKey.secret, "group key", concat(groupHash, id(fromId), id(toId))), NONCE, ByteArray(0))

private fun createWraps(
    key: ByteArray,
    groupHash: ByteArray,
    fromId: Long,
    allowedIds: List<Long>,
    dmKeys: Map<Long, MessageKey>,
): ByteArray {
    val wraps = allowedIds.filter { it != fromId && it in dmKeys }.map {
        val dmKey = dmKeys.getValue(it)
        concat(id(it), fromHex(dmKey.keyId), wrapCipher(Cipher.ENCRYPT_MODE, dmKey, groupHash, fromId, it).doFinal(key))
    }
    return concat(uint(wraps.size.toLong(), 1), concat(wraps))
}

/** Everybody can check that they got the same key */
private fun commitTo(key: ByteArray) = derive(key, "group commitment")

private fun readHead(head: ByteArray): Head {
    val reader = startReading(head, Type.GROUP_KEY)
    val epoch = reader.number(4)
    val replaces = toHex(reader.bytes(8))
    val commitment = reader.bytes(COMMITMENT_BYTES)
    val memberIds = reader.list(reader.int(1)) { reader.id() }
    val bits = reader.number(4)
    reader.end()
    val isValid = epoch in 1..MAX_EPOCH && (epoch == 1L || !isZero(replaces)) && memberIds.size <= MAX_MEMBERS &&
        sortIds(memberIds) == memberIds && bits < (1L shl memberIds.size)
    if (!isValid) throw ProtocolException("Invalid group key")
    return Head(epoch, replaces, commitment, memberIds, memberIds.filterIndexed { i, _ -> bits shr i and 1 == 1L })
}

/** Returns null if it isn't the key of this head */
private fun createGroupSession(key: ByteArray, head: ByteArray, channelId: Long, creatorId: Long): GroupSession? {
    val content = readHead(head)
    if (!isEqual(commitTo(key), content.commitment)) return null
    val groupHash = hashHead(channelId, creatorId, head)
    return GroupSession(
        epoch = content.epoch,
        keyId = toHex(groupHash.copyOf(8)),
        secret = derive(key, "history", groupHash),
        replaces = content.replaces,
        memberIds = content.memberIds,
        allowedIds = content.allowedIds,
        creatorId = creatorId,
        key = key,
        head = head,
    )
}

class CreatedGroupKey(val session: GroupSession, val text: String)

class Replaced(val epoch: Long, val keyId: String)

/** [dmKeys] are the keys with the members that have one */
fun createGroupKey(
    channelId: Long,
    userId: Long,
    memberIds: List<Long>,
    allowedIds: List<Long>,
    dmKeys: Map<Long, MessageKey>,
    replaces: Replaced?,
    random: Random,
): CreatedGroupKey {
    val members = sortIds(memberIds + userId)
    if (members.size > MAX_MEMBERS) throw ProtocolException("Too many members")
    val allowed = members.filter { it == userId || it in allowedIds }

    val key = random(32)
    val head = concat(
        header(Type.GROUP_KEY),
        uint(minOf((replaces?.epoch ?: 0) + 1, MAX_EPOCH), 4),
        fromHex(replaces?.keyId ?: NO_KEY_ID),
        commitTo(key),
        uint(members.size.toLong(), 1),
        concat(members.map { id(it) }),
        uint(allowed.fold(0L) { bits, member -> bits or (1L shl members.indexOf(member)) }, 4),
    )
    return CreatedGroupKey(
        createGroupSession(key, head, channelId, userId)!!,
        toText(concat(head, createWraps(key, hashHead(channelId, userId, head), userId, allowed, dmKeys))),
    )
}

/** Gives the key to people that were let in, but that the creator has no key with. Without any it still has the list, for linked devices */
fun shareGroupKey(channelId: Long, userId: Long, session: GroupSession, dmKeys: Map<Long, MessageKey>) = toText(
    concat(
        header(Type.GROUP_SHARE),
        id(session.creatorId),
        uint(session.head.size.toLong(), 1),
        session.head,
        createWraps(session.key, hashHead(channelId, session.creatorId, session.head), userId, session.allowedIds, dmKeys),
    ),
)

class GroupKeyMessage(
    val epoch: Long,
    val keyId: String,
    val replaces: String,
    val allowedIds: List<Long>,
    val creatorId: Long,
    val senderId: Long,
    val channelId: Long,
    val head: ByteArray,
    val wraps: List<Wrap>,
)

/** A group key or a share of one, which still has to be opened */
fun readGroupKey(bytes: ByteArray, type: Int, channelId: Long, senderId: Long): GroupKeyMessage {
    val reader = startReading(bytes, type)
    val creatorId: Long
    val head: ByteArray
    if (type == Type.GROUP_KEY) {
        creatorId = senderId
        reader.bytes(4 + 8 + COMMITMENT_BYTES)
        reader.bytes(reader.int(1) * 8 + 4)
        head = reader.done()
    } else {
        creatorId = reader.id()
        head = reader.bytes(reader.int(1))
    }
    val wraps = reader.list(reader.int(1)) { Wrap(reader.id(), toHex(reader.bytes(8)), reader.bytes(SEALED_KEY_BYTES)) }
    reader.end()

    val content = readHead(head)
    val allowedIds = content.allowedIds
    if (senderId !in allowedIds || creatorId !in allowedIds) throw ProtocolException("Not let in")
    // Otherwise somebody who wasn't let in could make a copy for themselves, and Discord could show it as the user's own
    val recipientIds = wraps.map { it.recipientId }
    if (recipientIds.distinct().size != recipientIds.size || recipientIds.any { it == senderId || it !in allowedIds }) {
        throw ProtocolException("Invalid copy")
    }
    val keyId = toHex(hashHead(channelId, creatorId, head).copyOf(8))
    return GroupKeyMessage(content.epoch, keyId, content.replaces, allowedIds, creatorId, senderId, channelId, head, wraps)
}

/** Without [isCurrent] somebody with an old key could have made it, so it is only good for reading */
class Opened(val session: GroupSession, val isCurrent: Boolean)

class DmKey(val key: MessageKey, val isCurrent: Boolean)

/**
 * [findDmKey] finds a key with a member, also an old one. Chats with a warning have no current key.
 * Returns null if there is no valid copy for this user, or its key is missing
 */
fun openGroupKey(message: GroupKeyMessage, userId: Long, findDmKey: (partnerId: Long, keyId: String) -> DmKey?): Opened? {
    // Anybody that this user has a key with could have made an own one and its copies. Linked devices get the key with DEVICES
    if (message.senderId == userId) return null
    val wrap = message.wraps.find { it.recipientId == userId } ?: return null
    val found = findDmKey(message.senderId, wrap.dmKeyId) ?: return null
    val groupHash = hashHead(message.channelId, message.creatorId, message.head)
    val key = try {
        wrapCipher(Cipher.DECRYPT_MODE, found.key, groupHash, message.senderId, userId).doFinal(wrap.sealed)
    } catch (_: Exception) {
        // The copy is broken
        return null
    }
    val session = createGroupSession(key, message.head, message.channelId, message.creatorId) ?: return null
    return Opened(session, found.isCurrent)
}

// Which key counts

private fun isZero(keyId: String) = keyId == NO_KEY_ID

/**
 * Keys that are already there stay as they are. What members shared can be wrong, so there can be several with the same id,
 * until there is the real one
 */
fun addGroupKeys(group: GroupChat, keys: List<GroupKey>): GroupChat {
    val missing = ArrayList<GroupKey>()
    for (key in keys) {
        val isKnown = (group.keys + missing).any {
            key.keyId == it.keyId && (it.sharedBy == null || key.sharedBy != null && isEqual(key.secret, it.secret))
        }
        if (!isKnown) missing.add(key)
    }
    val real = missing.filter { it.sharedBy == null }.map { it.keyId }

    fun getEnd(key: GroupKey) = if (key.until == 0L) Long.MAX_VALUE else key.until
    val all = (group.keys.filter { it.keyId !in real } + missing).sortedWith { a, b -> getEnd(a).compareTo(getEnd(b)) }
    return group.copy(keys = all.takeLast(MAX_KEYS), isSecure = true)
}

private fun toReadOnly(key: MessageKey, until: Long) = GroupKey(key.epoch, key.keyId, key.secret, until)

/** What the user decided goes on until somebody builds on a key with it */
private fun updateChange(change: Change, memberId: Long, session: GroupSession, out: Map<Long, List<String>>): Change? {
    val isDone = isIn(session.allowedIds, out, memberId) == change.isLetIn
    val isSharing = isDone && change.withHistory && !change.isShared
    if (change.keyId == null) return if (isDone) change.copy(keyId = session.keyId) else change
    // Somebody who knew about it made this one, so it is their decision now
    if (session.replaces == change.keyId) return if (isSharing) change.copy(keyId = session.keyId) else null
    return change.copy(keyId = if (isDone) session.keyId else null)
}

/** Somebody removed them after the user let them in, maybe in a key that this device missed. That counts even if the new key can't be opened */
private fun keepChanges(group: GroupChat, message: GroupKeyMessage) = group.changes.filter { (member, change) ->
    !change.isLetIn || member in message.allowedIds || change.keyId != message.replaces && message.replaces in group.seen
}

/**
 * The ones who aren't in the Discord group go first, because somebody could make them up.
 * If they really come back, Discord says so in the chat
 */
private fun limitOut(out: Map<Long, List<String>>, userIds: List<Long>): Map<Long, List<String>> {
    if (out.size <= MAX_OUT) return out
    return lastOf(out.filterKeys { it !in userIds } + out.filterKeys { it in userIds }, MAX_OUT)
}

/** What a new key says about who is out. [userIds]: who is in the Discord group */
private fun countKey(roster: Roster, message: GroupKeyMessage, userIds: List<Long>): Map<Long, List<String>> {
    val out = LinkedHashMap<Long, List<String>>()
    for (member in (roster.out.keys + roster.allowedIds)) {
        val keyIds = roster.out[member]
        if (member !in message.allowedIds) {
            out[member] = (keyIds.orEmpty() + message.keyId).takeLast(MAX_KEYS_SINCE)
        } else if (keyIds != null && message.replaces !in keyIds && message.replaces in roster.seen) {
            out[member] = keyIds
        }
    }
    return limitOut(out, userIds)
}

/** The same for people who left the Discord group or were added to it. Somebody who still has the newest key needs a key without them first */
private fun countMoved(roster: Roster, memberIds: List<Long>, userIds: List<Long>): Map<Long, List<String>> {
    val moved = memberIds.associateWith { if (it in roster.allowedIds || roster.keyId == null) emptyList() else listOf(roster.keyId) }
    return limitOut(roster.out + moved, userIds)
}

/** Whoever is out may have the current key */
private fun updateTrust(group: GroupChat): GroupChat {
    val lost = group.current?.allowedIds.orEmpty().filter { it in group.out }
    return if (lost.isEmpty()) group else group.copy(proofKeys = emptyList(), doubted = addIds(group.doubted, lost))
}

/** Discord says in the chat that these people left the group or were added to it. Everything about them starts from the beginning */
fun handleMoved(group: GroupChat, memberIds: List<Long>, userId: Long, userIds: List<Long>): GroupChat {
    val allowedIds = getList(group)
    val roster = allowedIds?.let { Roster(getNewest(group)?.keyId, it, group.out, group.seen) }
    return updateTrust(
        group.copy(
            out = if (roster == null) group.out else countMoved(roster, memberIds, userIds),
            others = group.others.map { it.copy(out = countMoved(rosterOf(it), memberIds, userIds)) },
            asked = group.asked - memberIds,
            changes = group.changes - memberIds,
            join = if (userId in memberIds) null else group.join,
        ),
    )
}

private fun useKey(group: GroupChat, session: GroupSession, time: Long, now: Long): GroupChat {
    val current = group.current
    val isContinued = current != null && session.allowedIds.containsAll(current.allowedIds)
    val changes = LinkedHashMap<Long, Change>()
    for ((member, change) in group.changes) updateChange(change, member, session, group.out)?.let { changes[member] = it }
    val next = group.copy(
        current = session,
        next = null,
        keys = group.keys.filter { it.keyId != session.keyId }.map { if (it.until != 0L) it else it.copy(until = time) },
        proofKeys = when {
            session.allowedIds.any { it in group.out } -> emptyList()
            isContinued -> (group.proofKeys + session.keyId).takeLast(MAX_PROOF_KEYS)
            else -> listOf(session.keyId)
        },
        linked = null,
        changes = changes,
        doubted = emptyList(),
        // Nobody else can answer it after this, so nobody can pretend that they did
        join = null,
        isUnclear = false,
        restart = null,
        legacyIds = null,
        since = now,
        messages = 0,
        isStale = false,
    )
    return addGroupKeys(next, listOf(toReadOnly(session, 0)))
}

private fun toNext(message: GroupKeyMessage, time: Long, since: Long, isLocked: Boolean = false) =
    NextKey(message.epoch, message.keyId, time, since, message.creatorId, message.head, message.allowedIds, isLocked)

/** The newest key with a list */
private fun getNewest(group: GroupChat): NextKey? {
    if (group.next?.head != null) return group.next
    val current = group.current ?: return null
    return NextKey(
        epoch = current.epoch,
        keyId = current.keyId,
        time = group.since,
        since = group.since,
        creatorId = current.creatorId,
        head = current.head,
        allowedIds = current.allowedIds,
    )
}

/**
 * The user asks to be let in again, so from now on this is like the first time: the others decide who is in.
 * What could be read stays readable
 */
fun stopReading(group: GroupChat, time: Long) = group.copy(
    current = null,
    next = getNewest(group),
    doubted = emptyList(),
    keys = group.keys.map { if (it.until != 0L) it else it.copy(until = time) },
    changes = emptyMap(),
    lacking = emptyList(),
)

/** Stops following a chat, because the user chose another one */
private fun leaveChat(group: GroupChat, time: Long): GroupChat {
    val left = getNewest(group)
    val makerId = left?.creatorId
    return stopReading(group, time).copy(
        next = null,
        out = emptyMap(),
        others = if (left == null || makerId == null) {
            group.others
        } else {
            group.others.filter { it.makerId != makerId } + OtherChat(left, makerId, group.out, group.seen.takeLast(MAX_KEYS_SINCE))
        },
        legacyIds = null,
    )
}

/** Whether a key can come after one with this number in the same chat */
private fun isNext(epoch: Long, message: GroupKeyMessage) = !isZero(message.replaces) && message.epoch <= epoch + MAX_EPOCH_STEP

/** The one of the other chats that a key belongs to */
private fun findOther(others: List<OtherChat>, message: GroupKeyMessage): OtherChat? {
    val possible = others.filter { isIn(it.allowedIds, it.out, message.senderId) && isNext(it.epoch, message) }
    return others.find { it.keyId == message.keyId }
        ?: possible.find { it.keyId == message.replaces }
        ?: possible.firstOrNull()
}

private fun getOut(before: OtherChat?, message: GroupKeyMessage, userIds: List<Long>) = when {
    before == null -> emptyMap()
    before.keyId == message.keyId -> before.out
    else -> countKey(rosterOf(before), message, userIds)
}

/** Somebody who is in one of the other chats goes on with that one, and everybody else starts an own one. Nobody uses more than one */
private fun addChat(
    others: List<OtherChat>,
    message: GroupKeyMessage,
    context: KeyContext,
    isUndecided: Boolean = false,
): List<OtherChat> {
    val before = findOther(others, message)
    val (replaced, kept) = others.partition { it === before || it.makerId == message.senderId }
    val chat = OtherChat(
        newest = toNext(message, context.time, context.now),
        makerId = message.senderId,
        out = getOut(before, message, context.userIds),
        seen = addId(before?.seen.orEmpty(), message.keyId).takeLast(MAX_KEYS_SINCE),
        message = context.message,
        isUndecided = isUndecided || replaced.any { it.isUndecided },
    )
    return (kept + chat).takeLast(MAX_MEMBERS)
}

/** The user has this key from before, so a message with it can only be a repeated one */
fun isReplaced(group: GroupChat, keyId: String) =
    keyId != group.linked?.keyId && group.keys.any { it.keyId == keyId && it.until > 0 }

class KeyContext(
    val userId: Long,
    /** When the message was sent */
    val time: Long,
    val now: Long,
    /** The message itself, for chats that the user can choose later */
    val message: RawMessage? = null,
    /** Who is in the Discord group */
    val userIds: List<Long> = emptyList(),
    /** If no chat is followed yet: the keys of the only one in this group, see [findChat] */
    val start: List<String> = emptyList(),
)

/** Call this for each group key in the order of the chat. The newest one counts, if its sender was let in, so everybody uses the same one */
fun handleGroupKey(before: GroupChat, message: GroupKeyMessage, opened: Opened?, context: KeyContext): GroupChat {
    val userIds = context.userIds
    val time = context.time
    val keyId = message.keyId
    val senderId = message.senderId
    if (keyId in before.seen || before.others.any { keyId in it.seen } || isReplaced(before, keyId)) return before
    val made = before.made.filter { it.keyId != keyId }
    val isMade = made.size < before.made.size
    val isRestart = before.restart == keyId
    val group = if (isRestart) leaveChat(stayInChat(before, before.others.map { it.keyId }), time) else before
    val list = getList(group)
    val newest = getNewest(group)
    val isCounted = when {
        isRestart -> true
        list != null -> isReader(group, senderId) && (newest == null || isNext(newest.epoch, message))
        else -> keyId in context.start || group.linked?.keyId == keyId
    }
    if (!isCounted) {
        val replaces = message.replaces
        val isUndecided = list != null && !isZero(replaces) && senderId !in group.decidedIds &&
            replaces !in group.seen && group.others.none { replaces in it.seen }
        // Somebody who is out can start another one, but not go on with this one
        val isOther = isUndecided || isZero(replaces) || findOther(group.others, message) != null
        val wasIn = list != null && senderId in list || senderId in group.out
        if (isMade || isReader(group, senderId) || !isOther && wasIn) return group.copy(made = made)
        return group.copy(isSecure = true, isUnclear = list == null, others = addChat(group.others, message, context, isUndecided))
    }

    val other = if (list != null) null else findOther(group.others, message)
    val out = if (list != null) countKey(Roster(newest?.keyId, list, group.out, group.seen), message, userIds) else getOut(other, message, userIds)
    val seen = (addIds(group.seen, other?.seen) + keyId).takeLast(MAX_SEEN)
    // Those who were in already and ask again still wait for an answer
    val answered = message.allowedIds.filter { it !in out && (it in group.changes || !isReader(group, it)) }
    // Somebody who is in both goes on with the other one here, so now they are the same
    val others = group.others.filter { it !== other && !(isIn(it.allowedIds, it.out, senderId) && message.replaces in it.seen) }
    val counted = updateTrust(
        group.copy(
            asked = group.asked - answered,
            seen = seen,
            made = made,
            out = out,
            changes = keepChanges(group, message),
            others = others,
        ),
    )
    if (opened?.isCurrent == true && (list == null || canFollow(group, senderId))) return useKey(counted, opened.session, time, context.now)

    val isLocked = opened == null && senderId != context.userId && message.wraps.any { it.recipientId == context.userId }
    val waiting = counted.copy(isSecure = true, isUnclear = false, next = toNext(message, time, context.now, isLocked))
    // Messages with it can be read, but that's all
    return if (opened != null) addGroupKeys(waiting, listOf(toReadOnly(opened.session, time))) else waiting
}

/** A copy of a key that is already in the chat, from somebody else who has it */
fun handleGroupShare(group: GroupChat, message: GroupKeyMessage, opened: Opened?, context: KeyContext): GroupChat {
    val userIds = context.userIds
    val keyId = message.keyId
    val senderId = message.senderId
    val next = group.next
    val others = group.others
    if (group.current?.keyId == keyId) return group
    val list = getList(group)
    if (list == null && group.linked?.keyId != keyId) {
        val isOlder = others.any {
            it.keyId != keyId && (keyId in it.seen || it.epoch > message.epoch && isIn(it.allowedIds, it.out, senderId))
        }
        if (senderId == context.userId || context.message == null || isOlder || isReplaced(group, keyId)) return group
        return group.copy(isSecure = true, isUnclear = true, others = addChat(others, message, context))
    }
    if (opened == null || list != null && !canFollow(group, senderId)) return group
    val expected = if (group.current != null || next?.head != null) next?.keyId else group.linked?.keyId
    val isExpected = expected == keyId
    if (isExpected && opened.isCurrent) {
        // It counts only once, and only now if its own message is missing
        val other = findOther(others, message)
        val out = when {
            next?.head != null -> group.out
            list != null -> countKey(Roster(getNewest(group)?.keyId, list, group.out, group.seen), message, userIds)
            else -> getOut(other, message, userIds)
        }
        val counted = group.copy(
            seen = addId(addIds(group.seen, other?.seen), keyId),
            out = out,
            others = if (list != null) others else others.filter { it !== other },
        )
        return useKey(counted, opened.session, next?.time ?: context.time, context.now)
    }
    val isKnown = isExpected || keyId in group.seen
    return if (isKnown) addGroupKeys(group, listOf(toReadOnly(opened.session, context.time))) else group
}

/** The user saw these chats and stays in the one that they follow */
fun stayInChat(group: GroupChat, keyIds: List<String>): GroupChat {
    val decided = group.others.filter { it.isUndecided && it.keyId in keyIds }
    return group.copy(
        others = group.others.map { if (it in decided) it.copy(isUndecided = false) else it },
        decidedIds = addIds(group.decidedIds, decided.map { it.makerId }).takeLast(MAX_OUT),
    )
}

/** The user decided to follow this chat instead of all others. Its key may be usable right away, see [OtherChat.message] */
fun chooseChat(group: GroupChat, chat: OtherChat, now: Long): GroupChat {
    val left = leaveChat(stayInChat(group, group.others.map { it.keyId } - chat.keyId), now)
    return left.copy(
        isUnclear = false,
        next = chat.newest.copy(since = now, isLocked = false),
        out = chat.out,
        seen = addId(addIds(left.seen, chat.seen), chat.keyId),
        others = left.others.filter { it.keyId != chat.keyId },
    )
}

/**
 * For a device that sees a group for the first time: the keys of the chat that is used there. Null if its start isn't in
 * these messages, if there are texts that don't belong to it, if nobody is in it anymore, or if other people use another one.
 * Then the user has to choose
 */
fun findChat(messages: List<RawMessage>, channelId: Long, userIds: List<Long>): List<String>? {
    val known = HashSet<String>()
    val keyIds = ArrayList<String>()
    val rivals = ArrayList<Long>()
    var chat: Roster? = null
    var epoch = 0L
    for (raw in messages) {
        val senderId = raw.senderId
        if (chat != null && raw.movedIds != null) {
            chat = Roster(chat.keyId, chat.allowedIds, countMoved(chat, raw.movedIds, userIds), chat.seen)
        }
        // Somebody could have edited an older one with a newer key
        if (raw.movedIds != null || raw.isEdited) continue
        try {
            val parsed = parse(raw.text) ?: continue
            if (parsed.type == Type.TEXT && readText(parsed.bytes).keyId !in known) return null
            if (parsed.type != Type.GROUP_KEY) continue
            val message = readGroupKey(parsed.bytes, Type.GROUP_KEY, channelId, senderId)
            val keyId = message.keyId
            if (chat == null && !isZero(message.replaces)) return null
            if (chat == null || isIn(chat.allowedIds, chat.out, senderId) && isNext(epoch, message)) {
                if (keyId in known) continue
                keyIds.add(keyId)
                chat = Roster(keyId, message.allowedIds, if (chat == null) emptyMap() else countKey(chat, message, userIds), keyIds.toList())
                epoch = message.epoch
            } else if (!isZero(message.replaces) && !(senderId in chat.out && message.replaces in known)) {
                // A key that let them in could be missing. Otherwise they just go on with one from before they were out
                rivals.add(senderId)
            }
            known.add(keyId)
        } catch (_: Exception) {
            // Invalid messages change nothing
        }
    }
    if (chat == null) return null
    // If everybody in there left, nobody can let the user in
    val isUsed = chat.allowedIds.any { it !in chat.out }
    return if (isUsed && chat.allowedIds.containsAll(rivals)) keyIds else null
}

/** Keeps track of who has no copy of the newest key yet */
fun updateLacking(group: GroupChat, message: GroupKeyMessage, isShare: Boolean): GroupChat {
    if ((group.next?.keyId ?: group.current?.keyId) != message.keyId) return group
    val have = message.wraps.map { it.recipientId } + message.senderId
    return group.copy(lacking = (if (isShare) group.lacking else message.allowedIds).filter { it !in have })
}

/** A linked device gave the key itself. The list comes from the chat */
fun openLinkedKey(group: GroupChat, message: GroupKeyMessage): Opened? {
    val linked = group.linked?.takeIf { it.keyId == message.keyId } ?: return null
    return createGroupSession(linked.key, message.head, message.channelId, message.creatorId)?.let { Opened(it, true) }
}

/** Somebody wrote with a key that isn't known here, so its message may have been deleted */
fun handleUnknownKey(group: GroupChat, text: SealedText, senderId: Long, time: Long, now: Long): GroupChat {
    val current = group.current ?: return group
    val isNewer = isReader(group, senderId) && text.epoch > (group.next?.epoch ?: current.epoch)
    return if (isNewer && text.keyId !in group.seen) group.copy(next = NextKey(text.epoch, text.keyId, time, now)) else group
}

/** Whether this device knows that the people in the newest list are really in */
private fun isListClear(group: GroupChat): Boolean {
    val next = group.next ?: return true
    return next.allowedIds?.all { isTrusted(group, it) } ?: false
}

/**
 * Who can read the next key. Null if this device can't know that: then it has to wait for a copy, or the user isn't let in.
 * [userIds] is everybody in the Discord group
 */
fun getAllowed(group: GroupChat, userId: Long, userIds: List<Long>, now: Long): List<Long>? {
    val next = group.next
    val hasNoKey = group.current == null && (next != null || group.legacyIds == null)
    if (!canFollow(group, userId) || hasNoKey || mustChoose(group)) return null
    // Nobody is let in because of a list that could be made up, but it's better to wait for a copy than to undo that
    if (next != null && !isListClear(group) && now - next.since < COPY_WAIT_MS) return null
    return getList(group)?.filter { it in userIds && canFollow(group, it) }
}

/** The key that a new one replaces. If this device doesn't know who the newest one lets in, its maker has to notice that */
fun getReplaced(group: GroupChat): Replaced? {
    val current = group.current
    val next = group.next
    if (next?.head == null) return current?.let { Replaced(it.epoch, it.keyId) }
    return Replaced(next.epoch, if (current == null || isListClear(group)) next.keyId else current.keyId)
}

// PAIR

private const val PROOF_BYTES = 32

private fun createProof(key: MessageKey, senderId: Long, partnerId: Long, bytes: ByteArray) =
    mac(derive(key.secret, "pair proof", concat(id(senderId), id(partnerId))), concat(fromHex(key.keyId), bytes))

/** An exchange message for one member of the group. [proofKey] is the group key that shows that somebody in there wrote it */
fun createPair(senderId: Long, partnerId: Long, bytes: ByteArray, proofKey: MessageKey? = null): String {
    val proof = if (proofKey == null) NO_KEY else createProof(proofKey, senderId, partnerId, bytes)
    return toText(concat(header(Type.PAIR), id(partnerId), proof, bytes))
}

private fun isFirstInit(type: Int, bytes: ByteArray) = type == Type.INIT && isFresh(readInit(bytes).base)

/** The init that needs the same kind of proof as this message, or null if it must not have one */
fun getProvenInit(type: Int, bytes: ByteArray): String? {
    if (isFirstInit(type, bytes)) return toHex(hashInit(bytes))
    if (type != Type.REPLY) return null
    val reply = readReply(bytes)
    return if (reply.epoch == 1L) toHex(reply.initHash) else null
}

/** [type] and [bytes] are those of the message inside */
class PairMessage(val partnerId: Long, val proof: ByteArray?, val type: Int, val bytes: ByteArray)

private val PAIR_TYPES = listOf(Type.INIT, Type.REPLY, Type.CONFIRM, Type.DEVICES)

fun readPair(bytes: ByteArray, senderId: Long): PairMessage {
    val reader = startReading(bytes, Type.PAIR)
    val partnerId = reader.id()
    val proof = reader.bytes(PROOF_BYTES).takeUnless { isEqual(it, NO_KEY) }
    val inner = reader.rest()
    if (inner.size <= MAGIC.size) throw ProtocolException("Message is too short")
    val type = inner[MAGIC.size].toInt() and 0xff
    startReading(inner, type)
    val isAllowed = type in PAIR_TYPES || type == Type.REQUEST && readRequest(inner).wanted != Wanted.GROUP_KEY
    if (partnerId == senderId || !isAllowed || proof != null && getProvenInit(type, inner) == null) {
        throw ProtocolException("Invalid message for a member")
    }
    return PairMessage(partnerId, proof, type, inner)
}

/** Returns the id of the group key that it was made with */
fun checkProof(group: GroupChat, proof: ByteArray, senderId: Long, partnerId: Long, bytes: ByteArray) =
    group.proofKeys.find { keyId ->
        val key = group.keys.find { it.keyId == keyId }
        key != null && isEqual(createProof(key, senderId, partnerId, bytes), proof)
    }

// JOIN

private const val JOIN_TAG_BYTES = 8

private fun createJoinTag(key: MessageKey, channelId: Long, fromId: Long, toId: Long, init: ByteArray) =
    mac(derive(key.secret, "join", concat(id(channelId), id(fromId), id(toId))), hashInit(init)).copyOf(JOIN_TAG_BYTES)

/**
 * [keyId] is the key that the user wants to have. [dmKeys] are the keys with members that this device still has,
 * so they don't start from the beginning
 */
fun createJoin(channelId: Long, userId: Long, keyId: String, init: ByteArray, dmKeys: Map<Long, MessageKey>): ByteArray {
    val tags = dmKeys.map { (memberId, key) -> createJoinTag(key, channelId, userId, memberId, init) }
    return concat(header(Type.JOIN), fromHex(keyId), uint(tags.size.toLong(), 1), concat(tags), init)
}

class JoinMessage(val keyId: String, val tags: List<ByteArray>, val init: ByteArray, val hash: String)

fun readJoin(bytes: ByteArray): JoinMessage {
    val reader = startReading(bytes, Type.JOIN)
    val keyId = toHex(reader.bytes(8))
    val tags = reader.list(reader.int(1)) { reader.bytes(JOIN_TAG_BYTES) }
    val init = reader.rest()
    if (tags.size >= MAX_MEMBERS || !isFirstInit(Type.INIT, init)) throw ProtocolException("Invalid start")
    return JoinMessage(keyId, tags, init, toHex(hashInit(init)))
}

/** Whether somebody who wants to join has one of these keys with the user */
fun hasJoinKey(join: JoinMessage, channelId: Long, senderId: Long, userId: Long, keys: List<MessageKey>) = keys.any { key ->
    val own = createJoinTag(key, channelId, senderId, userId, join.init)
    join.tags.any { isEqual(it, own) }
}

// GROUP_HISTORY

private fun historyKey(dmKey: MessageKey, channelId: Long, fromId: Long, toId: Long) =
    derive(dmKey.secret, "group history", concat(id(channelId), id(fromId), id(toId)))

/** Older keys for somebody who was let in, only for reading */
fun createHistory(channelId: Long, userId: Long, recipientId: Long, dmKey: MessageKey, keys: List<GroupKey>, random: Random): String {
    val head = concat(header(Type.GROUP_HISTORY), id(recipientId), fromHex(dmKey.keyId))
    val entries = keys.takeLast(MAX_HISTORY).map { concat(uint(it.epoch, 4), fromHex(it.keyId), uint(it.until, 6), it.secret) }
    val plain = concat(uint(entries.size.toLong(), 1), concat(entries))
    return toText(concat(head, seal(historyKey(dmKey, channelId, userId, recipientId), plain, head, random)))
}

class HistoryMessage(val recipientId: Long, val dmKeyId: String, val head: ByteArray, val sealed: ByteArray)

fun readHistory(bytes: ByteArray): HistoryMessage {
    val reader = startReading(bytes, Type.GROUP_HISTORY)
    return HistoryMessage(reader.id(), toHex(reader.bytes(8)), reader.done(), reader.rest())
}

/** Throws if the key is wrong */
fun openHistory(history: HistoryMessage, channelId: Long, senderId: Long, dmKey: MessageKey): List<GroupKey> {
    val reader = Reader(open(historyKey(dmKey, channelId, senderId, history.recipientId), history.sealed, history.head))
    val keys = reader.list(reader.int(1)) {
        val epoch = reader.number(4)
        val keyId = toHex(reader.bytes(8))
        val until = reader.number(6)
        GroupKey(epoch, keyId, reader.bytes(32), until, senderId)
    }
    reader.end()
    if (keys.size > MAX_HISTORY || keys.any { it.until == 0L }) throw ProtocolException("Invalid keys")
    return keys
}

fun addSharedKeys(group: GroupChat, keys: List<GroupKey>): GroupChat {
    val room = maxOf(MAX_SHARED_KEYS - group.keys.count { it.sharedBy != null }, 0)
    val missing = keys.filter { key ->
        group.keys.none { it.keyId == key.keyId && (it.sharedBy == null || isEqual(it.secret, key.secret)) }
    }
    return if (room > 0) addGroupKeys(group, missing.takeLast(room)) else group
}

// See recover

/** Whether this has nothing newer than [older]. Without a key or a decision of the user, at most the same list was found in the chat */
fun canGoOn(newer: GroupChat, older: GroupChat): Boolean {
    val newest = getNewest(newer)
    // The user left a chat, or asked to be let in again
    val hasLeft = newer.others.any { it.message == null } || newer.keys.any { it.keyId == newest?.keyId && it.until != 0L }
    return !hasLeft && newer.current == null && newer.made.isEmpty() && newer.linked == null && newer.importedUntil == null &&
        newer.join == null && newer.changes.isEmpty() && newer.restart == null && newer.decidedIds.isEmpty() &&
        !mustChoose(newer) && newer.asked.values.none { it.isIgnored } && newer.pairs.values.all { canGoOn(it.dm, DmState()) } &&
        (getList(newer) == null || newest != null && newest.keyId == getNewest(older)?.keyId)
}

/** The keys that have no end yet were used [until] then, or maybe still are if it's 0 */
private fun addReadOnly(group: GroupChat, keys: List<GroupKey>, until: Long): GroupChat {
    val own = listOfNotNull(group.current) + group.made
    return addGroupKeys(
        group,
        keys.filter { key -> own.none { it.keyId == key.keyId } }.map {
            if (it.until != 0L || it.keyId == group.next?.keyId) it else it.copy(until = until)
        },
    )
}

fun goOn(newer: GroupChat, older: GroupChat): GroupChat {
    val pairs = older.pairs.mapValues { (memberId, pair) ->
        val dm = newer.pairs[memberId]?.let { goOn(it.dm, pair.dm) } ?: pair.dm
        // The user may have unlinked a device, and that has the keys from before
        pair.copy(dm = dm, unsafe = if (newer.isStale) getKeyIds(dm) else pair.unsafe)
    }
    return addReadOnly(older, newer.keys, if (older.current != null) older.since else 0).copy(
        pairs = newer.pairs + pairs,
        isSecure = older.isSecure || newer.isSecure,
        isStale = older.isStale || newer.isStale,
    )
}

fun addOlderKeys(newer: GroupChat, older: GroupChat): GroupChat {
    val hasList = getList(newer) != null
    val until = if (newer.current != null) newer.since else newer.next?.time?.takeIf { hasList } ?: 0
    val unfinished = (older.made + listOfNotNull(older.current)).map { toReadOnly(it, 0) }
    return addReadOnly(newer, older.keys + unfinished, until).copy(
        isSecure = older.isSecure || newer.isSecure,
        // Without a list the chat is still looked for, and that needs all of its keys
        seen = if (hasList) (older.seen + newer.seen).distinct().takeLast(MAX_SEEN) else newer.seen,
    )
}
