package com.github.secretnarwhal.securechats.protocol

import javax.crypto.Cipher

private const val SEALED_KEY_BYTES = 48

/** More don't fit in one message */
const val MAX_MEMBERS = 20
private const val COMMITMENT_BYTES = 32
private const val MAX_SEEN = 500

/** So that nobody can use up the numbers. They are only for people, the order in the chat decides */
const val MAX_EPOCH = 1L shl 31

/** Every key is only used once */
private val NONCE = ByteArray(NONCE_BYTES)

class GroupSession(
    override val epoch: Long,
    override val keyId: String,
    override val secret: ByteArray,
    val creatorId: Long,
    /** Sorted by id */
    val memberIds: List<Long>,
    /** Members that got a copy from the creator, so they can read */
    val readerIds: List<Long>,
    /** To give a copy to members that don't have one */
    val key: ByteArray,
    val head: ByteArray,
    /** Only if it came with the current key of a 1:1 chat. Otherwise somebody with an old key could have made it */
    val canSend: Boolean,
) : MessageKey

/** The newest group key in the chat, also if this user has no copy of it */
data class GroupState(
    val epoch: Long,
    val keyId: String,
    val memberIds: List<Long>,
    val session: GroupSession?,
    /** Ids of all keys so far, so that repeating an old one doesn't bring it back */
    val seen: List<String>,
)

/** A group key that is locked with [dmKeyId], a key of a 1:1 chat */
class Wrap(val recipientId: Long, val dmKeyId: String, val sealed: ByteArray)

class DmKey(val key: MessageKey, val isCurrent: Boolean)

private fun sortIds(ids: List<Long>) = ids.distinct().sortedWith { a, b -> compareIds(a, b) }

private fun hashHead(channelId: Long, creatorId: Long, head: ByteArray) =
    hash("group", uint(2, 2), uint(2, 1), id(channelId), id(creatorId), head)

private fun wrapCipher(mode: Int, dmKey: MessageKey, groupHash: ByteArray, fromId: Long, toId: Long) =
    aesGcm(mode, derive(dmKey.secret, "group key", concat(groupHash, id(fromId), id(toId))), NONCE, ByteArray(0))

private fun wrapAll(key: ByteArray, groupHash: ByteArray, fromId: Long, toIds: List<Long>, dmKeys: Map<Long, MessageKey>): ByteArray {
    val wraps = toIds.map {
        val dmKey = dmKeys.getValue(it)
        concat(id(it), fromHex(dmKey.keyId), wrapCipher(Cipher.ENCRYPT_MODE, dmKey, groupHash, fromId, it).doFinal(key))
    }
    return concat(uint(wraps.size.toLong(), 1), concat(wraps))
}

private fun createGroupSession(
    key: ByteArray,
    head: ByteArray,
    groupHash: ByteArray,
    creatorId: Long,
    readerIds: List<Long>,
    canSend: Boolean,
): GroupSession {
    val content = readHead(head)
    val secret = derive(key, "history", groupHash)
    val keyId = toHex(groupHash.copyOf(8))
    return GroupSession(content.epoch, keyId, secret, creatorId, content.memberIds, readerIds, key, head, canSend)
}

/** Everybody can check that they got the same key */
private fun commitTo(key: ByteArray) = derive(key, "group commitment")

private class Head(val epoch: Long, val memberIds: List<Long>, val commitment: ByteArray)

private fun readHead(head: ByteArray): Head {
    val reader = startReading(head, Type.GROUP_KEY)
    val epoch = reader.number(4)
    val commitment = reader.bytes(COMMITMENT_BYTES)
    val memberIds = reader.list(reader.int(1)) { reader.id() }
    reader.end()
    if (epoch < 1 || epoch > MAX_EPOCH || memberIds.size > MAX_MEMBERS || sortIds(memberIds) != memberIds) {
        throw ProtocolException("Invalid group key")
    }
    return Head(epoch, memberIds, commitment)
}

class CreatedGroupKey(val session: GroupSession, val text: String)

/** [dmKeys] are the keys of the 1:1 chats with the members that have one */
fun createGroupKey(
    channelId: Long,
    userId: Long,
    memberIds: List<Long>,
    dmKeys: Map<Long, MessageKey>,
    current: GroupState?,
    random: Random,
): CreatedGroupKey {
    val members = sortIds(memberIds + userId)
    if (members.size > MAX_MEMBERS) throw ProtocolException("Too many members")

    val key = random(32)
    val head = concat(
        header(Type.GROUP_KEY),
        uint(minOf((current?.epoch ?: 0) + 1, MAX_EPOCH), 4),
        commitTo(key),
        uint(members.size.toLong(), 1),
        concat(members.map { id(it) }),
    )
    val groupHash = hashHead(channelId, userId, head)
    val recipients = members.filter { it != userId && it in dmKeys }
    return CreatedGroupKey(
        createGroupSession(key, head, groupHash, userId, sortIds(recipients + userId), true),
        toText(concat(head, wrapAll(key, groupHash, userId, recipients, dmKeys))),
    )
}

/** Gives the key to members that the creator has no secure chat with */
fun shareGroupKey(channelId: Long, userId: Long, session: GroupSession, dmKeys: Map<Long, MessageKey>): String {
    val groupHash = hashHead(channelId, session.creatorId, session.head)
    val recipients = session.memberIds.filter { it != userId && it in dmKeys }
    return toText(
        concat(
            header(Type.GROUP_SHARE),
            id(session.creatorId),
            uint(session.head.size.toLong(), 1),
            session.head,
            wrapAll(session.key, groupHash, userId, recipients, dmKeys),
        ),
    )
}

class GroupKeyMessage(
    val epoch: Long,
    val memberIds: List<Long>,
    val creatorId: Long,
    val senderId: Long,
    val head: ByteArray,
    val groupHash: ByteArray,
    val wraps: List<Wrap>,
) {
    val keyId = toHex(groupHash.copyOf(8))
}

/** A group key or a share of one, which still has to be opened */
fun readGroupKey(bytes: ByteArray, type: Int, channelId: Long, senderId: Long): GroupKeyMessage {
    val reader = startReading(bytes, type)
    val creatorId: Long
    val head: ByteArray
    if (type == Type.GROUP_KEY) {
        creatorId = senderId
        reader.bytes(4 + COMMITMENT_BYTES)
        reader.bytes(reader.int(1) * 8)
        head = reader.done()
    } else {
        creatorId = reader.id()
        head = reader.bytes(reader.int(1))
    }
    val wraps = reader.list(reader.int(1)) { Wrap(reader.id(), toHex(reader.bytes(8)), reader.bytes(SEALED_KEY_BYTES)) }
    reader.end()

    val content = readHead(head)
    val memberIds = content.memberIds
    if (senderId !in memberIds || creatorId !in memberIds) throw ProtocolException("Not a member")
    // Otherwise somebody who isn't in the group could make a copy for themselves, and Discord could show it as the user's own
    val recipientIds = wraps.map { it.recipientId }
    if (recipientIds.distinct().size != recipientIds.size || recipientIds.any { it == senderId || it !in memberIds }) {
        throw ProtocolException("Invalid copy")
    }
    return GroupKeyMessage(content.epoch, memberIds, creatorId, senderId, head, hashHead(channelId, creatorId, head), wraps)
}

/**
 * [findDmKey] finds a key of the 1:1 chat with a user, also an old one. Chats with a warning have no current key.
 * Returns null if there is no valid copy for this user, or its 1:1 key is missing
 */
fun openGroupKey(message: GroupKeyMessage, userId: Long, findDmKey: (partnerId: Long, keyId: String) -> DmKey?): GroupSession? {
    if (userId !in message.memberIds) return null
    val isOwn = message.senderId == userId
    // Another device of this user made it, so the copies of the others are used
    for (wrap in if (isOwn) message.wraps else message.wraps.filter { it.recipientId == userId }) {
        val found = findDmKey(if (isOwn) wrap.recipientId else message.senderId, wrap.dmKeyId) ?: continue
        val key = try {
            wrapCipher(Cipher.DECRYPT_MODE, found.key, message.groupHash, message.senderId, wrap.recipientId).doFinal(wrap.sealed)
        } catch (_: Exception) {
            continue
        }
        if (!isEqual(commitTo(key), readHead(message.head).commitment)) continue
        val readerIds = sortIds(message.wraps.map { it.recipientId } + message.creatorId + message.senderId)
        return createGroupSession(key, message.head, message.groupHash, message.creatorId, readerIds, found.isCurrent)
    }
    return null
}

/**
 * Call this for each group key and share in the order of the chat. The newest key is used, so everybody uses the same one.
 * [session] is what [openGroupKey] returned. Those of people who aren't in the group don't count
 */
fun handleGroupKey(
    state: GroupState?,
    message: GroupKeyMessage,
    session: GroupSession?,
    isShare: Boolean,
    userIds: List<Long>,
): GroupState? {
    if (isShare) {
        val isNeeded = state?.keyId == message.keyId && session != null && state.session?.canSend != true
        return if (isNeeded) state!!.copy(session = session) else state
    }
    val seen = state?.seen.orEmpty()
    if (message.keyId in seen) return state
    val newSeen = (seen + message.keyId).takeLast(MAX_SEEN)
    if (message.senderId !in userIds) return state?.copy(seen = newSeen) ?: GroupState(0, "", emptyList(), null, newSeen)
    return GroupState(message.epoch, message.keyId, message.memberIds, session, newSeen)
}

/** A new key is needed if this is null, or if there is no copy of the newest key here and nobody shares one */
fun getGroupSendKey(state: GroupState?, userIds: List<Long>) =
    state?.session?.takeIf { it.canSend && sortIds(userIds) == state.memberIds }
