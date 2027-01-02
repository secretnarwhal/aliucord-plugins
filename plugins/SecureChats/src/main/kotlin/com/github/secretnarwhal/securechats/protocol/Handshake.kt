package com.github.secretnarwhal.securechats.protocol

private const val HAS_PASSWORD = 1L
private const val DEVICE_BOX_BYTES = 76
private const val MAC_BYTES = 32

const val NO_KEY_ID = "0000000000000000"

class Chat(
    val channelId: Long,
    val userId: Long,
    val partnerId: Long,
    /** Shared by the user's own devices */
    val linkKey: ByteArray? = null,
    /** For strangers: the user decides whether to answer their first init */
    val mustAsk: Boolean = false,
    /** The two are members of this group, and use the key only for it */
    val isPair: Boolean = false,
) {
    val pairId get() = if (isPair) partnerId else null
}

class Session(
    override val epoch: Long,
    override val keyId: String,
    override val secret: ByteArray,
    /** Newer keys are made from this, so it is deleted once there is one */
    val root: ByteArray,
    /** The key that this one replaced */
    val base: String,
    val initiatorId: Long,
) : MessageKey

data class Pending(
    val init: ByteArray,
    /** The private key */
    val seed: ByteArray,
    val base: String,
    /** The key that it replaces. For a fresh start, this is the one that the user gave up */
    val previous: String,
    val isPosted: Boolean = false,
)

class Init(val bytes: ByteArray, val epoch: Long, val base: String, val publicKey: ByteArray) {
    val hash = hashInit(bytes)
}

fun isFresh(base: String) = base == NO_KEY_ID

fun hashInit(bytes: ByteArray) = hash("init", bytes)

fun hashReply(bytes: ByteArray) = hash("reply", bytes)

private fun withoutMac(bytes: ByteArray) = bytes.copyOf(bytes.size - MAC_BYTES)

private fun getMac(bytes: ByteArray) = bytes.copyOfRange(bytes.size - MAC_BYTES, bytes.size)

private fun scope(channelId: Long, a: Long, b: Long): ByteArray {
    val isSorted = compareIds(a, b) < 0
    return concat(uint(2, 2), uint(1, 1), id(channelId), id(if (isSorted) a else b), id(if (isSorted) b else a))
}

private fun initMac(root: ByteArray, body: ByteArray, chat: Chat, senderId: Long) =
    mac(derive(root, "rotate"), concat(scope(chat.channelId, chat.userId, chat.partnerId), id(senderId), body))

/** Without a session this starts from the beginning, otherwise it replaces the key of the session */
fun createInit(chat: Chat, session: Session?, random: Random, previous: String = session?.keyId ?: NO_KEY_ID): Pending {
    val seed = random(XWing.SEED_BYTES)
    val base = session?.keyId ?: NO_KEY_ID
    val body = concat(
        header(Type.INIT),
        uint(0, 1),
        uint(if (session == null) 1 else session.epoch + 1, 4),
        fromHex(base),
        XWing.getPublicKey(seed),
    )
    val tag = if (session == null) NO_KEY else initMac(session.root, body, chat, chat.userId)
    return Pending(concat(body, tag), seed, base, previous)
}

fun readInit(bytes: ByteArray): Init {
    val reader = startReading(bytes, Type.INIT)
    if (reader.int(1) != 0) throw ProtocolException("Unknown flags")
    val epoch = reader.number(4)
    val base = toHex(reader.bytes(8))
    val publicKey = reader.bytes(XWing.PUBLIC_KEY_BYTES)
    val tag = reader.bytes(MAC_BYTES)
    reader.end()
    if (isFresh(base) && (epoch != 1L || !isEqual(tag, NO_KEY))) throw ProtocolException("Invalid start")
    return Init(bytes, epoch, base, publicKey)
}

/** Whether the partner made this with the key of the session */
fun isNextInit(init: Init, session: Session, chat: Chat) =
    init.base == session.keyId && init.epoch == session.epoch + 1 &&
        isEqual(getMac(init.bytes), initMac(session.root, withoutMac(init.bytes), chat, chat.partnerId))

private fun createSession(
    shared: ByteArray,
    session: Session?,
    init: Init,
    initiatorId: Long,
    responderId: Long,
    core: ByteArray,
    channelId: Long,
): Session {
    val people = concat(scope(channelId, initiatorId, responderId), id(initiatorId), id(responderId))
    val transcript = hash("transcript", people, init.bytes, core)
    val root = derive(shared, "root", transcript, salt = session?.root ?: NO_KEY)
    return Session(init.epoch, toHex(transcript.copyOf(8)), derive(root, "history"), root, init.base, initiatorId)
}

private fun finish(body: ByteArray, root: ByteArray, role: String) = concat(body, mac(derive(root, "confirm $role"), body))

private fun isFinished(bytes: ByteArray, root: ByteArray, role: String) =
    isEqual(getMac(bytes), mac(derive(root, "confirm $role"), withoutMac(bytes)))

/** Keys of one pair can't be passed off as those of another. [partnerId] is only for those */
fun getDeviceContext(userId: Long, channelId: Long, partnerId: Long?) =
    concat(id(userId), id(channelId), if (partnerId == null) ByteArray(0) else id(partnerId))

private fun boxKey(linkKey: ByteArray, chat: Chat) =
    derive(checkLinkKey(linkKey), "device box", getDeviceContext(chat.userId, chat.channelId, chat.pairId))

/** Random if there are no other devices, so that the partner doesn't know */
private fun createBox(session: Session, previous: String, before: ByteArray, chat: Chat, random: Random) =
    if (chat.linkKey == null) {
        random(DEVICE_BOX_BYTES)
    } else {
        seal(boxKey(chat.linkKey, chat), concat(session.root, fromHex(session.keyId), fromHex(previous)), before, random)
    }

class DeviceBox(val session: Session, val previous: String)

/** The session in a reply or confirmation of another device of the user, and the key that it replaced there */
fun openDeviceBox(bytes: ByteArray, chat: Chat, epoch: Long, initiatorId: Long): DeviceBox? {
    if (chat.linkKey == null) return null
    return try {
        val body = withoutMac(bytes)
        val offset = body.size - DEVICE_BOX_BYTES
        val reader = Reader(open(boxKey(chat.linkKey, chat), body.copyOfRange(offset, body.size), body.copyOf(offset)))
        val root = reader.bytes(32)
        val keyId = toHex(reader.bytes(8))
        val previous = toHex(reader.bytes(8))
        val session = Session(epoch, keyId, derive(root, "history"), root, if (epoch > 1) previous else NO_KEY_ID, initiatorId)
        val role = if (initiatorId == chat.userId) "initiator" else "responder"
        if (isFinished(bytes, root, role)) DeviceBox(session, previous) else null
    } catch (_: Exception) {
        null
    }
}

/** Other plugins can say here that the chat also has a password. This one never has any */
private fun checkPassword(flags: Long, tag: ByteArray) {
    if (flags > HAS_PASSWORD || flags == 0L && !isEqual(tag, NO_KEY)) throw ProtocolException("Invalid flags")
}

class CreatedReply(val session: Session, val bytes: ByteArray)

/** Throws if the public key is invalid. */
fun createReply(chat: Chat, session: Session?, init: Init, random: Random): CreatedReply {
    val encapsulated = XWing.encapsulate(init.publicKey, random(XWing.RANDOM_BYTES))
    val core = concat(header(Type.REPLY), uint(0, 1), uint(init.epoch, 4), init.hash, encapsulated.cipherText)
    val base = if (isFresh(init.base)) null else session
    val next = createSession(encapsulated.sharedSecret, base, init, chat.partnerId, chat.userId, core, chat.channelId)
    val beforeBox = concat(core, NO_KEY)
    val body = concat(beforeBox, createBox(next, session?.keyId ?: NO_KEY_ID, beforeBox, chat, random))
    return CreatedReply(next, finish(body, next.root, "responder"))
}

class ReplyMessage(val epoch: Long, val initHash: ByteArray, val cipherText: ByteArray, val core: ByteArray)

fun readReply(bytes: ByteArray): ReplyMessage {
    val reader = startReading(bytes, Type.REPLY)
    val flags = reader.number(1)
    val epoch = reader.number(4)
    val initHash = reader.bytes(32)
    val cipherText = reader.bytes(XWing.CIPHERTEXT_BYTES)
    val core = reader.done()
    checkPassword(flags, reader.bytes(32))
    reader.bytes(DEVICE_BOX_BYTES + MAC_BYTES)
    reader.end()
    return ReplyMessage(epoch, initHash, cipherText, core)
}

/** Returns null if the reply isn't valid */
fun acceptReply(chat: Chat, session: Session?, pending: Pending, bytes: ByteArray): Session? {
    val init = readInit(pending.init)
    val reply = readReply(bytes)
    if (!isEqual(reply.initHash, init.hash) || reply.epoch != init.epoch) return null

    val base = if (isFresh(pending.base)) null else session ?: return null
    if (base != null && base.keyId != pending.base) return null
    val shared = XWing.decapsulate(reply.cipherText, pending.seed)
    val next = createSession(shared, base, init, chat.userId, chat.partnerId, reply.core, chat.channelId)
    return if (isFinished(bytes, next.root, "responder")) next else null
}

fun createConfirm(chat: Chat, session: Session, previous: String, reply: ByteArray, random: Random): ByteArray {
    val beforeBox = concat(header(Type.CONFIRM), uint(0, 1), uint(session.epoch, 4), hashReply(reply), NO_KEY)
    return finish(concat(beforeBox, createBox(session, previous, beforeBox, chat, random)), session.root, "initiator")
}

class ConfirmMessage(val epoch: Long, val replyHash: ByteArray)

fun readConfirm(bytes: ByteArray): ConfirmMessage {
    val reader = startReading(bytes, Type.CONFIRM)
    val flags = reader.number(1)
    val epoch = reader.number(4)
    val replyHash = reader.bytes(32)
    checkPassword(flags, reader.bytes(32))
    reader.bytes(DEVICE_BOX_BYTES + MAC_BYTES)
    reader.end()
    return ConfirmMessage(epoch, replyHash)
}

fun isValidConfirm(session: Session, bytes: ByteArray) =
    readConfirm(bytes).epoch == session.epoch && isFinished(bytes, session.root, "initiator")

/** 60 digits in groups of 5, the same for both sides as long as they use the same key */
fun getSafetyCode(session: Session): String {
    val reader = Reader(derive(session.root, "safety code", length = 60))
    return reader.list(12) { (reader.number(5) % 100_000).toString().padStart(5, '0') }.joinToString(" ")
}
