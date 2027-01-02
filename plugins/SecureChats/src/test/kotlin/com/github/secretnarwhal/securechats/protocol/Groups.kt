package com.github.secretnarwhal.securechats.protocol

import org.junit.Assert.assertNull

// Groups in the simulated Discord, and what tests use to forge messages there. The same as in PrivateCord's simulation.ts
// and attacker.ts

class TestGroup(val discord: FakeDiscord, val devices: List<KotlinDevice>)

/** A group in which everybody has one device */
fun createTestGroup(vararg userIds: Long): TestGroup {
    val discord = FakeDiscord()
    discord.setMembers(userIds.toList())
    return TestGroup(discord, userIds.map { discord.addDevice(it) })
}

/** Only these are connected. Whoever comes back loads what they missed */
fun FakeDiscord.only(vararg online: KotlinDevice) {
    for (device in devices) device.isOnline = device in online
    for (device in online) device.engine.onConnected()
    pass(120_000)
}

fun FakeDiscord.connect(device: KotlinDevice, ms: Long = 90_000) {
    device.isOnline = true
    device.engine.onConnected()
    pass(ms)
}

fun FakeDiscord.removeMember(device: KotlinDevice, memberId: Long) = await(device.engine.removeMember(GROUP, memberId), 3000)

fun FakeDiscord.letIn(device: KotlinDevice, memberId: Long, withHistory: Boolean = false) =
    await(device.engine.letIn(GROUP, memberId, withHistory), 3000)

fun FakeDiscord.askToJoin(device: KotlinDevice, otherId: String? = null) = await(device.engine.askToJoin(GROUP, otherId), 90_000)

/** One person encrypts the group, and lets in the others as they ask */
fun FakeDiscord.startGroup(first: KotlinDevice, vararg others: KotlinDevice) {
    await(first.engine.start(GROUP), 90_000)
    for (other in others) {
        letIn(first, other.userId)
        pass()
    }
}

/** What the QR codes of one device do on another one */
fun FakeDiscord.link(from: KotlinDevice, to: KotlinDevice, ms: Long = 90_000) {
    await(from.engine.prepareLink())
    var progress: QrProgress? = null
    for (code in createQrCodes(writeTransfer(await(from.engine.getTransfer(true))))) progress = addQrCode(progress, code)
    await(to.engine.importTransfer(readQrTransfer(progress!!.transfer!!, from.userId, now)))
    pass(ms)
}

val KotlinDevice.group get() = getRecord(GROUP).group!!
val KotlinDevice.current get() = group.current!!
val KotlinDevice.list get() = engine.getRecord(GROUP)?.group?.current?.allowedIds
val KotlinDevice.view get() = engine.getGroupView(GROUP)
val KotlinDevice.hasWarning get() = engine.getAttention(GROUP).hasWarning

fun KotlinDevice.getMember(userId: Long) = view.members.first { it.id == userId }

fun KotlinDevice.getOffer(userId: Long) = getMember(userId).exchange?.dm?.offer

fun KotlinDevice.findPairKey(userId: Long) = getLockKey(group.pairs.getValue(userId).dm)

fun KotlinDevice.getPairKey(userId: Long) = findPairKey(userId)!!

fun FakeDiscord.getLog(senderId: Long, type: Int) =
    channels.getValue(GROUP).log.filter { it.senderId == senderId && parse(it.text)?.type == type }

fun FakeDiscord.say(device: KotlinDevice, text: String = "secret") = say(device, GROUP, text)

fun readMessage(message: RawMessage) = parse(message.text)!!.bytes

fun readKeyMessage(message: RawMessage) = readGroupKey(readMessage(message), Type.GROUP_KEY, GROUP, message.senderId)

/** What somebody with this key finds in a message */
fun readWith(key: MessageKey, message: RawMessage) = try {
    decryptText(readMessage(message), key, Place(GROUP, message.senderId), message.id).text
} catch (_: Exception) {
    null
}

fun FakeDiscord.assertSecret(key: MessageKey, vararg devices: KotlinDevice) {
    for (device in devices) assertNull(readWith(key, say(device)))
}

private var forgeries = 0

fun createForgedRandom() = createRandom("forged ${forgeries++}")

/** Discord shows a group key that the attacker made. [userId] is who it is shown as */
fun FakeDiscord.forgeKey(
    userId: Long,
    allowedIds: List<Long>,
    dmKeys: Map<Long, MessageKey> = emptyMap(),
    replaces: Replaced? = null,
): GroupSession {
    val memberIds = channels.getValue(GROUP).userIds - userId
    val created = createGroupKey(GROUP, userId, memberIds, allowedIds, dmKeys, replaces, createForgedRandom())
    send(GROUP, userId, created.text)
    return created.session
}

fun replace(key: MessageKey) = Replaced(key.epoch, key.keyId)

class ForgedAnswer(val key: Session, val session: GroupSession)

/** Returns what reads the answers to it */
fun FakeDiscord.forgeJoin(userId: Long, memberId: Long, keyId: String = NO_KEY_ID): () -> ForgedAnswer {
    val pending = createInit(Chat(GROUP, userId, memberId), null, createForgedRandom())
    send(GROUP, userId, toText(createJoin(GROUP, userId, keyId, pending.init, emptyMap())))
    return {
        val answer = readPair(readMessage(getLog(memberId, Type.PAIR).last()), memberId)
        val key = acceptReply(Chat(GROUP, userId, memberId), null, pending, answer.bytes)!!
        val message = readKeyMessage(getLog(memberId, Type.GROUP_KEY).last())
        val opened = openGroupKey(message, userId) { _, id -> if (id == key.keyId) DmKey(key, true) else null }
        ForgedAnswer(key, opened!!.session)
    }
}

fun FakeDiscord.forgeAnswer(userId: Long, memberId: Long): Session {
    val join = readJoin(readMessage(getLog(memberId, Type.JOIN).last()))
    val reply = createReply(Chat(GROUP, userId, memberId), null, readInit(join.init), createForgedRandom())
    send(GROUP, userId, createPair(userId, memberId, reply.bytes))
    return reply.session
}

/** How version 1.1 saved a group with one key */
fun writeOldGroup(memberIds: List<Long>, readerIds: List<Long>, cursor: Long, secret: ByteArray = ByteArray(32) { 7 }) = Writer().apply {
    val keyId = "0123456789abcdef"
    int(1)
    boolean(false)
    // The group and its newest key
    boolean(true)
    boolean(true)
    long(3)
    text(keyId)
    list(memberIds) { long(it) }
    boolean(true)
    long(3)
    text(keyId)
    bytes(secret)
    long(ALICE)
    list(memberIds) { long(it) }
    list(readerIds) { long(it) }
    bytes(secret)
    bytes(ByteArray(8))
    boolean(true)
    texts(listOf(keyId))
    // Keys to read with
    int(1)
    long(3)
    text(keyId)
    bytes(secret)
    long(0)
    // Own keys that weren't seen yet
    int(0)
    boolean(true)
    boolean(false)
    long(0)
    int(5)
    // The rest of the chat
    optional(cursor) { long(it) }
    int(0)
    int(0)
    boolean(false)
    boolean(false)
    boolean(false)
    optional(1L) { long(it) }
    boolean(false)
}.toByteArray()
