package com.github.secretnarwhal.securechats.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue

val NAMES = mapOf(ALICE to "alice", BOB to "bob", CAROL to "carol", DAVE to "dave", ERIN to "erin")
private val IS_IN = listOf(MemberState.IN, MemberState.VERIFIED)
private val IS_OUT = listOf(GroupState.OUT, GroupState.REMOVED)

fun isAsking(state: MemberState?) = state == MemberState.ASKS || state == MemberState.ASKS_AGAIN

fun createNext(seed: String): (Int) -> Int {
    val random = createRandom(seed)
    return { max -> ((random(2)[0].toInt() and 0xff) * 256 + (random(2)[1].toInt() and 0xff)) % max }
}

/** What the others say when the user asks them in another way: what an attacker made, and who was removed */
class Truth(
    private val fakeKeyIds: Set<String> = emptySet(),
    private val fakeWishes: Set<String> = emptySet(),
    val isFakeOffer: (Offer) -> Boolean = { false },
    val isOut: (memberId: Long) -> Boolean = { false },
) {
    fun isFakeChat(chat: OtherView) = chat.id in fakeKeyIds || chat.memberIds.any(isOut)

    fun isFakeWish(hash: String?) = hash != null && hash in fakeWishes

    fun hasOut(device: Device) = device.getGroupInfo().view.memberIds.any(isOut)

    fun removeOut(device: Device) {
        for (id in device.getGroupInfo().view.memberIds) if (isOut(id)) device.removeMember(id)
    }

    fun choose(device: Device) {
        val others = device.getGroupInfo().view.others
        val real = others.find { !isFakeChat(it) }
        if (real != null) return device.askToJoin(real.id)
        device.stay(others.map { it.id })
        removeOut(device)
    }
}

/** What people do until everybody who should be in is in */
class Settling(
    private val discord: FakeDiscord,
    private val friends: List<Device>,
    private val truth: Truth = Truth(),
    private val say: (device: Device, isHarmless: Boolean) -> kotlin.Pair<RawMessage?, String>,
) {
    private val ids = friends.map { it.userId }

    fun run() {
        for (round in 0 until 15) {
            for (device in friends) device.reconnect(false)
            // There is a limit for answers per day
            discord.pass(86_400_000)
            // Also if only some saw a key before it was deleted, or if everybody who was in lost their keys
            val isIn = friends.any { it.getGroupInfo().keyId != null }
            // After a few days without an answer, they find another way
            friends.find {
                !it.isSecure(GROUP) || (!isIn || round == 6 || round == 10) && it.getGroupInfo().view.canStart
            }?.start(GROUP)
            discord.pass()
            for (device in friends) visit(device, round)
        }
    }

    private fun visit(device: Device, round: Int) {
        truth.removeOut(device)
        discord.pass(5000)
        // They can't remove anybody without the newest key. Until then they see who is on the list, and write nothing that matters
        val problem = say(device, truth.hasOut(device)).second
        discord.pass(70_000)
        val view = device.getGroupInfo().view
        val isIn = view.state == GroupState.IN
        val real = view.others.filter { !truth.isFakeChat(it) && it.makerId in ids }
        // Two groups of people that don't know each other's keys, so they have to agree on one
        val chosen = friends[round % friends.size]
        val other = real.find { it.makerId == chosen.userId } ?: if (isIn) null else real.firstOrNull()
        when {
            view.state == GroupState.CHOOSE -> truth.choose(device)
            other != null && device !== chosen -> device.askToJoin(other.id)
            view.canAsk -> device.askToJoin()
        }
        discord.pass(5000)
        val members = device.getGroupInfo().view.members.filter { it.id in ids && !truth.isFakeWish(it.wish) }
        val member = members.find { isAsking(it.state) }
            ?: if (problem == "no-members") members.find { it.canLetIn && it.state == MemberState.PLUGIN } else null
        if (member != null && isIn) device.letIn(member.id, false)
        // Somebody says that they aren't in, but it looks like they are. Or they are in, but still not connected, so nobody can read the other
        val states = device.getGroupInfo().states
        val outside = friends.find { states[it.userId] in IS_IN && it.getGroupInfo().view.state in IS_OUT }
            ?: friends.find { friend -> members.any { it.id == friend.userId && it.state == MemberState.IN && !it.isConnected } }
        if ((round == 8 || round == 12) && member == null && isIn && outside != null) device.removeMember(outside.userId)
        discord.pass(70_000)
        device.answerOffers(ids, truth.isFakeOffer)
        discord.pass(5000)
    }

    /** Nobody has a key anymore, and everybody thinks that somebody else does */
    fun isLost() = friends.all { it.getGroupInfo().keyId == null }

    /** Everybody uses the same key. Returns how many messages were read */
    fun assertSame(): Int {
        val last = friends.map { device ->
            val (message, problem) = say(device, false)
            discord.pass(60_000)
            checkNotNull(message) { "${NAMES[device.userId]}: $problem" }
        }
        for (reader in friends) for (message in last) {
            assertEquals("${NAMES[reader.userId]} reads ${NAMES[message.senderId]}", "x", discord.see(reader, GROUP, message))
        }
        assertEquals(1, friends.map { it.getGroupInfo().keyId }.distinct().size)
        return friends.size * last.size
    }
}

/**
 * People start, join, leave, remove others, go offline and delete messages in a group, and Erin is never let in. In the end
 * everybody can read what the others write. The same as in PrivateCord's randomGroups.test.ts
 */
class RandomGroups(seed: Int, addDevice: (FakeDiscord, Long, String) -> Device = { discord, userId, name -> discord.addDevice(userId, name) }) {
    private val next = createNext("group $seed")
    val discord = FakeDiscord()
    private val channel = discord.channels.getValue(GROUP)
    private val people = listOf(ALICE, BOB, CAROL, DAVE, ERIN).also { discord.setMembers(it) }
    private val devices = people.map { addDevice(discord, it, "$seed $it") }
    private val friends = devices.take(4)
    private val spy = devices[4]
    private val sent = ArrayList<RawMessage>()

    /** Somebody had to choose a chat, although nobody attacks */
    var wasAsked = false
        private set

    private fun isInGroup(device: Device) = device.userId in channel.userIds

    private fun check() {
        wasAsked = wasAsked || friends.any { it.getGroupInfo().view.state == GroupState.CHOOSE }
        for (message in sent) {
            for (reader in devices) {
                if (discord.see(reader, GROUP, message) != "x") continue
                assertFalse("Somebody who wasn't let in can read", reader === spy)
                if (reader !is KotlinDevice || reader.userId in discord.allowed[message.id].orEmpty()) continue
                val result = reader.engine.read(GROUP, message, discord.now) as ReadResult.Text
                assertTrue("${NAMES[reader.userId]} reads what wasn't for them", result.sharedBy != null)
            }
        }
    }

    private fun say(device: Device, edited: RawMessage? = null): kotlin.Pair<RawMessage?, String> {
        if (edited == null) device.onShown(GROUP, channel.log.takeLast(50))
        val wasSecure = device.isSecure(GROUP)
        val result = discord.trySay(device, GROUP, "x", edited)
        val message = result.first
        assertFalse("Sent without a key", wasSecure && result.second == PLAIN_RESULT)
        if (message == null) return result
        val allowedIds = checkNotNull(discord.allowed[message.id]) { "Sent with a key that isn't the current one" }
        assertTrue("Somebody who left gets the key", edited != null || channel.userIds.containsAll(allowedIds))
        sent.removeAll { it.id == message.id }
        sent.add(message)
        return result
    }

    /** Returns how many messages could be read at the end, or null if everybody lost their keys */
    fun run(): Int? {
        if (next(2) != 0) discord.connect(friends[0], friends[1])
        if (next(3) == 0) discord.connect(friends[1], friends[2])
        repeat(20 + next(40)) {
            act(friends[next(4)], friends[next(4)])
            discord.pass(next(3000).toLong())
            check()
        }
        discord.setMembers(people)
        for (device in devices) device.isOnline = true
        spy.reconnect(false)
        val settling = Settling(discord, friends) { device, _ -> say(device) }
        settling.run()
        if (settling.isLost()) return null
        return settling.assertSame().also { check() }
    }

    private fun act(device: Device, other: Device) {
        val canAct = device.isOnline && isInGroup(device)
        when (next(10)) {
            0 -> if (canAct && !device.isSecure(GROUP)) device.start(GROUP)
            1 -> {
                device.isOnline = !device.isOnline
                if (device.isOnline) device.reconnect(next(2) != 0)
            }
            2 -> if (device.isOnline) device.reconnect(true)
            3 -> {
                val message = channel.log.getOrNull(channel.log.size - 1 - next(4))
                if (message != null && devices.all { it.isOnline }) discord.remove(GROUP, message.id)
            }
            4 -> discord.pass(if (next(2) != 0) next(86_400_000).toLong() else ROTATE_AFTER_MS)
            5 -> {
                // Somebody leaves or comes back. Everybody else sees that
                if (next(3) != 0) return
                if (!isInGroup(other)) {
                    discord.setMembers(channel.userIds + other.userId)
                } else {
                    discord.setMembers(channel.userIds - other.userId, isSilent = next(2) != 0)
                }
            }
            6 -> if (canAct && other !== device) device.removeMember(other.userId)
            7, 8 -> if (canAct && isAsking(device.getGroupInfo().states[other.userId])) device.letIn(other.userId, next(2) == 0)
            else -> {
                if (!canAct) return
                val old = sent.lastOrNull { it.senderId == device.userId }
                say(device, old?.takeIf { next(4) == 0 })
            }
        }
    }
}
