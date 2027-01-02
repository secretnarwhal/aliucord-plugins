package com.github.secretnarwhal.securechats.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** -Dseed=<n> and -Dseconds=<n> run more of them */
class RandomGroupsTest {
    private fun repeat(run: (seed: Int) -> String) {
        val end = System.nanoTime() + (System.getProperty("seconds") ?: "4").toLong() * 1_000_000_000
        var seed = (System.getProperty("seed") ?: "1").toInt()
        val results = HashMap<String, Int>()
        while (System.nanoTime() < end) {
            val result = try {
                run(seed)
            } catch (error: Throwable) {
                throw AssertionError("Seed $seed", error)
            }
            results[result] = (results[result] ?: 0) + 1
            seed++
        }
        println("Random runs: $results")
        assertTrue("Everybody lost their keys too often", (results["lost"] ?: 0) <= 1 + (results["fine"] ?: 0) / 500)
    }

    @Test
    fun `random groups`() = repeat { seed ->
        val groups = RandomGroups(seed)
        if (groups.run() == null) "lost" else if (groups.wasAsked) "asked" else "fine"
    }

    @Test
    fun `random groups with an outsider and a removed member`() = repeat { RandomAttack(it, false).run() }

    @Test
    fun `random groups with a Discord that lies`() = repeat { RandomAttack(it, true).run() }
}

/**
 * Erin was never let in. Dave was, until the others removed him or he left, and from then on somebody uses what his device knew.
 * If Discord helps them, it also shows messages as sent by others, hides some, and repeats old ones
 */
private class RandomAttack(seed: Int, private val hasDiscord: Boolean) {
    private val next = createNext("attack $seed")
    private val random = createRandom("attacker $seed")
    private val people = listOf(ALICE, BOB, CAROL, DAVE, ERIN)
    private val discord = FakeDiscord().also { it.setMembers(people) }
    private val log = discord.channels.getValue(GROUP).log
    private val friends = people.take(3).map { id -> discord.addDevice(id, "$seed $id").also(::watch) }
    private val dave = discord.addDevice(DAVE, "$seed dave")

    private val fakeKeys = HashSet<String>()

    /**
     * Somebody joined a chat that the attacker made. That is only possible for people whose wish to join is still open, which
     * can be 30 days old, and only if Discord helps
     */
    private var isFooled = false
    private var wasImpossible = false

    /** Keys of the attacker with one person, by id */
    private val locks = HashMap<String, MessageKey>()
    private val withDave = HashMap<Long, ArrayList<MessageKey>>()
    private val groupKeys = HashMap<String, MessageKey>()
    private val sessions = LinkedHashMap<String, GroupSession>()
    private val fakeWishes = HashSet<String>()
    private var wasCaptured = false

    /** These know that Dave is out */
    private val dropped = HashSet<KotlinDevice>()

    /** The group keys from before that */
    private val earlier = HashSet<String>()
    private val secrets = ArrayList<RawMessage>()

    private val truth = Truth(fakeKeys, fakeWishes, ::isFakeOffer, ::isOut)

    private fun isOut(id: Long) = id == ERIN || wasCaptured && id == DAVE

    private fun isFakeOffer(offer: Offer) = when (offer) {
        is Offer.WithSession -> offer.session.keyId in locks
        is Offer.New -> offer.hash in fakeWishes
        is Offer.Old -> offer.hash in fakeWishes
        is Offer.Unlinked -> false
    }

    private fun <T> pick(list: List<T>) = if (list.isEmpty()) null else list[next(list.size)]

    private fun flip() = next(2) != 0

    private fun findGroup(device: KotlinDevice) = device.engine.getRecord(GROUP)?.group

    /** Nothing is sent before the user chose a chat or got the newest key */
    private fun isInFake(group: GroupChat?) =
        group != null && group.next == null && group.current?.keyId in fakeKeys && !mustChoose(group)

    private fun watch(device: KotlinDevice) {
        var before: GroupChat? = null
        device.onSave = { chat ->
            val group = chat.group
            if (group != null && isInFake(group) && !isInFake(before)) {
                isFooled = true
                val wasAsking = before?.join != null && before?.current == null
                // They stay there if Discord hides the real one. But they know about Dave then, and remove him as soon as they can
                if (!hasDiscord || !wasAsking && group.decidedIds.isEmpty()) wasImpossible = true
            }
            if (group != null) before = group
        }
    }

    private fun addSession(session: GroupSession) {
        sessions[session.keyId] = session
        groupKeys[session.keyId] = session
    }

    private fun learn() {
        for (raw in log) {
            val message = parse(raw.text) ?: continue
            try {
                if (message.type == Type.GROUP_KEY || message.type == Type.GROUP_SHARE) {
                    val key = readGroupKey(message.bytes, message.type, GROUP, raw.senderId)
                    for (wrap in key.wraps) {
                        val lock = locks[wrap.dmKeyId] ?: continue
                        openGroupKey(key, wrap.recipientId) { _, _ -> DmKey(lock, true) }?.let { addSession(it.session) }
                    }
                } else if (message.type == Type.GROUP_HISTORY) {
                    val history = readHistory(message.bytes)
                    val lock = locks[history.dmKeyId] ?: continue
                    for (key in openHistory(history, GROUP, raw.senderId, lock)) groupKeys[key.keyId] = key
                }
            } catch (_: Exception) {
            }
        }
    }

    private fun check() {
        assertFalse("Somebody joined a chat of the attackers", wasImpossible)
        if (!wasCaptured || isFooled) return
        for (device in friends) {
            val key = findGroup(device)?.current
            if (key != null && DAVE !in key.allowedIds && key.keyId !in earlier) dropped.add(device)
        }
        learn()
        for (message in secrets) for (key in groupKeys.values) {
            assertEquals("The attacker reads ${NAMES[message.senderId]}", null, readWith(key, message))
        }
    }

    private fun say(device: Device, isHarmless: Boolean = false): kotlin.Pair<RawMessage?, String> {
        val hasDecided = findGroup(device as KotlinDevice)?.decidedIds.orEmpty().isNotEmpty()
        // Somebody who had to choose asked the others, and knows who shouldn't be on the list
        val isCareful = isHarmless || hasDecided && truth.hasOut(device)
        // Without the help of Discord, everybody knows that Dave is out as soon as they are online
        val isSecret = if (hasDiscord) device in dropped && !isCareful else wasCaptured
        val result = discord.trySay(device, GROUP, "x")
        if (isSecret) assertNotEquals("Sent without a key", PLAIN_RESULT, result.second)
        if (isSecret) result.first?.let { secrets.add(it) }
        return result
    }

    private fun addLocks(memberId: Long, dm: DmState?) {
        if (dm == null) return
        val keys = listOf(dm.session, dm.ready?.session) + dm.replies.values.map { it.session } + dm.history
        for (key in keys.filterNotNull()) {
            locks[key.keyId] = key
            withDave.getOrPut(memberId) { ArrayList() }.add(key)
        }
    }

    private fun capture(removerId: Long? = null) {
        val removers = friends.filter { it.isOnline && it.getGroupInfo().states[DAVE] == MemberState.IN }
        val remover = removers.find { DAVE in it.group.changes } ?: removers.find { it.userId == removerId } ?: pick(removers) ?: return
        // Nobody else may have let him in just now
        if (friends.any { it !== remover && findGroup(it)?.changes?.containsKey(DAVE) == true }) return
        for (device in friends) {
            addLocks(device.userId, dave.engine.getRecord(discord.getDm(DAVE, device.userId))?.dm)
            addLocks(device.userId, findGroup(dave)?.pairs?.get(device.userId)?.dm)
        }
        findGroup(dave)?.keys?.forEach { groupKeys[it.keyId] = it }
        findGroup(dave)?.current?.let(::addSession)
        dave.isOnline = false
        dave.engine.stop()
        for (device in friends) findGroup(device)?.keys?.forEach { earlier.add(it.keyId) }
        if (flip()) {
            try {
                discord.removeMember(remover, DAVE)
            } catch (_: Exception) {
                return
            }
            dropped.add(remover)
        } else {
            discord.setMembers(people - DAVE, isSilent = flip())
            val online = friends.filter { it.isOnline && findGroup(it)?.current != null }
            for (device in online) device.engine.sync(GROUP)
            discord.pass(3000)
            dropped.addAll(online)
            discord.setMembers(people)
        }
        wasCaptured = true
    }

    /** Also by changing an older message, but everybody can see that */
    private fun send(senderId: Long, text: String) {
        val isAttacker = senderId == DAVE || senderId == ERIN
        val old = if (isAttacker && next(5) == 0) pick(log.filter { it.senderId == senderId && it.movedIds == null }) else null
        if (old != null) discord.edit(GROUP, old, text) else discord.send(GROUP, senderId, text)
    }

    private fun attack() {
        val sender = pick(if (hasDiscord) people else listOf(DAVE, ERIN))!!
        val victim = pick(friends)!!
        val used = findGroup(victim)?.current
        val newest = findGroup(victim)?.next

        fun findLock(id: Long) = when (DAVE) {
            sender -> pick(withDave[id].orEmpty())
            id -> pick(withDave[sender].orEmpty())
            else -> null
        }
        when (next(9)) {
            0, 1 -> {
                val others = people - sender
                val allowedIds = others.filter { next(3) != 0 }
                val dmKeys = HashMap<Long, MessageKey>()
                for (id in allowedIds) findLock(id)?.let { dmKeys[id] = it }
                val current = used?.let(::replace)
                val waiting = newest?.let { Replaced(it.epoch, it.keyId) }
                val replaces = pick(listOf(null, current, current, waiting, waiting, pick(sessions.values.toList())?.let(::replace)))
                val created = createGroupKey(GROUP, sender, others, allowedIds, dmKeys, replaces, random)
                fakeKeys.add(created.session.keyId)
                addSession(created.session)
                send(sender, created.text)
            }
            2 -> {
                val session = pick(sessions.values.toList()) ?: return
                val lock = findLock(victim.userId) ?: return
                if (sender in session.allowedIds) send(sender, shareGroupKey(GROUP, sender, session, mapOf(victim.userId to lock)))
            }
            3 -> {
                val old = pick(log.filter { isHidden(it.text) }) ?: return
                val senderId = if (hasDiscord && flip()) old.senderId else sender
                val message = parse(old.text)!!
                // With another sender it is another key, if it is one at all
                if (message.type == Type.GROUP_KEY && senderId != old.senderId) {
                    runCatching { fakeKeys.add(readGroupKey(message.bytes, message.type, GROUP, senderId).keyId) }
                }
                send(senderId, old.text)
            }
            4 -> {
                val joins = log.filter { parse(it.text)?.type == Type.JOIN }
                val old = joins.getOrNull(joins.size - 1 - next(3)) ?: return
                if (old.senderId == sender) return
                val init = readInit(readJoin(readMessage(old)).init)
                val reply = createReply(Chat(GROUP, sender, old.senderId), null, init, random)
                locks[reply.session.keyId] = reply.session
                if (sender == DAVE) withDave.getOrPut(old.senderId) { ArrayList() }.add(reply.session)
                send(sender, createPair(sender, old.senderId, reply.bytes))
            }
            5 -> {
                val pending = createInit(Chat(GROUP, sender, 0), null, random)
                val bytes = createJoin(GROUP, sender, used?.keyId ?: NO_KEY_ID, pending.init, emptyMap())
                fakeWishes.add(readJoin(bytes).hash)
                send(sender, toText(bytes))
            }
            6 -> {
                if (sender == victim.userId) return
                val pending = createInit(Chat(GROUP, sender, victim.userId), null, random)
                send(sender, createPair(sender, victim.userId, pending.init, pick(listOf(null) + groupKeys.values)))
            }
            7 -> {
                // Maybe the key that let somebody in
                val keys = listOf(Type.GROUP_KEY, Type.GROUP_SHARE)
                val own = pick(log.filter { it.senderId == DAVE && it.movedIds == null && parse(it.text)?.type in keys }) ?: return
                if (flip()) discord.edit(GROUP, own, "x") else discord.remove(GROUP, own.id)
            }
            else -> {
                if (!hasDiscord) {
                    val keyId = newest?.keyId ?: used?.keyId ?: return
                    return send(sender, createRequest(Wanted.GROUP_KEY, fromHex(keyId)))
                }
                // Only some of the messages from now on are shown there
                val hides = victim.hides
                val start = log.lastOrNull()?.id ?: 0
                val end = start + (next(600_000).toLong() shl 22)
                val from = pick(people)
                victim.hides = { hides(it) || it.senderId == from && it.id > start && it.id < end }
            }
        }
    }

    private fun letInByDave() {
        val asking = dave.view.members.find { it.id != ERIN && isAsking(it.state) } ?: return
        if (!flip()) return
        dave.letIn(asking.id, next(2) == 0)
        discord.pass(5000)
        // Then they may remove him before the others are back
        if (flip()) capture(asking.id)
    }

    private fun act(device: KotlinDevice, other: KotlinDevice, wasOnline: Boolean) {
        when (next(8)) {
            0 -> {
                device.isOnline = !wasOnline
                if (device.isOnline) device.reconnect(flip())
            }
            1 -> discord.pass(if (flip()) next(86_400_000).toLong() else ROTATE_AFTER_MS)
            2 -> if (wasOnline && other !== device && next(3) == 0) device.removeMember(other.userId)
            3, 4 -> {
                val member = device.view.members.find { it.id == other.userId }
                if (wasOnline && isAsking(member?.state) && member?.wish !in fakeWishes) device.letIn(other.userId, next(2) == 0, member?.wish)
            }
            5 -> if (wasOnline) {
                if (device.view.state == GroupState.CHOOSE) truth.choose(device)
                if (device.view.state in listOf(GroupState.REMOVED, GroupState.LOST)) device.askToJoin()
            }
            else -> if (wasOnline) say(device)
        }
    }

    fun run(): String {
        if (flip()) discord.connect(friends[0], friends[1])
        if (flip()) discord.connect(friends[next(3)], dave)
        friends[0].start(GROUP)
        discord.pass()
        for (i in 30 + next(50) downTo 1) {
            val device = pick(friends)!!
            val other = pick(if (wasCaptured || !dave.isOnline) friends else friends + dave)!!
            val wasOnline = device.isOnline
            if (!wasCaptured && dave.isOnline) letInByDave()
            if (wasCaptured) attack() else if (i % 4 == 0) capture()
            act(device, other, wasOnline)
            discord.pass(next(3000).toLong())
            check()
            if (isFooled) return "fooled"
        }
        if (!wasCaptured) return "nothing"
        for (device in friends) {
            device.isOnline = true
            device.hides = { false }
        }
        val settling = Settling(discord, friends, truth, ::say)
        settling.run()
        check()
        if (settling.isLost()) return "lost"
        if (isFooled) return "fooled"
        settling.assertSame()
        check()
        return "fine"
    }
}
