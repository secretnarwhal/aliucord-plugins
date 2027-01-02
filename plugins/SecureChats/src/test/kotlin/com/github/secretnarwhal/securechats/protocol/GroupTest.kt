package com.github.secretnarwhal.securechats.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** Groups with up to five people in the simulated Discord. The same as PrivateCord's group.test.ts */
class GroupTest {
    private val keyId = "0123456789abcdef"

    private fun FakeDiscord.count(type: Int) = channels.getValue(GROUP).log.count { parse(it.text)?.type == type }

    private fun FakeDiscord.seeAll(device: KotlinDevice, vararg messages: RawMessage) = messages.map { see(device, GROUP, it) }

    private fun withoutErrors(vararg devices: KotlinDevice) {
        for (device in devices) assertEquals(NAMES[device.userId], emptyList<Throwable>(), device.errors)
    }

    /** Everybody who was let in uses the same key and can read the others */
    private fun FakeDiscord.assertSame(vararg devices: KotlinDevice) {
        for (sender in devices) {
            val message = say(sender, "from ${NAMES[sender.userId]}")
            pass(5000)
            for (reader in devices) assertEquals("${NAMES[reader.userId]} reads", "from ${NAMES[sender.userId]}", see(reader, GROUP, message))
        }
        assertEquals(1, devices.map { it.current.keyId }.distinct().size)
    }

    @Test
    fun `people who are never online at the same time get in, each with one visit`() {
        val test = createTestGroup(ALICE, BOB, CAROL)
        val discord = test.discord
        val (alice, bob, carol) = test.devices
        discord.only(alice)
        discord.startGroup(alice)
        discord.only(bob)
        discord.only(carol)
        assertEquals(2, discord.count(Type.JOIN))

        discord.only(alice)
        assertEquals(2, alice.engine.getAttention(GROUP).count)
        discord.letIn(alice, BOB, true)
        discord.letIn(alice, CAROL)
        val hello = discord.say(alice, "hello")
        discord.only(bob)
        assertEquals("hello", discord.see(bob, GROUP, hello))
        val fromBob = discord.say(bob, "hi from bob")
        discord.only(carol)
        assertEquals(listOf("hello", "hi from bob"), discord.seeAll(carol, hello, fromBob))
        val fromCarol = discord.say(carol, "hi from carol")
        discord.only(alice)
        assertEquals(listOf("hi from bob", "hi from carol"), discord.seeAll(alice, fromBob, fromCarol))
        withoutErrors(alice, bob, carol)
    }

    @Test
    fun `a week of alternating visits, with new keys, never leaves anybody out`() {
        val test = createTestGroup(ALICE, BOB, CAROL)
        val discord = test.discord
        val (alice, bob, carol) = test.devices
        for (device in listOf(alice, bob, carol)) {
            discord.only(device)
            if (device === alice) discord.startGroup(alice)
        }
        discord.only(alice)
        discord.letIn(alice, BOB)
        discord.letIn(alice, CAROL)
        repeat(4) {
            for (device in listOf(carol, bob, alice)) {
                discord.only(device)
                discord.say(device, "visit")
                discord.pass(ROTATE_AFTER_MS / 3)
            }
        }
        discord.only(alice, bob, carol)
        discord.assertSame(alice, bob, carol)
        withoutErrors(alice, bob, carol)
    }

    @Test
    fun `whoever can gives a copy to people that the maker of a key has no key with`() {
        val test = createTestGroup(ALICE, BOB, CAROL)
        val discord = test.discord
        val (alice, bob, carol) = test.devices
        discord.only(alice, bob)
        discord.startGroup(alice, bob)
        discord.only(carol)
        discord.only(alice)
        discord.letIn(alice, CAROL)
        discord.pass(ROTATE_AFTER_MS)
        // He doesn't have a key with her yet
        discord.only(bob)
        val message = discord.say(bob, "x")
        discord.only(alice)
        discord.only(carol)
        assertEquals("x", discord.see(carol, GROUP, message))
        assertEquals(0, discord.count(Type.REQUEST))
        withoutErrors(alice, bob, carol)
    }

    @Test
    fun `two people start at the same time, and one of them asks the other`() {
        val test = createTestGroup(ALICE, BOB)
        val discord = test.discord
        val (alice, bob) = test.devices
        for (device in test.devices) device.start(GROUP)
        discord.pass()
        assertEquals(setOf(GroupState.IN, GroupState.OUT), setOf(alice.view.state, bob.view.state))
        val (first, second) = if (alice.view.state == GroupState.IN) listOf(alice, bob) else listOf(bob, alice)
        discord.letIn(first, second.userId)
        discord.pass()
        discord.assertSame(alice, bob)
        withoutErrors(alice, bob)
    }

    @Test
    fun `somebody who installs it later asks by themselves, with or without the older messages`() {
        for (withHistory in listOf(false, true)) {
            val test = createTestGroup(ALICE, BOB, CAROL)
            val discord = test.discord
            val (alice, bob, before) = test.devices
            discord.startGroup(alice, bob)
            val first = discord.say(alice, "first key")
            discord.pass(ROTATE_AFTER_MS)
            val second = discord.say(bob, "second key")

            before.isOnline = false
            val carol = discord.addDevice(CAROL)
            discord.connect(carol)
            assertEquals(listOf("MISSING", "MISSING"), discord.seeAll(carol, first, second))
            assertEquals(GroupState.OUT, carol.view.state)
            assertEquals(SendKey.NotLetIn, carol.engine.getProblem(GROUP))
            discord.letIn(bob, CAROL, withHistory)
            discord.pass()

            val expected = if (withHistory) listOf("first key", "second key") else listOf("MISSING", "MISSING")
            assertEquals(expected, discord.seeAll(carol, first, second))
            assertEquals(if (withHistory) 1 else 0, discord.count(Type.GROUP_HISTORY))
            if (withHistory) assertEquals(BOB, (carol.engine.read(GROUP, first, discord.now) as ReadResult.Text).sharedBy)
            discord.assertSame(alice, bob, carol)
            val new = discord.say(alice, "new")
            assertNull((carol.engine.read(GROUP, new, discord.now) as ReadResult.Text).sharedBy)
        }
    }

    @Test
    fun `two people let in others at once`() {
        for (isSame in listOf(false, true)) {
            val test = createTestGroup(ALICE, BOB, CAROL, DAVE)
            val discord = test.discord
            val (alice, bob, carol, dave) = test.devices
            discord.startGroup(alice, bob)
            alice.letIn(CAROL, true)
            bob.letIn(if (isSame) CAROL else DAVE, false)
            discord.pass(300_000)
            discord.assertSame(*(if (isSame) listOf(alice, bob, carol) else test.devices).toTypedArray())
            for (device in listOf(alice, bob)) assertEquals(if (isSame) 1 else 0, device.engine.getAttention(GROUP).count)
            // The private key isn't needed anymore
            discord.pass(1_200_000)
            assertNull(carol.group.join)
            withoutErrors(alice, bob, carol, dave)
        }
    }

    @Test
    fun `removing somebody while somebody else makes a new key`() {
        for (isRemovalFirst in listOf(true, false)) {
            val test = createTestGroup(ALICE, BOB, CAROL)
            val discord = test.discord
            val (alice, bob, carol) = test.devices
            discord.startGroup(alice, bob, carol)
            discord.pass(ROTATE_AFTER_MS)
            if (isRemovalFirst) alice.removeMember(CAROL)
            bob.engine.prepareSend(GROUP)
            if (!isRemovalFirst) alice.removeMember(CAROL)
            discord.pass(300_000)

            val secret = discord.say(bob, "without carol")
            assertEquals("without carol", discord.see(alice, GROUP, secret))
            assertEquals("MISSING", discord.see(carol, GROUP, secret))
            assertEquals("not-let-in", discord.getProblem(carol, GROUP))
            assertEquals(GroupState.REMOVED, carol.view.state)
            // Somebody who was removed doesn't ask again by themselves
            assertEquals(0, alice.engine.getAttention(GROUP).count)
            discord.askToJoin(carol)
            assertEquals(MemberState.ASKS, alice.getMember(CAROL).state)
            discord.letIn(bob, CAROL)
            discord.pass()
            assertEquals("MISSING", discord.see(carol, GROUP, secret))
            discord.assertSame(alice, bob, carol)
            withoutErrors(alice, bob, carol)
        }
    }

    @Test
    fun `somebody who leaves and comes back has to be let in again`() {
        val test = createTestGroup(ALICE, BOB, CAROL)
        val discord = test.discord
        val (alice, bob, carol) = test.devices
        discord.startGroup(alice, bob, carol)
        discord.setMembers(listOf(ALICE, BOB))
        val without = discord.say(alice, "gone")
        discord.pass()
        discord.setMembers(listOf(ALICE, BOB, CAROL))
        carol.engine.onConnected()
        val back = discord.say(bob, "back")
        discord.pass()
        assertEquals(listOf("MISSING", "MISSING"), discord.seeAll(carol, without, back))
        assertEquals(listOf("gone", "back"), discord.seeAll(alice, without, back))
        discord.askToJoin(carol)
        discord.letIn(alice, CAROL)
        discord.assertSame(alice, bob, carol)
    }

    @Test
    fun `repeated and forged messages change nothing`() {
        val test = createTestGroup(ALICE, BOB, CAROL)
        val discord = test.discord
        val (alice, bob, carol) = test.devices
        discord.startGroup(alice, bob, carol)
        discord.pass(ROTATE_AFTER_MS)
        discord.say(carol, "new key, and an exchange with bob")
        discord.pass(600_000)
        discord.removeMember(alice, CAROL)
        discord.pass(600_000)
        discord.assertSame(alice, bob)
        val before = listOf(alice, bob).map { it.current.keyId }
        val hidden = discord.channels.getValue(GROUP).log.filter { isHidden(it.text) }
        assertTrue(hidden.map { parse(it.text)!!.type }.distinct().size >= 3)

        fun repeat(senderId: Long?) {
            for (message in hidden) discord.send(GROUP, senderId ?: message.senderId, message.text)
            discord.pass(300_000)
            assertEquals(before, listOf(alice, bob).map { it.current.keyId })
        }
        repeat(null)
        repeat(CAROL)
        assertEquals(0, alice.engine.getAttention(GROUP).count)
        assertFalse("WARNING" in alice.events + bob.events)
        val secret = discord.say(bob, "still secret")
        assertEquals("still secret", discord.see(alice, GROUP, secret))
        assertEquals("MISSING", discord.see(carol, GROUP, secret))

        // Discord itself can pretend that others wrote something. That can cause a warning, but it doesn't change who can read
        repeat(ALICE)
        repeat(BOB)
        for (sender in listOf(alice, bob)) {
            val (message, problem) = discord.trySay(sender, GROUP, "x")
            assertEquals(if (message == null) "no-copy" else "", problem)
            if (message != null) assertEquals("MISSING", discord.see(carol, GROUP, message))
        }
    }

    @Test
    fun `every changed byte makes a group key invalid`() {
        val test = createTestGroup(ALICE, BOB)
        val discord = test.discord
        val (alice, bob) = test.devices
        discord.startGroup(alice, bob)
        discord.pass(ROTATE_AFTER_MS)
        discord.only(alice)
        val log = discord.channels.getValue(GROUP).log
        val start = log.size
        discord.say(alice, "x")
        val key = log.drop(start).first { parse(it.text)!!.type == Type.GROUP_KEY }
        val bytes = readMessage(key)
        while (log.size > start) log.removeAt(start)
        val old = bob.current.keyId
        for (i in 7 until bytes.size step 3) {
            val changed = bytes.copyOf().also { it[i] = (it[i].toInt() xor 1).toByte() }
            log.add(RawMessage(key.id + i, ALICE, toText(changed)))
        }
        discord.only(bob)
        // Discord can keep him from writing, but it can't make him use another key
        assertEquals(old, bob.current.keyId)
    }

    @Test
    fun `members that somebody else let in get a key by themselves, and only with a proof`() {
        val test = createTestGroup(ALICE, BOB, CAROL)
        val discord = test.discord
        val (alice, bob, carol) = test.devices
        discord.startGroup(alice, bob, carol)
        assertNull(bob.group.pairs[CAROL])

        // Discord tries to be the other side, without the group key
        val init = createInit(Chat(GROUP, BOB, CAROL), null, createForgedRandom()).init
        val wrong = alice.group.keys[0].copy(secret = ByteArray(32) { 1 })
        for (proof in listOf(null, wrong)) discord.send(GROUP, BOB, createPair(BOB, CAROL, init, proof))
        discord.pass()
        assertNull(carol.group.pairs[BOB]?.dm?.session)
        assertFalse(carol.hasWarning)

        discord.say(bob, "hi")
        discord.pass()
        assertEquals(bob.getPairKey(CAROL).keyId, carol.getPairKey(BOB).keyId)
        assertEquals(MemberState.IN, bob.getMember(CAROL).state)
        withoutErrors(alice, bob, carol)
    }

    @Test
    fun `an answer without a proof isn't taken for an exchange that had one`() {
        val test = createTestGroup(ALICE, BOB, CAROL)
        val discord = test.discord
        val (alice, bob, carol) = test.devices
        discord.startGroup(alice, bob, carol)
        carol.isOnline = false
        discord.say(bob, "hi")
        discord.pass()
        val pair = readPair(readMessage(discord.getLog(BOB, Type.PAIR).last()), BOB)
        val reply = createReply(Chat(GROUP, CAROL, BOB), null, readInit(pair.bytes), createForgedRandom()).bytes
        val wrong = GroupKey(1, bob.current.keyId, ByteArray(32), 0)
        for (proof in listOf(null, wrong)) discord.send(GROUP, CAROL, createPair(CAROL, BOB, reply, proof))
        discord.pass()
        val dm = bob.group.pairs.getValue(CAROL).dm
        assertNull(dm.session)
        assertNotNull(dm.pending)
    }

    @Test
    fun `a forged answer to a wish to join doesn't replace a key without a warning`() {
        for (hasDm in listOf(false, true)) {
            val test = createTestGroup(ALICE, BOB)
            val discord = test.discord
            val (alice, bob) = test.devices
            if (hasDm) discord.connect(alice as Device, bob)
            if (hasDm) discord.startGroup(alice) else discord.startGroup(alice, bob)
            discord.pass()

            fun getLock() = bob.getMember(ALICE).exchange!!.dm.session!!.keyId
            val before = getLock()
            discord.removeMember(alice, BOB)
            discord.pass()
            alice.isOnline = false
            bob.askToJoin()
            discord.pass(5000)
            // It doesn't matter what the tags say, because Discord can't read them
            val session = discord.forgeAnswer(ALICE, BOB)
            val next = bob.group.next!!
            val forged = discord.forgeKey(ALICE, listOf(ALICE, BOB), mapOf(BOB to session), Replaced(next.epoch, next.keyId))
            discord.pass()
            assertEquals(before, getLock())
            assertEquals(!hasDm, bob.hasWarning)
            discord.trySay(bob, GROUP, "x")
            assertTrue(bob.group.keys.none { it.keyId == forged.keyId })
        }
    }

    @Test
    fun `somebody who still has their key doesn't cause a warning when they ask again`() {
        val test = createTestGroup(ALICE, BOB, CAROL)
        val discord = test.discord
        val (alice, bob, carol) = test.devices
        discord.startGroup(alice, bob, carol)
        discord.removeMember(alice, CAROL)
        discord.pass()
        discord.askToJoin(carol)
        val before = alice.getPairKey(CAROL).keyId
        // He has no key with her, so he doesn't know
        assertEquals(listOf(MemberState.ASKS, MemberState.ASKS), listOf(alice, bob).map { it.getMember(CAROL).state })
        discord.letIn(alice, CAROL)
        discord.pass()
        assertEquals(before, alice.getPairKey(CAROL).keyId)
        discord.assertSame(alice, bob, carol)

        // There is nothing to ask for if the user is in
        val joins = discord.count(Type.JOIN)
        carol.askToJoin()
        discord.pass()
        assertEquals(joins, discord.count(Type.JOIN))
    }

    @Test
    fun `deleted messages don't stop anybody from getting in`() {
        for (type in listOf(Type.JOIN, Type.PAIR, Type.GROUP_KEY)) {
            val test = createTestGroup(ALICE, BOB, CAROL)
            val discord = test.discord
            val (alice, bob, carol) = test.devices

            fun removeLast() {
                discord.channels.getValue(GROUP).log.lastOrNull { parse(it.text)?.type == type }?.let { discord.remove(GROUP, it.id) }
            }
            discord.only(alice, bob)
            discord.startGroup(alice, bob)
            discord.only(alice, bob, carol)
            if (type == Type.JOIN) removeLast()
            discord.pass()
            discord.letIn(alice, CAROL)
            if (type != Type.JOIN) removeLast()
            discord.pass(600_000)
            repeat(3) {
                for (device in test.devices) {
                    discord.trySay(device, GROUP, "x")
                    discord.pass(200_000)
                }
            }
            discord.assertSame(alice, bob, carol)
        }
    }

    @Test
    fun `somebody who missed a deleted key asks for it and doesn't go on with the old one`() {
        val test = createTestGroup(ALICE, BOB, CAROL)
        val discord = test.discord
        val (alice, bob, carol) = test.devices
        discord.startGroup(alice, bob, carol)
        discord.say(bob, "x")
        discord.pass()
        discord.only(alice, carol)
        discord.removeMember(alice, CAROL)
        discord.remove(GROUP, discord.getLog(ALICE, Type.GROUP_KEY).last().id)
        val secret = discord.say(alice, "without carol")
        discord.only(alice, bob, carol)
        val answer = discord.say(bob, "answer")
        discord.pass()
        assertEquals("without carol", discord.see(bob, GROUP, secret))
        assertEquals("answer", discord.see(alice, GROUP, answer))
        assertEquals("MISSING", discord.see(carol, GROUP, answer))
    }

    @Test
    fun `whoever had a version that couldn't read short messages catches up after the update`() {
        val test = createTestGroup(ALICE, BOB, CAROL, DAVE)
        val discord = test.discord
        val (alice, bob, carol, dave) = test.devices
        val dm = discord.getDm(ALICE, CAROL)
        discord.connect(alice, carol)
        discord.startGroup(alice, bob, carol, dave)
        for (device in test.devices) discord.say(device, "x")
        discord.pass(ROTATE_AFTER_MS)

        carol.isOld = true
        val messages = ArrayList<kotlin.Pair<Long, RawMessage>>()

        // At least one of them is without a phrase
        fun say(device: KotlinDevice, channelId: Long = GROUP) = repeat(3) {
            messages += channelId to discord.say(device, channelId, "x")
            discord.pass()
        }
        for (device in listOf(alice, carol)) for (channelId in listOf(GROUP, dm)) say(device, channelId)
        discord.removeMember(alice, DAVE)
        for (device in listOf(bob, carol, alice)) say(device)
        discord.pass(5 * 86_400_000L)
        assertNotEquals(alice.current.keyId, carol.current.keyId)
        assertTrue(messages.any { (channelId, message) -> discord.see(carol, channelId, message) != "x" })

        carol.isOld = false
        for (channelId in carol.disk.keys.toList()) carol.changeSaved(channelId) { it.copy(readsShort = false) }
        carol.restart()
        discord.pass()
        for ((channelId, message) in messages) {
            for (device in listOf(alice, carol)) assertEquals("x", discord.see(device, channelId, message))
        }
        assertEquals(listOf(ALICE, BOB, CAROL), carol.current.allowedIds)
        discord.assertSame(alice, bob, carol)
        // The new key that both wanted a week ago
        for (device in listOf(carol, alice)) say(device, dm)
        val (first, second) = listOf(alice, carol).map { it.engine.getRecord(dm)!!.dm!!.session!! }
        assertEquals(2, first.epoch)
        assertEquals(first.keyId, second.keyId)
    }

    @Test
    fun `linked devices share a group, also if it was started without anybody else`() {
        val test = createTestGroup(ALICE, BOB)
        val discord = test.discord
        val (pc, bob) = test.devices
        discord.startGroup(pc)
        val phone = discord.addDevice(ALICE)
        discord.link(pc, phone)
        discord.pass()
        assertEquals(pc.current.keyId, phone.current.keyId)
        assertEquals(1, phone.engine.getAttention(GROUP).count)
        // From the phone, and the computer goes on with it
        discord.letIn(phone, BOB)
        discord.pass()
        discord.assertSame(pc, phone, bob)
        discord.pass(ROTATE_AFTER_MS)
        discord.say(pc, "x")
        discord.pass()
        discord.assertSame(bob, pc, phone)

        discord.pass()
        discord.await(pc.engine.unlinkDevices(), 300_000)
        discord.pass(300_000)
        discord.say(bob, "private")
        discord.pass()
        val own = discord.say(pc, "private too")
        assertEquals("private too", discord.see(bob, GROUP, own))
        assertEquals("MISSING", discord.see(phone, GROUP, own))
    }

    @Test
    fun `a lost device is let in again after a warning`() {
        val test = createTestGroup(ALICE, BOB, CAROL)
        val discord = test.discord
        val (alice, bob, carol) = test.devices
        discord.startGroup(alice, bob, carol)
        val old = discord.say(carol, "old")
        carol.isOnline = false
        val newCarol = discord.addDevice(CAROL)
        discord.connect(newCarol)
        // Her other device could still be in, so this one doesn't ask by itself
        assertEquals(GroupState.LOST, newCarol.view.state)
        assertEquals(SendKey.NoCopy, newCarol.engine.getProblem(GROUP))
        assertEquals(0, alice.engine.getAttention(GROUP).count)
        discord.askToJoin(newCarol)
        assertEquals(MemberState.ASKS_AGAIN, alice.getMember(CAROL).state)
        discord.letIn(alice, CAROL)
        discord.pass(300_000)
        discord.assertSame(alice, bob, newCarol)
        assertEquals("MISSING", discord.see(newCarol, GROUP, old))
    }

    @Test
    fun `a lost device with an old 1-to-1 chat gets in at the second try`() {
        val test = createTestGroup(ALICE, BOB)
        val discord = test.discord
        val (alice, bob) = test.devices
        discord.connect(alice as Device, bob)
        bob.isOnline = false
        val newBob = discord.addDevice(BOB)
        discord.startGroup(alice)
        discord.pass(300_000)
        // The copy is locked with a key that he lost
        if (alice.getMember(BOB).state == MemberState.ASKS) discord.letIn(alice, BOB)
        discord.pass(300_000)
        if (newBob.view.state == GroupState.LOST) newBob.askToJoin()
        discord.pass(300_000)
        assertEquals(MemberState.ASKS_AGAIN, alice.getMember(BOB).state)
        discord.letIn(alice, BOB)
        discord.pass(300_000)
        discord.assertSame(alice, newBob)
    }

    @Test
    fun `ignored people aren't shown, and others can still let them in`() {
        val test = createTestGroup(ALICE, BOB, CAROL)
        val discord = test.discord
        val (alice, bob, carol) = test.devices
        discord.startGroup(alice, bob)
        assertEquals(listOf(1, 1), listOf(alice, bob).map { it.engine.getAttention(GROUP).count })
        discord.await(alice.engine.ignore(GROUP, CAROL))
        assertEquals(listOf(0, 1), listOf(alice, bob).map { it.engine.getAttention(GROUP).count })
        assertEquals(MemberState.IGNORED, alice.getMember(CAROL).state)
        alice.restart()
        discord.run()
        assertEquals(0, alice.engine.getAttention(GROUP).count)
        discord.letIn(bob, CAROL)
        discord.pass()
        assertEquals(0, bob.engine.getAttention(GROUP).count)
        discord.assertSame(alice, bob, carol)
    }

    @Test
    fun `nobody asks in a group where they turned encryption off`() {
        val test = createTestGroup(ALICE, BOB)
        val discord = test.discord
        val (alice, bob) = test.devices
        bob.isOff = true
        discord.startGroup(alice)
        assertEquals(0, discord.count(Type.JOIN))
        bob.isOff = false
        bob.engine.sync(GROUP)
        discord.pass()
        assertEquals(1, discord.count(Type.JOIN))
    }

    @Test
    fun `a restart at any point of letting somebody in`() {
        for (point in 0 until 16) for (who in 0..2) {
            val test = createTestGroup(ALICE, BOB, CAROL)
            val discord = test.discord
            val (alice, bob, carol) = test.devices
            discord.startGroup(alice, bob)
            discord.say(bob, "old")
            alice.letIn(CAROL, true)
            discord.pass(point * 400L)
            test.devices[who].restart()
            discord.pass(300_000)
            // A restart before anything was saved means that the tap is lost, like when the menu is still loading
            if (alice.getMember(CAROL).state == MemberState.ASKS) discord.letIn(alice, CAROL, true)
            discord.pass(300_000)
            discord.assertSame(alice, bob, carol)
            assertTrue("No history after ${point * 400} ms", carol.group.keys.any { it.sharedBy == ALICE })
        }
    }

    @Test
    fun `keys of version 1_1 stay readable, and everybody with a copy is in`() {
        val discord = FakeDiscord()
        discord.setMembers(listOf(ALICE, BOB, CAROL))
        val people = listOf(ALICE, BOB, CAROL)
        val secret = ByteArray(32) { 7 }
        val (alice, bob) = listOf(ALICE, BOB).map { id ->
            discord.addDevice(id).also {
                it.disk[GROUP] = writeOldGroup(people, listOf(ALICE, BOB), 1, secret)
                it.restart()
            }
        }
        val carol = discord.addDevice(CAROL)
        discord.connect(alice as Device, bob)
        val text = encryptText("before", discord.now, GroupKey(3, keyId, secret, 0), Place(GROUP, ALICE), createForgedRandom())
        val before = discord.send(GROUP, ALICE, text)
        assertEquals("before", discord.see(bob, GROUP, before))
        assertEquals(GroupState.IN, alice.view.state)

        discord.assertSame(alice, bob)
        assertEquals("before", discord.see(alice, GROUP, before))
        assertEquals(listOf(ALICE, BOB), bob.list)
        discord.pass()
        // Her device can't know how the old messages belong to the new key
        val other = carol.view.others.single { it.makerId == ALICE }
        assertEquals(listOf(ALICE, BOB), other.memberIds)
        discord.askToJoin(carol, other.id)
        assertEquals(MemberState.ASKS, alice.getMember(CAROL).state)
        discord.letIn(alice, CAROL, true)
        discord.pass()
        assertEquals("before", discord.see(carol, GROUP, before))
    }

    @Test
    fun `a group that was encrypted long ago is found when it is opened`() {
        val test = createTestGroup(ALICE, BOB)
        val discord = test.discord
        val (alice, bob) = test.devices
        discord.only(alice)
        discord.startGroup(alice)
        discord.pass(40L * 24 * 60 * 60 * 1000)
        discord.only(alice, bob)
        assertFalse(bob.engine.isSecure(GROUP))
        bob.engine.onShown(GROUP, discord.channels.getValue(GROUP).log)
        assertEquals("not-let-in", discord.getProblem(bob, GROUP))
    }

    @Test
    fun `old types of group keys are ignored`() {
        val test = createTestGroup(ALICE, BOB)
        val discord = test.discord
        val (alice, bob) = test.devices
        discord.startGroup(alice, bob)
        val before = alice.current.keyId
        val bytes = readMessage(discord.getLog(ALICE, Type.GROUP_KEY).first())
        for (type in listOf(0x20, 0x21)) discord.send(GROUP, BOB, toText(bytes.copyOf().also { it[6] = type.toByte() }))
        discord.pass()
        assertEquals(before, alice.current.keyId)
        discord.assertSame(alice, bob)
    }

    @Test
    fun `a group of five, where everybody meets everybody in the end`() {
        val test = createTestGroup(ALICE, BOB, CAROL, DAVE, ERIN)
        val discord = test.discord
        val all = test.devices.toTypedArray()
        val (alice, bob, carol, dave) = test.devices
        discord.startGroup(alice, bob, carol)
        discord.letIn(bob, DAVE)
        discord.pass()
        discord.letIn(dave, ERIN, true)
        discord.pass(300_000)
        discord.assertSame(*all)
        repeat(3) {
            for (device in all) {
                discord.say(device, "x")
                discord.pass(60_000)
            }
        }
        for (device in all) assertEquals(NAMES[device.userId], 4, device.group.pairs.values.count { it.dm.session != null })
        discord.pass(ROTATE_AFTER_MS)
        discord.assertSame(*all)
        withoutErrors(*all)
    }

    @Test
    fun `somebody who can't read anything anymore starts again, and others can join that`() {
        val test = createTestGroup(ALICE, BOB, CAROL)
        val discord = test.discord
        val (alice, bob, carol) = test.devices
        discord.startGroup(alice, bob)
        alice.isOnline = false
        bob.isOnline = false
        discord.startGroup(carol)
        assertEquals(GroupState.IN, carol.view.state)
        discord.connect(alice, 0)
        discord.connect(bob)
        // Nobody is moved over there without a tap
        val secret = discord.say(alice)
        assertEquals("secret", discord.see(bob, GROUP, secret))
        assertEquals("MISSING", discord.see(carol, GROUP, secret))
        discord.askToJoin(bob, bob.view.others.single { it.makerId == CAROL }.id)
        discord.letIn(carol, BOB)
        discord.pass()
        discord.assertSame(carol, bob)
    }

    @Test
    fun `shared history only adds keys for reading`() {
        val test = createTestGroup(ALICE, BOB, CAROL)
        val discord = test.discord
        val (alice, bob, carol) = test.devices
        discord.startGroup(alice, bob, carol)

        fun describe(keys: List<GroupKey>) = keys.map { it.keyId to toHex(it.secret) }
        val before = describe(carol.group.keys)
        val lock = alice.getPairKey(CAROL)
        val evil = ByteArray(32) { 9 }
        val fake = GroupKey(9, "00000000000000aa", evil, 5)
        discord.send(GROUP, ALICE, createHistory(GROUP, ALICE, CAROL, lock, listOf(fake.copy(keyId = carol.current.keyId), fake), createForgedRandom()))
        // As somebody else, and for somebody else
        discord.send(GROUP, BOB, createHistory(GROUP, BOB, CAROL, lock, listOf(fake.copy(keyId = "00000000000000bb")), createForgedRandom()))
        discord.pass()
        val (shared, own) = carol.group.keys.partition { it.sharedBy != null }
        assertEquals(before, describe(own))
        assertEquals(listOf("00000000000000aa" to ALICE), shared.map { it.keyId to it.sharedBy })
        discord.assertSame(alice, bob, carol)
    }

    @Test
    fun `a wish to join that isn't valid is ignored`() {
        val test = createTestGroup(ALICE, BOB)
        val discord = test.discord
        val alice = test.devices[0]
        discord.startGroup(alice)
        val asked = alice.group.asked.getValue(BOB).hash
        val init = createInit(Chat(GROUP, BOB, ALICE), null, createForgedRandom()).init
        val join = createJoin(GROUP, BOB, alice.current.keyId, init, emptyMap())
        val broken = join.copyOf().also { it[20] = (it[20].toInt() xor 1).toByte() }
        for (bytes in listOf(broken, join.copyOf(join.size - 1))) discord.send(GROUP, BOB, toText(bytes))
        discord.send(GROUP, BOB, createRequest(Wanted.GROUP_KEY, ByteArray(8)))
        // From somebody who isn't in the group
        discord.send(GROUP, CAROL, toText(join))
        discord.pass()
        assertEquals(asked, alice.group.asked.getValue(BOB).hash)
        assertNull(alice.group.asked[CAROL])
    }

    @Test
    fun `letting in is about the wish that the user saw`() {
        val test = createTestGroup(ALICE, BOB)
        val discord = test.discord
        val alice = test.devices[0]
        discord.startGroup(alice)
        val member = alice.getMember(BOB)
        assertTrue(member.wish != null && member.canLetIn && !member.isWaiting)

        // Another one comes while the user looks at the first one
        val init = createInit(Chat(GROUP, BOB, ALICE), null, createForgedRandom()).init
        discord.send(GROUP, BOB, toText(createJoin(GROUP, BOB, alice.current.keyId, init, emptyMap())))
        discord.pass()
        assertNotEquals(member.wish, alice.getMember(BOB).wish)
        val error = assertThrows(Exception::class.java) { discord.await(alice.engine.letIn(GROUP, BOB, false, member.wish), 90_000) }
        assertTrue(describeFailure(error).startsWith("They asked again just now"))
        assertTrue(describeFailure(IllegalStateException("offline")).startsWith("That didn't work"))
        assertEquals(MemberState.ASKS, alice.getMember(BOB).state)
    }

    @Test
    fun `the menu knows who wasn't online since they were let in`() {
        val test = createTestGroup(ALICE, BOB)
        val discord = test.discord
        val (alice, bob) = test.devices
        discord.startGroup(alice)
        bob.isOnline = false
        discord.letIn(alice, BOB)
        val member = alice.getMember(BOB)
        assertTrue(member.state == MemberState.IN && member.isWaiting)
        val attention = alice.engine.getAttention(GROUP)
        assertTrue(attention.count == 0 && !attention.hasWarning)
        discord.connect(bob)
        assertFalse(alice.getMember(BOB).isWaiting)
    }
}
