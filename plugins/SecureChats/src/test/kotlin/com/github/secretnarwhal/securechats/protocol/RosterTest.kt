package com.github.secretnarwhal.securechats.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

private const val HOUR_MS = 60 * 60 * 1000L

/**
 * Who is in follows only from the chat, so every device that reads the same messages knows the same.
 * The same tests as in PrivateCord's roster.test.ts
 */
class RosterTest {
    private fun FakeDiscord.countKeys() = channels.getValue(GROUP).log.count { parse(it.text)?.type == Type.GROUP_KEY }

    /** They don't do anything from now on, and somebody else uses what their device knew */
    private fun capture(device: KotlinDevice): GroupSession {
        device.isOnline = false
        device.engine.stop()
        return device.current
    }

    private fun FakeDiscord.leave(userId: Long, isSilent: Boolean = false) =
        setMembers(channels.getValue(GROUP).userIds - userId, isSilent)

    private fun FakeDiscord.comeBack(userId: Long) = setMembers(channels.getValue(GROUP).userIds + userId)

    @Test
    fun `somebody who left and came back can't take a newcomer with them`() {
        for (isSilent in listOf(false, true)) {
            val group = createTestGroup(ALICE, BOB, DAVE)
            val discord = group.discord
            val (alice, bob, dave) = group.devices
            discord.startGroup(alice, bob, dave)
            val old = capture(dave)
            // Nobody is there to make a key without him
            alice.isOnline = false
            bob.isOnline = false
            discord.leave(DAVE, isSilent)
            discord.comeBack(DAVE)
            discord.comeBack(CAROL)
            val carol = discord.addDevice(CAROL)
            discord.connect(carol)

            val lock = discord.forgeAnswer(DAVE, CAROL)
            val forged = discord.forgeKey(DAVE, listOf(ALICE, BOB, CAROL), mapOf(CAROL to lock), replace(old))
            discord.pass()
            assertNull(carol.group.current)

            discord.connect(alice)
            discord.letIn(alice, CAROL)
            discord.pass()
            discord.assertSecret(forged, alice, carol)
            discord.assertSecret(old, alice, carol)
        }
    }

    @Test
    fun `somebody who left and came back can't take a member who was offline with them`() {
        for (isSilent in listOf(false, true)) {
            val group = createTestGroup(ALICE, BOB, DAVE)
            val discord = group.discord
            val (alice, bob, dave) = group.devices
            discord.startGroup(alice, bob, dave)
            for (device in listOf(bob, dave)) discord.say(device)
            discord.pass()
            val lock = dave.getPairKey(BOB)
            val old = capture(dave)
            alice.isOnline = false
            bob.isOnline = false
            discord.leave(DAVE, isSilent)
            discord.comeBack(DAVE)
            val forged = discord.forgeKey(DAVE, listOf(ALICE, BOB), mapOf(BOB to lock), replace(old))
            discord.connect(bob)
            assertEquals(listOf(ALICE, BOB), bob.list)
            discord.connect(alice)
            for (key in listOf(old, forged)) discord.assertSecret(key, alice, bob)
        }
    }

    @Test
    fun `there is a new key right after somebody left, without a message, and only one`() {
        for (isSilent in listOf(false, true)) {
            val group = createTestGroup(ALICE, BOB, CAROL)
            val discord = group.discord
            val (alice, bob, carol) = group.devices
            discord.startGroup(alice, bob, carol)
            val before = discord.countKeys()
            discord.leave(CAROL, isSilent)
            // Nothing in the chat says that somebody left silently, so that is found with the next connection
            if (isSilent) for (device in listOf(alice, bob)) device.engine.onConnected()
            discord.pass(180_000)
            assertEquals(before + 1, discord.countKeys())
            for (device in listOf(alice, bob)) assertEquals(listOf(ALICE, BOB), device.list)
        }
    }

    @Test
    fun `everybody left and came back, so anybody can start again`() {
        val group = createTestGroup(ALICE, BOB, CAROL)
        val discord = group.discord
        val (alice, bob, carol) = group.devices
        discord.startGroup(alice)
        discord.leave(ALICE)
        discord.comeBack(ALICE)
        discord.pass()
        assertTrue(alice.view.canStart)
        discord.startGroup(alice)
        for (device in listOf(bob, carol)) discord.askToJoin(device, device.view.others[0].id)
        for (device in listOf(bob, carol)) discord.letIn(alice, device.userId)
        discord.pass()
        for (device in group.devices) discord.say(device)
        assertEquals(1, group.devices.map { it.current.keyId }.toSet().size)
    }

    @Test
    fun `somebody who was removed isn't in again because there is a new start`() {
        val group = createTestGroup(ALICE, BOB, DAVE)
        val discord = group.discord
        val (alice, bob, dave) = group.devices
        discord.connect(alice, dave)
        discord.startGroup(alice, bob)
        discord.removeMember(alice, DAVE)
        discord.removeMember(bob, ALICE)
        discord.pass()
        discord.startGroup(alice)
        assertEquals(listOf(ALICE), alice.list)
    }

    @Test
    fun `somebody is in again if the key without them was deleted`() {
        val group = createTestGroup(ALICE, BOB, CAROL)
        val discord = group.discord
        val (alice, bob, carol) = group.devices
        discord.startGroup(alice, bob, carol)
        carol.isOnline = false
        discord.leave(CAROL)
        discord.pass()
        val last = discord.getLog(ALICE, Type.GROUP_KEY).last()
        discord.comeBack(CAROL)
        discord.remove(GROUP, last.id)
        discord.connect(carol)
        discord.askToJoin(carol)
        discord.letIn(bob, CAROL)
        discord.pass()
        assertEquals(GroupState.IN, carol.view.state)
        discord.say(carol)
    }

    @Test
    fun `only Discord's own messages say who came and left`() {
        assertEquals(RawMessage(1, ALICE, "x"), createRaw(1, ALICE, "x", 0, listOf(BOB), false))
        assertTrue(createRaw(1, ALICE, "x", 19, emptyList(), true).isEdited)
        for (type in listOf(1, 2)) {
            assertEquals(RawMessage(1, ALICE, "", movedIds = listOf(BOB)), createRaw(1, ALICE, "", type, listOf(BOB), false))
        }
        // Everybody can write that
        assertNull(createRaw(1, ALICE, "alice removed bob from the group.", 0, listOf(BOB), false).movedIds)
    }

    @Test
    fun `an older message doesn't become part of an exchange because it was edited`() {
        val group = createTestGroup(ALICE, BOB, CAROL, DAVE)
        val discord = group.discord
        val (alice, bob, carol, dave) = group.devices
        discord.startGroup(alice, bob, carol, dave)
        for (device in listOf(bob, dave)) discord.say(device)
        bob.isOnline = false
        val own = discord.say(dave)
        val dmKeys = mapOf(BOB to dave.getPairKey(BOB))
        val replaces = replace(dave.current)
        discord.removeMember(alice, DAVE)
        capture(dave)
        val created = createGroupKey(GROUP, DAVE, listOf(ALICE, BOB, CAROL), listOf(BOB), dmKeys, replaces, createRandom("edited"))
        discord.edit(GROUP, own, created.text)
        discord.connect(bob)
        assertEquals(alice.current.keyId, bob.current.keyId)
        discord.assertSecret(created.session, alice, bob, carol)

        // The same in a DM
        discord.connect(alice, carol)
        val channelId = discord.getDm(ALICE, CAROL)
        discord.say(carol, channelId, "x")
        discord.await(alice.engine.sync(channelId))
        alice.isOnline = false
        val later = discord.say(carol, channelId, "x")
        discord.edit(channelId, later, toText(createInit(Chat(channelId, CAROL, ALICE), null, createRandom("edited init")).init))
        discord.connect(alice)
        assertNull(alice.getRecord(channelId).dm!!.offer)
    }

    @Test
    fun `a newcomer's first message doesn't throw out somebody who was let in again`() {
        for (isRemoved in listOf(false, true)) {
            val group = createTestGroup(ALICE, BOB, CAROL, DAVE)
            val discord = group.discord
            val (alice, bob, carol, dave) = group.devices
            carol.isOnline = false
            discord.startGroup(alice, bob, dave)
            if (isRemoved) discord.removeMember(alice, DAVE) else discord.leave(DAVE)
            discord.pass()
            if (!isRemoved) discord.comeBack(DAVE)
            discord.pass()
            discord.askToJoin(dave)
            discord.letIn(alice, DAVE)
            discord.connect(carol)
            discord.letIn(alice, CAROL)
            discord.pass()
            discord.say(carol)
            discord.pass()
            for (device in group.devices) assertEquals(listOf(ALICE, BOB, CAROL, DAVE), device.list)
        }
    }

    @Test
    fun `the user chooses if the search for the start had to stop`() {
        val group = createTestGroup(ALICE, BOB, ERIN)
        val discord = group.discord
        val (alice, bob, erin) = group.devices
        erin.engine.stop()
        erin.isOnline = false
        discord.startGroup(alice, bob)
        repeat(1000) { discord.send(GROUP, ERIN, "spam") }
        discord.forgeKey(ERIN, listOf(ALICE, BOB))
        discord.comeBack(CAROL)
        val carol = discord.addDevice(CAROL)
        discord.connect(carol)
        val view = carol.view
        assertEquals(GroupState.OUT, view.state)
        assertFalse(view.hasAsked)
        assertFalse(view.hasChat)
        assertEquals(1, view.others.size)
        assertEquals("Do you want to join this secure chat?", describeGroup(view).title)
        // The rows don't say anything about a chat that the user didn't choose yet
        assertEquals("Has SecureChats", describeMember(carol.getMember(ERIN), view.state, view.hasChat).text)
        discord.askToJoin(carol, view.others[0].id)
        assertTrue(carol.view.hasAsked)
    }

    @Test
    fun `somebody who was removed can't hide that by deleting who they let in`() {
        // wasOut: Alice was removed once before, so Bob knows her
        for (isEdited in listOf(false, true)) for (isStaying in listOf(false, true)) for (wasOut in listOf(false, true)) {
            val group = createTestGroup(ALICE, BOB, DAVE)
            val discord = group.discord
            val (alice, bob, dave) = group.devices
            if (wasOut) discord.startGroup(dave, bob, alice) else discord.startGroup(dave, bob)
            if (wasOut) {
                discord.removeMember(dave, ALICE)
                discord.askToJoin(alice)
            }
            for (device in listOf(bob, dave)) discord.say(device)
            bob.isOnline = false
            discord.letIn(dave, ALICE)
            discord.pass()
            discord.say(alice)
            val added = discord.getLog(DAVE, Type.GROUP_KEY).last()
            discord.removeMember(alice, DAVE)
            discord.pass()
            val old = capture(dave)
            if (isEdited) discord.edit(GROUP, added, "x") else discord.remove(GROUP, added.id)

            discord.connect(bob)
            // Dave can also ask to be let in, but he still counts as somebody who can read Bob's chat
            discord.forgeJoin(DAVE, BOB, old.keyId)
            discord.pass()
            val view = bob.view
            assertEquals(GroupState.CHOOSE, view.state)
            assertFalse(view.hasChat)
            assertEquals(listOf(ALICE), view.others.map { it.makerId })
            assertTrue(bob.hasWarning)
            assertTrue(isAsking(bob.getMember(DAVE).state) && DAVE in view.memberIds)
            assertEquals("blocked", discord.getProblem(bob, GROUP))

            if (isStaying) {
                discord.await(bob.engine.stay(GROUP, view.others.map { it.id }), 90_000)
                discord.say(bob)
                // The same person can't ask again
                discord.forgeKey(ALICE, listOf(BOB), replaces = Replaced(1, "1".repeat(16)))
                discord.pass()
                discord.say(bob)
                continue
            }
            discord.askToJoin(bob, view.others[0].id)
            discord.letIn(alice, BOB)
            discord.pass()
            discord.assertSecret(old, bob, alice)
            assertEquals(alice.current.keyId, bob.current.keyId)
            assertEquals(MemberState.IN, bob.getMember(ALICE).state)
            assertEquals(MemberState.ASKS_AGAIN, bob.getMember(DAVE).state)
        }
    }

    @Test
    fun `somebody who was removed can't let newcomers into their own chat without a question`() {
        val group = createTestGroup(ALICE, BOB, DAVE)
        val discord = group.discord
        val (alice, bob, dave) = group.devices
        discord.only(bob, dave)
        discord.startGroup(dave)
        discord.only(alice, dave)
        discord.askToJoin(alice)
        discord.letIn(dave, ALICE)
        discord.pass()
        discord.say(alice)
        val added = discord.getLog(DAVE, Type.GROUP_KEY).last()
        // His device goes on as if nothing happened
        dave.hides = { it.senderId == ALICE && parse(it.text)?.type == Type.GROUP_KEY }
        discord.removeMember(alice, DAVE)
        discord.pass()
        discord.remove(GROUP, added.id)

        discord.only(bob, dave)
        assertEquals(GroupState.OUT, bob.view.state)
        discord.askToJoin(bob)
        discord.letIn(dave, BOB)
        discord.pass()
        val view = bob.view
        assertEquals(GroupState.CHOOSE, view.state)
        assertEquals(listOf(ALICE), view.others.map { it.makerId })
        assertEquals("blocked", discord.getProblem(bob, GROUP))

        discord.only(alice, bob, dave)
        discord.askToJoin(bob, view.others[0].id)
        discord.letIn(alice, BOB)
        discord.pass()
        val message = discord.say(bob)
        discord.pass()
        assertEquals("secret", discord.see(alice, GROUP, message))
        assertEquals("MISSING", discord.see(dave, GROUP, message))
    }

    @Test
    fun `an outsider can ask only once, and somebody who is in both chats answers it`() {
        val group = createTestGroup(ALICE, BOB, CAROL, ERIN)
        val discord = group.discord
        val (alice, bob, carol) = group.devices
        discord.startGroup(alice, bob)
        discord.say(bob)
        var count = 0

        fun ask(userId: Long, memberIds: List<Long>) =
            discord.forgeKey(userId, memberIds, replaces = Replaced(1, "${1000000000000000 + count++}")).also { discord.pass() }

        val first = ask(ERIN, listOf(ALICE, BOB, CAROL))
        // Nobody who isn't in there is asked
        assertEquals(listOf(GroupState.CHOOSE, GroupState.CHOOSE, GroupState.OUT), listOf(alice, bob, carol).map { it.view.state })
        for (device in listOf(alice, bob)) discord.await(device.engine.stay(GROUP, device.view.others.map { it.id }), 90_000)
        repeat(3) { ask(ERIN, listOf(ALICE, BOB, CAROL)) }
        discord.assertSecret(first, alice, bob)

        // Starting another chat doesn't take back the question
        ask(CAROL, listOf(ALICE, BOB))
        for (isRestart in listOf(false, true)) {
            if (isRestart) discord.forgeKey(CAROL, listOf(ALICE, BOB))
            discord.pass()
            assertEquals(GroupState.CHOOSE, bob.view.state)
            assertEquals("blocked", discord.getProblem(bob, GROUP))
        }
        // Alice missed the question of somebody else, and Bob goes on with that chat
        val other = ask(CAROL, listOf(ALICE, BOB))
        assertEquals(GroupState.CHOOSE, alice.view.state)
        discord.forgeKey(BOB, listOf(ALICE, CAROL), replaces = replace(other))
        discord.pass()
        assertNotEquals(GroupState.CHOOSE, alice.view.state)
    }

    @Test
    fun `the phone that somebody replaced doesn't come back with the DM`() {
        for (isNew in listOf(true, false)) {
            val group = createTestGroup(ALICE, BOB)
            val discord = group.discord
            val (alice, old) = group.devices
            discord.connect(alice, old)
            discord.startGroup(alice)
            discord.say(old)
            old.isOnline = false
            val phone = discord.addDevice(BOB, "new phone")
            discord.connect(phone)
            discord.askToJoin(phone)
            discord.letIn(alice, BOB)
            discord.pass()
            discord.say(phone)

            discord.pass(ROTATE_AFTER_MS)
            discord.connect(old)
            discord.say(old, discord.getDm(ALICE, BOB), "x")
            discord.pass()
            assertEquals("MISSING", discord.see(old, GROUP, discord.say(alice)))
            val offer = alice.getOffer(BOB)
            assertTrue(offer is Offer.Previous)

            val answer = if (isNew) alice.engine.decline(GROUP, offer, BOB) else alice.engine.accept(GROUP, offer!!, BOB)
            discord.await(answer, 90_000)
            val message = discord.say(alice)
            discord.pass()
            assertEquals(if (isNew) "secret" else "MISSING", discord.see(phone, GROUP, message))
            assertEquals(if (isNew) "MISSING" else "secret", discord.see(old, GROUP, message))
            assertFalse(alice.hasWarning)
        }
    }

    @Test
    fun `people who don't exist can't push out who was removed`() {
        val group = createTestGroup(ALICE, BOB, CAROL)
        val discord = group.discord
        val (alice, bob, carol) = group.devices
        discord.startGroup(alice, bob, carol)
        discord.removeMember(alice, CAROL)
        discord.pass()
        var replaces = replace(alice.current)
        for (i in 0 until 12) {
            for (count in listOf(18, 0)) {
                val ids = listOf(ALICE) + List(count) { 200_000_000_000_000_000 + i * 20 + it }
                val made = createGroupKey(GROUP, BOB, ids, ids, emptyMap(), replaces, createRandom("made up $i $count"))
                replaces = replace(made.session)
                discord.send(GROUP, BOB, made.text)
            }
        }
        discord.pass()
        assertTrue(CAROL in alice.group.out)
        assertTrue(alice.group.out.size <= 200)
    }

    @Test
    fun `a key that the user gave up is nothing that somebody can ask with`() {
        val group = createTestGroup(ALICE, BOB)
        val discord = group.discord
        val (alice, oldBob) = group.devices
        discord.startGroup(alice, oldBob)
        discord.say(oldBob)
        val stolen = oldBob.getPairKey(ALICE).keyId
        oldBob.isOnline = false
        val newBob = discord.addDevice(BOB, "new device")
        discord.connect(newBob)
        discord.askToJoin(newBob)
        newBob.isOnline = false
        discord.letIn(alice, BOB)
        discord.pass()

        discord.connect(oldBob, 2 * HOUR_MS)
        for (state in listOf(MemberState.ASKS_AGAIN, MemberState.IN)) {
            discord.askToJoin(oldBob)
            assertEquals(state, alice.getMember(BOB).state)
            assertNull(alice.getOffer(BOB))
            alice.engine.ignore(GROUP, BOB)
            discord.pass(2 * HOUR_MS)
        }
        discord.letIn(alice, BOB)
        assertNotEquals(stolen, alice.getPairKey(BOB).keyId)
    }

    @Test
    fun `a repeated message doesn't cause a warning`() {
        val group = createTestGroup(ALICE, BOB, CAROL)
        val discord = group.discord
        val (alice, bob) = group.devices
        discord.startGroup(alice, bob)
        discord.say(bob)
        discord.pass()
        discord.letIn(bob, CAROL)
        discord.pass()
        val old = discord.getLog(BOB, Type.GROUP_KEY).last()
        bob.isOnline = false
        val read = discord.forgeJoin(BOB, ALICE)
        discord.pass()
        discord.letIn(alice, BOB)
        val key = read().key
        discord.send(GROUP, BOB, old.text)
        discord.pass()
        assertFalse(alice.hasWarning)
        assertEquals(key.keyId, alice.getPairKey(BOB).keyId)
    }

    @Test
    fun `there are no proofs while somebody who left has the key`() {
        val group = createTestGroup(ALICE, BOB, CAROL, DAVE)
        val discord = group.discord
        val (alice, bob, carol, dave) = group.devices
        discord.startGroup(alice, bob, dave)
        discord.say(bob)
        discord.pass()
        discord.letIn(bob, CAROL)
        // Alice has no key with Carol yet
        carol.isOnline = false
        bob.isOnline = false
        discord.pass()
        val known = capture(dave)
        discord.leave(DAVE)
        val init = createInit(Chat(GROUP, CAROL, ALICE), null, createRandom("proof")).init
        discord.send(GROUP, CAROL, createPair(CAROL, ALICE, init, known))
        discord.pass(1500)
        assertFalse(known.keyId in alice.group.proofKeys)
        discord.pass(600_000)
        val dm = alice.group.pairs[CAROL]?.dm
        assertNull(dm?.session)
        assertTrue(dm?.replies.orEmpty().isEmpty())
    }

    @Test
    fun `somebody who left a group of version 1_1 isn't in because they came back`() {
        for (isBefore in listOf(false, true)) {
            val group = createTestGroup(ALICE, BOB, DAVE)
            val discord = group.discord
            val (alice, bob, dave) = group.devices
            discord.connect(alice, dave)
            discord.connect(alice, bob)
            val lock = dave.getSession(discord.getDm(ALICE, DAVE))!!
            for (device in group.devices) device.isOnline = false
            val move = {
                discord.leave(DAVE)
                discord.comeBack(DAVE)
            }
            // Also if that was before the update
            if (isBefore) move()
            for (device in listOf(alice, bob)) {
                val cursor = discord.send(GROUP, ALICE, "hello").id
                device.disk[GROUP] = writeOldGroup(listOf(ALICE, BOB, DAVE), listOf(ALICE, BOB, DAVE), cursor)
            }
            for (device in listOf(alice, bob)) {
                device.isOnline = true
                device.restart()
            }
            if (!isBefore) move()
            discord.pass()
            val forged = discord.forgeKey(DAVE, listOf(ALICE, BOB), mapOf(ALICE to lock))
            discord.pass()
            discord.assertSecret(forged, alice)
            assertEquals(listOf(ALICE, BOB), alice.list)
        }
    }

    @Test
    fun `if nobody has the key anymore, somebody can start again after a day`() {
        val group = createTestGroup(ALICE, BOB)
        val discord = group.discord
        discord.startGroup(group.devices[0], group.devices[1])
        discord.say(group.devices[1])
        for (device in group.devices) capture(device)
        val (alice, bob) = listOf(ALICE, BOB).map { discord.addDevice(it, "new $it") }
        for (device in listOf(alice, bob)) {
            discord.connect(device)
            discord.askToJoin(device)
        }
        assertFalse(alice.view.canStart)
        discord.pass(24 * HOUR_MS)
        assertTrue(alice.view.canStart)
        discord.startGroup(alice)
        // He asked already
        discord.letIn(alice, BOB)
        discord.pass()
        for (device in listOf(alice, bob)) discord.say(device)
        assertEquals(alice.current.keyId, bob.current.keyId)
    }

    @Test
    fun `letting in somebody who is on the list already is a new decision for everybody`() {
        val group = createTestGroup(ALICE, BOB, CAROL)
        val discord = group.discord
        val (alice, bob, carol) = group.devices
        discord.startGroup(alice, bob, carol)
        for (device in listOf(bob, carol)) discord.say(device)
        discord.pass(600_000)
        val old = capture(bob)
        val before = discord.getLog(ALICE, Type.GROUP_KEY).size
        val other = discord.addDevice(BOB, "new device")
        discord.connect(other)
        discord.askToJoin(other)
        discord.letIn(alice, BOB)
        discord.pass()
        val lists = discord.getLog(ALICE, Type.GROUP_KEY).drop(before).map { readKeyMessage(it).allowedIds }
        assertEquals(listOf(listOf(ALICE, CAROL), listOf(ALICE, BOB, CAROL)), lists)
        for (device in listOf(alice, carol, other)) discord.say(device)
        discord.assertSecret(old, alice, carol)
    }

    @Test
    fun `a real wish to join takes the place of a fake one`() {
        val group = createTestGroup(ALICE, BOB, CAROL)
        val discord = group.discord
        val (alice, bob, carol) = group.devices
        discord.startGroup(alice, bob, carol)
        discord.say(bob)
        discord.pass(600_000)
        discord.forgeJoin(BOB, ALICE)
        discord.pass()
        assertEquals(MemberState.ASKS_AGAIN, alice.getMember(BOB).state)
        discord.removeMember(carol, BOB)
        discord.pass(2 * HOUR_MS)
        discord.askToJoin(bob)
        assertEquals(MemberState.ASKS, alice.getMember(BOB).state)
        discord.letIn(alice, BOB)
        discord.pass()
        discord.say(bob)
    }

    @Test
    fun `nobody starts a chat next to one that they are in`() {
        val group = createTestGroup(ALICE, BOB)
        val discord = group.discord
        val (alice, bob) = group.devices
        discord.startGroup(alice, bob)
        repeat(1000) { discord.send(GROUP, ALICE, "hello") }
        discord.pass(ROTATE_AFTER_MS)
        discord.say(alice)
        bob.isOnline = false
        val other = discord.addDevice(BOB, "new device")
        discord.connect(other)
        val view = other.view
        assertEquals(GroupState.OUT, view.state)
        assertFalse(view.canStart)
        assertEquals(1, view.others.size)
        assertThrows(IllegalStateException::class.java) { discord.await(other.engine.start(GROUP), 90_000) }
        discord.askToJoin(other, view.others[0].id)
        discord.letIn(alice, BOB)
        discord.pass()
        discord.say(other)
    }

    @Test
    fun `the menu only says what this device knows`() {
        val group = createTestGroup(ALICE, BOB, CAROL, ERIN)
        val discord = group.discord
        val (alice, bob, carol) = group.devices
        discord.startGroup(alice, bob, carol)
        discord.say(alice)
        discord.pass()
        discord.forgeKey(ALICE, listOf(BOB, ERIN), replaces = replace(alice.current))
        discord.pass(5000)
        val state = bob.view.state
        assertEquals(GroupState.NO_COPY, state)
        assertEquals(MemberState.IN, bob.getMember(ALICE).state)
        assertEquals("Should be able to read this chat", describeMember(bob.getMember(ERIN), state).text)
    }

    @Test
    fun `somebody who was let in by others isn't connected with the user yet`() {
        val group = createTestGroup(ALICE, BOB, CAROL)
        val discord = group.discord
        val (alice, bob, carol) = group.devices
        discord.startGroup(alice, bob)
        discord.say(bob)
        discord.pass()
        carol.isOnline = false
        discord.letIn(bob, CAROL)
        discord.pass()
        fun describe() = describeMember(alice.getMember(CAROL), GroupState.IN).text
        assertEquals("Let in, but not connected with you yet", describe())
        discord.connect(carol, 600_000)
        for (device in listOf(alice, carol)) discord.say(device)
        discord.pass(600_000)
        assertEquals("Can read this chat", describe())
    }

    @Test
    fun `a device that was installed again finds a chat behind many unencrypted messages before it sends`() {
        val group = createTestGroup(ALICE, BOB, ERIN)
        val discord = group.discord
        val (alice, bob) = group.devices
        discord.startGroup(alice, bob)
        discord.say(alice)
        repeat(300) { discord.send(GROUP, ERIN, "hello") }
        bob.isOnline = false
        val other = discord.addDevice(BOB, "new device")
        discord.connect(other)
        assertNotEquals(PLAIN_RESULT, discord.getProblem(other, GROUP))
        assertTrue(other.engine.isSecure(GROUP))

        // It looks only once if there is nothing, also after a restart
        val empty = createTestGroup(ALICE)
        val device = empty.devices[0]
        repeat(500) { empty.discord.send(GROUP, ALICE, "hello") }
        val counts = listOf(false, false, true).map { isRestarted ->
            if (isRestarted) empty.discord.await(device.restart())
            var count = 0
            device.onFetch = {
                count++
                null
            }
            assertEquals(PLAIN_RESULT, empty.discord.getProblem(device, GROUP))
            count
        }
        assertTrue("$counts requests", counts[0] >= 5 && counts[1] <= 1 && counts[2] <= 2)
    }

    @Test
    fun `an exchange that somebody finishes by letting the user in keeps what was before it`() {
        val group = createTestGroup(ALICE, BOB, CAROL)
        val discord = group.discord
        val (alice, bob, carol) = group.devices
        discord.startGroup(alice, bob, carol)
        discord.pass()
        val before = bob.getPairKey(ALICE).keyId
        discord.removeMember(alice, BOB)
        // The key with Alice was given up, for example because somebody else had it
        bob.changeSaved(GROUP) { record ->
            val pairs = record.group!!.pairs
            val pair = pairs.getValue(ALICE)
            val session = pair.dm.session!!
            val old = OldKey(session.epoch, session.keyId, session.secret, "0", until = 0, isRevoked = true)
            val dm = pair.dm.copy(session = null, history = listOf(old) + pair.dm.history)
            record.copy(group = record.group!!.copy(pairs = pairs + (ALICE to pair.copy(dm = dm))))
        }
        discord.await(bob.restart(), 90_000)
        discord.askToJoin(bob)
        discord.letIn(alice, BOB)
        discord.pass()
        assertEquals(GroupState.IN, bob.view.state)
        val first = bob.group.pairs.getValue(ALICE).dm.history[0]
        assertEquals(before, first.keyId)
        assertTrue(first.isRevoked)
    }

    @Test
    fun `another device of the user doesn't change who somebody is without a warning`() {
        val group = createTestGroup(ALICE, BOB)
        val discord = group.discord
        val (alice, bob) = group.devices
        discord.startGroup(alice, bob)
        discord.say(bob)
        discord.pass(600_000)
        val phone = discord.addDevice(ALICE, "phone")
        discord.link(alice, phone)
        discord.say(alice)
        alice.engine.verify(GROUP, alice.getPairKey(BOB).keyId, BOB)
        discord.pass()
        for (device in listOf(alice, phone)) assertEquals(MemberState.VERIFIED, device.getMember(BOB).state)

        bob.isOnline = false
        discord.removeMember(phone, BOB)
        val other = discord.addDevice(BOB, "new device")
        discord.connect(other)
        discord.askToJoin(other)
        other.isOnline = false
        discord.letIn(phone, BOB)
        discord.pass()
        for (device in listOf(alice, phone)) assertEquals(MemberState.IN, device.getMember(BOB).state)
        assertTrue(alice.getOffer(BOB) is Offer.Device)
    }
}
