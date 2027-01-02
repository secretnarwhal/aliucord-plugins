package com.github.secretnarwhal.securechats.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

private const val HOUR_MS = 60 * 60 * 1000L

/** What outsiders, removed members and a Discord that lies can't do in a group. The same tests as in PrivateCord's attack.test.ts */
class AttackTest {
    @Test
    fun `a group key that Discord shows as the user's own doesn't count`() {
        for (hasDm in listOf(false, true)) {
            val group = createTestGroup(ALICE, BOB, CAROL)
            val discord = group.discord
            val (alice, bob, carol) = group.devices
            if (hasDm) discord.connect(alice, carol)
            if (hasDm) discord.startGroup(alice, bob) else discord.startGroup(alice, bob, carol)
            val stolen = if (hasDm) carol.getSession(discord.getDm(ALICE, CAROL))!! else carol.getPairKey(ALICE)
            discord.removeMember(alice, CAROL)
            discord.pass()
            carol.isOnline = false
            val forged = discord.forgeKey(ALICE, listOf(BOB, CAROL), mapOf(CAROL to stolen), replace(alice.current))
            discord.pass(300_000)
            discord.assertSecret(forged, alice, bob)
            for (device in listOf(alice, bob)) assertEquals(listOf(ALICE, BOB), device.list)
            assertEquals(alice.current.keyId, bob.current.keyId)
        }
    }

    /** Carol was in with the first key, and Alice's decision to remove her is finished */
    private class WithOldKey {
        private val group = createTestGroup(ALICE, BOB, CAROL, DAVE, ERIN)
        val discord = group.discord
        val alice = group.devices[0]
        val bob = group.devices[1]
        val key: GroupSession
        val message: RawMessage

        init {
            val carol = group.devices[2]
            group.devices[4].isOnline = false
            discord.startGroup(alice, bob, carol)
            key = carol.current
            message = discord.getLog(ALICE, Type.GROUP_KEY).last()
            discord.removeMember(alice, CAROL)
            discord.pass(300_000)
            discord.letIn(bob, DAVE)
            discord.pass(300_000)
            carol.isOnline = false
        }
    }

    @Test
    fun `a replaced key never comes back, no matter how many keys an outsider makes`() = with(WithOldKey()) {
        repeat(505) { discord.forgeKey(ERIN, emptyList()) }
        discord.pass()
        discord.send(GROUP, ALICE, message.text)
        discord.pass()
        discord.assertSecret(key, alice, bob)
        assertTrue(alice.group.seen.size < 10)
    }

    @Test
    fun `a device that was just linked doesn't go back to a replaced key`() = with(WithOldKey()) {
        val phone = discord.addDevice(BOB)
        discord.link(bob, phone, 20_000)
        bob.isOnline = false
        discord.send(GROUP, ALICE, message.text)
        // An older message for linked devices doesn't help either
        for (devices in discord.getLog(BOB, Type.DEVICES)) discord.send(GROUP, BOB, devices.text)
        discord.pass()
        assertNotEquals(key.keyId, phone.group.current?.keyId)
        val sent = discord.trySay(phone, GROUP, "x").first
        assertTrue(sent == null || readWith(key, sent) == null)
    }

    @Test
    fun `somebody who was removed can't make a key for a member that waits for a copy of the one without them`() {
        val group = createTestGroup(ALICE, BOB, CAROL)
        val discord = group.discord
        val (alice, bob, carol) = group.devices
        discord.startGroup(alice, bob)
        discord.letIn(bob, CAROL)
        discord.pass(60_000)
        assertNull(carol.group.pairs[ALICE]?.dm?.session)
        discord.removeMember(alice, BOB)
        bob.isOnline = false
        val next = carol.group.next!!
        assertEquals(listOf(ALICE, CAROL), next.allowedIds)
        val dmKeys = mapOf(CAROL to bob.getPairKey(CAROL))
        val forged = discord.forgeKey(BOB, listOf(ALICE, CAROL), dmKeys, Replaced(next.epoch, next.keyId))
        discord.pass(3000)
        assertEquals(next.keyId, carol.group.next!!.keyId)
        val sent = discord.trySay(carol, GROUP, "secret").first
        assertTrue(sent == null || readWith(forged, sent) == null)
    }

    @Test
    fun `somebody who was removed is only let in by who is in now`() {
        // By an outsider, and by somebody who was removed after they asked
        for (isOutsider in listOf(true, false)) {
            val group = createTestGroup(ALICE, BOB, CAROL, DAVE)
            val discord = group.discord
            val (alice, bob, carol, dave) = group.devices
            discord.startGroup(alice, bob, carol)
            for (device in listOf(bob, carol)) discord.say(device, "x")
            discord.pass(600_000)
            discord.removeMember(alice, CAROL)
            if (isOutsider) {
                dave.isOnline = false
                discord.forgeKey(DAVE, emptyList(), replaces = replace(alice.current))
                discord.pass()
            }
            discord.askToJoin(carol)
            if (!isOutsider) {
                bob.isOnline = false
                discord.removeMember(alice, BOB)
                discord.pass()
            }
            val key = if (isOutsider) discord.forgeAnswer(DAVE, CAROL) else bob.getPairKey(CAROL)
            val attacker = if (isOutsider) DAVE else BOB
            val forged = discord.forgeKey(attacker, listOf(ALICE, BOB, CAROL), mapOf(CAROL to key), replace(alice.current))
            discord.pass()
            assertNull(carol.group.current)
            assertEquals("not-let-in", discord.getProblem(carol, GROUP))
            // At most it is there to choose, with who says so
            val others = carol.view.others.map { it.id to it.makerId }
            assertEquals(if (isOutsider) listOf(forged.keyId to DAVE) else emptyList(), others)
        }
    }

    @Test
    fun `joining another chat is about the one that the user saw`() {
        val group = createTestGroup(ALICE, BOB, CAROL)
        val discord = group.discord
        val (alice, bob, carol) = group.devices
        bob.isOnline = false
        discord.startGroup(alice)
        val first = discord.forgeKey(BOB, listOf(CAROL))
        discord.pass()
        val other = carol.view.others.single()
        assertEquals(Triple(first.keyId, BOB, listOf(BOB, CAROL)), Triple(other.id, other.makerId, other.memberIds))
        discord.forgeKey(BOB, listOf(CAROL))
        discord.pass()
        val error = assertThrows(IllegalStateException::class.java) { discord.askToJoin(carol, first.keyId) }
        assertTrue("changed in the meantime" in error.message!!)
        assertEquals(listOf(ALICE), carol.group.next!!.allowedIds)
    }

    @Test
    fun `a newcomer finds the chat that is used, even if it started long ago`() {
        for (isKeyFirst in listOf(true, false)) {
            val group = createTestGroup(ALICE, BOB, CAROL, DAVE)
            val discord = group.discord
            val (alice, bob, carol) = group.devices
            discord.only(alice, bob)
            discord.startGroup(alice, bob)
            repeat(110) { discord.say(alice, "m$it") }
            if (isKeyFirst) discord.forgeKey(DAVE, emptyList())
            discord.only(alice, bob, carol)
            if (!isKeyFirst) discord.forgeKey(DAVE, emptyList())
            discord.pass()
            assertEquals(listOf(ALICE, BOB), carol.group.next!!.allowedIds)
            val key = discord.forgeAnswer(DAVE, CAROL)
            val forged = discord.forgeKey(DAVE, listOf(ALICE, BOB, CAROL), mapOf(CAROL to key), replace(alice.current))
            discord.pass()
            assertNull(carol.group.current)
            discord.letIn(alice, CAROL)
            discord.pass()
            discord.assertSecret(forged, alice, bob, carol)
            assertEquals(alice.current.keyId, carol.current.keyId)
        }
    }

    @Test
    fun `a newcomer chooses if it isn't clear which chat is used`() {
        // The start is too long ago, was deleted, or somebody else has another chat
        for (reason in listOf("long ago", "deleted", "rival")) {
            val group = createTestGroup(ALICE, BOB, CAROL, DAVE)
            val discord = group.discord
            val (alice, bob, carol) = group.devices
            discord.only(alice, bob)
            discord.startGroup(alice, bob)
            val log = discord.channels.getValue(GROUP).log
            val text = discord.say(alice, "x")
            if (reason == "long ago") {
                repeat(1000) { discord.send(GROUP, ALICE, "plain") }
                log.add(text.copy(id = log.last().id + 1))
            }
            if (reason == "deleted") log.removeAt(log.indexOfFirst { parse(it.text)?.type == Type.GROUP_KEY })
            if (reason == "rival") discord.forgeKey(DAVE, emptyList(), replaces = Replaced(3, "1".repeat(16)))
            discord.only(alice, bob, carol)
            carol.engine.onShown(GROUP, log.takeLast(50))
            discord.pass()
            val view = carol.view
            assertEquals(reason, GroupState.OUT, view.state)
            assertFalse(reason, view.hasChat)
            assertFalse(reason, view.hasAsked)
            assertEquals(reason, 0, discord.getLog(CAROL, Type.JOIN).size)
            assertEquals("not-let-in", discord.getProblem(carol, GROUP))

            // Dave's chat could be what theirs became, so they are asked once
            for (device in listOf(alice, bob)) {
                assertEquals(reason, if (reason == "rival") GroupState.CHOOSE else GroupState.IN, device.view.state)
                device.stay(device.view.others.map { it.id })
            }
            // The next key shows a chat to choose
            discord.pass(ROTATE_AFTER_MS)
            discord.say(alice)
            discord.pass()
            val other = carol.view.others.first { it.makerId == ALICE }
            assertEquals(listOf(ALICE, BOB), other.memberIds)
            discord.askToJoin(carol, other.id)
            discord.letIn(alice, CAROL)
            discord.pass()
            assertEquals(reason, alice.current.keyId, carol.current.keyId)
        }
    }

    @Test
    fun `Discord can't answer a wish to join as somebody who never let the user in`() {
        val group = createTestGroup(ALICE, BOB, CAROL)
        val discord = group.discord
        val (alice, bob, carol) = group.devices
        discord.startGroup(alice, bob)
        bob.isOnline = false
        val first = discord.forgeAnswer(BOB, CAROL)
        discord.letIn(alice, CAROL)
        discord.pass()
        val keys = listOf(first, discord.forgeAnswer(BOB, CAROL))
        discord.pass(ROTATE_AFTER_MS)
        discord.say(carol)
        discord.pass()
        // Her key has no copy for him, because they never met
        val copies = readKeyMessage(discord.getLog(CAROL, Type.GROUP_KEY).last()).wraps
        assertEquals(listOf(ALICE), copies.map { it.recipientId })
        assertTrue(keys.none { it.keyId == carol.group.pairs[BOB]!!.dm.session?.keyId })
        discord.connect(bob, 600_000)
        assertEquals(bob.current.keyId, carol.current.keyId)
        assertEquals(bob.getPairKey(CAROL).keyId, carol.getPairKey(BOB).keyId)
    }

    @Test
    fun `a second answer never replaces the key with somebody who let the user in`() {
        val group = createTestGroup(ALICE, BOB, CAROL)
        val discord = group.discord
        val (alice, bob, carol) = group.devices
        discord.startGroup(alice, bob)
        discord.only(alice)
        discord.letIn(alice, CAROL)
        discord.pass(20_000)
        val forged = discord.forgeAnswer(ALICE, CAROL)
        discord.only(carol)
        assertEquals(alice.current.keyId, carol.current.keyId)
        assertNotEquals(forged.keyId, carol.getPairKey(ALICE).keyId)
        discord.only(alice, carol)
        discord.pass()
        assertEquals(alice.getPairKey(CAROL).keyId, carol.getPairKey(ALICE).keyId)
    }

    @Test
    fun `somebody with a changed key isn't verified, and there is no code for the old one`() {
        for (hasDm in listOf(false, true)) {
            val group = createTestGroup(ALICE, BOB, CAROL)
            val discord = group.discord
            val (alice, bob) = group.devices
            val channelId = if (hasDm) discord.getDm(ALICE, BOB) else GROUP
            if (hasDm) discord.connect(alice, bob)
            if (hasDm) discord.pass(ROTATE_AFTER_MS - 24 * HOUR_MS)
            if (hasDm) discord.startGroup(alice) else discord.startGroup(alice, bob)
            val keyId = alice.getMember(BOB).exchange!!.dm.session!!.keyId
            alice.engine.verify(channelId, keyId, if (hasDm) null else BOB)
            discord.pass()
            assertEquals(MemberState.VERIFIED, alice.getMember(BOB).state)
            assertTrue(alice.getMember(BOB).canCompare)

            bob.isOnline = false
            val readAnswer = discord.forgeJoin(BOB, ALICE, alice.current.keyId)
            discord.pass()
            assertEquals(MemberState.ASKS_AGAIN, alice.getMember(BOB).state)
            discord.letIn(alice, BOB)
            discord.pass()
            // The user tapped, so this is who has the key now
            val session = readAnswer().session
            assertEquals("secret", readWith(session, discord.say(alice)))
            assertEquals(MemberState.IN, alice.getMember(BOB).state)
            assertFalse(alice.getMember(BOB).canCompare)

            if (!hasDm) continue
            // The real one goes on with the 1:1 chat, so the user has to decide. Then it counts again, and the group gets a new key
            bob.isOnline = true
            bob.hides = { it.senderId == BOB }
            discord.pass(25 * HOUR_MS)
            discord.say(alice, channelId, "x")
            discord.pass()
            assertNotEquals(MemberState.VERIFIED, alice.getMember(BOB).state)
            val offer = alice.getOffer(BOB)
            assertTrue(offer is Offer.Previous)
            discord.await(alice.engine.accept(GROUP, offer!!, BOB), 90_000)
            discord.assertSecret(session, alice)
            assertEquals(MemberState.VERIFIED, alice.getMember(BOB).state)
        }
    }

    @Test
    fun `a closed DM still counts`() {
        val discord = createTestGroup(ALICE, BOB, CAROL).discord
        val (alice, bob) = discord.devices.map { it as KotlinDevice }
        discord.connect(alice, bob)
        bob.isOnline = false
        alice.closedDmWith = BOB
        discord.await(alice.restart())
        discord.startGroup(alice)
        assertEquals(listOf(ALICE, BOB), alice.list)
        discord.forgeJoin(BOB, ALICE)
        discord.pass()
        assertEquals(MemberState.ASKS_AGAIN, alice.getMember(BOB).state)
    }

    /** Discord doesn't show this device what happens now */
    private fun FakeDiscord.withoutShowing(device: KotlinDevice, action: () -> Unit) {
        val log = channels.getValue(GROUP).log
        val hides = device.hides
        val start = log.size
        device.isOnline = false
        action()
        val hidden = log.drop(start).map { it.id }.toSet()
        device.hides = { hides(it) || it.id in hidden }
        device.isOnline = true
    }

    private fun FakeDiscord.countKeys(vararg devices: KotlinDevice) = devices.sumOf { getLog(it.userId, Type.GROUP_KEY).size }

    @Test
    fun `somebody who was removed isn't in again because Discord hid that from another member`() {
        // Bob only makes a new key, or he let Carol in before that and thinks that this was lost
        for (isLetInByBob in listOf(false, true)) {
            val group = createTestGroup(ALICE, BOB, CAROL)
            val discord = group.discord
            val (alice, bob, carol) = group.devices
            if (isLetInByBob) discord.startGroup(alice, bob) else discord.startGroup(alice, bob, carol)
            if (isLetInByBob) discord.letIn(bob, CAROL)
            discord.pass(300_000)
            discord.withoutShowing(bob) { discord.removeMember(alice, CAROL) }
            discord.pass(ROTATE_AFTER_MS)
            val sayLater = {
                discord.say(alice, "a week later")
                discord.pass()
            }
            if (isLetInByBob) sayLater() else discord.withoutShowing(bob, sayLater)
            assertTrue(alice.group.changes.isEmpty())
            discord.trySay(bob, GROUP, "hello")
            discord.pass(300_000)
            val posted = discord.countKeys(alice, bob)
            for (device in listOf(alice, bob)) assertEquals("MISSING", discord.see(carol, GROUP, discord.say(device)))
            discord.pass(300_000)
            // And it doesn't go on forever
            for (device in listOf(alice, bob)) discord.say(device)
            assertTrue(discord.countKeys(alice, bob) <= posted + 1)
            assertEquals(alice.current.keyId, bob.current.keyId)

            // A new decision counts for everybody
            discord.askToJoin(carol)
            discord.letIn(bob, CAROL)
            discord.pass()
            for (device in listOf(alice, bob)) assertEquals("secret", discord.see(carol, GROUP, discord.say(device)))
            assertTrue(alice.group.out.isEmpty())
        }
    }

    @Test
    fun `somebody who left and came back isn't in without a tap`() {
        val group = createTestGroup(ALICE, BOB, CAROL)
        val discord = group.discord
        val (alice, bob, carol) = group.devices
        discord.startGroup(alice, bob, carol)
        discord.say(carol, "x")
        discord.pass(300_000)
        discord.setMembers(listOf(ALICE, BOB))
        for (device in listOf(alice, bob)) device.engine.sync(GROUP)
        discord.pass()
        discord.setMembers(listOf(ALICE, BOB, CAROL))
        carol.isOnline = false
        val dmKeys = mapOf(ALICE to carol.getPairKey(ALICE), BOB to carol.getPairKey(BOB))
        val forged = discord.forgeKey(CAROL, listOf(ALICE, BOB), dmKeys, replace(carol.current))
        discord.pass()
        discord.assertSecret(forged, alice, bob)
        discord.assertSecret(carol.current, alice, bob)

        // The real Carol asks, and one tap is enough
        discord.connect(carol)
        discord.askToJoin(carol)
        discord.letIn(alice, CAROL)
        discord.pass()
        for (device in group.devices) discord.say(device)
        assertEquals(1, group.devices.map { it.current.keyId }.toSet().size)
    }

    @Test
    fun `only people who had a key from before make the first new one`() {
        val discord = FakeDiscord()
        discord.setMembers(listOf(ALICE, BOB, CAROL))
        val (alice, bob) = listOf(ALICE, BOB).map { discord.addDevice(it) }
        for (device in listOf(alice, bob)) {
            device.disk[GROUP] = writeOldGroup(listOf(ALICE, BOB, CAROL), listOf(ALICE, BOB), 1)
            discord.await(device.restart())
        }
        val carol = discord.addDevice(CAROL)
        for (device in listOf(alice, bob)) discord.connect(carol, device)
        discord.connect(alice, bob)
        val dmKeys = listOf(ALICE, BOB).associateWith { carol.getSession(discord.getDm(CAROL, it))!! }
        carol.isOnline = false
        val forged = discord.forgeKey(CAROL, listOf(ALICE, BOB), dmKeys)
        discord.pass()
        discord.assertSecret(forged, alice, bob)
        assertEquals(listOf(ALICE, BOB), bob.list)
    }

    @Test
    fun `the private key of a wish to join doesn't stay`() {
        fun isSaved(device: KotlinDevice) =
            readChat(device.disk.getValue(GROUP), device.userId).group!!.join?.pending.orEmpty().isNotEmpty()
        // Let in
        val group = createTestGroup(ALICE, BOB, CAROL)
        val discord = group.discord
        val (alice, bob, carol) = group.devices
        discord.startGroup(alice, bob)
        assertTrue(isSaved(carol))
        discord.letIn(bob, CAROL)
        discord.pass()
        assertFalse(isSaved(carol))

        // Waiting for a copy, and then back in with one
        discord.only(alice)
        discord.pass(ROTATE_AFTER_MS)
        discord.say(alice)
        discord.only(carol)
        discord.only(alice, bob, carol)
        discord.pass(600_000)
        discord.say(carol)
        assertFalse(isSaved(carol))

        // Nobody ever answers, also if the device was off when it ended
        discord.removeMember(alice, CAROL)
        discord.askToJoin(carol)
        assertTrue(isSaved(carol))
        carol.engine.stop()
        carol.isOnline = false
        discord.pass(31 * 24 * HOUR_MS)
        carol.isOnline = true
        carol.restart()
        discord.pass()
        assertFalse(isSaved(carol))
    }

    @Test
    fun `being let in turns encryption on again`() {
        val group = createTestGroup(ALICE, BOB)
        val discord = group.discord
        val (alice, bob) = group.devices
        discord.startGroup(alice)
        discord.pass()
        bob.isOff = true
        val start = bob.events.size
        discord.letIn(alice, BOB)
        discord.pass()
        assertEquals(listOf("SECURED", "LET_IN"), bob.events.drop(start))
    }

    @Test
    fun `a device that lost its keys can't start again over the heads of the others`() {
        val group = createTestGroup(ALICE, BOB, CAROL)
        val discord = group.discord
        val (alice, bob, carol) = group.devices
        discord.startGroup(alice, bob, carol)
        bob.isOnline = false
        bob.engine.stop()
        val fresh = discord.addDevice(BOB)
        discord.connect(fresh)
        assertEquals(GroupState.LOST, fresh.view.state)
        val error = assertThrows(IllegalStateException::class.java) { discord.await(fresh.engine.start(GROUP), 90_000) }
        assertTrue("in this chat already" in error.message!!)
        // Not with a modified plugin either
        val forged = discord.forgeKey(BOB, listOf(BOB))
        discord.pass()
        discord.assertSecret(forged, alice, carol)
        assertEquals(listOf(ALICE, BOB, CAROL), alice.list)
    }

    @Test
    fun `a backup doesn't have the key that a group uses now`() {
        val group = createTestGroup(ALICE, BOB)
        val discord = group.discord
        val (alice, bob) = group.devices
        discord.startGroup(alice, bob)
        val old = discord.say(bob, "old")
        val backup = createBackup(discord.await(alice.engine.getTransfer()), "password", createRandom("backup"))
        val transfer = openBackup(backup, "password")
        assertTrue(transfer.chats.flatMap { it.entries }.none { it.kind == EntryKind.GROUP })
        alice.isOnline = false
        val fresh = discord.addDevice(ALICE)
        discord.await(fresh.engine.importTransfer(transfer))
        discord.pass()
        assertEquals("old", discord.see(fresh, GROUP, old))
    }

    @Test
    fun `one person can't be annoying with many wishes to join`() {
        val group = createTestGroup(ALICE, BOB)
        val discord = group.discord
        val (alice, bob) = group.devices
        bob.isOnline = false
        discord.startGroup(alice)
        // This public key can't be used
        val init = createInit(Chat(GROUP, BOB, ALICE), null, createRandom("invalid")).init.copyOf()
        init.fill(-1, 20, 1200)
        discord.send(GROUP, BOB, toText(createJoin(GROUP, BOB, alice.current.keyId, init, emptyMap())))
        discord.pass()
        assertEquals(0, alice.engine.getAttention(GROUP).count)

        fun getCount() = alice.events.count { it == "WANTS_IN" }
        repeat(20) {
            discord.forgeJoin(BOB, ALICE)
            discord.pass(2000)
        }
        assertEquals(1, getCount())
        assertEquals(1, alice.engine.getAttention(GROUP).count)
        // After an answer it is news again
        discord.letIn(alice, BOB)
        discord.removeMember(alice, BOB)
        discord.pass()
        discord.forgeJoin(BOB, ALICE)
        discord.pass()
        assertEquals(2, getCount())
    }

    @Test
    fun `accepting the new key of somebody who let the user in finishes the exchange`() {
        val group = createTestGroup(ALICE, BOB, CAROL)
        val discord = group.discord
        val (alice, bob, carol) = group.devices
        discord.startGroup(alice, bob, carol)
        for (device in listOf(bob, carol)) discord.say(device)
        discord.pass(600_000)
        discord.removeMember(carol, BOB)
        alice.isOnline = false
        alice.engine.stop()
        val fresh = discord.addDevice(ALICE)
        discord.connect(fresh)
        discord.askToJoin(fresh)
        discord.letIn(carol, ALICE)
        discord.pass()
        discord.askToJoin(bob)
        discord.letIn(fresh, BOB)
        discord.pass()
        val offer = bob.getOffer(ALICE)
        assertTrue(offer is Offer.Answer)
        assertTrue(bob.hasWarning)
        bob.engine.accept(GROUP, offer!!, ALICE)
        discord.pass(600_000)
        assertEquals(fresh.group.pairs[BOB]!!.dm.session!!.keyId, bob.group.pairs[ALICE]!!.dm.session!!.keyId)
        discord.say(bob)
        assertEquals(fresh.current.keyId, bob.current.keyId)
    }

    @Test
    fun `nobody can use up the numbers of the keys`() {
        val group = createTestGroup(ALICE, BOB, CAROL)
        val discord = group.discord
        val (alice, bob, carol) = group.devices
        discord.startGroup(alice, bob, carol)
        val dmKeys = mapOf(ALICE to carol.getPairKey(ALICE))
        discord.forgeKey(CAROL, listOf(ALICE, BOB), dmKeys, Replaced(1L shl 31, alice.current.keyId))
        discord.pass()
        assertTrue(alice.current.epoch < 10)
        discord.withoutShowing(bob) { discord.removeMember(alice, CAROL) }
        discord.say(alice)
        discord.pass(10_000)
        assertNotNull(bob.group.next)
    }

    @Test
    fun `a wrong shared key doesn't hide the right one`() {
        val group = createTestGroup(ALICE, BOB, CAROL, DAVE)
        val discord = group.discord
        val (alice, bob, carol, dave) = group.devices
        discord.startGroup(alice, bob, carol)
        val old = discord.say(alice, "old")
        val key = alice.current
        discord.letIn(alice, DAVE)
        discord.pass()
        discord.say(bob)
        discord.pass(300_000)
        fun share(from: KotlinDevice, secret: ByteArray) {
            val keys = listOf(GroupKey(key.epoch, key.keyId, secret, discord.now))
            val random = createRandom(from.userId.toString())
            discord.send(GROUP, from.userId, createHistory(GROUP, from.userId, DAVE, from.getPairKey(DAVE), keys, random))
            discord.pass()
        }
        share(bob, ByteArray(32) { 1 })
        assertEquals("INVALID", discord.see(dave, GROUP, old))
        share(alice, key.secret)
        assertEquals("old", discord.see(dave, GROUP, old))
    }

    @Test
    fun `new group keys aren't locked with what an unlinked device has`() {
        val group = createTestGroup(ALICE, BOB, CAROL)
        val discord = group.discord
        val (alice, bob, carol) = group.devices
        discord.startGroup(alice, bob, carol)
        val phone = discord.addDevice(ALICE)
        discord.link(alice, phone, 300_000)
        bob.isOnline = false
        val stolen = phone.getPairKey(BOB)
        phone.isOnline = false
        phone.engine.stop()
        alice.engine.unlinkDevices()
        discord.pass(300_000)
        discord.say(alice)
        val message = readKeyMessage(discord.getLog(ALICE, Type.GROUP_KEY).last())
        assertTrue(message.wraps.none { it.dmKeyId == stolen.keyId })
        assertEquals(listOf(true, false), listOf(BOB, CAROL).map { alice.getMember(it).isUnsafe })

        discord.connect(bob, 600_000)
        assertFalse(alice.getMember(BOB).isUnsafe)
        assertEquals(alice.current.keyId, bob.current.keyId)
    }

    @Test
    fun `a key that can't be opened doesn't let somebody in again`() {
        val group = createTestGroup(ALICE, BOB, CAROL, DAVE)
        val discord = group.discord
        val (alice, bob, _, dave) = group.devices
        discord.startGroup(alice, bob, dave)
        val stolen = dave.getPairKey(ALICE)
        bob.isOnline = false
        // Bob removed Dave, but the copy for Alice is missing
        val first = discord.forgeKey(BOB, listOf(ALICE, BOB), replaces = replace(alice.current))
        discord.pass(1000)
        discord.forgeKey(BOB, listOf(ALICE, BOB, DAVE), replaces = replace(first))
        discord.pass(120_000)
        discord.say(alice)
        assertFalse(DAVE in alice.list!!)
        discord.assertSecret(stolen, alice, bob)
    }

    @Test
    fun `an answer that nobody uses doesn't bring back an older key`() {
        for (wasAlice in listOf(false, true)) {
            val group = createTestGroup(ALICE, BOB, CAROL)
            val discord = group.discord
            val (alice, bob, carol) = group.devices
            discord.startGroup(alice, bob, carol)
            for (device in listOf(bob, carol)) discord.say(device)
            discord.pass(600_000)
            val before = bob.getPairKey(ALICE).keyId
            alice.isOnline = false
            val read = discord.forgeJoin(ALICE, BOB)
            discord.pass()
            assertEquals(MemberState.ASKS_AGAIN, bob.getMember(ALICE).state)
            discord.letIn(bob, ALICE)
            discord.pass()
            val forged = read()
            assertEquals(forged.key.keyId, bob.getPairKey(ALICE).keyId)

            // The real Alice still uses the key from before
            val dmKeys = mapOf(BOB to alice.getPairKey(BOB))
            discord.forgeKey(ALICE, listOf(BOB, CAROL), dmKeys, replace(bob.current))
            discord.pass(1000)
            val dm = bob.getMember(ALICE).exchange!!.dm
            val offer = dm.offer
            assertTrue(offer is Offer.Previous)
            // Until Bob decides, nobody gets anything from him, and nothing is lost
            assertNull(bob.findPairKey(ALICE))
            assertTrue(dm.replies.values.any { it.session.keyId == forged.key.keyId })
            val sent = discord.trySay(bob, GROUP, "x").first
            assertTrue(sent == null || readWith(forged.session, sent) == null)

            if (wasAlice) bob.engine.decline(GROUP, offer, ALICE) else bob.engine.accept(GROUP, offer!!, ALICE)
            discord.pass(600_000)
            assertEquals(if (wasAlice) forged.key.keyId else before, bob.getPairKey(ALICE).keyId)
            if (wasAlice) continue
            discord.pass(24 * HOUR_MS)
            discord.say(bob)
            discord.pass(600_000)
            discord.assertSecret(forged.session, bob, carol)
        }
    }

    @Test
    fun `somebody whose 1 to 1 chat was replaced by a fake answer can be let in again`() {
        val group = createTestGroup(ALICE, BOB, CAROL)
        val discord = group.discord
        val (alice, bob, carol) = group.devices
        discord.connect(alice, bob)
        discord.startGroup(alice, bob, carol)
        bob.isOnline = false
        val read = discord.forgeJoin(BOB, ALICE)
        discord.pass()
        discord.letIn(alice, BOB)
        discord.pass()
        val session = read().session
        discord.connect(bob, 2 * HOUR_MS)
        discord.askToJoin(bob)
        assertEquals(MemberState.ASKS_AGAIN, alice.getMember(BOB).state)
        discord.letIn(alice, BOB)
        discord.pass(600_000)
        for (device in listOf(alice, bob)) discord.say(device)
        assertEquals(alice.current.keyId, bob.current.keyId)
        discord.assertSecret(session, alice, bob, carol)
    }

    private fun KotlinDevice.changeSavedDm(memberId: Long, change: (DmState) -> DmState) = changeSaved(GROUP) { record ->
        val group = record.group!!
        val pair = group.pairs.getValue(memberId)
        record.copy(group = group.copy(pairs = group.pairs + (memberId to pair.copy(dm = change(pair.dm)))))
    }

    @Test
    fun `somebody can be let in while an exchange with them waits`() {
        val group = createTestGroup(ALICE, BOB, CAROL)
        val discord = group.discord
        val (alice, bob, carol) = group.devices
        discord.startGroup(alice, bob, carol)
        discord.removeMember(alice, BOB)
        alice.changeSavedDm(BOB) { start(it, Chat(GROUP, ALICE, BOB), createRandom("start")) }
        discord.await(alice.restart(), 90_000)
        discord.askToJoin(bob)
        assertNull(alice.findPairKey(BOB))
        discord.letIn(alice, BOB)
        discord.pass(600_000)
        assertTrue(BOB in alice.list!!)
        discord.say(alice)
        discord.pass(600_000)
        assertTrue(bob.hasWarning || bob.current.keyId == alice.current.keyId)
    }

    @Test
    fun `somebody who asks with an older key is let in again with a new one`() {
        val group = createTestGroup(ALICE, BOB, CAROL)
        val discord = group.discord
        val (alice, bob, carol) = group.devices
        discord.startGroup(alice, bob, carol)
        val before = bob.getPairKey(ALICE).keyId
        alice.isOnline = false
        discord.forgeJoin(ALICE, BOB)
        discord.pass()
        discord.letIn(bob, ALICE)
        discord.pass(600_000)

        discord.connect(alice, 2 * HOUR_MS)
        discord.askToJoin(alice)
        // Her wish has the key from before, which Bob gave up
        assertEquals(MemberState.ASKS_AGAIN, bob.getMember(ALICE).state)
        discord.letIn(bob, ALICE)
        discord.pass(600_000)
        assertNotEquals(before, bob.getPairKey(ALICE).keyId)
        val offer = alice.getOffer(BOB)
        assertTrue(offer is Offer.Answer)
        alice.engine.accept(GROUP, offer!!, BOB)
        discord.pass(600_000)
        discord.say(bob)
        discord.pass(600_000)
        assertEquals(alice.getPairKey(BOB).keyId, bob.getPairKey(ALICE).keyId)
        assertEquals(alice.current.keyId, bob.current.keyId)
    }

    @Test
    fun `somebody else gives the copy if the first one can't be opened`() {
        val group = createTestGroup(ALICE, BOB, CAROL, DAVE)
        val discord = group.discord
        val (alice, bob, carol) = group.devices
        discord.startGroup(alice, bob, carol)
        for (device in listOf(alice, bob, carol)) {
            discord.say(device)
            discord.pass(300_000)
        }
        // Carol's device lost the key that Alice uses for it
        carol.changeSavedDm(ALICE) { dm ->
            val session = dm.session!!
            dm.copy(
                session = Session(session.epoch, "0".repeat(16), session.secret, session.root, session.base, session.initiatorId),
            )
        }
        discord.await(carol.restart(), 90_000)
        discord.letIn(alice, DAVE)
        discord.pass(600_000)
        for (i in 0 until 4) {
            if (carol.current.keyId == alice.current.keyId) break
            discord.say(bob)
            discord.pass(HOUR_MS)
        }
        assertEquals(alice.current.keyId, carol.current.keyId)
        assertTrue(discord.getLog(BOB, Type.GROUP_SHARE).isNotEmpty())
    }

    @Test
    fun `nobody makes a key that maybe no one can open`() {
        val group = createTestGroup(ALICE, BOB, CAROL)
        val discord = group.discord
        val (alice, _, carol) = group.devices
        discord.startGroup(alice)
        carol.isOnline = false
        discord.letIn(alice, CAROL)
        discord.pass(300_000)
        // Carol never said that she has the key of Alice's answer, and now there is a group key without a copy for Alice
        discord.forgeKey(CAROL, listOf(ALICE, CAROL), replaces = replace(alice.current))
        discord.pass(HOUR_MS)
        val count = discord.countKeys(alice)
        assertEquals("no-copy", discord.getProblem(alice, GROUP))
        assertEquals(count, discord.countKeys(alice))
        assertTrue(alice.view.canAsk)
    }

    @Test
    fun `an edited key exchange changes nothing`() {
        val group = createTestGroup(ALICE, BOB)
        val discord = group.discord
        val (alice, bob) = group.devices
        discord.startGroup(alice, bob)
        val before = bob.current
        val last = discord.getLog(ALICE, Type.GROUP_KEY).last()
        val edited = discord.edit(GROUP, last, last.text)
        bob.engine.onMessage(GROUP, edited)
        discord.pass()
        assertArrayEquals(before.secret, bob.current.secret)
    }
}
