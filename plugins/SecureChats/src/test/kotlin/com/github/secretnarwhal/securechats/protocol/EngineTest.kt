package com.github.secretnarwhal.securechats.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** Whole chats with several people and devices. Most of these tests are also in PrivateCord's engine.test.ts */
class EngineTest {
    private val discord = FakeDiscord()
    private val dm = discord.getDm(ALICE, BOB)

    @Test
    fun `one tap starts a secure chat, and it rotates by itself`() {
        val alice = discord.addDevice(ALICE)
        val bob = discord.addDevice(BOB)
        assertEquals(PLAIN_RESULT, discord.getProblem(alice, dm))
        discord.connect(alice, bob)
        assertEquals(3, discord.channels[dm]!!.log.size)
        val first = discord.say(alice, dm, "hello")
        assertEquals("hello", discord.see(bob, dm, first))
        assertEquals("hello", discord.see(alice, dm, first))
        assertEquals(getSafetyCode(alice.getSession(dm)!!), getSafetyCode(bob.getSession(dm)!!))
        assertFalse(alice.getRecord(dm).dm!!.isVerified)

        val keyId = alice.getKeyId(dm)
        discord.pass(ROTATE_AFTER_MS)
        discord.say(bob, dm, "a week later")
        discord.pass()
        assertNotEquals(keyId, alice.getKeyId(dm))
        assertEquals(alice.getKeyId(dm), bob.getKeyId(dm))
        assertEquals("hello", discord.see(bob, dm, first))
        assertEquals(emptyList<Throwable>(), alice.errors + bob.errors)
    }

    @Test
    fun `rotates after many messages`() {
        val alice = discord.addDevice(ALICE)
        val bob = discord.addDevice(BOB)
        discord.connect(alice, bob)
        for (i in 0..300) discord.say(if (i % 2 == 1) alice else bob, dm, "$i")
        discord.pass()
        assertEquals(2L, alice.getSession(dm)!!.epoch)
        assertEquals(alice.getKeyId(dm), bob.getKeyId(dm))
        assertTrue(alice.getRecord(dm).requests.values.all { it.count == 0 })
    }

    @Test
    fun `somebody who was offline catches up, also after a restart`() {
        val alice = discord.addDevice(ALICE)
        val bob = discord.addDevice(BOB)
        discord.connect(alice, bob)
        bob.isOnline = false
        discord.pass(ROTATE_AFTER_MS)
        val messages = List(250) { discord.say(alice, dm, "$it") }
        assertEquals(1L, alice.getSession(dm)!!.epoch)
        bob.isOnline = true
        discord.await(bob.restart(), 90_000)
        discord.pass()
        assertEquals(2L, alice.getSession(dm)!!.epoch)
        assertEquals(alice.getKeyId(dm), bob.getKeyId(dm))
        assertEquals("249", discord.see(bob, dm, messages.last()))
    }

    @Test
    fun `deleted exchange messages are posted again`() {
        for (isOffline in listOf(false, true)) {
            val discord = FakeDiscord()
            val alice = discord.addDevice(ALICE)
            val bob = discord.addDevice(BOB)
            bob.isOnline = false
            discord.connect(alice, bob)
            alice.isOnline = !isOffline
            discord.remove(dm, discord.channels[dm]!!.log[0].id)
            alice.isOnline = true
            bob.isOnline = true
            // Happens when he opens the chat
            discord.await(bob.engine.sync(dm))
            // Another message of this version shows that the partner has the plugin
            if (isOffline) discord.send(dm, BOB, createRequest(Wanted.CONFIRM, ByteArray(8)))
            discord.pass(300_000)
            assertNotNull(alice.getKeyId(dm))
            assertEquals(alice.getKeyId(dm), bob.getKeyId(dm))
        }
    }

    @Test
    fun `a changed key stops sending until the user decides`() {
        val alice = discord.addDevice(ALICE)
        val bob = discord.addDevice(BOB)
        discord.connect(alice, bob)
        discord.await(alice.engine.verify(dm, alice.getKeyId(dm)!!))
        assertTrue(alice.getRecord(dm).dm!!.isVerified)
        bob.isOnline = false
        val newBob = discord.addDevice(BOB)
        discord.connect(newBob, alice)
        val offer = alice.getRecord(dm).dm!!.offer
        assertTrue(offer is Offer.New)
        assertEquals("blocked", discord.getProblem(alice, dm))
        // The warning is still there after a restart
        discord.await(alice.restart(), 1000)
        assertEquals("blocked", discord.getProblem(alice, dm))
        // A decision about something else doesn't count
        discord.await(alice.engine.accept(dm, offer!!))
        assertEquals("blocked", discord.getProblem(alice, dm))

        discord.await(alice.engine.accept(dm, alice.getRecord(dm).dm!!.offer!!))
        discord.pass()
        assertEquals("secret", discord.see(newBob, dm, discord.say(alice, dm, "secret")))
        assertFalse(alice.getRecord(dm).dm!!.isVerified)
    }

    @Test
    fun `the user can keep the old key`() {
        val alice = discord.addDevice(ALICE)
        val bob = discord.addDevice(BOB)
        discord.connect(alice, bob)
        val keyId = alice.getKeyId(dm)
        bob.isOnline = false
        discord.connect(discord.addDevice(BOB), alice)
        discord.await(alice.engine.decline(dm, alice.getRecord(dm).dm!!.offer))
        assertEquals(keyId, alice.getKeyId(dm))
        bob.isOnline = true
        discord.await(bob.engine.onConnected(), 90_000)
        assertEquals("hi", discord.see(bob, dm, discord.say(alice, dm, "hi")))
    }

    @Test
    fun `strangers have to ask first`() {
        val alice = discord.addDevice(ALICE)
        val bob = discord.addDevice(BOB)
        bob.mustAsk = true
        discord.connect(alice, bob)
        assertNull(bob.getKeyId(dm))
        assertTrue("ASKED" in bob.events)
        // Nothing was agreed on, so this is still a normal chat
        assertEquals(PLAIN_RESULT, discord.getProblem(bob, dm))
        discord.await(bob.engine.accept(dm, bob.getRecord(dm).dm!!.offer!!))
        discord.pass()
        assertEquals("hi", discord.see(alice, dm, discord.say(bob, dm, "hi")))
    }

    @Test
    fun `a group starts without any 1-to-1 chat, and people who leave don't get the next key`() {
        val people = listOf(ALICE, BOB, CAROL, DAVE).map { discord.addDevice(it) }
        val (alice, bob, carol, dave) = people
        assertEquals(PLAIN_RESULT, discord.getProblem(alice, GROUP))
        discord.startGroup(alice)
        val alone = discord.say(alice, GROUP, "hi")
        assertEquals("hi", discord.see(alice, GROUP, alone))
        assertEquals("not-let-in", discord.getProblem(bob, GROUP))
        assertEquals(listOf(MemberState.ASKS, MemberState.ASKS, MemberState.ASKS), alice.view.members.map { it.state })
        assertEquals(3, alice.engine.getAttention(GROUP).count)

        discord.letIn(alice, BOB)
        discord.letIn(alice, CAROL)
        val hello = discord.say(alice, GROUP, "hello")
        assertEquals(listOf("hello", "hello", "MISSING"), listOf(bob, carol, dave).map { discord.see(it, GROUP, hello) })
        assertEquals(listOf("MISSING", "MISSING", "MISSING"), listOf(bob, carol, dave).map { discord.see(it, GROUP, alone) })
        assertEquals("answer", discord.see(carol, GROUP, discord.say(bob, GROUP, "answer")))

        discord.setMembers(listOf(ALICE, BOB, DAVE))
        val secret = discord.say(bob, GROUP, "without carol")
        discord.pass()
        assertEquals(listOf("without carol", "MISSING", "MISSING"), listOf(alice, carol, dave).map { discord.see(it, GROUP, secret) })
        assertEquals(emptyList<Throwable>(), people.flatMap { it.errors })
        // Nothing of this is in the 1:1 chats
        assertTrue(discord.channels.all { (id, channel) -> id == GROUP || channel.log.isEmpty() })
    }

    @Test
    fun `messages from before anybody was let in can be shared with those who are let in later`() {
        val alice = discord.addDevice(ALICE)
        discord.startGroup(alice)
        val first = discord.say(alice, GROUP, "first")
        discord.pass(ROTATE_AFTER_MS + 1)
        val second = discord.say(alice, GROUP, "second")
        val bob = discord.addDevice(BOB)
        val carol = discord.addDevice(CAROL)
        for (device in listOf(bob, carol)) device.engine.onConnected()
        discord.pass(120_000)
        discord.letIn(alice, BOB, true)
        discord.letIn(alice, CAROL)
        discord.pass(60_000)
        for ((message, text) in listOf(first to "first", second to "second")) {
            assertEquals(listOf(text, text, "MISSING"), listOf(alice, bob, carol).map { discord.see(it, GROUP, message) })
        }
    }

    @Test
    fun `two people who are alone in their own chats see that, and can join each other`() {
        val alice = discord.addDevice(ALICE)
        val bob = discord.addDevice(BOB)
        discord.startGroup(alice)
        assertFalse(alice.engine.getAttention(GROUP).isSplit)
        await(discord, bob)
        for (device in listOf(alice, bob)) {
            assertTrue(device.view.isSplit)
            assertTrue(device.engine.getAttention(GROUP).isSplit)
        }
        discord.askToJoin(bob, bob.view.others.single().id)
        discord.pass(60_000)
        discord.letIn(alice, BOB, true)
        discord.pass(60_000)
        for (device in listOf(alice, bob)) assertFalse(device.engine.getAttention(GROUP).isSplit)
        assertEquals("together", discord.see(bob, GROUP, discord.say(alice, GROUP, "together")))
    }

    private fun await(discord: FakeDiscord, device: KotlinDevice) {
        discord.await(device.engine.start(GROUP), 90_000)
        discord.pass(60_000)
    }

    @Test
    fun `two people make a group key at once`() {
        val alice = discord.addDevice(ALICE)
        val bob = discord.addDevice(BOB)
        val carol = discord.addDevice(CAROL)
        discord.connect(alice, bob)
        discord.connect(alice, carol)
        discord.connect(bob, carol)
        alice.start(GROUP)
        bob.start(GROUP)
        discord.pass()
        val a = discord.say(alice, GROUP, "a")
        val b = discord.say(bob, GROUP, "b")
        assertEquals(listOf("a", "a"), listOf(bob, carol).map { discord.see(it, GROUP, a) })
        assertEquals(listOf("b", "b"), listOf(alice, carol).map { discord.see(it, GROUP, b) })
        assertEquals(alice.current.keyId, bob.current.keyId)
    }

    @Test
    fun `a phone is linked with codes, gets old and new keys, and can be unlinked`() {
        val alice = discord.addDevice(ALICE)
        val bob = discord.addDevice(BOB)
        discord.connect(alice, bob)
        discord.startGroup(alice)
        val old = discord.say(bob, dm, "old")
        val groupOld = discord.say(alice, GROUP, "group")

        val phone = discord.addDevice(ALICE)
        discord.link(alice, phone)
        assertEquals("old", discord.see(phone, dm, old))
        assertEquals("group", discord.see(phone, GROUP, groupOld))

        discord.pass(ROTATE_AFTER_MS)
        discord.say(phone, dm, "from my phone")
        discord.pass()
        assertEquals(2L, alice.getSession(dm)!!.epoch)
        assertEquals(phone.getKeyId(dm), alice.getKeyId(dm))
        val fromPhone = discord.say(phone, GROUP, "me too")
        discord.pass(3000)
        assertEquals("me too", discord.see(alice, GROUP, fromPhone))

        discord.await(alice.engine.unlinkDevices(), 90_000)
        discord.pass()
        assertNotEquals(phone.getKeyId(dm), alice.getKeyId(dm))
        assertNull(alice.getRecord(dm).unsafe)
        assertEquals("MISSING", discord.see(phone, dm, discord.say(bob, dm, "private")))
        assertEquals("MISSING", discord.see(phone, GROUP, discord.say(alice, GROUP, "private")))
    }

    @Test
    fun `a lost device goes on with a backup`() {
        val alice = discord.addDevice(ALICE)
        val bob = discord.addDevice(BOB)
        discord.connect(alice, bob)
        val old = discord.say(bob, dm, "old")
        val backup = createBackup(discord.await(alice.engine.getTransfer()), "a long password", createRandom("backup"))
        assertThrows(Exception::class.java) { openBackup(backup, "another password") }
        alice.isOnline = false
        val newAlice = discord.addDevice(ALICE)
        discord.await(newAlice.engine.importTransfer(openBackup(backup, "a long password")))
        // The key could be an old one that somebody stole
        assertEquals(SendKey.Blocked, getSendKey(newAlice.getRecord(dm).dm!!))
        discord.pass()
        assertEquals("old", discord.see(newAlice, dm, old))
        assertEquals("I'm back", discord.see(bob, dm, discord.say(newAlice, dm, "I'm back")))
    }

    @Test
    fun `nothing is posted before it is saved`() {
        val bob = discord.addDevice(BOB)
        val alice = discord.addDevice(ALICE)
        alice.onSave = { error("Disk is full") }
        assertThrows(IllegalStateException::class.java) { discord.await(alice.engine.start(dm)) }
        discord.pass()
        assertEquals(0, discord.channels[dm]!!.log.size)
        assertNull(bob.getKeyId(dm))
    }

    @Test
    fun `a failed load is tried again, so a changed key isn't missed`() {
        val alice = discord.addDevice(ALICE)
        val bob = discord.addDevice(BOB)
        discord.connect(alice, bob)
        alice.isOnline = false
        val other = discord.addDevice(ALICE)
        bob.onFetch = { error("Failed to load") }
        other.start(dm)
        discord.pass(10_000)
        assertEquals("failed: Failed to load", discord.getProblem(bob, dm))
        bob.onFetch = null
        for (i in 0 until 5) {
            discord.send(dm, ALICE, "plain")
            discord.pass(60_000)
        }
        assertNotNull(bob.getRecord(dm).dm!!.offer)
        assertEquals("blocked", discord.getProblem(bob, dm))
    }

    @Test
    fun `a slow load that fails doesn't hide a changed key`() {
        val alice = discord.addDevice(ALICE)
        val bob = discord.addDevice(BOB)
        discord.connect(alice, bob)
        alice.isOnline = false
        val loading = Promise<List<RawMessage>>(discord)
        bob.onFetch = { loading }
        discord.addDevice(ALICE).start(dm)
        for (i in 0 until 4) {
            discord.pass(70_000)
            discord.send(dm, ALICE, "plain")
        }
        bob.onFetch = null
        loading.reject(IllegalStateException("Timed out"))
        discord.pass(300_000)
        assertNotNull(bob.getRecord(dm).dm!!.offer)
    }

    @Test
    fun `a failed post is tried again`() {
        val alice = discord.addDevice(ALICE)
        val bob = discord.addDevice(BOB)
        alice.isOnline = false
        discord.await(alice.engine.start(dm))
        discord.pass(5000)
        assertEquals(0, discord.channels[dm]!!.log.size)
        alice.isOnline = true
        discord.pass(600_000)
        assertNotNull(alice.getKeyId(dm))
        assertEquals(alice.getKeyId(dm), bob.getKeyId(dm))
        assertEquals(1, alice.events.count { it == "FAILED" })
    }

    @Test
    fun `a device without the key never sends unencrypted`() {
        val alice = discord.addDevice(ALICE)
        val bob = discord.addDevice(BOB)
        val carol = discord.addDevice(CAROL)
        discord.connect(alice, bob)
        discord.startGroup(alice)
        val other = discord.addDevice(ALICE)
        for ((device, channelId) in listOf(other to dm, carol to GROUP)) {
            device.engine.onShown(channelId, listOf(discord.say(bob, channelId, "secret")))
            val (message, problem) = discord.trySay(device, channelId, "hi")
            assertNull(message)
            assertNotEquals(PLAIN_RESULT, problem)
            assertTrue(device.engine.isSecure(channelId))
            // It is remembered
            discord.await(device.restart())
            assertTrue(device.engine.isSecure(channelId))
        }
    }

    @Test
    fun `a linked device that missed the start finds the key`() {
        val pc = discord.addDevice(ALICE)
        val phone = discord.addDevice(ALICE)
        val bob = discord.addDevice(BOB)
        discord.link(pc, phone)
        phone.isOnline = false
        discord.connect(pc, bob)
        for (i in 0 until 250) discord.say(if (i % 2 == 1) pc else bob, dm, "$i")
        phone.isOnline = true
        val message = discord.say(bob, dm, "now")
        phone.engine.onShown(dm, listOf(message))
        discord.pass()
        assertEquals(pc.getKeyId(dm), phone.getKeyId(dm))
        assertEquals("now", discord.see(phone, dm, message))
        assertEquals("hi", discord.see(bob, dm, discord.say(phone, dm, "hi")))
    }

    @Test
    fun `nothing is sent if a secure chat isn't loaded`() {
        val alice = discord.addDevice(ALICE)
        discord.connect(alice, discord.addDevice(BOB))
        discord.channels.remove(dm)
        assertThrows(IllegalStateException::class.java) { discord.await(alice.engine.prepareSend(dm)) }
    }

    @Test
    fun `a message of a type that only newer versions read is hidden and changes nothing`() {
        discord.setMembers(listOf(ALICE, BOB))
        val alice = discord.addDevice(ALICE)
        val bob = discord.addDevice(BOB)
        discord.connect(alice, bob)
        discord.startGroup(alice, bob)
        val roles = toText(concat(header(Type.ROLES), createRandom("roles")(1241)))
        assertNotEquals(roles, shorten(roles))
        for (channelId in listOf(GROUP, dm)) {
            for (text in listOf(roles, shorten(roles))) {
                assertTrue(isHidden(text))
                fun getState() = toHex(writeChat(bob.getRecord(channelId).copy(cursor = null, active = null))) + bob.events + bob.errors
                discord.say(alice, channelId, "x")
                discord.pass()
                val before = getState()
                val count = discord.channels[channelId]!!.log.size
                val message = discord.send(channelId, ALICE, text)
                discord.pass()
                assertEquals(before, getState())
                assertEquals(count + 1, discord.channels[channelId]!!.log.size)
                assertEquals("HIDDEN", discord.see(bob, channelId, message))
                assertEquals("after that", discord.see(bob, channelId, discord.say(alice, channelId, "after that")))
            }
        }
    }

    @Test
    fun `a stopped engine doesn't save`() {
        val alice = discord.addDevice(ALICE)
        discord.connect(alice, discord.addDevice(BOB))
        val before = alice.disk.toMap()
        val preparing = alice.engine.prepareSend(dm)
        alice.engine.stop()
        assertThrows(IllegalStateException::class.java) { discord.await(preparing) }
        discord.pass()
        assertEquals(before, alice.disk)
    }

    @Test
    fun `a linked device works if the other one's clock is wrong`() {
        for (difference in listOf(300_000L, 0L, -300_000L)) {
            val test = EngineTest()
            test.linkWithWrongClock(difference)
        }
    }

    private fun linkWithWrongClock(difference: Long) {
        val pc = discord.addDevice(ALICE).apply { clockDifference = difference }
        val bob = discord.addDevice(BOB)
        discord.connect(pc, bob)
        discord.await(pc.engine.start(GROUP), 5000)
        val phone = discord.addDevice(ALICE)
        discord.link(pc, phone, 5000)
        assertEquals("hi", discord.see(bob, GROUP, discord.say(phone, GROUP, "hi")))
        assertEquals("hi", discord.see(bob, dm, discord.say(phone, dm, "hi")))
        assertTrue(listOf(phone, pc, bob).none { "WARNING" in it.events })

        val before = discord.channels[dm]!!.log.size
        phone.start(dm)
        discord.pass(120_000)
        assertTrue(discord.channels[dm]!!.log.size - before <= 5)
    }

    @Test
    fun `what never shows up in the chat isn't posted forever`() {
        val alice = discord.addDevice(ALICE)
        var count = 0
        alice.onPost = { _, _ -> count++ }
        alice.start(dm)
        discord.pass(3_600_000)
        assertTrue(count in 1..3)
    }

    @Test
    fun `another device that isn't linked doesn't warn about the first exchange`() {
        val pc = discord.addDevice(ALICE)
        val bob = discord.addDevice(BOB)
        val phone = discord.addDevice(ALICE)
        phone.isOnline = false
        discord.connect(bob, pc)
        val message = discord.say(bob, dm, "hello")
        phone.isOnline = true
        phone.engine.onShown(dm, listOf(message))
        discord.pass()
        assertFalse("WARNING" in phone.events)
        assertEquals("blocked", discord.getProblem(phone, dm))
        discord.link(pc, phone)
        assertEquals("hi", discord.see(bob, dm, discord.say(phone, dm, "hi")))
    }

    @Test
    fun `messages wait until the chat is loaded`() {
        val pc = discord.addDevice(ALICE)
        val bob = discord.addDevice(BOB)
        val phone = discord.addDevice(ALICE)
        discord.link(pc, phone)
        phone.isOnline = false
        discord.connect(pc, bob)
        phone.isOnline = true
        phone.engine.sync(dm)
        assertTrue(discord.await(phone.engine.prepareSend(dm)) is SendKey.Key)
    }

    @Test
    fun `encryption is turned on once`() {
        val alice = discord.addDevice(ALICE)
        val bob = discord.addDevice(BOB)
        val carol = discord.addDevice(CAROL)
        discord.connect(alice, bob)
        discord.startGroup(alice)
        assertEquals(2, bob.events.count { it == "SECURED" })
        assertEquals(1, bob.events.count { it == "GROUP_SECURED" })
        assertEquals(0, alice.events.count { it == "GROUP_SECURED" })
        assertEquals(1, carol.events.count { it == "SECURED" })
    }

    @Test
    fun `a fake text doesn't make a chat secure`() {
        val alice = discord.addDevice(ALICE)
        val fake = toBase64(concat(MAGIC, byteArrayOf(1, 0, 0, 0, 1), ByteArray(8), byteArrayOf(1, 2)))
        alice.engine.onShown(dm, listOf(discord.send(dm, BOB, fake)))
        discord.pass()
        assertEquals(PLAIN_RESULT, discord.getProblem(alice, dm))
    }

    @Test
    fun `a message that was repaired can be read`() {
        val alice = discord.addDevice(ALICE)
        val bob = discord.addDevice(BOB)
        discord.connect(alice, bob)
        val key = alice.getSession(dm)!!
        // Discord removed what was hidden in it
        val message = discord.send(dm, ALICE, "Encrypted message")
        val text = alice.engine.encrypt(dm, "hello", key)
        assertNull(bob.engine.read(dm, message, discord.now))
        discord.pass(3000)

        val repaired = message.copy(text = text, isEdited = true)
        val late = discord.addDevice(BOB, "late")
        for (device in listOf(bob, late)) device.onShown(dm, listOf(repaired))
        discord.pass()
        assertEquals("hello", bob.read(dm, repaired, discord.now))
        // It knows from this message that there is a key
        assertTrue(late.isSecure(dm))
        assertEquals(emptyList<Throwable>(), alice.errors + bob.errors)
    }

    @Test
    fun `messages that somebody repeats or moves are marked`() {
        val alice = discord.addDevice(ALICE)
        val bob = discord.addDevice(BOB)
        discord.connect(alice, bob)
        val message = discord.say(alice, dm, "yes")
        assertEquals("yes", discord.see(bob, dm, message))
        discord.pass(ROTATE_AFTER_MS)
        val copy = discord.send(dm, ALICE, message.text)
        val result = bob.engine.read(dm, copy, discord.now) as ReadResult.Text
        assertTrue(result.isCopy && result.isWrongTime)
        assertEquals("INVALID", discord.see(bob, dm, RawMessage(copy.id, BOB, message.text)))
    }

    @Test
    fun `random chats`() {
        val end = System.nanoTime() + (System.getProperty("seconds") ?: "4").toLong() * 1_000_000_000
        var seed = (System.getProperty("seed") ?: "1").toInt()
        val first = seed
        var messages = 0
        while (System.nanoTime() < end) {
            try {
                messages += RandomChats(seed++).run()
            } catch (error: Throwable) {
                throw AssertionError("Seed ${seed - 1}", error)
            }
        }
        println("${seed - first} random chats, $messages encrypted messages were read at the end")
    }
}

private val NO_GROUP_KEY = listOf("not-let-in", "no-copy")

/** People write, go offline, restart and delete messages in DMs and a group. In the end everybody can read what the others write */
class RandomChats(seed: Int, addDevice: (FakeDiscord, Long, String) -> Device = { discord, userId, name -> discord.addDevice(userId, name) }) {
    private val random = createRandom("run $seed")
    val discord = FakeDiscord()
    private val devices = listOf(ALICE, BOB, CAROL).map { addDevice(discord, it, "$seed $it") }
    private val dms = listOf(discord.getDm(ALICE, BOB), discord.getDm(ALICE, CAROL), discord.getDm(BOB, CAROL))

    private fun next(max: Int) = number(random(4)).mod(max)

    private fun number(bytes: ByteArray) = Reader(bytes).int(4)

    private fun canUse(device: Device, channelId: Long) = device.userId in discord.channels.getValue(channelId).userIds

    private fun say(device: Device, channelId: Long, text: String): kotlin.Pair<RawMessage?, String> {
        val wasSecure = device.isSecure(channelId)
        val result = discord.trySay(device, channelId, text)
        assertFalse("Sent without a key", wasSecure && result.second == PLAIN_RESULT)
        return result
    }

    /** Returns how many encrypted messages could be read at the end */
    fun run(): Int {
        discord.channels.getValue(GROUP).userIds = listOf(ALICE, BOB, CAROL)
        repeat(20 + next(40)) {
            act(devices[next(3)], (dms + GROUP)[next(4)])
            discord.pass(next(3000).toLong())
        }
        for (device in devices) device.isOnline = true
        repeat(4) {
            for (device in devices) device.reconnect(false)
            discord.pass(200_000)
            for (device in devices) {
                for (channelId in dms) if (canUse(device, channelId)) {
                    say(device, channelId, "y")
                    discord.pass(100_000)
                }
            }
        }
        return (dms + GROUP).sumOf { check(it) }
    }

    private fun act(device: Device, channelId: Long) {
        when (next(8)) {
            0 -> if (device.isOnline && canUse(device, channelId) && !device.isSecure(channelId)) {
                device.start(channelId)
                discord.pass(next(20_000).toLong())
                if (next(2) == 1) discord.pass()
            }
            1 -> {
                device.isOnline = !device.isOnline
                if (device.isOnline) device.reconnect(next(2) == 1)
            }
            2 -> if (device.isOnline) device.reconnect(true)
            3 -> {
                val log = discord.channels.getValue(channelId).log
                val message = log.getOrNull(log.size - 1 - next(3))
                // Only people who are online notice that
                if (message != null && devices.all { it.isOnline }) discord.remove(channelId, message.id)
            }
            4 -> discord.pass(if (next(2) == 1) next(86_400_000).toLong() else ROTATE_AFTER_MS)
            else -> if (device.isOnline && canUse(device, channelId)) say(device, channelId, "x")
        }
    }

    private fun check(channelId: Long): Int {
        var count = 0
        val people = devices.filter { canUse(it, channelId) }
        for (device in people) {
            val (message, problem) = say(device, channelId, "end")
            discord.pass(60_000)
            if (message == null) {
                // Two exchanges that crossed each other can need the user
                val isWaiting = people.any { it.isWaiting(channelId) }
                assertTrue(problem, problem == PLAIN_RESULT || problem == "blocked" && isWaiting || channelId == GROUP && problem in NO_GROUP_KEY)
                continue
            }
            for (reader in people) {
                val text = discord.see(reader, channelId, message)
                assertTrue(text, text == "end" || channelId == GROUP && text == "MISSING")
                if (text == "end") count++
            }
        }
        return count
    }
}
