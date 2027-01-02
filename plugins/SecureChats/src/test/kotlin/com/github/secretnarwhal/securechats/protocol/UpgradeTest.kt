package com.github.secretnarwhal.securechats.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * saved-1.1.0.json was made with that version: Alice, Bob and Carol wrote in a group and in a DM, and Dave didn't have a key.
 * The last key was from Bob, and Alice gave Carol a copy. Version 1.1 didn't tell others about such copies
 */
class UpgradeTest {
    private val saved = Json.parse(javaClass.getResourceAsStream("/saved-1.1.0.json")!!.reader().readText())
    private val discord = FakeDiscord().also { it.pass(saved.text("now").toLong() - it.now) }

    private class OldMessage(val channelId: Long, val raw: RawMessage, val seen: String)

    private val messages = saved["messages"].list().map {
        val raw = RawMessage(it.text("id").toLong(), it.text("sender").toLong(), it.text("text"))
        discord.channels.getValue(it.text("channel").toLong()).log.add(raw)
        OldMessage(it.text("channel").toLong(), raw, it.text("seen"))
    }

    private fun open(userId: Long) = discord.addDevice(userId).also { device ->
        for (chat in saved["chats"].list()) {
            if (chat.text("user").toLong() == userId) device.disk[chat.text("channel").toLong()] = fromHex(chat.text("file"))
        }
        device.restart()
    }

    private fun checkOld(device: KotlinDevice) {
        val readable = messages.filter { it.seen.isNotEmpty() && discord.getChannel(it.channelId, device.userId) != null }
        assertTrue(readable.size >= 4)
        for (message in readable) assertEquals(message.seen, discord.see(device, message.channelId, message.raw))
    }

    @Test
    fun `chats of version 1_1 go on, and the old messages stay readable`() {
        val devices = listOf(ALICE, BOB, CAROL).map(::open)
        val (alice, bob, carol) = devices
        val dave = discord.addDevice(DAVE)
        for (device in devices) {
            checkOld(device)
            assertEquals((listOf(ALICE, BOB) + device.userId).distinct(), device.group.legacyIds)
            assertNull(device.group.current)
            assertTrue(device.isSecure(GROUP))
        }
        for (device in listOf(dave) + devices) device.engine.onConnected()
        discord.pass()
        val dm = discord.getDm(ALICE, BOB)
        assertEquals("new", discord.see(bob, dm, discord.say(alice, dm, "new")))
        val message = discord.say(alice, "new")
        discord.pass()
        assertEquals(listOf("new", "MISSING", "MISSING"), listOf(bob, carol, dave).map { discord.see(it, GROUP, message) })
        assertEquals(MemberState.ASKS, bob.getMember(CAROL).state)
        discord.letIn(bob, CAROL, true)
        discord.pass()
        assertEquals("new", discord.see(carol, GROUP, message))

        // Dave can choose this chat, and also get the messages from before
        discord.askToJoin(dave, dave.view.others.first().id)
        discord.letIn(carol, DAVE, true)
        discord.pass()
        val first = messages.first { it.channelId == GROUP && it.seen.isNotEmpty() }
        assertEquals(first.seen, discord.see(dave, GROUP, first.raw))
        assertTrue(devices.none { it.hasWarning } && devices.all { it.errors.isEmpty() })
        for (device in devices) {
            device.restart()
            discord.pass()
            checkOld(device)
        }
    }

    @Test
    fun `people who update at different times don't lose anything`() {
        val alice = open(ALICE)
        discord.connect(alice)
        discord.say(alice)
        discord.pass(ROTATE_AFTER_MS)
        val devices = listOf(alice) + listOf(CAROL, BOB).map { id -> open(id).also { discord.connect(it) } }
        discord.letIn(alice, CAROL)
        for (sender in devices) {
            checkOld(sender)
            val message = discord.say(sender)
            discord.pass(5000)
            for (reader in devices) assertEquals("secret", discord.see(reader, GROUP, message))
        }
    }

    @Test
    fun `everything of a chat is saved`() {
        for (chat in saved["chats"].list()) {
            val old = readChat(fromHex(chat.text("file")), chat.text("user").toLong())
            assertFalse(old.readsShort)
            val bytes = writeChat(old.copy(readsShort = true))
            assertTrue(readChat(bytes, chat.text("user").toLong()).readsShort)
            assertEquals(toHex(bytes), toHex(writeChat(readChat(bytes, chat.text("user").toLong()))))
        }
        val account = Account(ByteArray(32) { 1 }, 5, mapOf(6L to 7L))
        val again = readAccount(writeAccount(account), ALICE)
        assertEquals(toHex(account.linkKey!!), toHex(again.linkKey!!))
        assertEquals(listOf(account.checked, account.searched), listOf(again.checked, again.searched))
    }
}
