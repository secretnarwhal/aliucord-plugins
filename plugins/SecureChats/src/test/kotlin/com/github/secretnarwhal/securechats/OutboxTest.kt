package com.github.secretnarwhal.securechats

import com.github.secretnarwhal.securechats.protocol.ALICE
import com.github.secretnarwhal.securechats.protocol.BOB
import com.github.secretnarwhal.securechats.protocol.CAROL
import com.github.secretnarwhal.securechats.protocol.FakeDiscord
import com.github.secretnarwhal.securechats.protocol.GROUP
import com.github.secretnarwhal.securechats.protocol.KotlinDevice
import com.github.secretnarwhal.securechats.protocol.MAX_TEXT_BYTES
import com.github.secretnarwhal.securechats.protocol.Method
import com.github.secretnarwhal.securechats.protocol.Promise
import com.github.secretnarwhal.securechats.protocol.RawMessage
import com.github.secretnarwhal.securechats.protocol.ReadResult
import com.github.secretnarwhal.securechats.protocol.Replaced
import com.github.secretnarwhal.securechats.protocol.askToJoin
import com.github.secretnarwhal.securechats.protocol.connect
import com.github.secretnarwhal.securechats.protocol.current
import com.github.secretnarwhal.securechats.protocol.forgeKey
import com.github.secretnarwhal.securechats.protocol.hide
import com.github.secretnarwhal.securechats.protocol.hideInSelectors
import com.github.secretnarwhal.securechats.protocol.isHidden
import com.github.secretnarwhal.securechats.protocol.isSecureText
import com.github.secretnarwhal.securechats.protocol.letIn
import com.github.secretnarwhal.securechats.protocol.replace
import com.github.secretnarwhal.securechats.protocol.startGroup
import com.github.secretnarwhal.securechats.protocol.view
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

private const val PREFIX = "password:"

/** In place of EncryptDMs */
private class FakePasswords(val hasPassword: Boolean) : Passwords {
    override fun encrypt(draft: Draft): String {
        if (!hasPassword) return draft.text
        if (draft.hasFiles) throw RefusedException("Files")
        return if (decrypt(draft.text) != null) draft.text else PREFIX + draft.text.reversed()
    }

    override fun decrypt(text: String) = if (hasPassword && text.startsWith(PREFIX)) text.removePrefix(PREFIX).reversed() else null
}

class OutboxTest {
    private val discord = FakeDiscord()
    private val dm = discord.getDm(ALICE, BOB)
    private val alice = discord.addDevice(ALICE)
    private val bob = discord.addDevice(BOB)
    private var isOff = false
    private var isDamaged = false
    private var canEncrypt = true

    private fun createOutbox(device: KotlinDevice, hasPassword: Boolean = false) =
        Outbox(device.engine, discord, FakePasswords(hasPassword), { isOff }, { isDamaged }, { canEncrypt })

    private fun Outbox.prepareNow(text: String, editedId: Long = 0, wasEncrypted: Boolean = false) =
        discord.await(prepare(Draft(dm, text, editedId = editedId, wasEncrypted = wasEncrypted)), 30_000)

    /** Everything that is sent for one text */
    private fun Outbox.prepareAll(text: String): List<Outgoing> {
        val parts = ArrayList<Outgoing>()
        var left: String? = text
        while (left != null) {
            val draft = Draft(dm, left, wasEncrypted = parts.isNotEmpty(), canSplit = true)
            parts += discord.await(prepare(draft), 30_000)
            left = parts.last().rest
        }
        return parts
    }

    private fun refuse(task: () -> Unit) = assertThrows(RefusedException::class.java) { task() }.message

    @Test
    fun `a chat with damaged keys sends nothing until it has new ones`() {
        isDamaged = true
        val outbox = createOutbox(alice, hasPassword = true)
        assertEquals(DAMAGED, refuse { outbox.prepareNow("secret") })
        assertEquals(DAMAGED, outbox.getProblem(dm, "secret"))
        isOff = true
        assertEquals("${PREFIX}terces", outbox.prepareNow("secret").text)
    }

    private class Sent(val text: String, val outgoing: Outgoing, val message: RawMessage)

    /** Both write all the time while they get their first key. Returns what Alice sent, in this order */
    private fun writeDuringStart(hasPassword: Boolean, delayMs: Long): List<Sent> {
        val sent = ArrayList<Sent>()
        val failures = ArrayList<Throwable>()
        var count = 0
        fun write(device: KotlinDevice, outbox: Outbox) {
            val text = "text ${count++}"
            outbox.prepare(Draft(dm, text)).whenDone({ outgoing ->
                val message = discord.send(dm, device.userId, outgoing.text)
                if (device === alice) sent += Sent(text, outgoing, message)
            }, { failures += it })
        }
        for (device in listOf(alice, bob)) {
            val outbox = createOutbox(device, hasPassword)
            // Also right between two steps of the exchange
            device.onSave = { if (count % 3 != 0) write(device, outbox) }
            device.onFetch = {
                val messages = discord.fetch(dm, device, device.engine.getRecord(dm)?.cursor, 100, null)
                Promise<List<RawMessage>>(discord).also { result -> discord.wait(delayMs) { result.resolve(messages) } }
            }
            for (i in 0 until 400) discord.wait(i * 37L) { write(device, outbox) }
        }
        discord.wait(3000) { alice.start(dm) }
        discord.pass(60_000)
        assertEquals(emptyList<Throwable>(), failures + alice.errors + bob.errors)
        assertTrue(alice.isSecure(dm) && bob.isSecure(dm))
        return sent
    }

    @Test
    fun `messages during the first exchange are encrypted exactly once`() {
        val sent = writeDuringStart(true, 150)
        val (withPassword, secure) = sent.partition { it.outgoing.key == null }
        assertTrue(withPassword.size > 50 && secure.size > 50)
        for (it in withPassword) assertEquals(PREFIX + it.text.reversed(), it.message.text)
        for (it in secure) {
            assertTrue(isSecureText(it.message.text))
            val result = bob.engine.read(dm, it.message, discord.now) as ReadResult.Text
            assertEquals(it.text, result.text)
        }
        assertTrue(sent.dropWhile { it.outgoing.key == null }.all { it.outgoing.key != null })
    }

    @Test
    fun `nothing is unencrypted anymore after the first encrypted message`() {
        for (delayMs in listOf(0L, 40L, 700L)) {
            val test = OutboxTest()
            val sent = test.writeDuringStart(false, delayMs)
            val (plain, secure) = sent.partition { it.outgoing.key == null }
            assertTrue(plain.isNotEmpty() && secure.isNotEmpty())
            for (it in plain) assertEquals(it.text, it.message.text)
            for (it in secure) assertTrue(isSecureText(it.message.text))
            assertTrue(sent.dropWhile { it.outgoing.key == null }.all { it.outgoing.key != null })
        }
    }

    @Test
    fun `failed messages are encrypted again only if that is needed`() {
        val outbox = createOutbox(alice, true)
        val withPassword = outbox.prepareNow("one").text
        assertEquals(withPassword, outbox.prepareNow(withPassword).text)

        discord.connect(alice, bob)
        val again = outbox.prepareNow(withPassword)
        assertEquals("one", bob.read(dm, RawMessage(1, ALICE, again.text), discord.now))
        assertEquals(again.text, outbox.prepareNow(again.text).text)

        val edit = outbox.prepareNow(again.text, editedId = 5)
        assertEquals("one", bob.read(dm, RawMessage(5, ALICE, edit.text), discord.now))
    }

    @Test
    fun `messages that are hidden in a phrase count as encrypted`() {
        discord.connect(alice, bob)
        val outbox = createOutbox(alice)
        val text = outbox.prepareNow("one").text
        for (hidden in Method.values().map { hide(text, "Encrypted message", it)!! } + hideInSelectors(text, "x")) {
            assertTrue(isSecureText(hidden))
            assertFalse(isHidden(hidden))
            assertEquals("one", bob.read(dm, RawMessage(1, ALICE, hidden), discord.now))
            // Nobody compares what arrived here, so the phrase stays out
            assertEquals(text, outbox.prepareNow(hidden).text)

            val edit = outbox.prepareNow("two", editedId = 5, wasEncrypted = isSecureText(hidden))
            assertEquals("two", bob.read(dm, RawMessage(5, ALICE, edit.text, isEdited = true), discord.now))
            isOff = true
            assertEquals(text, outbox.prepareNow(hidden).text)
            isOff = false
        }
        // Without the keys it isn't sent as if it was a normal text
        val stranger = Outbox(discord.addDevice(CAROL).engine, discord, FakePasswords(true), { true }, { false }, { true })
        val hidden = hide(text, "Encrypted message", Method.DENSE)!!
        assertEquals(NO_KEYS, refuse { stranger.prepareNow(hidden) })
    }

    @Test
    fun `turning encryption off only changes new messages`() {
        discord.connect(alice, bob)
        isOff = true
        assertNull(createOutbox(alice).prepareNow("plain").key)
        assertEquals(PREFIX + "ba", createOutbox(alice, true).prepareNow("ab").text)
        assertNotNull(createOutbox(alice).prepareNow("edit", 5, true).key)
    }

    @Test
    fun `long texts are sent in parts, and the rest is never sent without encryption`() {
        discord.connect(alice, bob)
        val outbox = createOutbox(alice, hasPassword = true)
        val text = List(600) { "word$it" }.joinToString(" ")
        assertNull(outbox.getProblem(dm, text))
        val parts = outbox.prepareAll(text)
        assertEquals(4, parts.size)
        assertEquals(text, parts.joinToString(" ") { bob.read(dm, discord.send(dm, ALICE, it.text), discord.now)!! })

        // Failed messages that are sent again are never split, because a part could arrive twice
        val resent = Draft(dm, PREFIX + text.reversed(), canSplit = true)
        assertEquals(TOO_LONG, refuse { discord.await(outbox.prepare(resent), 30_000) })
        assertNull(outbox.prepareAll(parts[0].text).single().rest)

        isOff = true
        assertEquals(PREFIX + text.reversed(), outbox.prepareAll(text).single().text)
        val rest = discord.await(outbox.prepare(Draft(dm, text, wasEncrypted = true, canSplit = true)), 30_000)
        assertNotNull(rest.key)
        val stranger = Draft(discord.getDm(ALICE, CAROL), text, wasEncrypted = true, canSplit = true)
        assertEquals(NO_KEYS, refuse { discord.await(outbox.prepare(stranger), 30_000) })
    }

    @Test
    fun `what can't be encrypted is refused`() {
        val outbox = createOutbox(alice)
        fun check(expected: String, text: String = "text") {
            assertEquals(expected, outbox.getProblem(dm, text))
            assertEquals(expected, refuse { outbox.prepareNow(text) })
        }
        discord.connect(alice, bob)
        assertNull(outbox.getProblem(dm, "text"))
        val long = "ä".repeat(MAX_TEXT_BYTES / 2 + 1)
        assertEquals(TOO_LONG, outbox.getProblem(dm, long, isEdit = true))
        assertEquals(TOO_LONG, refuse { outbox.prepareNow(long, 5) })
        canEncrypt = false
        check(UNSUPPORTED)
        canEncrypt = true

        // A new device of Bob
        discord.devices.remove(bob)
        discord.addDevice(BOB, "new").start(dm)
        discord.pass()
        check(BLOCKED)
        isOff = true
        assertNull(outbox.getProblem(dm, "text"))
        assertEquals("text", outbox.prepareNow("text").text)
        isOff = false

        alice.engine.stop()
        assertEquals(NO_KEYS, refuse { outbox.prepareNow("text") })
    }

    @Test
    fun `a group sends nothing before it is clear who can read it`() {
        fun check(expected: String, device: KotlinDevice) {
            val drafts = listOf(
                Draft(GROUP, "text"),
                Draft(GROUP, "", hasFiles = true),
                Draft(GROUP, "edit", editedId = 5, wasEncrypted = true),
            )
            for (hasPassword in listOf(false, true)) for (draft in drafts) {
                val outbox = createOutbox(device, hasPassword)
                assertEquals(expected, refuse { discord.await(outbox.prepare(draft), 3000) })
                assertEquals(expected, outbox.getProblem(GROUP, draft.text))
            }
        }
        fun checkSent(device: KotlinDevice) {
            val outbox = createOutbox(device)
            assertNull(outbox.getProblem(GROUP, "text"))
            assertNotNull(discord.await(outbox.prepare(Draft(GROUP, "text"))).key)
        }

        assertNull(createOutbox(alice).getProblem(GROUP, "text"))
        discord.startGroup(alice)
        checkSent(alice)
        check(NOT_LET_IN, bob)
        discord.letIn(alice, BOB)
        discord.pass()
        checkSent(bob)

        discord.forgeKey(CAROL, listOf(ALICE, BOB), replaces = Replaced(1, "1".repeat(16)))
        discord.pass()
        check(BLOCKED, bob)
        discord.await(bob.engine.stay(GROUP, bob.view.others.map { it.id }), 30_000)
        checkSent(bob)

        // The next key lets in Carol, but there is no copy for Bob. He can't know if that is right
        alice.isOnline = false
        discord.forgeKey(ALICE, listOf(BOB, CAROL), replaces = replace(bob.current))
        discord.pass(0)
        check(NO_COPY, bob)
        // Turning encryption off always helps
        isOff = true
        assertNull(createOutbox(bob).getProblem(GROUP, "text"))
    }

    @Test
    fun `sending only waits if the keys could be others`() {
        val engine = alice.engine
        fun checkUpdate(channelId: Long) {
            assertFalse(engine.isUpToDate(channelId))
            discord.await(engine.prepareSend(channelId), 30_000)
            assertTrue(engine.isUpToDate(channelId))
        }
        // Nobody has to wait in a normal chat, but a group could have a secure chat already
        assertTrue(engine.isUpToDate(dm))
        checkUpdate(GROUP)
        assertFalse(engine.isUpToDate(12345))

        discord.connect(alice, bob)
        discord.startGroup(alice)
        discord.pass()
        for (channelId in listOf(dm, GROUP)) assertTrue(engine.isUpToDate(channelId))
        engine.onReconnected()
        discord.pass(0)
        for (channelId in listOf(dm, GROUP)) checkUpdate(channelId)
        engine.stop()
        assertFalse(engine.isUpToDate(dm))
    }

    @Test
    fun `it says whether the check or loading the keys failed`() {
        discord.connect(alice, bob)
        val outbox = createOutbox(alice)
        alice.engine.onReconnected()
        alice.onFetch = { Promise<List<RawMessage>>(discord).apply { reject(Exception("Offline")) } }
        assertEquals(NO_KEYS, refuse { outbox.prepareNow("text") })
        assertEquals(UNKNOWN_CHAT, refuse { discord.await(outbox.prepare(Draft(GROUP, "text")), 30_000) })
    }

    @Test
    fun `a new phone says what to do, because waiting doesn't help there`() {
        discord.startGroup(alice, bob)
        bob.isOnline = false
        val phone = discord.addDevice(BOB, "new")
        discord.connect(phone)
        val outbox = createOutbox(phone)
        fun check(expected: String) {
            assertEquals(expected, outbox.getProblem(GROUP, "text"))
            assertEquals(expected, refuse { discord.await(outbox.prepare(Draft(GROUP, "text")), 3000) })
        }
        check(MUST_ASK)
        discord.askToJoin(phone)
        check(NOT_LET_IN)
        discord.letIn(alice, BOB)
        discord.pass(300_000)
        assertNull(outbox.getProblem(GROUP, "text"))
    }

    @Test
    fun `an edit of an encrypted message never loses its encryption`() {
        assertEquals(NO_KEYS, refuse { createOutbox(alice, true).prepareNow("edit", 5, true) })
    }
}
