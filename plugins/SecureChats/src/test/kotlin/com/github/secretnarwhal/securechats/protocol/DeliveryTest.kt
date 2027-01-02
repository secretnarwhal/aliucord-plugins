package com.github.secretnarwhal.securechats.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.text.Normalizer

private const val CHANNEL = 500L
private const val WAVE = "\uD83D\uDC4B"

private val INVISIBLE = Regex("[\\u200b-\\u200f\\u2060-\\u206f\\ufe00-\\ufe0f\\x{e0000}-\\x{e01ef}]")

/** What Discord could do to a message */
private val TREATMENTS: Map<String, (String) -> String> = mapOf(
    "keeps everything" to { it },
    "trims" to { it.trim() },
    "removes everything invisible" to { it.replace(INVISIBLE, "").trim() },
    "removes everything invisible and blank" to { it.replace(INVISIBLE, "").replace("\u2800", "").trim() },
    "removes what is invisible at the end" to
        { it.replace(Regex("[\\s\\u200b-\\u200f\\u2060-\\u206f\\u2800\\ufe00-\\ufe0f\\x{e0000}-\\x{e01ef}]+$"), "") },
    "removes blanks at the end, and what is before them" to { it.replace(Regex("[\\s\\u200b-\\u206f\\u2800]+$"), "") },
    "removes invisible operators" to { it.replace(Regex("[\\u2061-\\u2064]"), "") },
    "removes zero width characters" to { it.replace(Regex("[\\u200b-\\u200f\\u2060-\\u206f]"), "") },
    "removes tags" to { it.replace(Regex("[\\x{e0000}-\\x{e007f}]"), "") },
    "removes the word joiner" to { it.replace("\u2060", "") },
    "allows five in a row" to
        { it.replace(Regex("([\\u200b-\\u206f\\x{e0000}-\\x{e007f}]{5})[\\u200b-\\u206f\\x{e0000}-\\x{e007f}]+"), "$1") },
    "removes long runs" to { it.replace(Regex("[\\u200b-\\u206f]{400,}"), "") },
    "normalizes" to { Normalizer.normalize(it, Normalizer.Form.NFKC) },
    "replaces them with spaces" to { it.replace(Regex("[\\u200b-\\u206f]"), " ").replace(Regex(" +"), " ").trim() },
    "shortens" to { it.take(200) },
    "removes some symbols in a tag" to { it.replace(Regex("[\\x{e0021}\\x{e0022}]"), "").replace(Regex("[\\u200b-\\u206f]"), "") },
    "counts bytes" to { String(it.toByteArray().copyOf(600).dropLastWhile { byte -> byte == 0.toByte() }.toByteArray()).trimEnd('\ufffd') },
)

private val PHRASE_LISTS = listOf(
    listOf(DEFAULT_PHRASE),
    listOf(WAVE, "\uD83D\uDC69\u200D\uD83D\uDCBB", "\uD83C\uDDE8\uD83C\uDDED", "<:blob:123456789012345678>"),
    listOf(WAVE, "Gone fishing", "ok"),
)
private val TEXTS = listOf(
    "Hi",
    "Hello $WAVE",
    "a".repeat(200),
    "b".repeat(430),
    "c".repeat(680),
    "d".repeat(900),
    "e".repeat(MAX_TEXT_BYTES),
)

private class DeliveryKey : MessageKey {
    override val epoch = 1L
    override val keyId = "0123456789abcdef"
    override val secret = createRandom("key")(32)
}

private class Gone : Exception()

private class Posted(val id: Long, val authorId: Long, var content: String, var sent: String, val nonce: String)

/** [isLate]: events and answers show what was sent, and only messages that are loaded later show what is left of it */
private class World(
    var treat: (String) -> String,
    phrases: List<String> = listOf(DEFAULT_PHRASE),
    val isLate: Boolean = false,
    val hasNonce: Boolean = true,
    val hasEvents: Boolean = true,
) : DeliveryPlatform {
    val clock = FakeDiscord()
    val promises = Promises(clock)
    val key = DeliveryKey()
    val place = Place(CHANNEL, ALICE)
    val log = ArrayList<Posted>()
    val errors = ArrayList<Throwable>()
    var settings = PhraseSettings(phrases = phrases)
    var isOnline = true
    var edits = 0
    var fetches = 0
    lateinit var delivery: Delivery
    private var disk: ByteArray? = null
    private var count = 0

    init {
        open()
    }

    fun open() {
        delivery = Delivery(promises, this, ALICE, disk?.let { readDelivery(it) } ?: DeliveryState())
    }

    val saved get() = readDelivery(disk!!)

    override fun now() = clock.now

    override fun wait(ms: Long) = promises.create<Unit>().also { promise -> clock.wait(ms) { promise.resolve(Unit) } }

    override fun save(state: DeliveryState): Promise<Unit> {
        disk = writeDelivery(state)
        return promises.done
    }

    private fun <T> request(action: () -> T): Promise<T> = promises.done.map {
        if (!isOnline) throw IOException("Offline")
        action()
    }

    private fun copy(message: Posted, isFetched: Boolean = false) = SentMessage(
        message.id,
        message.authorId,
        if (isLate && !isFetched) message.sent else message.content,
        if (isFetched || !hasNonce) null else message.nonce,
    )

    override fun fetchAfter(channelId: Long, after: Long, limit: Int) = request {
        fetches++
        log.filter { isAfter(it.id, after) }.take(limit).reversed().map { copy(it, true) }
    }

    override fun fetchMessage(channelId: Long, messageId: Long) = request {
        fetches++
        log.find { it.id == messageId }?.let { copy(it, true) }
    }

    override fun edit(channelId: Long, messageId: Long, text: String, withPing: Boolean?): Promise<String?> = request {
        val message = log.find { it.id == messageId } ?: throw Gone()
        edits++
        message.content = store(text)
        message.sent = text
        emit(message)
        copy(message).content
    }

    override fun isGone(error: Throwable) = error is Gone

    override fun getLastMessageId(channelId: Long) = log.lastOrNull()?.id

    override fun canRead(channelId: Long, text: String, messageId: Long) = see(messageId, text) != null

    override fun getPhrases() = settings

    override fun onChange() = Unit

    override fun onError(error: Throwable) {
        errors += error
    }

    fun store(content: String): String {
        assertTrue(content.length <= MAX_LENGTH)
        assertTrue("Sent without encryption", isSecureText(content))
        // Base64 always arrives
        return if (isBare(content)) content else treat(content)
    }

    fun emit(message: Posted) {
        if (hasEvents) delivery.onMessage(CHANNEL, copy(message))
    }

    fun pass(ms: Long = 120_000) = clock.pass(ms)

    fun post(content: String, senderId: Long = ALICE, nonce: String = "${++count}", sent: String = content) =
        Posted(toSnowflake(now()) + ++count, senderId, content, sent, nonce).also { log += it }

    /** What Discord's app does after the plugin gave it the content */
    fun deliver(content: String, isLost: Boolean = false): Posted {
        val nonce = "${++count}"
        if (hasEvents && hasNonce) delivery.onPosting(CHANNEL, content, nonce)
        val message = post(store(content), ALICE, nonce, content)
        // The answer, and then the event that everybody gets
        if (!isLost) repeat(2) { emit(message) }
        clock.run()
        return message
    }

    fun encrypt(text: String, editedId: Long = 0) = encryptText(text, now(), key, place, createRandom("$text ${count++}"), editedId)

    fun hide(text: String, editedId: Long = 0, phrase: String? = null) = clock.await(delivery.hideText(CHANNEL, text, editedId, phrase))

    fun say(text: String) = deliver(hide(encrypt(text)))

    fun edit(message: Posted, text: String, phrase: String? = null) {
        message.sent = hide(encrypt(text, message.id), message.id, phrase)
        message.content = store(message.sent)
        emit(message)
        clock.run()
    }

    private fun see(id: Long, content: String): String? {
        val message = parse(content) ?: return null
        return try {
            decryptText(message.bytes, key, place, id).text
        } catch (_: Exception) {
            null
        }
    }

    fun see(message: Posted) = see(message.id, message.content)
}

/** A port of delivery.test.ts */
class DeliveryTest {
    private fun create(treatment: String, phrases: List<String> = listOf(DEFAULT_PHRASE)) = World(TREATMENTS.getValue(treatment), phrases)

    private fun isHidden(content: String) = !isBare(content)

    private fun checkAll(world: World) = with(world) {
        val expected = ArrayList<String?>()
        for (text in (TEXTS + TEXTS).reversed()) {
            say(text)
            pass(30_000)
            expected += text
        }
        for (text in TEXTS) {
            say(text)
            expected += text
        }
        pass(600_000)
        assertEquals(expected, log.map { see(it) })
        edit(log[0], "Changed")
        edit(log[1], "Changed too", WAVE)
        pass(600_000)
        assertEquals(listOf("Changed", "Changed too"), log.take(2).map { see(it) })
        assertEquals(0, saved.pending.size)
        assertEquals(emptyList<Throwable>(), errors)
        // It learned
        repeat(10) {
            for (text in TEXTS) say(text)
            pass(600_000)
        }
        val before = edits
        assertTrue("$before edits", before < 30)
        for (text in TEXTS + TEXTS) say(text)
        pass(600_000)
        assertEquals(before, edits)
    }

    @Test
    fun `every message can be read, whatever Discord does to it`() {
        for ((name, treat) in TREATMENTS) {
            // Without the nonce, a message with another key can't be told from one that was changed
            val isKeyChanged = name == "removes some symbols in a tag"
            for (phrases in PHRASE_LISTS) {
                val worlds = listOf(
                    World(treat, phrases),
                    World(treat, phrases, hasNonce = isKeyChanged),
                    World(treat, phrases, hasEvents = isKeyChanged),
                    World(treat, phrases, isLate = true),
                )
                for ((i, world) in worlds.withIndex()) {
                    try {
                        checkAll(world)
                    } catch (e: Throwable) {
                        throw AssertionError("Discord $name, $phrases, $i", e)
                    }
                }
            }
        }
    }

    @Test
    fun `messages are hidden if that works`() = with(create("keeps everything", listOf(WAVE, "Gone fishing"))) {
        for (text in listOf("a", "b", "c")) say(text)
        pass()
        val getShown = { log.map { it.content.replace(INVISIBLE, "") } }
        assertEquals(listOf("$WAVE \u2800", "Gone fishing", "$WAVE \u2800"), getShown())
        edit(log[1], "d", "Gone fishing")
        edit(log[2], "e", "Not in the list anymore")
        edit(log[0], "f", "@everyone")
        assertEquals(listOf("Gone fishing", "Gone fishing", "Not in the list anymore"), getShown())
        pass()
        assertEquals(0, edits)
        val before = fetches
        repeat(20) { say("a") }
        pass()
        assertEquals("Nothing has to be checked anymore", before, fetches)
    }

    @Test
    fun `the other methods are tried, and then none`() {
        fun getResult(treatment: String) = with(create(treatment)) {
            repeat(6) {
                say("Hi")
                pass()
            }
            Triple(edits, isHidden(log.last().content), delivery.isWorking(DEFAULT_PHRASE))
        }
        assertEquals(Triple(0, true, true), getResult("keeps everything"))
        assertEquals(Triple(1, true, true), getResult("removes invisible operators"))
        assertEquals(Triple(2, true, true), getResult("removes the word joiner"))
        assertEquals(Triple(3, false, false), getResult("removes everything invisible"))
    }

    @Test
    fun `an emoji that doesn't work is skipped, and can be tried again`() =
        with(create("removes what is invisible at the end", listOf(WAVE, "Gone fishing"))) {
            repeat(8) {
                say("Hi")
                pass()
            }
            assertFalse(delivery.isWorking(WAVE))
            assertTrue(delivery.isWorking("Gone fishing"))
            assertTrue(log.takeLast(2).all { it.content.startsWith("Gone ") })
            treat = TREATMENTS.getValue("keeps everything")
            delivery.reset()
            repeat(2) { say("Hi") }
            assertTrue(log.takeLast(2).any { it.content.startsWith(WAVE) })
        }

    @Test
    fun `messages are repaired after Discord was closed or offline`() = with(create("removes everything invisible")) {
        // Closed before Discord answered
        deliver(hide(encrypt("lost answer")), true)
        // Closed before it was sent
        hide(encrypt("never sent"))
        assertEquals(null, see(log[0]))
        delivery.stop()
        open()
        delivery.onConnected()
        pass()
        assertEquals(listOf("lost answer"), log.map { see(it) })
        assertEquals(0, saved.pending.size)

        // The repair doesn't work right away
        delivery.reset()
        val content = hide(encrypt("offline"))
        isOnline = false
        deliver(content)
        pass(3 * 60 * 60_000)
        assertTrue(errors.size in 1 until 20)
        isOnline = true
        delivery.onConnected()
        pass()
        assertEquals("offline", see(log.last()))
    }

    @Test
    fun `other messages are left alone`() = with(create("removes everything invisible")) {
        val content = hide(encrypt("mine"))
        // Somebody else writes the same phrase, and another device of this user sends something
        for (message in listOf(post(DEFAULT_PHRASE, BOB), post(encrypt("from my phone")), post("Something else"))) emit(message)
        val elsewhere = post(DEFAULT_PHRASE)
        delivery.onMessage(501, SentMessage(elsewhere.id, ALICE, elsewhere.content, elsewhere.nonce))
        clock.run()
        assertEquals(0, edits)
        log.removeAt(log.lastIndex)
        deliver(content)
        pass()
        assertEquals(1, edits)
        assertEquals(DEFAULT_PHRASE, log[0].content)
    }

    @Test
    fun `an edit and a repair don't get in each other's way`() = with(create("removes everything invisible")) {
        say("first")
        edit(log[0], "second")
        edit(log[0], "third")
        pass()
        assertEquals("third", see(log[0]))

        // Deleted before it could be repaired
        delivery.reset()
        val message = deliver(hide(encrypt("deleted")), true)
        log.removeAt(log.lastIndex)
        emit(message)
        delivery.onDeleted(listOf(message.id))
        pass()
        assertEquals(0, saved.pending.size)
    }

    @Test
    fun `a failed message that is sent again keeps its phrase, and nothing is hidden when it's off`() =
        with(create("keeps everything", listOf("a b", "c d"))) {
            val text = encrypt("again")
            val first = hide(text)
            assertEquals(first, hide(text, phrase = "a b"))
            assertEquals(1, saved.pending.size)
            deliver(first)
            pass()
            assertEquals("again", see(log[0]))
            assertEquals(0, saved.pending.size)

            settings = PhraseSettings(isOn = false)
            assertEquals(shorten(text), hide(text))
        }

    @Test
    fun `if Discord refuses hidden messages, they can be sent again without that`() = with(create("keeps everything")) {
        for (i in 0 until 4) {
            val text = encrypt("Hi")
            val content = hide(text)
            assertEquals(i < 3, isHidden(content))
            if (i < 3) {
                delivery.onPosting(CHANNEL, content, "refused $i")
                delivery.onFailed(CHANNEL, content, false)
            }
            val again = hide(text, phrase = DEFAULT_PHRASE)
            assertEquals(shorten(text), again)
            deliver(again)
            pass()
        }
        assertEquals(List(4) { "Hi" }, log.map { see(it) })
        assertFalse(delivery.isWorking(DEFAULT_PHRASE))
    }

    @Test
    fun `a message that the user stopped says nothing about Discord`() = with(create("keeps everything")) {
        repeat(4) {
            val content = hide(encrypt("Never mind"))
            assertTrue(isHidden(content))
            delivery.onFailed(CHANNEL, content, true)
            pass()
        }
        assertEquals(0, saved.pending.size)
        assertTrue(delivery.isWorking(DEFAULT_PHRASE))
    }

    @Test
    fun `nothing is hidden if nobody knows what happened to the last ones`() {
        with(World(TREATMENTS.getValue("keeps everything"), hasEvents = false)) {
            isOnline = false
            repeat(3) { assertTrue(isHidden(hide(encrypt("x")))) }
            pass()
            val text = encrypt("x")
            assertEquals(shorten(text), hide(text))
        }
    }

    @Test
    fun `messages that older versions posted in the long form are the same ones`() {
        for (isShort in listOf(false, true)) {
            with(create("removes everything invisible")) {
                val text = encrypt("first")
                hide(text)
                // What was still unknown before the update can be there as base64
                emit(post(if (isShort) shorten(text) else text))
                pass(1000)
                assertEquals(0, saved.pending.size)

                edit(log[0], "second")
                pass()
                assertEquals("second", see(log[0]))
                assertTrue(log[0].content.startsWith(".AQAA"))
            }
        }
    }

    @Test
    fun `sending doesn't wait for a disk that is full or hangs`() {
        val world = create("keeps everything")
        for (isHanging in listOf(false, true)) {
            val platform = object : DeliveryPlatform by world {
                override fun save(state: DeliveryState): Promise<Unit> =
                    if (isHanging) world.promises.create() else world.promises.rejected(IOException("Full"))
            }
            val delivery = Delivery(world.promises, platform, ALICE)
            for (name in listOf("one", "two")) {
                val text = world.encrypt(name)
                assertEquals(shorten(text), world.clock.await(delivery.hideText(CHANNEL, text), if (isHanging) 1000 else 0))
            }
        }
    }

    @Test
    fun `the reply still pings whom it pinged`() {
        for (isPinging in listOf(true, false, null)) {
            val world = create("removes everything invisible")
            var ping: Boolean? = null
            val platform = object : DeliveryPlatform by world {
                override fun edit(channelId: Long, messageId: Long, text: String, withPing: Boolean?): Promise<String?> {
                    ping = withPing
                    return world.promises.resolved(text)
                }
            }
            val delivery = Delivery(world.promises, platform, ALICE)
            world.clock.await(delivery.hideText(CHANNEL, world.encrypt("reply")))
            val mentions = if (isPinging == true) listOf(CAROL, BOB) else listOf(CAROL)
            delivery.onMessage(CHANNEL, SentMessage(toSnowflake(world.now()), ALICE, DEFAULT_PHRASE, null, mentions, BOB.takeIf { isPinging != null }))
            world.clock.run()
            assertEquals(isPinging, ping)
        }
    }

    @Test
    fun `damaged files never crash`() {
        val world = create("keeps everything")
        world.hide(world.encrypt("x"))
        val bytes = writeDelivery(world.saved)
        assertEquals(toHex(bytes), toHex(writeDelivery(readDelivery(bytes))))
        assertNotEquals(0, world.saved.pending.size)
        for (length in bytes.indices) {
            try {
                readDelivery(bytes.copyOf(length))
                throw AssertionError("Too short, but was read")
            } catch (_: ProtocolException) {
            }
        }
    }
}
