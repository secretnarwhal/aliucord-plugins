package com.github.secretnarwhal.securechats.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

private const val PHRASE = "Encrypted message"
private const val LOCK = "\uD83D\uDD12"

// Each of these is shown as one character
private val EMOJIS = listOf(
    LOCK,
    "\u2764\uFE0F",
    "1\uFE0F\u20E3",
    "\uD83D\uDC69\u200D\uD83D\uDCBB",
    "\uD83D\uDC4D\uD83C\uDFFD",
    "\uD83C\uDDE8\uD83C\uDDED",
    "\uD83C\uDFF4" + "gbeng".map { String(Character.toChars(0xe0000 + it.code)) }.joinToString("") + String(Character.toChars(0xe007f)),
    "<:blob:123456789012345678>",
)

/** A port of the first half of carrier.test.ts. The rest is in PhrasesTest */
class CarrierTest {
    private fun create(length: Int) = toBase64(MAGIC + createRandom("carrier")(length))

    private fun hideIn(text: String, phrase: String, method: Method = Method.DENSE) = hide(text, phrase, method)!!

    @Test
    fun `messages survive in every phrase`() {
        val text = create(200)
        val persian = "\u0645\u06CC\u200C\u062E\u0648\u0627\u0647\u0645 \u0628\u0631\u0648\u0645"
        val phrases = EMOJIS + EMOJIS.map { "$it hi" } + EMOJIS.map { "hi $it" } + listOf(PHRASE, "gone fishing $LOCK again", persian, "\u6697\u53F7\u5316")
        for (phrase in phrases) for (method in Method.values()) {
            val hidden = hideIn(text, phrase, method)
            assertEquals(text, reveal(hidden))
            assertEquals(phrase, getPhrase(hidden))
        }
    }

    @Test
    fun `every byte arrives, in every length`() {
        for (method in Method.values()) for (length in 0 until 300) {
            val text = toBase64(MAGIC + ByteArray(length) { (it * 7 + length).toByte() })
            assertEquals(text, reveal(hideIn(text, "x", method)))
        }
    }

    @Test
    fun `nothing is longer than a message can be`() {
        for ((method, limit) in listOf(Method.DENSE to 743, Method.SAFE to 495, Method.TAGS to 743)) {
            assertTrue(hideIn(create(limit - MAGIC.size), PHRASE, method).length <= MAX_LENGTH)
            assertNull(hide(create(limit - MAGIC.size + 1), PHRASE, method))
        }
    }

    @Test
    fun `parts of a message aren't read as one`() {
        val start = "Encrypted ".length
        for (method in Method.values()) {
            val hidden = hideIn(create(20), PHRASE, method)
            for (end in start until hidden.length - "message".length) {
                assertNotEquals(create(20), reveal(hidden.take(end) + "message"))
            }
            val damaged = hidden.take(start) + hidden.drop(start + 2)
            assertEquals(damaged, reveal(damaged))
        }
        for (content in listOf("", "normal", "Hi \u2764\uFE0F", PHRASE, EMOJIS[3], "a\u200bb")) {
            assertEquals(content, reveal(content))
            assertNull(getPhrase(content))
        }
    }

    @Test
    fun `messages of version 1 0 can be read`() {
        val text = create(300)
        for (phrase in listOf(LOCK, "\u2764\uFE0F", PHRASE)) assertEquals(text, reveal(hideInSelectors(text, phrase)))
        val longer = hideInSelectors(text, "x") + "!"
        assertEquals(longer, reveal(longer))
    }

    @Test
    fun `only the first message counts if there are several`() {
        val copied = "Me: ${hideIn(create(40), PHRASE)}\nBob: ${hideIn(create(50), LOCK)}"
        assertEquals(create(40), reveal(copied))
    }

    @Test
    fun `messages of exchanges are only hidden from the chat if nobody else sees a text`() {
        val request = createRequest(Wanted.REPLY, ByteArray(8))
        assertTrue(isHidden(request))
        for (hidden in Method.values().map { hideIn(request, "x", it) } + hideInSelectors(request, "x")) {
            assertArrayEquals(parse(request)!!.bytes, parse(hidden)!!.bytes)
            assertFalse(isHidden(hidden))
        }
    }

    @Test
    fun `changed characters never crash`() {
        val random = java.util.Random(7)
        val contents = Method.values().flatMap { method -> listOf(PHRASE, LOCK).map { hideIn(create(30), it, method) } } + hideInSelectors(create(30), "x")
        repeat(20_000) {
            val content = StringBuilder(contents[random.nextInt(contents.size)])
            repeat(1 + random.nextInt(4)) {
                if (content.isEmpty()) return@repeat
                val i = random.nextInt(content.length)
                when (random.nextInt(4)) {
                    0 -> content.deleteCharAt(i)
                    1 -> content.insert(i, content[random.nextInt(content.length)])
                    2 -> content.setLength(i + 1)
                    else -> content.setCharAt(i, random.nextInt(0x10000).toChar())
                }
            }
            getPhrase(content.toString())
            parse(content.toString())
        }
    }
}
