package com.github.secretnarwhal.securechats.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

private fun character(vararg codes: Int) = codes.joinToString("") { String(Character.toChars(it)) }

private val WAVE = character(0x1f44b)

// Each of these is shown as one character
private val EMOJIS = listOf(
    character(0x1f512),
    character(0x2764, 0xfe0f),
    character(0x31, 0xfe0f, 0x20e3),
    character(0x1f469, 0x200d, 0x1f4bb),
    character(0x1f44d, 0x1f3fd),
    character(0x1f1e8, 0x1f1ed),
    character(0x1f3f4, 0xe0067, 0xe0062, 0xe0065, 0xe006e, 0xe0067, 0xe007f),
    character(0x1f468, 0x200d, 0x1f469, 0x200d, 0x1f467, 0x200d, 0x1f466),
    "<:blob:123456789012345678>",
    "<a:blob:123456789012345678>",
)

/** A port of the second half of carrier.test.ts */
class PhrasesTest {
    private fun create(length: Int) = toBase64(MAGIC + createRandom("carrier")(length))

    @Test
    fun `messages survive in every phrase that is allowed`() {
        val text = create(200)
        val persian = "\u0645\u06CC\u200C\u062E\u0648\u0627\u0647\u0645 \u0628\u0631\u0648\u0645"
        val others = listOf(DEFAULT_PHRASE, "gone fishing $WAVE again", persian, "\u6697\u53F7\u5316")
        for (phrase in EMOJIS + EMOJIS.map { "$it hi" } + EMOJIS.map { "hi $it" } + others) {
            assertNull(phrase, getPhraseProblem(phrase))
            assertEquals(phrase, cleanPhrase(phrase))
            for (method in Method.values()) {
                val hidden = hide(text, phrase, method)!!
                assertNotEquals(text, hidden)
                assertEquals(text, reveal(hidden))
                assertEquals(phrase, getPhrase(hidden))
                assertEquals(hidden, hidden.trim())
            }
        }
    }

    @Test
    fun `phrases that don't work are refused`() {
        val refused = listOf(
            "", "  ", "\u200b", "\u2800", "\u3164 \u2800", "a".repeat(MAX_PHRASE + 1), "@everyone hi", "hi @Here", "@silent hi",
            "<@123456789012345678>", "hi <@&123456789012345678>", "<#123456789012345678> hi", "</help:123456789012345678>",
            "<t:1798761600:R>", "**bold** text", "`code` text", "```code```", "||spoiler|| x", "~~no~~ x", "a_b c", "back\\slash",
            "https://example.com x", "see www.example.com", "discord.gg/abc hi", ":wave: hi", "/shrug hi", "!help me", "+:wave",
            "# title", "> quote", ">>> quote", "- item", "-# small", "1. one", ".help me", "s/a/b", "\$buy it", create(40),
            "a".repeat(40), hide(create(40), "**x** y", Method.DENSE)!!,
        )
        for (phrase in refused) {
            val problem = getPhraseProblem(phrase)
            assertNotNull(phrase, problem)
            assertTrue(problem!!.length < 60)
        }
        val allowed = listOf(
            "...", "Hi :)", "love <3", "8:30:15", "It's fine, really!", "100%", "a - b", "hi~", "[busy]", "@home today", "What?",
        )
        for (phrase in allowed) assertNull(phrase, getPhraseProblem(phrase))
        assertEquals("Already in the list", getPhraseProblem(" hi  there ", listOf("x", "hi there")))
    }

    @Test
    fun `a phrase that was copied from a hidden message doesn't bring that one along`() {
        for (method in Method.values()) {
            for (phrase in listOf(WAVE, DEFAULT_PHRASE)) {
                val copied = cleanPhrase(hide(create(40), phrase, method)!!)
                assertEquals(create(100), reveal(hide(create(100), copied, method)!!))
                assertNull(getPhraseProblem(copied))
                assertEquals(phrase, copied.replace(" \u2800", ""))
            }
        }
        assertEquals("hi there", cleanPhrase(hideInSelectors(create(40), "hi there")).filter { it !in '\ufe00'..'\ufe0f' })
    }

    @Test
    fun `phrases take turns`() {
        val phrases = listOf("a", "b", "", "b", "c", "@everyone")
        assertEquals(listOf("a", "b", "c"), getValidPhrases(phrases))
        val inOrder = PhraseSettings(phrases = phrases)
        assertEquals(listOf("a", "b", "c", "a", "a"), listOf(null, "a", "b", "c", "gone").map { getNextPhrases(inOrder, it).first() })

        var last: String? = null
        val counts = HashMap<String, Int>()
        repeat(600) {
            val phrase = getNextPhrases(PhraseSettings(phrases = phrases, isShuffled = true), last).first()
            assertNotEquals(last, phrase)
            counts[phrase] = (counts[phrase] ?: 0) + 1
            last = phrase
        }
        assertTrue(counts.size == 3 && counts.values.all { it > 120 })
        assertEquals(listOf("a"), getNextPhrases(PhraseSettings(phrases = listOf("a"), isShuffled = true), "a"))
    }

    @Test
    fun `the line in the menu says what is used`() {
        assertEquals("Off", describePhrases(PhraseSettings(isOn = false)))
        assertEquals(DEFAULT_PHRASE, describePhrases(PhraseSettings(phrases = listOf("@everyone"))))
        assertEquals("hi", describePhrases(PhraseSettings(phrases = listOf("hi", ""))))
        assertEquals("2 phrases", describePhrases(PhraseSettings(phrases = listOf("hi", "b"))))
    }
}
