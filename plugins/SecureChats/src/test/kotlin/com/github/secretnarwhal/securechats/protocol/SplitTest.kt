package com.github.secretnarwhal.securechats.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

private const val FENCE = "```"
private const val BOY = "\uD83D\uDC66"
private const val FAMILY = "\uD83D\uDC68\u200D\uD83D\uDC69\u200D\uD83D\uDC67"
private const val THUMB = "\uD83D\uDC4D\uD83C\uDFFD"
private const val FLAG = "\uD83C\uDDE9\uD83C\uDDEA"

private fun getSize(text: String) = text.toByteArray().size

/** A port of split.test.ts */
class SplitTest {
    private fun split(text: String, max: Int = MAX_TEXT_BYTES): List<String> {
        val parts = splitText(text, max)
        for (part in parts) {
            assertTrue("every part fits", getSize(part) <= max)
            assertTrue("no part is empty", part.isNotBlank())
            assertEquals("no surrogate pair is cut", part, String(part.toByteArray()))
        }
        return parts
    }

    private fun a(length: Int) = "a".repeat(length)

    @Test
    fun `texts that fit stay as they are`() {
        for (text in listOf("a", " a\n", a(MAX_TEXT_BYTES), "я".repeat(MAX_TEXT_BYTES / 2), "${FENCE}js\na\n$FENCE")) {
            assertEquals(listOf(text), split(text))
        }
    }

    @Test
    fun `one byte more needs a second part`() = assertEquals(listOf(a(MAX_TEXT_BYTES), "a"), split(a(MAX_TEXT_BYTES + 1)))

    @Test
    fun `the longest texts that Discord allows`() {
        for (text in listOf("a", "я", "あ", "\uD83D\uDE00").flatMap { listOf(it.repeat(2000 / it.length), it.repeat(4000 / it.length)) }) {
            assertEquals(text, split(text).joinToString(""))
        }
        assertEquals(2, split(a(2000)).size)
        assertEquals(3, split("я".repeat(2000)).size)
        assertEquals(3, split(a(4000)).size)
    }

    @Test
    fun `the best place that is near the end is used`() {
        assertEquals(listOf(a(35), "${a(10)}\n${a(10)} ${a(30)}"), split("${a(35)}\n\n${a(10)}\n${a(10)} ${a(30)}", 64))
        assertEquals(listOf("${a(10)}\n\n${a(30)}", "${a(10)} ${a(30)}"), split("${a(10)}\n\n${a(30)}\n${a(10)} ${a(30)}", 64))
        assertEquals(listOf("${a(10)}. ${a(30)}!", "${a(10)} ${a(30)}"), split("${a(10)}. ${a(30)}! ${a(10)} ${a(30)}", 64))
        assertEquals(listOf("${a(10)} ${a(30)}", a(30)), split("${a(10)} ${a(30)} ${a(30)}", 64))
        assertEquals(listOf(a(10), a(60)), split("${a(10)} ${a(60)}", 64))
    }

    @Test
    fun `the indentation of the next line stays`() =
        assertEquals(listOf("- ${a(40)}", "  - ${a(40)}"), split("- ${a(40)}\n  - ${a(40)}", 64))

    @Test
    fun `emojis of several code points stay together`() {
        val england = "\uD83C\uDFF4" + "gbeng".map { String(Character.toChars(0xE0000 + it.code)) }.joinToString("") + "\uDB40\uDC7F"
        for (emoji in listOf("$FAMILY\u200D$BOY", THUMB, "\u2764\uFE0F", FLAG, "1\uFE0F\u20E3", england, "e\u0301")) {
            val text = emoji.repeat(400)
            val parts = split(text)
            assertEquals(text, parts.joinToString(""))
            for (part in parts) assertEquals("$emoji isn't cut", 0, part.length % emoji.length)
        }
    }

    @Test
    fun `a character that is longer than a part is cut, but not inside a code point`() {
        val text = "a" + "\u0301".repeat(200)
        assertEquals(text, split(text, 64).joinToString(""))
    }

    @Test
    fun `code blocks are closed and opened again`() {
        val lines = List(120) { "    const value$it = $it;" }
        val parts = split("Look:\n${FENCE}ts\n${lines.joinToString("\n")}\n$FENCE\nDone")
        assertTrue(parts.size > 1)
        for ((i, part) in parts.withIndex()) {
            assertEquals("one whole block in every part", 3, part.split(FENCE).size)
            if (i > 0) assertTrue(part.startsWith("${FENCE}ts\n    const value"))
            if (i < parts.size - 1) assertTrue(part.endsWith(";\n$FENCE"))
        }
        assertTrue(parts.first().startsWith("Look:\n${FENCE}ts\n"))
        assertTrue(parts.last().endsWith("\n$FENCE\nDone"))
        assertEquals(lines, parts.flatMap { it.lines() }.filter { it.startsWith("    const") })
    }

    @Test
    fun `a code block that ends at the split isn't opened again`() {
        val text = "$FENCE\n${a(56)}\n$FENCE\n${a(20)}"
        assertEquals(listOf("$FENCE\n${a(56)}\n$FENCE", a(20)), split(text, 64))
    }

    @Test
    fun `a code block that is never closed is normal text`() = assertEquals(listOf(FENCE + a(61), a(9)), split(FENCE + a(70), 64))

    @Test
    fun `whitespace never makes an empty part`() {
        assertEquals(listOf("a", "b"), split("a${" ".repeat(500)}b", 64))
        assertEquals(listOf("a", "b"), split("a${"\n".repeat(500)}b", 64))
        assertEquals(listOf("b"), split("${" ".repeat(500)}b", 64).map { it.trim() })
    }

    @Test
    fun `nothing gets lost in random texts`() {
        var seed = 1L
        val random = { max: Int ->
            seed = seed * 48271 % 0x7FFFFFFF
            (seed % max).toInt()
        }
        // Without words that could be the language of a code block, because fences repeat that
        val pieces = listOf(
            "ä", "wörd", " ", "  ", "\n", "\n\n", ". ", "。", "я", "あ", "\uD83D\uDE00", FAMILY, FLAG, THUMB,
            "`", "``", FENCE, "${FENCE}js\n", "\n$FENCE\n", "\t", "x".repeat(50), "\u0301",
        )
        // Only fences have these
        val withoutFences = { text: String -> text.replace(Regex("[\\s`]"), "").replace("js", "") }
        repeat(20_000) {
            val text = "a" + List(1 + random(80)) { pieces[random(pieces.size)] }.joinToString("")
            val parts = split(text, 64 + random(60))
            assertEquals(withoutFences(text), withoutFences(parts.joinToString("")))
        }
    }
}
