package com.github.secretnarwhal.securechats.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

private val TYPES = listOf(
    Type.TEXT, Type.INIT, Type.REPLY, Type.CONFIRM, Type.REQUEST, Type.PAIR, Type.GROUP_KEY, Type.GROUP_SHARE, Type.GROUP_HISTORY, Type.JOIN,
    Type.ROLES, Type.DEVICES,
)

/** These don't have much that can be checked */
private val MARKED = listOf(Type.REQUEST, Type.GROUP_HISTORY, Type.ROLES, Type.DEVICES)

/** A port of short.test.ts */
class ShortTest {
    private val vectors = Json.parse(javaClass.getResourceAsStream("/vectors.json")!!.reader().readText())
    private val random = createRandom("short")
    private val key = GroupKey(7, "0123456789abcdef", random(32), 1)

    private fun isMarked(text: String) = parse(text)!!.type in MARKED

    /** At least one of each type, and the shortest and longest ones */
    private fun createMessages(): List<String> {
        val messages = vectors["short"].list().map { it.text("message") }.toMutableList()
        for (length in (0..10) + (359..MAX_TEXT_BYTES step 359) + MAX_TEXT_BYTES) {
            messages += encryptText("x".repeat(length), 0, key, Place(GROUP, ALICE), random)
        }
        val init = createInit(Chat(GROUP, ALICE, 0), null, random).init
        for (count in 0 until MAX_MEMBERS) {
            val memberIds = List(count) { BOB + it }
            val dmKeys = memberIds.associateWith { key }
            val created = createGroupKey(GROUP, ALICE, memberIds, memberIds, dmKeys, null, random)
            messages += created.text
            for (keys in listOf(emptyMap(), dmKeys)) messages += shareGroupKey(GROUP, ALICE, created.session, keys)
            messages += toText(createJoin(GROUP, ALICE, key.keyId, init, dmKeys))
        }
        for (count in 1..MAX_HISTORY) messages += createHistory(GROUP, ALICE, BOB, key, List(count) { key }, random)
        val entry = Entry(EntryKind.READ_ONLY, false, key.epoch, key.keyId, NO_KEY_ID, 1, key.secret)
        for (count in 0..MAX_ENTRIES) messages += createDevicesMessage(random(32), ALICE, GROUP, List(count) { entry }, random)
        for (wanted in 1..4) {
            val text = createRequest(wanted, random(8))
            messages += text
            messages += createPair(ALICE, BOB, parse(text)!!.bytes)
        }
        messages += toText(concat(header(Type.ROLES), random(1241)))
        return messages
    }

    @Test
    fun `the short forms are the ones of the vectors`() {
        for (vector in vectors["short"].list()) {
            val message = vector.text("message")
            val content = vector.text("content")
            assertEquals(content, shorten(message))
            assertArrayEquals(fromBase64(message), parse(content)!!.bytes)
        }
        assertEquals(TYPES.toSet(), vectors["short"].list().map { parse(it.text("content"))!!.type }.toSet())
        assertTrue(vectors["notShort"].list().size > 9)
        for (content in vectors["notShort"].list()) assertNormal(content.text())
    }

    @Test
    fun `the short form of every message is the same message`() {
        for (text in createMessages()) {
            val short = shorten(text)
            assertEquals("." + text.drop(8).trimEnd('=') + if (isMarked(text)) "==" else "", short)
            assertEquals(short, shorten(short))
            assertEquals(text, expand(short))
            assertEquals(text, expand(text))
            assertEquals(text, reveal(short))
            assertEquals(isHidden(text), isHidden(short))
            assertEquals(isSecureText(text), isSecureText(short))
            assertTrue(isBare(text) && isBare(short))
            val hidden = hide(text, "\uD83D\uDC4B", Method.DENSE) ?: continue
            assertFalse(isBare(hidden))
            assertEquals(hidden, shorten(hidden))
        }
    }

    @Test
    fun `versions that don't know a type would show it, so that one isn't short`() {
        for (type in listOf(0x02, 0x14, 0x20, 0x21, Type.ROLES, 0x28, 0x40, 0xff)) {
            val text = toBase64(concat(header(type), random(if (type == Type.ROLES) 1240 else 100)))
            assertEquals(text, shorten(text))
            assertEquals(type, parse(text)!!.type)
            val short = "." + text.drop(8).trimEnd('=')
            assertEquals(short, expand(short))
        }
        val word = "PrivDMv2AQAA" + "a".repeat(60)
        assertEquals(Type.TEXT, parse(word)!!.type)
        assertEquals(word, shorten(word))
        // Nor one that others couldn't tell from a text
        val text = encryptText("x", 0, GroupKey(65536, key.keyId, key.secret, 1), Place(GROUP, ALICE), random)
        assertEquals(text, shorten(text))
    }

    private fun assertNormal(content: String) {
        assertEquals(content, expand(content))
        assertNull(content, parse(content))
        assertFalse(content, isHidden(content) || isSecureText(content))
    }

    @Test
    fun `what people write is never taken for a message`() {
        val texts = listOf(
            "", ".", "..", "...", ".hidden", ".gitignore", ".config/Vencord/settings", "./run", "../../etc/passwd", ".com", ".5", ".+1", "./.",
            ".=", ".==", ".help", ".play never gonna give you up", ".AQAA", ".EA", ".EwE", ".EwThatIsSoLong", ".EwFinallyWeMadeIt",
            ".EwEwEwEwEwEwEw", ".IgnoreThis", ".MAVEN/repository/com/example/projects/sr", "." + "M".repeat(40), ".Jesus", ".JavaScript",
            "PrivDMv2", ".PrivDMv2", ".PrivDMv2AQAAAAEBI0VniavN72UOsvF2t4fmCRfWS9BdAHSbQ0cRWOtpC+vNkxg7TD4KyhU9ToVNRQI", "a".repeat(2000),
        )
        for (text in texts) assertNormal(text)
        for (letter in "AEIMQgw0/+x") for (length in 1 until 2000) assertNormal("." + letter.toString().repeat(length))
        for (start in listOf("AQ", "AQA", "EA", "EQ", "Eg", "Ew", "EwE", "Ig", "Iw", "IwAAAAE", "JA", "JQ", "Jg", "MA")) {
            for (filling in listOf("A", "a", "Wow", "no/")) {
                val text = start + filling.repeat(2000)
                for (length in 1 until 2000) assertNormal("." + text.take(length))
            }
        }
    }

    @Test
    fun `words never have the format of a message, whatever their length and first letters are`() {
        val letters = ('A'..'Z') + ('a'..'z')
        fun isLetter(char: Char) = char in letters
        fun createWord(length: Int) = random(length).map { letters[(it.toInt() and 0xff) % letters.size] }.joinToString("")
        val bodies = createMessages().map { shorten(it).drop(1).trimEnd('=') }
        for (body in bodies.distinctBy { it.length to it.takeWhile(::isLetter).take(12) }) {
            val start = body.takeWhile(::isLetter).take(12)
            for (length in 0..start.length) {
                fun assertWord(rest: String) = assertNormal("." + (start.take(length) + rest).take(body.length))
                repeat(5) { assertWord(createWord(body.length)) }
                for (letter in if (length % 4 == 0) letters else "AMQgw".toList()) assertWord(letter.toString().repeat(body.length))
            }
            // As similar as it gets: only the digits and signs are different
            assertNormal("." + body.map { if (isLetter(it)) it else 'x' }.joinToString(""))
        }
    }

    @Test
    fun `random texts are never taken for a message`() {
        fun number(max: Int) = Reader(random(2)).int(2) % max
        for (i in 0 until 20_000) {
            // Also what only differs in the type from a real one
            val bytes = random(1 + if (i % 5 != 0) number(80) else number(1480))
            if (i % 2 != 0) bytes[0] = TYPES[number(TYPES.size)].toByte()
            assertNormal("." + toBase64(bytes).trimEnd('='))
        }
    }

    @Test
    fun `nothing that differs from a short message counts`() {
        for (text in createMessages()) {
            val short = shorten(text)
            val changed = listOf(
                short.drop(1), " $short", "$short ", "$short\n", "$short\r", "$short\u0085", ".$short", "$short=", "$short.", "${short}A", ">$short",
                "$short!", short.take(40) + " " + short.drop(40), short.take(9) + "-" + short.drop(10), short.take(9) + "_" + short.drop(10),
                if (isMarked(text)) short.dropLast(2) else "$short==", short.dropLast(1),
            )
            for (content in changed) {
                // A text can have any length, so without its end it is one that can't be opened
                val isCut = parse(text)!!.type == Type.TEXT && content.startsWith(".AQAA") && content.length > 64 &&
                    content.drop(1).all { it.isLetterOrDigit() || it in "+/" }
                if (!isCut) assertNormal(content)
            }
        }
    }
}
