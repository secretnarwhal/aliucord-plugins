package com.github.secretnarwhal.securechats.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

private const val RAW = "PrivDMv2AQAAAAEAO6GXC2NaEgJM"

class TextsTest {
    private fun open(isOutdated: Boolean = false, isWrongTime: Boolean = false, isCopy: Boolean = false, sharedBy: Long? = null) =
        ReadResult.Text("secret", 0, 4, "k", isOutdated, isWrongTime, isCopy, sharedBy)

    private fun describe(
        content: String = RAW,
        result: ReadResult? = open(),
        files: List<DetailsFile> = emptyList(),
        openedFiles: List<Decrypted> = emptyList(),
        isVerified: Boolean = false,
        isCurrentKey: Boolean = true,
        partner: String? = "Bob",
    ) = describeDetails(
        DetailsInput(content, result, false, files, openedFiles, DetailsSender("Bob", false, isVerified), isCurrentKey, partner) { "user $it" },
    )

    private fun file(state: FileState) = listOf(DetailsFile("a.vcenc", 1500, state))

    private fun getTitle(content: String, files: List<DetailsFile> = emptyList()) = describe(content, null, files).summary.title

    @Test
    fun `the label only says more if that matters for trust`() {
        assertEquals("Encrypted", getLabel(open()))
        assertEquals("Encrypted", getLabel(open(sharedBy = BOB)))
        for (unusual in listOf(open(isOutdated = true), open(isWrongTime = true), open(isCopy = true))) {
            assertEquals("Encrypted · See details", getLabel(unusual))
        }
    }

    @Test
    fun `a text and its files have one label`() {
        val unusual = getLabel(open(isOutdated = true))
        assertEquals("Encrypted", joinLabels(listOf("Encrypted", "Encrypted")))
        assertEquals("Encrypted · See details", joinLabels(listOf("Encrypted", unusual, "Encrypted")))
        assertEquals(PASSWORD_ONLY, joinLabels(listOf(PASSWORD_ONLY, "Encrypted")))
        assertEquals("Not encrypted, Encrypted", joinLabels(listOf(PLAIN, "Encrypted")))
    }

    @Test
    fun `details say who can read a message and what Discord has`() {
        val details = describe()
        assertEquals("Encrypted", details.summary.title)
        assertTrue(details.summary.text.startsWith("Only you and Bob can read this"))
        assertTrue("let into this secure chat" in describe(partner = null).summary.text)
        assertEquals(RAW, details.raw)
        assertNull(details.phrase)
        assertEquals(emptyList<String>(), details.notes)
        val hidden = describe(hide(RAW, "Encrypted message", Method.DENSE)!!)
        assertEquals("Encrypted message", hidden.phrase)
        assertEquals(RAW, hidden.raw)
        assertTrue(hidden.rows.none { "secret" in it.value })

        // Messages without a phrase are shown as they are, and nobody sees one there
        val text = encryptText("x", 0, GroupKey(1, "0123456789abcdef", ByteArray(32), 0), Place(GROUP, BOB), createRandom("x"))
        for (content in listOf(text, shorten(text))) {
            val bare = describe(content)
            assertEquals(content, bare.raw)
            assertNull(bare.phrase)
            assertTrue("random letters" in bare.rows.last().value)
        }
    }

    @Test
    fun `nothing unencrypted is called encrypted`() {
        assertEquals("Not encrypted", getTitle("hello"))
        assertEquals("hello", describe("hello", null).raw)
        assertEquals("Not encrypted", getTitle(""))
        assertEquals("Not encrypted", getTitle("", file(FileState.PLAIN)))
        // Only the name looks encrypted
        assertEquals("Not opened here", getTitle("", file(FileState.SEALED)))
        assertEquals("Encrypted", getTitle("", file(FileState.OPENED)))
        assertEquals("Not encrypted", getTitle("hello", file(FileState.OPENED)))
        assertTrue("files aren't encrypted" in describe(files = file(FileState.PLAIN)).notes.single())
        assertEquals("File, 1.5 KB", describe(files = file(FileState.OPENED)).files.single().label)
    }

    @Test
    fun `details explain everything that matters for trust`() {
        fun of(text: ReadResult.Text, isCurrentKey: Boolean = true) = describe(result = text, isVerified = true, isCurrentKey = isCurrentKey)
        assertEquals("Bob, verified", of(open()).rows.first().value)
        assertEquals("Bob, verified now. This has an older key", of(open(), false).rows.first().value)
        assertTrue("stole that old key" in of(open(isOutdated = true)).notes.single())
        assertFalse("verified" in of(open(isOutdated = true)).rows.first().value)
        assertTrue("isn't when Discord says" in of(open(isWrongTime = true)).notes.single())
        assertTrue(of(open(sharedBy = 7)).notes.single().startsWith("user 7 shared"))
        assertTrue(of(open(sharedBy = 0)).notes.single().startsWith("Somebody in this group shared"))
        assertTrue("already in this chat" in of(open(isCopy = true)).notes.single())
        for (problem in Problem.values()) {
            val details = describe(result = ReadResult.Failed(problem))
            assertNotEquals(Tone.GOOD, details.summary.tone)
            assertEquals(emptyList<Row>(), details.rows)
        }
    }
}
