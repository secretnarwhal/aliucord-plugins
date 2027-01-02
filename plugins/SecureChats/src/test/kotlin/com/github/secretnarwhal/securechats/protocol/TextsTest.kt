package com.github.secretnarwhal.securechats.protocol

import org.junit.Assert.assertEquals
import org.junit.Test

class TextsTest {
    private fun getNotesOf(
        isOutdated: Boolean = false,
        isWrongTime: Boolean = false,
        isCopy: Boolean = false,
        sharedBy: Long? = null,
    ) = getNotes(isOutdated, isWrongTime, isCopy, sharedBy) { "Mia" }

    @Test
    fun `the label is short, and the details say what matters for trust`() {
        assertEquals("Encrypted", getLabel(getNotesOf()))
        assertEquals("Encrypted · See details", getLabel(getNotesOf(isOutdated = true)))
        assertEquals(listOf("Old key: somebody who stole it could have written this"), getNotesOf(isOutdated = true))
        assertEquals(listOf("Wrong time: Discord shows a different one"), getNotesOf(isWrongTime = true))
        assertEquals(listOf("Shared by Mia", "Copy of an earlier message"), getNotesOf(isCopy = true, sharedBy = CAROL))
        assertEquals(listOf("Shared by somebody in this group"), getNotesOf(sharedBy = 0))
    }

    @Test
    fun `a text and its files have one label`() {
        val unusual = getLabel(getNotesOf(isOutdated = true))
        assertEquals("Encrypted", joinLabels(listOf("Encrypted", "Encrypted")))
        assertEquals("Encrypted · See details", joinLabels(listOf("Encrypted", unusual, "Encrypted")))
        assertEquals(PASSWORD_ONLY, joinLabels(listOf(PASSWORD_ONLY, "Encrypted")))
        assertEquals("Not encrypted, Encrypted", joinLabels(listOf(PLAIN, "Encrypted")))
    }

    @Test
    fun `the details only have a key number if there is a key`() {
        assertEquals("Key number: 4", describeEncrypted(false, 4, 0, emptyList()).facts.first())
        assertEquals(listOf("Key number: 4"), describeFailed("No key", 4).facts)
        assertEquals(emptyList<String>(), describeFailed("No key").facts)
        assertEquals(Tone.WARNING, describePlain(false).status.tone)
    }
}
