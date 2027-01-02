package com.github.secretnarwhal.securechats.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class TextsTest {
    private fun getLabelOf(
        isOutdated: Boolean = false,
        isWrongTime: Boolean = false,
        isCopy: Boolean = false,
        sharedBy: Long? = null,
    ) = getLabel(getNotes(1_798_761_600_000, isOutdated, isWrongTime, isCopy, sharedBy) { "Mia" })

    @Test
    fun `the label is short unless something matters for trust`() {
        assertEquals("Encrypted", getLabelOf())
        assertEquals("Encrypted · Old key: somebody who stole it could have written this", getLabelOf(isOutdated = true))
        assertTrue(getLabelOf(isWrongTime = true).startsWith("Encrypted · Written on "))
        assertEquals("Encrypted · Shared by Mia · Copy of an earlier message", getLabelOf(isCopy = true, sharedBy = CAROL))
        assertEquals("Encrypted · Shared by somebody in this group", getLabelOf(sharedBy = 0))
    }
}
