package com.github.secretnarwhal.encryptdms

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Test

class CryptoTest {
    private class Vector(val secret: String, val text: String, val encrypted: String)

    // Generated with encrypt() from PrivateCord's encryptDMs/utils.ts. Secret and text are hex.
    private val vectors = javaClass.getResource("/desktop-vectors.txt")!!.readText().trim().lines().map {
        val (secret, text, encrypted) = it.split(" ")
        Vector(unhex(secret), unhex(text), encrypted)
    }

    private fun unhex(hex: String) = String(hex.chunked(2).map { it.toInt(16).toByte() }.toByteArray())

    @Test
    fun decryptsDesktopMessages() {
        assertEquals(15, vectors.size)
        for (vector in vectors) {
            assertEquals(vector.text, Crypto.decrypt(vector.encrypted, Crypto.deriveKey(vector.secret)))
        }
    }

    // With the same IV both sides must produce identical output, so desktop can decrypt ours.
    @Test
    fun encryptsLikeDesktop() {
        for (vector in vectors) {
            val iv = java.util.Base64.getDecoder().decode(vector.encrypted).copyOf(12)
            assertEquals(vector.encrypted, Crypto.encrypt(vector.text, Crypto.deriveKey(vector.secret), iv))
        }
    }

    @Test
    fun usesFreshIv() {
        val key = Crypto.deriveKey("secret")
        assertNotEquals(Crypto.encrypt("hello", key), Crypto.encrypt("hello", key))
    }

    @Test
    fun rejectsAnythingElse() {
        val key = Crypto.deriveKey("secret")
        val encrypted = Crypto.encrypt("hello", key)
        assertNull(Crypto.decrypt(encrypted, Crypto.deriveKey("other")))
        assertNull(Crypto.decrypt((if (encrypted[0] == 'A') "B" else "A") + encrypted.drop(1), key))
        assertNull(Crypto.decrypt("", key))
        assertNull(Crypto.decrypt("just a normal message", key))
        assertNull(Crypto.decrypt("a".repeat(60), key))
        // Messages of SecureChats start with a dot
        assertNull(Crypto.decrypt(".$encrypted", key))
    }

    @Test
    fun acceptsUrlSafeUnpaddedInput() {
        val key = Crypto.deriveKey("secret")
        val encrypted = Crypto.encrypt("hello there", key)
        val urlSafe = encrypted.replace('+', '-').replace('/', '_').trimEnd('=')
        assertEquals("hello there", Crypto.decrypt("  $urlSafe\n", key))
    }
}
