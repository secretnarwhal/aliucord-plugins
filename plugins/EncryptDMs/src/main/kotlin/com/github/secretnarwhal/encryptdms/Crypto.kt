package com.github.secretnarwhal.encryptdms

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Wire format shared with PrivateCord's encryptDMs/utils.ts:
 * base64(iv[12] + AES-256-GCM ciphertext + tag[16]), key = PBKDF2-HMAC-SHA256(secret, SALT, 100000).
 *
 * Has no Android dependencies so the unit tests can run on the JVM.
 */
object Crypto {
    // Part of the wire format. Changing it breaks decryption on the desktop side.
    private const val SALT = "vencord-baseconv-v1"
    private const val ITERATIONS = 100_000
    private const val IV_SIZE = 12
    private const val TAG_SIZE = 16

    private val random = SecureRandom()

    // Loops in this file avoid ranges: they compile against Discord's obfuscated copy of
    // kotlin.ranges, which doesn't exist in unit tests.

    // Implemented by hand because Android only ships PBKDF2WithHmacSHA256 from API 26 onwards.
    // The key is exactly one SHA-256 block, so only the first PBKDF2 block is needed.
    fun deriveKey(secret: String): ByteArray {
        require(secret.isNotEmpty()) { "Secret is empty" }

        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(secret.toByteArray(), "HmacSHA256"))
        mac.update(SALT.toByteArray())

        var block = mac.doFinal(byteArrayOf(0, 0, 0, 1))
        val key = block.copyOf()
        repeat(ITERATIONS - 1) {
            block = mac.doFinal(block)
            repeat(key.size) { i -> key[i] = (key[i].toInt() xor block[i].toInt()).toByte() }
        }
        return key
    }

    fun encrypt(text: String, key: ByteArray): String =
        encrypt(text, key, ByteArray(IV_SIZE).also(random::nextBytes))

    internal fun encrypt(text: String, key: ByteArray, iv: ByteArray): String =
        encodeBase64(iv + cipher(Cipher.ENCRYPT_MODE, key, iv).doFinal(text.toByteArray()))

    /** Returns null if [text] isn't an encrypted message or was encrypted with another key. */
    fun decrypt(text: String, key: ByteArray): String? {
        val sealed = decodeBase64(text) ?: return null
        if (sealed.size < IV_SIZE + TAG_SIZE) return null

        return try {
            val plain = cipher(Cipher.DECRYPT_MODE, key, sealed.copyOf(IV_SIZE))
                .doFinal(sealed, IV_SIZE, sealed.size - IV_SIZE)
            Charsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(plain))
                .toString()
        } catch (_: Exception) {
            null
        }
    }

    private fun cipher(mode: Int, key: ByteArray, iv: ByteArray) =
        Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_SIZE * 8, iv))
        }

    // java.util.Base64 needs API 26 and android.util.Base64 isn't available in unit tests.
    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

    private fun encodeBase64(bytes: ByteArray) = buildString {
        var i = 0
        while (i < bytes.size) {
            val available = minOf(3, bytes.size - i)
            var group = 0
            repeat(3) { j ->
                group = (group shl 8) or (if (j < available) bytes[i + j].toInt() and 0xff else 0)
            }
            repeat(4) { j -> append(if (j <= available) ALPHABET[(group shr (18 - 6 * j)) and 63] else '=') }
            i += 3
        }
    }

    // Accepts url-safe and unpadded input, like the desktop plugin.
    private fun decodeBase64(text: String): ByteArray? {
        val out = ByteArrayOutputStream(text.length * 3 / 4)
        var buffer = 0
        var bits = 0
        for (char in text.trim().trimEnd('=')) {
            if (char.isWhitespace()) continue
            val value = when (char) {
                '-' -> 62
                '_' -> 63
                else -> ALPHABET.indexOf(char)
            }
            if (value == -1) return null
            buffer = ((buffer shl 6) or value) and 0xffff
            bits += 6
            if (bits >= 8) {
                bits -= 8
                out.write(buffer shr bits)
            }
        }
        return out.toByteArray()
    }
}
