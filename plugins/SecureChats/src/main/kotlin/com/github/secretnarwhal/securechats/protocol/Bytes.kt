package com.github.secretnarwhal.securechats.protocol

import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.security.MessageDigest

// This package is a port of the protocol in PrivateCord, which also has its specification: PROTOCOL.md.
// It can't use Discord's or Android's classes, so that it can be tested on a normal JVM.

class ProtocolException(message: String) : Exception(message)

typealias Random = (length: Int) -> ByteArray

/** "PrivDMv2" as base64. Every message of this version starts with that, and Short.kt makes it shorter for the chat */
val MAGIC = byteArrayOf(0x3e, 0xb8.toByte(), 0xaf.toByte(), 0x0c, 0xcb.toByte(), 0xf6.toByte())

fun concat(vararg parts: ByteArray): ByteArray {
    val out = ByteArray(parts.sumOf { it.size })
    var offset = 0
    for (part in parts) {
        part.copyInto(out, offset)
        offset += part.size
    }
    return out
}

fun concat(parts: List<ByteArray>) = concat(*parts.toTypedArray())

/** Big endian */
fun uint(value: Long, length: Int): ByteArray {
    if (length < 8 && value ushr (length * 8) != 0L) throw ProtocolException("Number out of range")
    val out = ByteArray(length)
    repeat(length) { out[length - 1 - it] = (value ushr (it * 8)).toByte() }
    return out
}

/** Ids are unsigned, so the biggest ones are negative here */
fun id(snowflake: Long) = uint(snowflake, 8)

fun compareIds(a: Long, b: Long) = (a xor Long.MIN_VALUE).compareTo(b xor Long.MIN_VALUE)

fun isAfter(a: Long, b: Long?) = b == null || compareIds(a, b) > 0

/** Discord's ids count from 2015 */
private const val DISCORD_EPOCH = 1_420_070_400_000

/** When something with this id was made */
fun getTime(snowflake: Long) = (snowflake ushr 22) + DISCORD_EPOCH

/** The first id of a time */
fun toSnowflake(time: Long) = maxOf(time - DISCORD_EPOCH, 0) shl 22

private const val HEX = "0123456789abcdef"

fun toHex(bytes: ByteArray) = buildString(bytes.size * 2) {
    for (byte in bytes) {
        append(HEX[(byte.toInt() shr 4) and 15])
        append(HEX[byte.toInt() and 15])
    }
}

fun fromHex(hex: String) = ByteArray(hex.length / 2) {
    ((HEX.indexOf(hex[it * 2]) shl 4) or HEX.indexOf(hex[it * 2 + 1])).toByte()
}

/** Throws if it isn't valid */
fun toUtf8(bytes: ByteArray): String = Charsets.UTF_8.newDecoder()
    .onMalformedInput(CodingErrorAction.REPORT)
    .onUnmappableCharacter(CodingErrorAction.REPORT)
    .decode(ByteBuffer.wrap(bytes))
    .toString()

/** In constant time */
fun isEqual(a: ByteArray, b: ByteArray) = MessageDigest.isEqual(a, b)

private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

fun toBase64(bytes: ByteArray) = buildString((bytes.size + 2) / 3 * 4) {
    var i = 0
    while (i < bytes.size) {
        val rest = bytes.size - i
        var block = 0
        repeat(3) { block = (block shl 8) or (if (it < rest) bytes[i + it].toInt() and 0xff else 0) }
        repeat(4) { append(if (it <= rest) ALPHABET[(block shr (18 - 6 * it)) and 63] else '=') }
        i += 3
    }
}

/** Strict, so that there is only one text for the same bytes */
fun fromBase64(text: String): ByteArray {
    if (text.length % 4 != 0) throw ProtocolException("Invalid base64")
    val padding = if (text.endsWith("==")) 2 else if (text.endsWith("=")) 1 else 0
    val out = ByteArray(text.length / 4 * 3 - padding)
    var offset = 0
    var i = 0
    while (i < text.length) {
        var block = 0
        repeat(4) { block = (block shl 6) or maxOf(ALPHABET.indexOf(text[i + it]), 0) }
        repeat(3) { if (offset < out.size) out[offset++] = (block shr (16 - 8 * it)).toByte() }
        i += 4
    }
    if (toBase64(out) != text) throw ProtocolException("Invalid base64")
    return out
}

/** Every function throws if the input is too short */
class Reader(private val input: ByteArray) {
    private var offset = 0

    fun bytes(length: Int): ByteArray {
        if (length < 0 || length > input.size - offset) throw ProtocolException("Message is too short")
        offset += length
        return input.copyOfRange(offset - length, offset)
    }

    fun number(length: Int): Long {
        var value = 0L
        for (byte in bytes(length)) value = (value shl 8) or (byte.toLong() and 0xff)
        return value
    }

    fun int(length: Int) = number(length).toInt()

    fun id() = number(8)

    fun rest() = bytes(input.size - offset)

    /** Everything that was read so far */
    fun done() = input.copyOf(offset)

    fun end() {
        if (offset != input.size) throw ProtocolException("Message is too long")
    }

    fun <T> list(size: Int, read: () -> T): List<T> {
        val out = ArrayList<T>()
        repeat(size) { out.add(read()) }
        return out
    }
}
