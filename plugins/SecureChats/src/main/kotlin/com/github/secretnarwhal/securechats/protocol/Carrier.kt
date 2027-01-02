package com.github.secretnarwhal.securechats.protocol

// Hides a message in invisible characters inside of a phrase that the sender chose, so the chat isn't full of base64.
// Discord can remove invisible characters, so Delivery compares what arrived

/** In UTF-16 units. Discord doesn't say how it counts, and this is the strictest way */
const val MAX_LENGTH = 2000

/** Not one after the other, because right-to-left marks and deprecated characters are in between */
private val ZERO_WIDTH = listOf(0x200b, 0x200c, 0x200d, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064)

/** In the order in which they are tried */
enum class Method(val symbols: List<Int>, val bits: Int) {
    DENSE(ZERO_WIDTH, 3),
    SAFE(ZERO_WIDTH.take(4), 2),
    TAGS(List(64) { 0xe0020 + it }, 6),
    ;

    /** It ends with a whole symbol in all of them */
    val magic = toSymbols(MAGIC, this)
}

/** The highest bits first, and zeros at the end */
private fun toSymbols(bytes: ByteArray, method: Method) = buildString {
    val bits = method.bits
    var buffer = 0
    var count = 0
    for (byte in bytes) {
        buffer = (buffer shl 8) or (byte.toInt() and 0xff)
        count += 8
        while (count >= bits) {
            count -= bits
            appendCodePoint(method.symbols[buffer shr count])
            buffer = buffer and ((1 shl count) - 1)
        }
    }
    if (count > 0) appendCodePoint(method.symbols[buffer shl (bits - count)])
}

/** Looks empty, but isn't a space, so it isn't cut off at the end of a message */
private const val BLANK = "\u2800"

/** Whether there is no place inside of the phrase, like in a single emoji. The message is behind it then */
fun isSingle(phrase: String) = ' ' !in phrase

/** Returns null if it doesn't fit. The [text] has to be base64 */
fun hide(text: String, phrase: String, method: Method): String? {
    val padded = if (isSingle(phrase)) "$phrase $BLANK" else phrase
    val place = padded.indexOf(' ') + 1
    val content = padded.substring(0, place) + toSymbols(fromBase64(text), method) + padded.substring(place)
    return content.takeIf { it.length <= MAX_LENGTH }
}

private class Found(val text: String, val start: Int, val end: Int)

private fun find(content: String): Found? {
    val method = Method.values().find { it.magic in content } ?: return null
    val start = content.indexOf(method.magic)
    val bytes = ByteArray(content.length - start)
    var size = 0
    var buffer = 0
    var count = 0
    var end = start
    while (end < content.length) {
        val code = content.codePointAt(end)
        val value = method.symbols.indexOf(code)
        if (value < 0) break
        end += Character.charCount(code)
        buffer = (buffer shl method.bits) or value
        count += method.bits
        if (count < 8) continue
        count -= 8
        bytes[size++] = (buffer shr count).toByte()
        buffer = buffer and ((1 shl count) - 1)
    }
    // Something is missing or was added
    if (count >= method.bits || buffer != 0) return null
    return Found(toBase64(bytes.copyOf(size)), start, end)
}

private fun findHidden(content: String) = find(content)?.text ?: findSelectors(content)

/**
 * Returns the whole base64 text of a message that is hidden or short, and everything else as it is. So the same message is
 * always the same text
 */
fun reveal(content: String): String = findHidden(content) ?: expand(content)

/** Whether nothing is around a message, so others see random letters */
fun isBare(content: String) = findHidden(content) == null

/** The phrase that a message is hidden in */
fun getPhrase(content: String): String? {
    val found = find(content) ?: return null
    val rest = content.substring(found.end)
    return (content.substring(0, found.start) + if (rest == BLANK) "" else rest).trim()
}

// Variation selectors: one for each byte, behind the phrase. Discord removes them, so this is only for reading what version 1.0 sent

private const val LOW_SELECTORS = 0xfe00
private const val HIGH_SELECTORS = 0xe0100

private fun toSelectors(bytes: ByteArray) = buildString {
    for (byte in bytes) {
        val value = byte.toInt() and 0xff
        appendCodePoint(if (value < 16) LOW_SELECTORS + value else HIGH_SELECTORS + value - 16)
    }
}

private val SELECTOR_MAGIC = toSelectors(MAGIC)

private fun findSelectors(content: String): String? {
    // The phrase can end with a selector of its own, so the start has to be searched for
    val start = content.indexOf(SELECTOR_MAGIC)
    if (start < 0) return null

    val bytes = ByteArray(content.length - start)
    var size = 0
    var i = start
    while (i < content.length) {
        val code = content.codePointAt(i)
        val value = when (code) {
            in LOW_SELECTORS until LOW_SELECTORS + 16 -> code - LOW_SELECTORS
            in HIGH_SELECTORS until HIGH_SELECTORS + 240 -> code - HIGH_SELECTORS + 16
            else -> return null
        }
        bytes[size++] = value.toByte()
        i += Character.charCount(code)
    }
    return toBase64(bytes.copyOf(size))
}

/** Only for tests */
fun hideInSelectors(text: String, phrase: String) = phrase + toSelectors(fromBase64(text))
