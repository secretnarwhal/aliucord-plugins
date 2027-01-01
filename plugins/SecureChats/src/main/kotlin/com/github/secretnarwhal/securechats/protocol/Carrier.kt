package com.github.secretnarwhal.securechats.protocol

// Hides a message in invisible characters behind a text that the sender chose, so the chat isn't full of base64

const val DEFAULT_COVER = "Encrypted message"
const val MAX_COVER = 100

/** In UTF-16 units. Discord doesn't say how it counts, and this is the strictest way */
const val MAX_LENGTH = 2000

private const val LOW_SELECTORS = 0xfe00
private const val HIGH_SELECTORS = 0xe0100

/** Variation selectors: one for each byte */
private fun toSelectors(bytes: ByteArray) = buildString {
    for (byte in bytes) {
        val value = byte.toInt() and 0xff
        appendCodePoint(if (value < 16) LOW_SELECTORS + value else HIGH_SELECTORS + value - 16)
    }
}

/** Returns -1 if it isn't a selector */
private fun toByte(code: Int) = when {
    code >= LOW_SELECTORS && code < LOW_SELECTORS + 16 -> code - LOW_SELECTORS
    isHighSelector(code) -> code - HIGH_SELECTORS + 16
    else -> -1
}

private fun isHighSelector(code: Int) = code >= HIGH_SELECTORS && code < HIGH_SELECTORS + 240

private val HIDDEN_MAGIC = toSelectors(MAGIC)

/** Turns the base64 text of a message into the cover with the message in it. Returns the base64 text if that doesn't fit */
fun hide(text: String, cover: String): String {
    val visible = cleanCover(cover)
    val hidden = visible + toSelectors(fromBase64(text))
    return if (hidden.length <= MAX_LENGTH) hidden else text
}

/** Without what could be a hidden message itself, for example if the cover was copied from one */
private fun cleanCover(cover: String): String {
    val trimmed = cover.trim()
    val visible = buildString {
        var count = 0
        var i = 0
        while (i < trimmed.length && count < MAX_COVER) {
            val code = trimmed.codePointAt(i)
            i += Character.charCount(code)
            if (isHighSelector(code)) continue
            appendCodePoint(code)
            count++
        }
    }
    return visible.ifEmpty { DEFAULT_COVER }
}

/** Returns the base64 text that is hidden in a message, or the message itself if there is none */
fun reveal(content: String): String {
    // The cover can end with a selector of its own, so the start has to be searched for
    val start = content.indexOf(HIDDEN_MAGIC)
    if (start < 0) return content

    val bytes = ByteArray(content.length - start)
    var size = 0
    var i = start
    while (i < content.length) {
        val code = content.codePointAt(i)
        val value = toByte(code)
        if (value < 0) return content
        bytes[size++] = value.toByte()
        i += Character.charCount(code)
    }
    return toBase64(bytes.copyOf(size))
}
