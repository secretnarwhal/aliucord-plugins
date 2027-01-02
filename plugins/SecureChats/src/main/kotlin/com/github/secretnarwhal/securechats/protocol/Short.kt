package com.github.secretnarwhal.securechats.protocol

import java.util.regex.Pattern

// What messages look like in the chat if they aren't hidden in a phrase: a dot instead of the 8 characters that are always
// the same. Users can write texts that start with a dot too, so only what has exactly the format of a known type counts.

val MAGIC_TEXT = toBase64(MAGIC)

private val SHORT = Pattern.compile("\\.([A-Za-z0-9+/]+)(==)?")

/** Only their length can be checked, so a long word or a path could look like one. Nobody ends those with [MARK] */
private val MARKED_TYPES = listOf(Type.REQUEST, Type.GROUP_HISTORY, Type.ROLES, Type.DEVICES)
private const val MARK = "=="

private val PAIR_TYPES = listOf(Type.INIT, Type.REPLY, Type.CONFIRM, Type.REQUEST, Type.DEVICES)

/** Larger numbers of a key are possible, but nobody gets there */
private fun Reader.hasEpoch() = number(4) in 1L..0xffffL

/** Whether nothing but copies of a group key is left */
private fun Reader.hasCopies() = int(1) * 64 == rest().size

/** Throws or returns false if [bytes] don't have the format of their type. All [types] have one */
private fun isComplete(bytes: ByteArray, types: List<Int>? = null): Boolean {
    val reader = Reader(bytes)
    val isOurs = reader.bytes(MAGIC.size).contentEquals(MAGIC)
    val type = reader.int(1)
    val size = bytes.size - MAGIC.size - 1
    return isOurs && (types == null || type in types) && when (type) {
        Type.TEXT -> size >= 47 && reader.hasEpoch()
        Type.INIT -> size == 1261 && reader.int(1) == 0 && reader.hasEpoch()
        Type.REPLY -> size == 1297 && reader.int(1) < 2 && reader.hasEpoch()
        Type.CONFIRM -> size == 177 && reader.int(1) < 2 && reader.hasEpoch()
        Type.REQUEST -> size == 9 && reader.int(1) in 1..4
        Type.PAIR -> {
            reader.bytes(40)
            isComplete(reader.rest(), PAIR_TYPES)
        }
        Type.GROUP_KEY -> {
            val hasEpoch = reader.hasEpoch()
            reader.bytes(40)
            val members = reader.int(1)
            reader.bytes(members * 8 + 4)
            hasEpoch && members in 1..20 && reader.hasCopies()
        }
        Type.GROUP_SHARE -> {
            reader.bytes(8)
            // A GROUP_KEY without the copies
            val head = reader.bytes(reader.int(1))
            isComplete(concat(head, uint(0, 1)), listOf(Type.GROUP_KEY)) && reader.hasCopies()
        }
        Type.GROUP_HISTORY -> size in 46..45 + 28 * 50 && (size - 45) % 50 == 0
        Type.JOIN -> {
            reader.bytes(8)
            val tags = reader.int(1)
            reader.bytes(tags * 8)
            tags < 20 && isComplete(reader.rest(), listOf(Type.INIT))
        }
        Type.ROLES -> size == 1241
        Type.DEVICES -> size in 29..29 + 23 * 60 && (size - 29) % 60 == 0
        else -> false
    }
}

/** Returns the whole base64 text of a short message, and everything else as it is */
fun expand(content: String): String {
    val match = SHORT.matcher(content)
    if (!match.matches()) return content
    val rest = match.group(1)!!
    val hasMark = content.endsWith(MARK)
    // Words can have the right length and first letters too. Without a digit, a message is posted in the long form
    if (!hasMark && rest.none { it in '0'..'9' }) return content
    var text = MAGIC_TEXT + rest
    while (text.length % 4 != 0) text += "="
    return try {
        val bytes = fromBase64(text)
        val needsMark = bytes[MAGIC.size].toInt() in MARKED_TYPES
        if (isComplete(bytes) && needsMark == hasMark) text else content
    } catch (_: ProtocolException) {
        content
    }
}

/** What to post instead of a base64 [text]. What wouldn't be read again stays long, like types that other versions may not know */
fun shorten(text: String): String {
    if (!text.startsWith(MAGIC_TEXT)) return text
    val short = "." + text.substring(MAGIC_TEXT.length).trimEnd('=')
    return listOf(short, short + MARK).find { expand(it) == text } ?: text
}
