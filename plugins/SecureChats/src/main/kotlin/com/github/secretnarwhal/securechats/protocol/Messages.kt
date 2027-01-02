package com.github.secretnarwhal.securechats.protocol

import java.security.GeneralSecurityException

/** 0x20 and 0x21 were the group keys of versions before 1.2, which had no list of who was let in */
object Type {
    const val TEXT = 0x01
    const val INIT = 0x10
    const val REPLY = 0x11
    const val CONFIRM = 0x12
    const val REQUEST = 0x13
    const val PAIR = 0x22
    const val GROUP_KEY = 0x23
    const val GROUP_SHARE = 0x24
    const val GROUP_HISTORY = 0x25
    const val JOIN = 0x26

    /** Only newer versions read it, and this one hides it */
    const val ROLES = 0x27
    const val DEVICES = 0x30
}

/** What messages are encrypted with. The secret can't be used to get newer keys of the same chat */
interface MessageKey {
    val epoch: Long

    /** Hex */
    val keyId: String
    val secret: ByteArray
}

class Place(val channelId: Long, val senderId: Long)

/** The longest text that fits in a message, in UTF-8 */
const val MAX_TEXT_BYTES = 1446

fun toText(bytes: ByteArray): String {
    val text = toBase64(bytes)
    if (text.length > MAX_LENGTH) throw ProtocolException("Message is too long")
    return text
}

class Parsed(val type: Int, val bytes: ByteArray)

/** Returns null if the text isn't a message of this version. It can be base64, short or invisible */
fun parse(content: String): Parsed? {
    val text = reveal(content)
    if (!text.startsWith(MAGIC_TEXT)) return null
    return try {
        val bytes = fromBase64(text)
        if (bytes.size > MAGIC.size) Parsed(bytes[MAGIC.size].toInt() and 0xff, bytes) else null
    } catch (_: ProtocolException) {
        null
    }
}

/** Whether this is a message of a secure chat, and not of a key exchange */
fun isSecureText(content: String): Boolean {
    val type = parse(content)?.type ?: return false
    return type < 0x10
}

/**
 * Everything that isn't a text is hidden in the chat, also types that don't exist yet.
 * Except in a phrase, because others would see that text without the plugin and the user wouldn't
 */
fun isHidden(content: String): Boolean {
    val message = parse(content)
    return message != null && message.type >= 0x10 && isBare(content)
}

fun header(type: Int) = concat(MAGIC, uint(type.toLong(), 1))

fun startReading(bytes: ByteArray, type: Int): Reader {
    val reader = Reader(bytes)
    if (!reader.bytes(MAGIC.size).contentEquals(MAGIC) || reader.int(1) != type) throw ProtocolException("Wrong type of message")
    return reader
}

private fun keyHeader(key: MessageKey) = concat(uint(key.epoch, 4), fromHex(key.keyId))

// Text

private fun textKey(key: MessageKey, senderId: Long) = derive(key.secret, "message", id(senderId))

private fun textAad(head: ByteArray, place: Place, editedId: Long) =
    concat(head, id(place.channelId), id(place.senderId), id(editedId))

/** [editedId] is the message that this is an edit of */
fun encryptText(text: String, time: Long, key: MessageKey, place: Place, random: Random, editedId: Long = 0): String {
    val head = concat(header(Type.TEXT), keyHeader(key))
    val plain = concat(uint(0, 1), uint(time, 6), text.toByteArray())
    return toText(concat(head, seal(textKey(key, place.senderId), plain, textAad(head, place, editedId), random)))
}

/** Nonce, tag, flags and time */
private const val MIN_SEALED_TEXT = NONCE_BYTES + TAG_BYTES + 1 + 6

class SealedText(val epoch: Long, val keyId: String, val head: ByteArray, val sealed: ByteArray)

fun readText(bytes: ByteArray): SealedText {
    val reader = startReading(bytes, Type.TEXT)
    val epoch = reader.number(4)
    val keyId = toHex(reader.bytes(8))
    val head = reader.done()
    val sealed = reader.rest()
    if (sealed.size < MIN_SEALED_TEXT) throw ProtocolException("Too short")
    return SealedText(epoch, keyId, head, sealed)
}

class DecryptedText(val time: Long, val text: String)

/** Throws if the message wasn't encrypted with this key by this person in this chat */
fun decryptText(bytes: ByteArray, key: MessageKey, place: Place, messageId: Long): DecryptedText {
    val message = readText(bytes)
    val secret = textKey(key, place.senderId)
    val plain = try {
        open(secret, message.sealed, textAad(message.head, place, 0))
    } catch (_: GeneralSecurityException) {
        open(secret, message.sealed, textAad(message.head, place, messageId))
    }
    val reader = Reader(plain)
    // Flags of newer versions
    reader.bytes(1)
    return DecryptedText(reader.number(6), toUtf8(reader.rest()))
}

// Files

private val FILE_MAGIC = byteArrayOf(0x56, 0x43, 0x45, 0x4e, 0x43, 2, 0, 0)
const val FILE_HEADER_BYTES = 20

/** A file is head + seal(key, time as 6 bytes + length of meta as 2 bytes + meta + file, aad) */
class FileKey(val head: ByteArray, val key: ByteArray, val aad: ByteArray)

fun startFile(key: MessageKey, place: Place): FileKey {
    val head = concat(FILE_MAGIC, keyHeader(key))
    return FileKey(head, derive(key.secret, "file", id(place.senderId)), concat(head, id(place.channelId), id(place.senderId)))
}

class FileHeader(val epoch: Long, val keyId: String)

/** Returns null if the file isn't of this version */
fun readFileHeader(head: ByteArray): FileHeader? {
    if (head.size < FILE_HEADER_BYTES || !head.copyOf(FILE_MAGIC.size).contentEquals(FILE_MAGIC)) return null
    val reader = Reader(head.copyOfRange(FILE_MAGIC.size, FILE_HEADER_BYTES))
    return FileHeader(reader.number(4), toHex(reader.bytes(8)))
}

/** [meta] is JSON with the filename and mimeType */
class FileContent(val time: Long, val meta: String, val bytes: ByteArray)

fun sealFile(file: FileKey, content: FileContent, random: Random): ByteArray {
    val meta = content.meta.toByteArray()
    if (meta.size > 0xffff) throw ProtocolException("The name is too long")
    val plain = concat(uint(content.time, 6), uint(meta.size.toLong(), 2), meta, content.bytes)
    return concat(file.head, seal(file.key, plain, file.aad, random))
}

fun openFile(file: FileKey, sealed: ByteArray): FileContent {
    val reader = Reader(open(file.key, sealed.copyOfRange(FILE_HEADER_BYTES, sealed.size), file.aad))
    val time = reader.number(6)
    return FileContent(time, toUtf8(reader.bytes(reader.int(2))), reader.rest())
}

// Requests to post something again

object Wanted {
    const val REPLY = 1
    const val CONFIRM = 2
    const val GROUP_KEY = 3
    const val DEVICE_KEY = 4
}

class Request(val wanted: Int, val id: ByteArray)

fun createRequest(wanted: Int, wantedId: ByteArray) = toText(concat(header(Type.REQUEST), uint(wanted.toLong(), 1), wantedId))

fun readRequest(bytes: ByteArray): Request {
    val reader = startReading(bytes, Type.REQUEST)
    return Request(reader.int(1), reader.bytes(8)).also { reader.end() }
}
