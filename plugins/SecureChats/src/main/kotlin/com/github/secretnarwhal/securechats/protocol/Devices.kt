package com.github.secretnarwhal.securechats.protocol

import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator
import org.bouncycastle.crypto.params.KeyParameter

private const val IS_VERIFIED = 1
const val MAX_ENTRIES = 23

enum class EntryKind(val number: Int) { CURRENT(1), READ_ONLY(2) }

/** A key for a linked device or a backup */
class Entry(
    val kind: EntryKind,
    val isVerified: Boolean,
    override val epoch: Long,
    override val keyId: String,
    /** The key that it replaced, zeros if there was none */
    val previous: String,
    /** When it was replaced, 0 for the current one */
    val until: Long,
    /** The root of a current 1:1 key. Of old keys and those of groups only what is needed to read messages */
    override val secret: ByteArray,
) : MessageKey

/** [partnerId] is 0 for groups */
class TransferChat(val channelId: Long, val partnerId: Long, val entries: List<Entry>)

/** Everything that another device needs, or that a backup has */
class Transfer(
    /** A backup has none, so that an old backup can't read newer keys */
    val linkKey: ByteArray?,
    val userId: Long,
    val time: Long,
    val chats: List<TransferChat>,
)

private fun writeEntry(entry: Entry) = concat(
    uint(entry.kind.number.toLong(), 1),
    uint(if (entry.isVerified) 1 else 0, 1),
    uint(entry.epoch, 4),
    fromHex(entry.keyId),
    fromHex(entry.previous),
    uint(entry.until, 6),
    entry.secret,
)

private fun readEntry(reader: Reader): Entry {
    val kind = when (reader.int(1)) {
        EntryKind.CURRENT.number -> EntryKind.CURRENT
        EntryKind.READ_ONLY.number -> EntryKind.READ_ONLY
        else -> throw ProtocolException("Invalid key")
    }
    val flags = reader.int(1)
    val epoch = reader.number(4)
    if (flags > IS_VERIFIED || epoch < 1) throw ProtocolException("Invalid key")
    val keyId = toHex(reader.bytes(8))
    val previous = toHex(reader.bytes(8))
    return Entry(kind, flags == IS_VERIFIED, epoch, keyId, previous, reader.number(6), reader.bytes(32))
}

private fun deviceKey(linkKey: ByteArray, userId: Long, channelId: Long) =
    derive(checkLinkKey(linkKey), "devices", concat(id(userId), id(channelId)))

/** Gives keys of a chat to the user's other devices, in that chat */
fun createDevicesMessage(linkKey: ByteArray, userId: Long, channelId: Long, entries: List<Entry>, random: Random): String {
    if (entries.size > MAX_ENTRIES) throw ProtocolException("Too many keys")
    val head = header(Type.DEVICES)
    val plain = concat(uint(entries.size.toLong(), 1), concat(entries.map { writeEntry(it) }))
    return toText(concat(head, seal(deviceKey(linkKey, userId, channelId), plain, head, random)))
}

/** Throws if it isn't from a linked device */
fun openDevicesMessage(bytes: ByteArray, linkKey: ByteArray, userId: Long, channelId: Long): List<Entry> {
    val message = startReading(bytes, Type.DEVICES)
    val head = message.done()
    val reader = Reader(open(deviceKey(linkKey, userId, channelId), message.rest(), head))
    return reader.list(reader.int(1)) { readEntry(reader) }.also { reader.end() }
}

fun writeTransfer(transfer: Transfer): ByteArray {
    val chats = transfer.chats.map { chat ->
        concat(
            id(chat.channelId),
            id(chat.partnerId),
            uint(chat.entries.size.toLong(), 2),
            concat(chat.entries.map { writeEntry(it) }),
        )
    }
    return concat(
        uint(1, 1),
        transfer.linkKey ?: NO_KEY,
        id(transfer.userId),
        uint(transfer.time, 6),
        uint(chats.size.toLong(), 2),
        concat(chats),
        // Passwords, which this plugin doesn't have
        uint(0, 2),
    )
}

fun readTransfer(bytes: ByteArray): Transfer {
    val reader = Reader(bytes)
    if (reader.int(1) != 1) throw ProtocolException("Made by a newer version")
    val linkKey = reader.bytes(32).takeUnless { isEqual(it, NO_KEY) }
    val userId = reader.id()
    val time = reader.number(6)
    val chats = reader.list(reader.int(2)) {
        TransferChat(reader.id(), reader.id(), reader.list(reader.int(2)) { readEntry(reader) })
    }
    // Passwords of other plugins: kind, id and text
    reader.list(reader.int(2)) {
        reader.bytes(1 + 8)
        reader.bytes(reader.int(2))
    }
    reader.end()
    return Transfer(linkKey, userId, time, chats)
}

// QR codes

private const val QR_TYPE = 0x40
private const val QR_DATA_BYTES = 700
private const val MAX_QR_AGE = 10 * 60 * 1000L

/** The texts of the QR codes, which are shown one after the other */
fun createQrCodes(transfer: ByteArray): List<String> {
    val total = (transfer.size + QR_DATA_BYTES - 1) / QR_DATA_BYTES
    val head = concat(MAGIC, uint(QR_TYPE.toLong(), 1), sha256(transfer).copyOf(8))
    return List(total) {
        val part = transfer.copyOfRange(it * QR_DATA_BYTES, minOf((it + 1) * QR_DATA_BYTES, transfer.size))
        toBase64(concat(head, uint(it.toLong(), 2), uint(total.toLong(), 2), part))
    }
}

/** [transfer] is there once all codes were scanned */
class QrProgress(val checksum: String, val total: Int, val parts: Map<Int, ByteArray>, val transfer: ByteArray? = null)

/** Codes can be scanned in any order. Throws if the text isn't one of them */
fun addQrCode(progress: QrProgress?, text: String): QrProgress {
    val reader = startReading(fromBase64(text), QR_TYPE)
    val checksum = toHex(reader.bytes(8))
    val index = reader.int(2)
    val total = reader.int(2)
    if (index >= total) throw ProtocolException("Invalid code")

    val old = if (progress?.checksum == checksum && progress.total == total) progress.parts else emptyMap()
    val parts = old + (index to reader.rest())
    if (parts.size < total) return QrProgress(checksum, total, parts)

    val transfer = concat(List(total) { parts.getValue(it) })
    if (toHex(sha256(transfer).copyOf(8)) != checksum) throw ProtocolException("The codes don't fit together")
    return QrProgress(checksum, total, parts, transfer)
}

/** The user also has to confirm that the codes are from their own computer, because somebody else could have made them */
fun readQrTransfer(bytes: ByteArray, userId: Long, now: Long): Transfer {
    val transfer = readTransfer(bytes)
    if (transfer.linkKey == null) throw ProtocolException("Invalid code")
    if (transfer.userId != userId) throw ProtocolException("These codes are for another account")
    if (now - transfer.time > MAX_QR_AGE || transfer.time - now > MAX_QR_AGE) throw ProtocolException("These codes are too old")
    return transfer
}

// Backups

private val BACKUP_MAGIC = byteArrayOf(0x56, 0x43, 0x42, 0x41, 0x4b, 1, 0, 0)
private const val BACKUP_ITERATIONS = 1_000_000L
private const val MIN_ITERATIONS = 600_000L
private const val MAX_ITERATIONS = 10_000_000L

private class BackupHeader(val iterations: Int, val salt: ByteArray, val head: ByteArray, val sealed: ByteArray)

private fun readBackupHeader(bytes: ByteArray): BackupHeader {
    val reader = Reader(bytes)
    if (!reader.bytes(8).contentEquals(BACKUP_MAGIC)) throw ProtocolException("Not a backup")
    val iterations = reader.number(4)
    if (iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) throw ProtocolException("Invalid backup")
    return BackupHeader(iterations.toInt(), reader.bytes(32), reader.done(), reader.rest())
}

/** Android only has this with SHA-256 since version 8 */
private fun deriveBackupKey(password: String, header: BackupHeader): ByteArray {
    val generator = PKCS5S2ParametersGenerator(SHA256Digest())
    generator.init(password.toByteArray(), header.salt, header.iterations)
    return (generator.generateDerivedMacParameters(256) as KeyParameter).key
}

/** Takes a few seconds */
fun createBackup(transfer: Transfer, password: String, random: Random): ByteArray {
    val head = concat(BACKUP_MAGIC, uint(BACKUP_ITERATIONS, 4), random(32))
    val withoutLinkKey = Transfer(null, transfer.userId, transfer.time, transfer.chats)
    return concat(head, seal(deriveBackupKey(password, readBackupHeader(head)), writeTransfer(withoutLinkKey), head, random))
}

/** Takes a few seconds. Throws if the password is wrong */
fun openBackup(bytes: ByteArray, password: String): Transfer {
    val header = readBackupHeader(bytes)
    val transfer = readTransfer(open(deriveBackupKey(password, header), header.sealed, header.head))
    if (transfer.linkKey != null) throw ProtocolException("Invalid backup")
    return transfer
}
