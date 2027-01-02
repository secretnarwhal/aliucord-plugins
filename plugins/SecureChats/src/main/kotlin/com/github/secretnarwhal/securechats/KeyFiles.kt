package com.github.secretnarwhal.securechats

import android.content.Context
import com.aliucord.Logger
import com.github.secretnarwhal.securechats.protocol.Account
import com.github.secretnarwhal.securechats.protocol.ChatRecord
import com.github.secretnarwhal.securechats.protocol.DeliveryState
import com.github.secretnarwhal.securechats.protocol.NONCE_BYTES
import com.github.secretnarwhal.securechats.protocol.ProtocolException
import com.github.secretnarwhal.securechats.protocol.Reader
import com.github.secretnarwhal.securechats.protocol.TAG_BYTES
import com.github.secretnarwhal.securechats.protocol.checkLinkKey
import com.github.secretnarwhal.securechats.protocol.concat
import com.github.secretnarwhal.securechats.protocol.id
import com.github.secretnarwhal.securechats.protocol.isEqual
import com.github.secretnarwhal.securechats.protocol.readAccount
import com.github.secretnarwhal.securechats.protocol.readChat
import com.github.secretnarwhal.securechats.protocol.readDelivery
import com.github.secretnarwhal.securechats.protocol.recover
import com.github.secretnarwhal.securechats.protocol.uint
import com.github.secretnarwhal.securechats.protocol.writeAccount
import com.github.secretnarwhal.securechats.protocol.writeChat
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

private const val CHAT = ".chat"
private const val ACCOUNT = "account"

/** Has a file of its own, so that it is only written when it changes. What can't be read stays as it is until then */
private const val LINK_KEY = "link"
private const val OFF = "off"
private const val DELIVERY = "delivery"

/**
 * Files of chats that couldn't be read when the chat was saved again. They are tried again each time, because maybe the Keystore
 * only failed for a moment. There can be several: "1.bad" is older than "1.1.bad", and "1.chat" is the newest one
 */
private const val ASIDE = ".bad"

private fun getAsideNumber(name: String) = name.removeSuffix(ASIDE).substringAfter('.', "").toIntOrNull() ?: 0

class SavedKeys(
    val chats: Map<Long, ChatRecord>,
    val account: Account,
    val off: Set<Long>,
    /** Chats with a file that can't be read. They have to stay known, so that nothing is sent unencrypted */
    val damaged: Set<Long>,
    /** The devices were linked, but the key for that can't be read */
    val isLinkLost: Boolean,
    val delivery: DeliveryState,
)

/** The keys of an account, in files that only Discord can read and that aren't part of Android's backups */
class KeyFiles(
    private val directory: File,
    private val userId: Long,
    private val keystore: Keystore,
    private val onError: (String, Exception) -> Unit,
) {
    constructor(context: Context, userId: Long, logger: Logger) :
        this(File(context.noBackupFilesDir, "securechats/$userId"), userId, AndroidKeystore, { text, error -> logger.error(text, error) })

    /** Chats whose current file can't be read */
    private val unreadable = HashSet<Long>()

    /** What is in its file */
    private var savedLinkKey: ByteArray? = null

    /** Throws if the folder or the Keystore don't work, because nothing may be sent then. One damaged file only blocks its own chat */
    @Synchronized
    fun load(): SavedKeys {
        val names = list()
        val key = if (names.isEmpty()) null else keystore.getKey()
        fun <T> tryRead(name: String, label: String, parse: (ByteArray) -> T): T? = try {
            if (name !in names || key == null) null else parse(read(name, label, key))
        } catch (e: Exception) {
            onError("$name is damaged", e)
            null
        }

        val chats = HashMap<Long, ChatRecord>()
        val damaged = HashSet<Long>()
        unreadable.clear()
        for (id in names.filter { it.endsWith(CHAT) || it.endsWith(ASIDE) }.mapNotNull { it.substringBefore('.').toLongOrNull() }.distinct()) {
            val name = "$id$CHAT"
            var chat = tryRead(name, name) { readChat(it, userId) }
            if (chat == null && name in names) unreadable += id
            var isComplete = id !in unreadable
            val asides = getAsides(id, names)
            for (aside in asides.reversed()) {
                val older = tryRead(aside, name) { readChat(it, userId) }
                if (older == null) isComplete = false else chat = recover(chat, older, isComplete, System.currentTimeMillis())
            }
            if (chat != null) chats[id] = chat
            if (!isComplete) damaged += id
            if (isComplete && chat != null && asides.isNotEmpty()) finishRecovery(name, chat, asides)
        }

        val account = tryRead(ACCOUNT, ACCOUNT) { readAccount(it, userId) } ?: Account()
        savedLinkKey = tryRead(LINK_KEY, LINK_KEY) { checkLinkKey(it) }
        // Builds of 1.2 before its release had it in there
        val linkKey = if (LINK_KEY in names) savedLinkKey else account.linkKey
        return SavedKeys(
            chats,
            Account(linkKey, account.checked, account.searched),
            tryRead(OFF, OFF, ::readIds).orEmpty(),
            damaged,
            LINK_KEY in names && linkKey == null,
            tryRead(DELIVERY, DELIVERY, ::readDelivery) ?: DeliveryState(),
        )
    }

    private fun list() =
        if (directory.exists()) directory.list() ?: throw IOException("The folder can't be read") else emptyArray()

    /** The oldest one first */
    private fun getAsides(channelId: Long, names: Array<String>) =
        names.filter { it.endsWith(ASIDE) && it.substringBefore('.') == "$channelId" }.sortedBy { getAsideNumber(it) }

    private fun finishRecovery(name: String, chat: ChatRecord, asides: List<String>) {
        try {
            write(name, writeChat(chat))
            for (aside in asides) File(directory, aside).delete()
        } catch (e: Exception) {
            onError("$name couldn't be recovered yet", e)
        }
    }

    @Synchronized
    fun saveChat(channelId: Long, chat: ChatRecord) {
        val name = "$channelId$CHAT"
        if (channelId in unreadable) {
            val last = getAsides(channelId, list()).lastOrNull()
            val aside = if (last == null) "$channelId$ASIDE" else "$channelId.${getAsideNumber(last) + 1}$ASIDE"
            if (!File(directory, name).renameTo(File(directory, aside))) throw IOException("The damaged file couldn't be moved")
            unreadable -= channelId
        }
        write(name, writeChat(chat))
    }

    @Synchronized
    fun saveAccount(account: Account) {
        val linkKey = account.linkKey
        if (linkKey != null && !(savedLinkKey?.let { isEqual(it, linkKey) } ?: false)) {
            write(LINK_KEY, linkKey)
            savedLinkKey = linkKey
        }
        write(ACCOUNT, writeAccount(Account(null, account.checked, account.searched)))
    }

    fun saveOff(channelIds: Set<Long>) = write(OFF, concat(uint(channelIds.size.toLong(), 4), concat(channelIds.map { id(it) })))

    /** [state] is what writeDelivery returned. Doesn't wait for other files, because this runs on another thread */
    fun saveDelivery(state: ByteArray) = write(DELIVERY, state)

    private fun readIds(bytes: ByteArray): Set<Long> {
        val reader = Reader(bytes)
        return reader.list(reader.int(4)) { reader.id() }.toSet().also { reader.end() }
    }

    private fun read(name: String, label: String, key: SecretKey): ByteArray {
        val bytes = File(directory, name).readBytes()
        if (bytes.size < NONCE_BYTES + TAG_BYTES) throw ProtocolException("The file is too short")
        return cipher().run {
            init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BYTES * 8, bytes, 0, NONCE_BYTES))
            updateAAD(getLabel(label))
            doFinal(bytes, NONCE_BYTES, bytes.size - NONCE_BYTES)
        }
    }

    private fun write(name: String, bytes: ByteArray) {
        val sealed = cipher().run {
            init(Cipher.ENCRYPT_MODE, getOrCreateKey())
            updateAAD(getLabel(name))
            concat(iv, doFinal(bytes))
        }
        if (!directory.isDirectory && !directory.mkdirs()) throw IOException("The folder couldn't be created")
        val file = File(directory, "$name.new")
        FileOutputStream(file).use {
            it.write(sealed)
            it.fd.sync()
        }
        if (!file.renameTo(File(directory, name))) throw IOException("The file couldn't be saved")
    }

    /** Only one of several threads may create it */
    private fun getOrCreateKey() = synchronized(keystore) { keystore.getKey() ?: keystore.createKey() }

    /** So that files can't be swapped */
    private fun getLabel(name: String) = "$userId/$name".toByteArray()

    private fun cipher() = Cipher.getInstance("AES/GCM/NoPadding")
}
