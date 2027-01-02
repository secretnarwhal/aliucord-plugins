package com.github.secretnarwhal.securechats

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.aliucord.Logger
import com.github.secretnarwhal.securechats.protocol.Account
import com.github.secretnarwhal.securechats.protocol.ChatRecord
import com.github.secretnarwhal.securechats.protocol.NONCE_BYTES
import com.github.secretnarwhal.securechats.protocol.ProtocolException
import com.github.secretnarwhal.securechats.protocol.Reader
import com.github.secretnarwhal.securechats.protocol.TAG_BYTES
import com.github.secretnarwhal.securechats.protocol.concat
import com.github.secretnarwhal.securechats.protocol.id
import com.github.secretnarwhal.securechats.protocol.readAccount
import com.github.secretnarwhal.securechats.protocol.readChat
import com.github.secretnarwhal.securechats.protocol.uint
import com.github.secretnarwhal.securechats.protocol.writeAccount
import com.github.secretnarwhal.securechats.protocol.writeChat
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

private const val PROVIDER = "AndroidKeyStore"
private const val ALIAS = "SecureChats"
private const val CHAT = ".chat"
private const val ACCOUNT = "account"

/** Of version 1.1 */
private const val LINK_KEY = "link"
private const val OFF = "off"

/** What is left of a damaged file once the chat has a new one. Its chat has to stay known, so that nothing is sent unencrypted */
private const val ASIDE = ".bad"

/** [damaged] are chats whose keys can't be read anymore */
class SavedKeys(val chats: Map<Long, ChatRecord>, val account: Account, val off: Set<Long>, val damaged: Set<Long>)

/**
 * The keys of an account, in files that only Discord can read and that aren't part of Android's backups.
 * They are encrypted with a key that never leaves the phone's Keystore.
 */
class KeyFiles(context: Context, private val userId: Long, private val logger: Logger) {
    private val directory = File(context.noBackupFilesDir, "securechats/$userId")

    /** Chats whose current file can't be read */
    private val unreadable = HashSet<Long>()

    /** Throws if the folder or the Keystore don't work, because nothing may be sent then. One damaged file only blocks its own chat */
    @Synchronized
    fun load(): SavedKeys {
        val names = if (directory.exists()) directory.list() ?: throw IOException("The folder can't be read") else emptyArray()
        val key = if (names.isEmpty()) null else getKey()
        fun <T> tryRead(name: String, label: String, parse: (ByteArray) -> T): T? = try {
            if (name !in names || key == null) null else parse(read(name, label, key))
        } catch (e: Exception) {
            logger.error("$name is damaged", e)
            null
        }

        val chats = HashMap<Long, ChatRecord>()
        val damaged = HashSet<Long>()
        unreadable.clear()
        for (id in names.filter { it.endsWith(CHAT) || it.endsWith(ASIDE) }.mapNotNull { it.substringBefore('.').toLongOrNull() }.distinct()) {
            val name = "$id$CHAT"
            val chat = tryRead(name, name) { readChat(it, userId) }
            if (chat == null && name in names) unreadable += id
            // Maybe the Keystore only failed for a moment when this was put aside
            val older = if (chat?.isSecure == true) null else tryRead("$id$ASIDE", name) { readChat(it, userId) }
            val best = older ?: chat
            if (best != null) chats[id] = best
            if (older == null && (chat == null || "$id$ASIDE" in names)) damaged += id
        }
        val account = tryRead(ACCOUNT, ACCOUNT) { readAccount(it, userId) } ?: Account(tryRead(LINK_KEY, LINK_KEY) { it })
        return SavedKeys(chats, account, tryRead(OFF, OFF, ::readIds).orEmpty(), damaged)
    }

    @Synchronized
    fun saveChat(channelId: Long, chat: ChatRecord) {
        val name = "$channelId$CHAT"
        if (channelId in unreadable) {
            val aside = File(directory, "$channelId$ASIDE")
            if (!aside.exists() && !File(directory, name).renameTo(aside)) throw IOException("The damaged file couldn't be moved")
            unreadable -= channelId
        }
        write(name, writeChat(chat))
    }

    /** The old file has a key that may be replaced now */
    @Synchronized
    fun saveAccount(account: Account) {
        write(ACCOUNT, writeAccount(account))
        File(directory, LINK_KEY).delete()
    }

    fun saveOff(channelIds: Set<Long>) = write(OFF, concat(uint(channelIds.size.toLong(), 4), concat(channelIds.map { id(it) })))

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
            init(Cipher.ENCRYPT_MODE, getKey() ?: createKey())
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

    /** So that files can't be swapped */
    private fun getLabel(name: String) = "$userId/$name".toByteArray()

    private fun cipher() = Cipher.getInstance("AES/GCM/NoPadding")

    private fun getKey() = KeyStore.getInstance(PROVIDER).run {
        load(null)
        getKey(ALIAS, null) as SecretKey?
    }

    private fun createKey(): SecretKey {
        val purposes = KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        val spec = KeyGenParameterSpec.Builder(ALIAS, purposes)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER).run {
            init(spec)
            generateKey()
        }
    }
}
