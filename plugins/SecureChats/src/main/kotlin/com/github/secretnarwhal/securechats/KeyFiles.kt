package com.github.secretnarwhal.securechats

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.github.secretnarwhal.securechats.protocol.ChatRecord
import com.github.secretnarwhal.securechats.protocol.NONCE_BYTES
import com.github.secretnarwhal.securechats.protocol.ProtocolException
import com.github.secretnarwhal.securechats.protocol.Reader
import com.github.secretnarwhal.securechats.protocol.TAG_BYTES
import com.github.secretnarwhal.securechats.protocol.concat
import com.github.secretnarwhal.securechats.protocol.id
import com.github.secretnarwhal.securechats.protocol.readChat
import com.github.secretnarwhal.securechats.protocol.uint
import com.github.secretnarwhal.securechats.protocol.writeChat
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

private const val PROVIDER = "AndroidKeyStore"
private const val ALIAS = "SecureChats"
private const val CHAT = ".chat"
private const val LINK_KEY = "link"
private const val OFF = "off"

class SavedKeys(val chats: Map<Long, ChatRecord>, val linkKey: ByteArray?, val off: Set<Long>)

/**
 * The keys of an account, in files that only Discord can read and that aren't part of Android's backups.
 * They are encrypted with a key that never leaves the phone's Keystore.
 */
class KeyFiles(context: Context, private val userId: Long) {
    private val directory = File(context.noBackupFilesDir, "securechats/$userId")

    /** Throws if anything can't be read, because nothing may be sent then */
    fun load(): SavedKeys {
        val chats = HashMap<Long, ChatRecord>()
        var linkKey: ByteArray? = null
        var off = emptySet<Long>()
        val names = if (directory.exists()) directory.list() ?: throw IOException("The folder can't be read") else emptyArray()
        for (name in names) {
            when {
                name.endsWith(CHAT) -> chats[name.removeSuffix(CHAT).toLong()] = readChat(read(name))
                name == LINK_KEY -> linkKey = read(name)
                name == OFF -> off = readIds(read(name))
            }
        }
        return SavedKeys(chats, linkKey, off)
    }

    fun saveChat(channelId: Long, chat: ChatRecord) = write("$channelId$CHAT", writeChat(chat))

    fun saveLinkKey(linkKey: ByteArray) = write(LINK_KEY, linkKey)

    fun saveOff(channelIds: Set<Long>) = write(OFF, concat(uint(channelIds.size.toLong(), 4), concat(channelIds.map { id(it) })))

    private fun readIds(bytes: ByteArray): Set<Long> {
        val reader = Reader(bytes)
        return reader.list(reader.int(4)) { reader.id() }.toSet().also { reader.end() }
    }

    private fun read(name: String): ByteArray {
        val bytes = File(directory, name).readBytes()
        if (bytes.size < NONCE_BYTES + TAG_BYTES) throw ProtocolException("The file $name is broken")
        val key = getKey() ?: throw GeneralSecurityException("The key of the saved chats is gone")
        return cipher().run {
            init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BYTES * 8, bytes, 0, NONCE_BYTES))
            updateAAD(getLabel(name))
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
