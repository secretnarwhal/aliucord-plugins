package com.github.secretnarwhal.encryptdms

import com.aliucord.api.SettingsAPI
import java.util.concurrent.ConcurrentHashMap

class Decrypted(val text: String, val key: ByteArray)

/** Per-channel secrets, plus a cache of derived keys and decrypted messages. */
class KeyStore(private val settings: SettingsAPI) {
    private val derivedKeys = ConcurrentHashMap<String, ByteArray>()

    // A null value means that no known key can decrypt the message.
    private val messages = object : LinkedHashMap<String, Decrypted?>(64, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Decrypted?>?) = size > MAX_CACHED_MESSAGES
    }

    private fun secret(channelId: Long): String = settings.getString(SECRET_PREFIX + channelId, "")

    fun hasKey(channelId: Long) = secret(channelId).isNotEmpty()

    fun isEnabled(channelId: Long) = hasKey(channelId) && settings.getBool(ENABLED_PREFIX + channelId, true)

    fun setEnabled(channelId: Long, enabled: Boolean) = settings.setBool(ENABLED_PREFIX + channelId, enabled)

    fun setSecret(channelId: Long, secret: String) {
        settings.setString(SECRET_PREFIX + channelId, secret)
        setEnabled(channelId, true)
        loadKeys()
    }

    fun removeSecret(channelId: Long) {
        settings.remove(SECRET_PREFIX + channelId)
        settings.remove(ENABLED_PREFIX + channelId)
        loadKeys()
    }

    /** Slow, because key derivation is. Don't call this on the main thread. */
    fun loadKeys() {
        val secrets = settings.allKeys
            .filter { it.startsWith(SECRET_PREFIX) }
            .map { settings.getString(it, "") }
            .filter { it.isNotEmpty() }
            .toSet()

        secrets.forEach(::derive)
        derivedKeys.keys.retainAll(secrets)
        synchronized(messages) { messages.clear() }
    }

    fun key(channelId: Long): ByteArray = derive(secret(channelId))

    private fun derive(secret: String): ByteArray =
        derivedKeys[secret] ?: Crypto.deriveKey(secret).also { derivedKeys[secret] = it }

    /**
     * Tries every loaded key, since replies, pins and search results are rendered without
     * their channel. GCM authenticates the message, so a wrong key can't produce garbage.
     */
    fun decrypt(content: String): Decrypted? {
        if (content.length < MIN_ENCRYPTED_LENGTH) return null
        synchronized(messages) {
            if (messages.containsKey(content)) return messages[content]
            val result = derivedKeys.values.firstNotNullOfOrNull { key ->
                Crypto.decrypt(content, key)?.let { Decrypted(it, key) }
            }
            messages[content] = result
            return result
        }
    }

    private companion object {
        const val SECRET_PREFIX = "secret_"
        const val ENABLED_PREFIX = "enabled_"
        const val MAX_CACHED_MESSAGES = 500

        // Unpadded base64 of an IV, one byte of ciphertext and a tag.
        const val MIN_ENCRYPTED_LENGTH = 39
    }
}
