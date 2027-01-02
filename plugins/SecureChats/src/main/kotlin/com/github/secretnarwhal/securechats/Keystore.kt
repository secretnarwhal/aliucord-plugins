package com.github.secretnarwhal.securechats

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

private const val PROVIDER = "AndroidKeyStore"
private const val ALIAS = "SecureChats"

/** Has the key that the files of [KeyFiles] are encrypted with */
interface Keystore {
    fun getKey(): SecretKey?

    fun createKey(): SecretKey
}

/** The key never leaves it */
object AndroidKeystore : Keystore {
    override fun getKey() = KeyStore.getInstance(PROVIDER).run {
        load(null)
        getKey(ALIAS, null) as SecretKey?
    }

    override fun createKey(): SecretKey {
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
