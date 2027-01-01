package com.github.secretnarwhal.securechats.protocol

import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.digests.SHA3Digest
import org.bouncycastle.crypto.digests.SHAKEDigest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.macs.HMac
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.math.ec.rfc7748.X25519
import org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters

private const val PREFIX = "PrivateCord EncryptDMs v2 "
const val NONCE_BYTES = 12
const val TAG_BYTES = 16
val NO_KEY = ByteArray(32)

private fun label(name: String): ByteArray {
    val bytes = (PREFIX + name).toByteArray()
    return concat(uint(bytes.size.toLong(), 1), bytes)
}

fun sha256(bytes: ByteArray): ByteArray {
    val digest = SHA256Digest()
    digest.update(bytes, 0, bytes.size)
    return ByteArray(digest.digestSize).also { digest.doFinal(it, 0) }
}

fun hash(name: String, vararg parts: ByteArray) = sha256(concat(label(name), *parts))

fun derive(
    secret: ByteArray,
    name: String,
    context: ByteArray = ByteArray(0),
    length: Int = 32,
    salt: ByteArray = NO_KEY,
): ByteArray {
    val generator = HKDFBytesGenerator(SHA256Digest())
    generator.init(HKDFParameters(secret, salt, concat(label(name), context)))
    return ByteArray(length).also { generator.generateBytes(it, 0, length) }
}

fun mac(key: ByteArray, data: ByteArray): ByteArray {
    val hmac = HMac(SHA256Digest())
    hmac.init(KeyParameter(key))
    hmac.update(data, 0, data.size)
    return ByteArray(hmac.macSize).also { hmac.doFinal(it, 0) }
}

/** Zeros mean that there is none, so everybody would know the key */
fun checkLinkKey(linkKey: ByteArray): ByteArray {
    if (linkKey.size != 32 || isEqual(linkKey, NO_KEY)) throw ProtocolException("Invalid link key")
    return linkKey
}

fun aesGcm(mode: Int, key: ByteArray, nonce: ByteArray, aad: ByteArray): Cipher =
    Cipher.getInstance("AES/GCM/NoPadding").apply {
        init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BYTES * 8, nonce))
        updateAAD(aad)
    }

/** nonce + ciphertext + tag */
fun seal(key: ByteArray, plain: ByteArray, aad: ByteArray, random: Random): ByteArray {
    val nonce = random(NONCE_BYTES)
    return concat(nonce, aesGcm(Cipher.ENCRYPT_MODE, key, nonce, aad).doFinal(plain))
}

/** Throws if the key or aad is wrong */
fun open(key: ByteArray, sealed: ByteArray, aad: ByteArray): ByteArray {
    if (sealed.size < NONCE_BYTES + TAG_BYTES) throw ProtocolException("Too short")
    return aesGcm(Cipher.DECRYPT_MODE, key, sealed.copyOf(NONCE_BYTES), aad)
        .doFinal(sealed, NONCE_BYTES, sealed.size - NONCE_BYTES)
}

/** draft-connolly-cfrg-xwing-kem: Bouncy Castle's ML-KEM-768 and X25519, combined like in section 5 */
object XWing {
    const val PUBLIC_KEY_BYTES = 1216
    const val CIPHERTEXT_BYTES = 1120
    const val SEED_BYTES = 32
    const val RANDOM_BYTES = 64

    private const val MLKEM_PUBLIC_KEY_BYTES = 1184
    private const val MLKEM_CIPHERTEXT_BYTES = 1088
    private const val X25519_BYTES = 32
    private val LABEL = byteArrayOf(0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c)

    class Encapsulated(val cipherText: ByteArray, val sharedSecret: ByteArray)

    private class KeyPair(val mlKem: MLKEMPrivateKeyParameters, val x25519: ByteArray, val publicKey: ByteArray)

    fun getPublicKey(seed: ByteArray) = expand(seed).publicKey

    /** Throws if the public key is invalid */
    fun encapsulate(publicKey: ByteArray, random: ByteArray): Encapsulated {
        if (publicKey.size != PUBLIC_KEY_BYTES || random.size != RANDOM_BYTES) throw ProtocolException("Invalid key")
        val mlKemKey = MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, publicKey.copyOf(MLKEM_PUBLIC_KEY_BYTES))
        val mlKem = MLKEMGenerator(FixedRandom(random.copyOf(32))).generateEncapsulated(mlKemKey)

        val ephemeral = random.copyOfRange(32, RANDOM_BYTES)
        val partnerKey = publicKey.copyOfRange(MLKEM_PUBLIC_KEY_BYTES, PUBLIC_KEY_BYTES)
        val ephemeralKey = getX25519PublicKey(ephemeral)
        return Encapsulated(
            concat(mlKem.encapsulation, ephemeralKey),
            combine(mlKem.secret, agree(ephemeral, partnerKey), ephemeralKey, partnerKey),
        )
    }

    fun decapsulate(cipherText: ByteArray, seed: ByteArray): ByteArray {
        if (cipherText.size != CIPHERTEXT_BYTES) throw ProtocolException("Invalid ciphertext")
        val keys = expand(seed)
        val ephemeralKey = cipherText.copyOfRange(MLKEM_CIPHERTEXT_BYTES, CIPHERTEXT_BYTES)
        return combine(
            MLKEMExtractor(keys.mlKem).extractSecret(cipherText.copyOf(MLKEM_CIPHERTEXT_BYTES)),
            agree(keys.x25519, ephemeralKey),
            ephemeralKey,
            keys.publicKey.copyOfRange(MLKEM_PUBLIC_KEY_BYTES, PUBLIC_KEY_BYTES),
        )
    }

    private fun expand(seed: ByteArray): KeyPair {
        if (seed.size != SEED_BYTES) throw ProtocolException("Invalid key")
        val expanded = ByteArray(96)
        SHAKEDigest(256).apply { update(seed, 0, seed.size) }.doFinal(expanded, 0, expanded.size)

        val generator = MLKEMKeyPairGenerator()
        generator.init(MLKEMKeyGenerationParameters(SecureRandom(), MLKEMParameters.ml_kem_768))
        val pair = generator.internalGenerateKeyPair(expanded.copyOf(32), expanded.copyOfRange(32, 64))
        val x25519 = expanded.copyOfRange(64, 96)
        return KeyPair(
            pair.private as MLKEMPrivateKeyParameters,
            x25519,
            concat((pair.public as MLKEMPublicKeyParameters).encoded, getX25519PublicKey(x25519)),
        )
    }

    private fun getX25519PublicKey(privateKey: ByteArray) =
        ByteArray(X25519_BYTES).also { X25519.scalarMultBase(privateKey, 0, it, 0) }

    private fun agree(privateKey: ByteArray, publicKey: ByteArray): ByteArray {
        val shared = ByteArray(X25519_BYTES)
        // False if it is only zeros
        if (!X25519.calculateAgreement(privateKey, 0, publicKey, 0, shared, 0)) throw ProtocolException("Invalid key")
        return shared
    }

    private fun combine(mlKem: ByteArray, x25519: ByteArray, cipherText: ByteArray, publicKey: ByteArray): ByteArray {
        val input = concat(mlKem, x25519, cipherText, publicKey, LABEL)
        val digest = SHA3Digest(256)
        digest.update(input, 0, input.size)
        return ByteArray(32).also { digest.doFinal(it, 0) }
    }

    /** Bouncy Castle only checks the public key if it asks for the random bytes itself */
    private class FixedRandom(private val bytes: ByteArray) : SecureRandom() {
        override fun nextBytes(out: ByteArray) {
            check(out.size == bytes.size)
            bytes.copyInto(out)
        }
    }
}
