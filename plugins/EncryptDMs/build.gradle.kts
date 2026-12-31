version = "1.0.0"
description = "Encrypts messages with a shared AES-256-GCM key. Compatible with the PrivateCord EncryptDMs plugin."

aliucord {
    changelog.set(
        """
        # 1.0.0
        * Encrypt and decrypt text messages with a key per DM or channel
        """.trimIndent(),
    )
    deploy.set(true)
}
