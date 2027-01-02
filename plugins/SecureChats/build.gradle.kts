version = "1.2.2"
description = "End-to-end encrypted DMs and group DMs. The keys never leave your devices."

aliucord {
    changelog.set(
        """
        # 1.2.2
        * Long texts are split into several messages
        * Your text and files stay in the box until the keys of the chat are checked
        * It tells you once if nobody else can read a group yet
        * The label under messages only says whether they are encrypted. Hold a message and tap "Encryption details" to see what Discord sees, the number of the key, and whether the sender is verified

        # 1.2.1
        * Messages that are hidden in a phrase or emoji can be read. Update to see what people on desktop and Valenced send now
        * Your text stays in the box if a message can't be sent
        * Messages are sent in a group also if nobody else was let in yet. You can share them with people that you let in later
        * If somebody has another secure chat in the same group, the button and the menu say so

        # 1.2.0
        * Start a secure chat in the group itself, without secure chats with its members first
        * People who install SecureChats later ask to join by themselves, and everybody who is in can let them in
        * A new menu shows who can read a group. Members can be let in, removed and verified there
        * A button at the top of DMs and groups, with a bubble if somebody waits for your answer
        * Old messages are readable again after the saved keys of a chat couldn't be read for a while

        # 1.1.0
        * Links in secure chats have previews. The settings can allow every site, otherwise only well-known ones have them
        * Attached videos play when you tap them
        * Pictures that can't be shown can be saved

        # 1.0.1
        * Messages are sent as visible encrypted text, because Discord lost the hidden part

        # 1.0.0
        * Secure chats in DMs and group DMs, compatible with PrivateCord
        """.trimIndent(),
    )
    deploy.set(true)
}

interface Services {
    @get:Inject
    val archives: ArchiveOperations
}

val bouncyCastle: Configuration by configurations.creating

// Everything in the dependencies becomes part of the plugin, and this is only a tenth of Bouncy Castle
val cryptoJar by tasks.registering(Jar::class) {
    archiveBaseName.set("bouncycastle-subset")
    val archives = objects.newInstance<Services>().archives
    from(bouncyCastle.elements.map { files -> files.map { archives.zipTree(it) } })
    include(
        listOf(
            "asn1/*",
            "asn1/x9/X9*",
            "crypto/*",
            "crypto/digests/*",
            "crypto/generators/HKDFBytesGenerator*",
            "crypto/generators/PKCS5S2ParametersGenerator*",
            "crypto/macs/HMac.class",
            "crypto/params/AsymmetricKeyParameter*",
            "crypto/params/DH*Parameters*",
            "crypto/params/DSA*Parameters*",
            "crypto/params/HKDFParameters*",
            "crypto/params/KeyParameter.class",
            "crypto/params/ParametersWithIV*",
            "crypto/util/DigestFactory*",
            "math/*",
            "math/ec/*",
            "math/ec/endo/*",
            "math/ec/rfc7748/X25519*",
            "math/ec/rfc8032/Codec*",
            "math/ec/rfc8032/Ed25519*",
            "math/ec/rfc8032/Scalar*",
            "math/ec/rfc8032/Wnaf*",
            "math/field/*",
            "math/raw/*",
            "pqc/crypto/*",
            "pqc/crypto/mlkem/*",
            "pqc/crypto/util/SecretWithEncapsulationImpl*",
            "util/*",
            "util/encoders/*",
            "util/io/*",
        ).map { "org/bouncycastle/$it" },
    )
}

dependencies {
    bouncyCastle(rootProject.libs.bouncycastle)
    implementation(files(cryptoJar))
    // Has the parts of newer Kotlin versions that enums need
    testRuntimeOnly(rootProject.libs.aliucord) { isTransitive = false }
}
