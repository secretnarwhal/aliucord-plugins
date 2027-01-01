package com.github.secretnarwhal.securechats.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * vectors.json and xwingVectors.json are from PrivateCord. vectorsWithoutPassword.json is made in the same way,
 * but without a password, so everything in it can also be made here
 */
class ProtocolTest {
    private val alice = 100000000000000001
    private val bob = 200000000000000002
    private val carol = 300000000000000003
    private val dm = 400000000000000004
    private val group = 600000000000000006
    private val time = 1_798_761_600_000

    private fun load(name: String) = Json.parse(javaClass.getResourceAsStream("/$name")!!.reader().readText())

    private fun assertFails(block: () -> Unit) {
        assertThrows(Exception::class.java) { block() }
    }

    private fun key(name: String): MessageKey = object : MessageKey {
        override val epoch = 1L
        override val keyId = toHex(createRandom(name)(8))
        override val secret = createRandom(name)(32)
    }

    @Test
    fun `X-Wing matches the vectors of draft-connolly-cfrg-xwing-kem-11`() {
        val vectors = load("xwingVectors.json")
        assertEquals(3, vectors.list().size)
        for (vector in vectors.list()) {
            val seed = fromHex(vector.text("seed"))
            val publicKey = XWing.getPublicKey(seed)
            assertEquals(vector.text("pk"), toHex(publicKey))
            val encapsulated = XWing.encapsulate(publicKey, fromHex(vector.text("eseed")))
            assertEquals(vector.text("ct"), toHex(encapsulated.cipherText))
            assertEquals(vector.text("ss"), toHex(encapsulated.sharedSecret))
            assertEquals(vector.text("ss"), toHex(XWing.decapsulate(encapsulated.cipherText, seed)))
        }
    }

    @Test
    fun `X-Wing refuses invalid keys`() {
        val random = ByteArray(64) { 1 }
        val key = XWing.getPublicKey(ByteArray(32))
        // All numbers of the first part have to be less than 3329
        assertFails { XWing.encapsulate(key.copyOf().also { it.fill(-1, 0, 3) }, random) }
        // Zeros as the X25519 key, so the secret would be zeros too
        assertFails { XWing.encapsulate(key.copyOf().also { it.fill(0, 1184, 1216) }, random) }
        assertFails { XWing.encapsulate(key.copyOf(1215), random) }
        assertFails { XWing.decapsulate(ByteArray(1120), ByteArray(32)) }
    }

    private fun checkSession(expected: Json, session: Session) {
        assertEquals(expected.text("keyId"), session.keyId)
        assertEquals(expected.text("root"), toHex(session.root))
        assertEquals(expected.text("history"), toHex(session.secret))
        assertEquals(expected.text("safetyCode"), getSafetyCode(session))
    }

    @Test
    fun `handshakes of all plugins lead to the same keys`() {
        for (name in listOf("vectors.json", "vectorsWithoutPassword.json")) {
            val vectors = load(name)
            val linkKey = fromHex(vectors.text("linkKeyOfAlice"))
            val chat = Chat(dm, alice, bob, linkKey)
            var session: Session? = null
            for (vector in listOf("handshake", "rotation").map { vectors[it] }) {
                val (init, reply, confirm) = listOf("init", "reply", "confirm").map { fromBase64(vector.text(it)) }
                val base = session?.keyId ?: NO_KEY_ID
                val pending = Pending(init, fromHex(vector.text("initiatorSeed")), base, base)
                val next = acceptReply(chat, session, pending, reply)!!
                checkSession(vector["session"], next)
                assertTrue(isValidConfirm(next, confirm))
                assertFalse(isValidConfirm(next, confirm.copyOf().also { it[20] = (it[20] + 1).toByte() }))
                // For the other devices of Alice
                checkSession(vector["session"], openDeviceBox(confirm, chat, next.epoch, alice)!!.session)
                session?.let { assertTrue(isNextInit(readInit(init), it, Chat(dm, bob, alice))) }
                session = next
            }
        }
    }

    @Test
    fun `everything is the same as what PrivateCord makes`() {
        val vectors = load("vectorsWithoutPassword.json")
        val linkKey = fromHex(vectors.text("linkKeyOfAlice"))
        val aliceChat = Chat(dm, alice, bob, linkKey)
        val bobChat = Chat(dm, bob, alice)
        val aliceRandom = createRandom("alice")
        val bobRandom = createRandom("bob")
        var a = DmState()
        var b = DmState()
        var messages = 0

        fun post(isAlice: Boolean): String {
            val text = toText(getOutbox(if (isAlice) a else b)[0])
            val message = RawMessage(toSnowflake(time) + messages++, if (isAlice) alice else bob, text)
            a = handle(a, aliceChat, message, time, aliceRandom).state
            b = handle(b, bobChat, message, time, bobRandom).state
            return text
        }
        for (name in listOf("handshake", "rotation")) {
            val vector = vectors[name]
            a = if (name == "rotation") rotate(a, aliceChat, aliceRandom) else start(a, aliceChat, aliceRandom)
            assertEquals(vector.text("init"), post(true))
            assertEquals(vector.text("reply"), post(false))
            assertEquals(vector.text("confirm"), post(true))
            checkSession(vector["session"], a.session!!)
            checkSession(vector["session"], b.session!!)
        }

        val session = a.session!!
        val place = Place(dm, alice)
        val meta = """{"filename":"höhle.txt","mimeType":"text/plain"}""".toByteArray()
        val file = startFile(session, place)
        val plain = concat(uint(time, 6), uint(meta.size.toLong(), 2), meta, "Hello file".toByteArray())
        val sealed = concat(file.head, seal(file.key, plain, file.aad, aliceRandom))
        assertEquals(vectors["file"].text("file"), toBase64(sealed))

        val groupVector = vectors["group"]
        val created = createGroupKey(group, alice, listOf(bob, carol), mapOf(bob to session), null, aliceRandom)
        assertEquals(groupVector.text("message"), created.text)
        assertEquals(groupVector.text("key"), toHex(created.session.key))
        assertEquals(groupVector.text("history"), toHex(created.session.secret))
        val bobCarolKey = GroupKey(1, "0123456789abcdef", createRandom("bob and carol")(32), 0)
        assertEquals(groupVector.text("shareByBob"), shareGroupKey(group, bob, created.session, mapOf(carol to bobCarolKey)))
        assertEquals(vectors.text("request"), createRequest(Wanted.GROUP_KEY, fromHex(created.session.keyId)))

        val transferVector = vectors["transfer"]
        val transfer = readTransfer(fromHex(transferVector.text("bytes")))
        assertEquals(transferVector.text("bytes"), toHex(writeTransfer(transfer)))
        val backup = vectors["backup"]
        val salt = aliceRandom(32)
        assertEquals(toHex(fromBase64(backup.text("file")).copyOfRange(12, 44)), toHex(salt))
        for (vector in vectors["texts"].list()) {
            val editedId = if (vector["isEdit"].boolean()) vector.text("messageId").toLong() else 0
            assertEquals(vector.text("message"), encryptText(vector.text("text"), time, session, place, aliceRandom, editedId))
        }
        val devices = createDevicesMessage(linkKey, alice, dm, transfer.chats[0].entries, aliceRandom)
        assertEquals(vectors.text("devices"), devices)
        assertEquals(transferVector["qrCodes"].list().map { it.text() }, createQrCodes(writeTransfer(transfer)))
    }

    @Test
    fun `texts, files, devices and backups of all plugins can be read`() {
        for (name in listOf("vectors.json", "vectorsWithoutPassword.json")) {
            val vectors = load(name)
            val current = vectors["rotation"]["session"]
            val key = GroupKey(2, current.text("keyId"), fromHex(current.text("history")), 0)
            val place = Place(dm, alice)
            for (vector in vectors["texts"].list()) {
                val message = parse(vector.text("message"))!!.bytes
                val text = decryptText(message, key, place, vector.text("messageId").toLong())
                assertEquals(vector.text("text"), text.text)
                assertEquals(time, text.time)
                assertEquals(key.keyId, readText(message).keyId)
            }
            val file = fromBase64(vectors["file"].text("file"))
            assertEquals(key.keyId, readFileHeader(file.copyOf(FILE_HEADER_BYTES))!!.keyId)
            val fileKey = startFile(key, place)
            val content = open(fileKey.key, file.copyOfRange(FILE_HEADER_BYTES, file.size), fileKey.aad)
            assertTrue(String(content).endsWith("Hello file"))

            val linkKey = fromHex(vectors.text("linkKeyOfAlice"))
            val entries = openDevicesMessage(parse(vectors.text("devices"))!!.bytes, linkKey, alice, dm)
            assertEquals(listOf(EntryKind.READ_ONLY, EntryKind.CURRENT), entries.map { it.kind })
            assertTrue(entries[1].isVerified)
            assertFails { openDevicesMessage(parse(vectors.text("devices"))!!.bytes, linkKey, alice, group) }

            val qrCode = vectors["transfer"]["qrCodes"].list()[0].text()
            val transfer = readQrTransfer(addQrCode(null, qrCode).transfer!!, alice, time + 1000)
            assertEquals(entries.map { toHex(it.secret) }, transfer.chats[0].entries.map { toHex(it.secret) })
            assertFails { readQrTransfer(writeTransfer(transfer), bob, time) }
            assertFails { readQrTransfer(writeTransfer(transfer), alice, time + 11 * 60 * 1000) }

            val backup = vectors["backup"]
            val restored = openBackup(fromBase64(backup.text("file")), backup.text("password"))
            assertNull(restored.linkKey)
            assertEquals(current.text("root"), toHex(restored.chats[0].entries[1].secret))
        }
    }

    @Test
    fun `texts are bound to the person, chat, key and edited message`() {
        val key = key("key")
        val place = Place(dm, alice)
        val random = createRandom("texts")
        val bytes = parse(encryptText("Hi \uD83D\uDC4B", 5, key, place, random))!!.bytes
        assertEquals("Hi \uD83D\uDC4B", decryptText(bytes, key, place, 9).text)
        assertFails { decryptText(bytes, key, Place(dm, bob), 9) }
        assertFails { decryptText(bytes, key, Place(group, alice), 9) }
        val edit = parse(encryptText("Edited", 5, key, place, random, 9))!!.bytes
        assertEquals("Edited", decryptText(edit, key, place, 9).text)
        assertFails { decryptText(edit, key, place, 10) }
        assertEquals(MAX_LENGTH, encryptText("a".repeat(MAX_TEXT_BYTES), 5, key, place, random).length)
        assertFails { encryptText("a".repeat(MAX_TEXT_BYTES + 1), 5, key, place, random) }
    }

    @Test
    fun `messages can be hidden behind a text`() {
        val text = encryptText("secret", 5, key("key"), Place(dm, alice), createRandom("carrier"))
        for (cover in listOf("Encrypted message", "", "\uD83D\uDC4B", "\u2764\uFE0F", "a".repeat(500), hide(text, "copied"))) {
            val hidden = hide(text, cover)
            assertEquals(text, reveal(hidden))
            assertFalse(isHidden(hidden))
            assertTrue(hidden.codePointCount(0, hidden.length) <= MAX_COVER + text.length)
        }
        assertTrue(hide(text, " ").startsWith(DEFAULT_COVER))
        assertEquals("normal", reveal("normal"))
        // Too long for the cover
        val long = encryptText("a".repeat(1400), 5, key("key"), Place(dm, alice), createRandom("carrier"))
        assertEquals(long, hide(long, "cover"))
        val request = createRequest(Wanted.REPLY, ByteArray(8))
        assertTrue(isHidden(request))
        assertFalse(isHidden(hide(request, "cover")))
    }

    @Test
    fun `old messages aren't mixed up with these`() {
        val old = toBase64(createRandom("old")(60))
        assertNull(parse(old))
        assertFalse(isHidden(old))
        assertNull(readFileHeader(fromHex("5643454e43010000".padEnd(60, '0'))))
    }

    private fun readGroup(text: String, senderId: Long) =
        parse(text)!!.let { readGroupKey(it.bytes, it.type, group, senderId) }

    @Test
    fun `group keys reach members through 1-to-1 keys, and others through a share`() {
        val random = createRandom("group")
        val aliceBob = key("ab")
        val bobCarol = key("bc")
        val created = createGroupKey(group, alice, listOf(carol, bob), mapOf(bob to aliceBob), null, random)
        val message = readGroup(created.text, alice)
        val bobs = openGroupKey(message, bob) { partner, keyId ->
            if (partner == alice && keyId == aliceBob.keyId) DmKey(aliceBob, true) else null
        }!!
        assertArrayEquals(created.session.secret, bobs.secret)
        assertEquals(listOf(alice, bob), bobs.readerIds)
        assertNull(openGroupKey(message, carol) { _, _ -> DmKey(bobCarol, true) })

        val members = listOf(alice, bob, carol)
        val before = handleGroupKey(null, message, null, false, members)
        assertNull(getGroupSendKey(before, members))
        val share = readGroup(shareGroupKey(group, bob, bobs, mapOf(carol to bobCarol)), bob)
        val carols = openGroupKey(share, carol) { partner, _ -> if (partner == bob) DmKey(bobCarol, true) else null }!!
        assertSame(carols, getGroupSendKey(handleGroupKey(before, share, carols, true, members), members))
        // Another device of Alice uses the copy that is for Bob
        val others = openGroupKey(message, alice) { partner, _ -> if (partner == bob) DmKey(aliceBob, true) else null }
        assertArrayEquals(created.session.secret, others!!.secret)
    }

    @Test
    fun `group keys can't be moved, changed, replaced or sent by others`() {
        val random = createRandom("group")
        val aliceBob = key("ab")
        val created = createGroupKey(group, alice, listOf(bob, carol), mapOf(bob to aliceBob), null, random)
        val bytes = parse(created.text)!!.bytes

        fun open(message: GroupKeyMessage) = openGroupKey(message, bob) { partner, keyId ->
            if (partner == alice && keyId == aliceBob.keyId) DmKey(aliceBob, true) else null
        }
        assertNotNull(open(readGroupKey(bytes, Type.GROUP_KEY, group, alice)))
        assertNull(open(readGroupKey(bytes, Type.GROUP_KEY, dm, alice)))
        assertFails { readGroupKey(bytes, Type.GROUP_KEY, group, 5) }
        for (i in 7 until bytes.size) {
            val changed = bytes.copyOf().also { it[i] = (it[i].toInt() xor 1).toByte() }
            val opened = try {
                open(readGroupKey(changed, Type.GROUP_KEY, group, alice))
            } catch (_: ProtocolException) {
                null
            }
            assertNull("Byte $i", opened)
        }
        // Bob was in the group. He makes a copy for himself, and Discord shows it as sent by Alice
        val withoutBob = concat(bytes.copyOf(43), byteArrayOf(2), bytes.copyOfRange(44, 52), bytes.copyOfRange(60, bytes.size))
        assertFails { readGroupKey(withoutBob, Type.GROUP_KEY, group, alice) }
    }

    @Test
    fun `everybody uses the newest group key, and only sends if it is safe`() {
        val random = createRandom("group")
        val aliceBob = key("ab")
        val members = listOf(alice, bob)

        fun create(creator: Long, other: Long, state: GroupState? = null) =
            readGroup(createGroupKey(group, creator, listOf(other), mapOf(other to aliceBob), state, random).text, creator)

        fun open(message: GroupKeyMessage, isCurrent: Boolean) =
            openGroupKey(message, if (message.creatorId == alice) bob else alice) { _, _ -> DmKey(aliceBob, isCurrent) }
        val a = create(alice, bob)
        val b = create(bob, alice)
        val first = handleGroupKey(null, a, open(a, true), false, members)
        val state = handleGroupKey(first, b, open(b, true), false, members)!!
        assertEquals(bob, getGroupSendKey(state, members)!!.creatorId)
        // Repeating an old one doesn't bring it back
        assertSame(state, handleGroupKey(state, a, open(a, true), false, members))
        assertNull(getGroupSendKey(state, members + carol))
        assertNull(getGroupSendKey(state, listOf(alice)))
        // Somebody with an old 1:1 key could have made it
        assertNull(getGroupSendKey(handleGroupKey(null, a, open(a, false), false, members), members))
        // Somebody who wasn't in the group at that time
        val skipped = handleGroupKey(null, a, open(a, true), false, listOf(bob))
        assertNull(getGroupSendKey(handleGroupKey(skipped, a, open(a, true), false, members), members))
        // The number can't be used up
        assertEquals(MAX_EPOCH, create(alice, bob, state.copy(epoch = MAX_EPOCH)).epoch)
    }

    @Test
    fun `the biggest group and the most keys fit in one message`() {
        val random = createRandom("group")
        val members = List(MAX_MEMBERS - 1) { carol + it }
        val keys = members.associateWith { key("ab") }
        val created = createGroupKey(group, alice, members, keys, null, random)
        shareGroupKey(group, alice, created.session, keys)
        val entry = Entry(EntryKind.READ_ONLY, false, 1, "0123456789abcdef", NO_KEY_ID, 1, ByteArray(32))
        createDevicesMessage(ByteArray(32) { 1 }, alice, dm, List(MAX_ENTRIES) { entry }, random)
        assertFails { createDevicesMessage(ByteArray(32), alice, dm, listOf(entry), random) }
    }

    @Test
    fun `QR codes can be scanned in any order`() {
        val big = createRandom("big")(5000)
        val codes = createQrCodes(big).reversed()
        assertTrue(codes.size == 8 && codes.all { it.length < 1000 })
        var progress: QrProgress? = null
        for (code in listOf(codes[0]) + codes) progress = addQrCode(progress, code)
        assertArrayEquals(big, progress!!.transfer)
        assertFails { addQrCode(progress, "https://example.com") }
    }

    @Test
    fun `random changes never crash or get accepted`() {
        val vectors = load("vectors.json")
        val rotation = vectors["rotation"]
        val texts = listOf("init", "reply", "confirm").map { rotation.text(it) } +
            listOf(vectors.text("devices"), vectors.text("request"), vectors["group"].text("message"))
        val chat = Chat(dm, bob, alice, fromHex(vectors.text("linkKeyOfAlice")))
        val random = createRandom("changes")
        for (i in 0 until 3000) {
            val bytes = fromBase64(texts[i % texts.size])
            val position = Reader(random(2)).int(2) % bytes.size
            val changed = when (i % 3) {
                0 -> bytes.copyOf(position)
                1 -> bytes.copyOf().also { it[position] = random(1)[0] }
                else -> concat(bytes.copyOf(minOf(position, 7)), random(position))
            }
            val text = toBase64(changed)
            val sender = if (i % 2 == 0) alice else bob
            assertNull(handle(DmState(), chat, RawMessage(toSnowflake(time) + i, sender, text), time, random).state.session)
            for (read in listOf<(ByteArray) -> Any>(::readTransfer, ::readChat, { openBackup(it, "") }, { addQrCode(null, toBase64(it)) })) {
                assertFails { read(changed) }
            }
        }
    }
}
