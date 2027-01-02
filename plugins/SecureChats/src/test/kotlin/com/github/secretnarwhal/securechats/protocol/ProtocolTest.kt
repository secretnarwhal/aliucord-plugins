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
        val meta = """{"filename":"höhle.txt","mimeType":"text/plain"}"""
        val sealed = sealFile(startFile(session, place), FileContent(time, meta, "Hello file".toByteArray()), aliceRandom)
        assertEquals(vectors["file"].text("file"), toBase64(sealed))

        val groupVector = vectors["group"]
        val created = createGroupKey(group, alice, listOf(bob, carol), listOf(bob), mapOf(bob to session), null, aliceRandom)
        assertEquals(groupVector.text("message"), created.text)
        assertEquals(groupVector.text("key"), toHex(created.session.key))
        assertEquals(groupVector.text("history"), toHex(created.session.secret))
        val bobCarolKey = GroupKey(1, "0123456789abcdef", createRandom("bob and carol")(32), 0)
        checkJoin(vectors, created.session, session, bobCarolKey, bobRandom)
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

    /** Carol asks, and Bob lets her in */
    private fun checkJoin(vectors: Json, first: GroupSession, aliceBob: Session, bobCarol: MessageKey, bobRandom: Random) {
        val vector = vectors["join"]
        val pending = createInit(Chat(group, carol, 0), null, createRandom("carol"))
        assertEquals(vector.text("seed"), toHex(pending.seed))
        assertEquals(vector.text("message"), toText(createJoin(group, carol, first.keyId, pending.init, mapOf(bob to bobCarol))))
        val reply = createReply(Chat(group, bob, carol, isPair = true), null, readInit(pending.init), bobRandom)
        assertEquals(vector.text("reply"), createPair(bob, carol, reply.bytes))
        checkSession(vector["session"], reply.session)

        val next = createGroupKey(group, bob, listOf(alice, carol), listOf(alice, carol), mapOf(alice to aliceBob, carol to reply.session), replace(first), bobRandom)
        assertEquals(vector["groupKey"].text("message"), next.text)
        val oldKey = GroupKey(1, first.keyId, first.secret, time)
        assertEquals(vector.text("groupHistory"), createHistory(group, bob, carol, reply.session, listOf(oldKey), bobRandom))
        assertEquals(vectors["group"].text("shareByBob"), shareGroupKey(group, bob, next.session, mapOf(carol to bobCarol)))
        val introduction = createInit(Chat(group, alice, carol), null, createRandom("introduction"))
        assertEquals(vectors["pairWithProof"].text("message"), createPair(alice, carol, introduction.init, next.session))

        val transfer = readTransfer(fromHex(vectors["groupTransfer"].text("bytes")))
        assertEquals(vectors["groupTransfer"].text("bytes"), toHex(writeTransfer(transfer)))
        val devices = createDevicesMessage(transfer.linkKey!!, bob, group, transfer.chats[1].entries, createRandom("devices of a pair"), carol)
        assertEquals(vectors["groupTransfer"].text("devicesForPair"), devices)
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
            val content = openFile(startFile(key, place), file)
            assertTrue("höhle.txt" in content.meta)
            assertEquals("Hello file", String(content.bytes))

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

    private val members = listOf(alice, bob, carol)

    @Test
    fun `group keys reach members through the keys with them, and others through a share`() {
        val random = createRandom("group")
        val aliceBob = key("ab")
        val bobCarol = key("bc")
        val created = createGroupKey(group, alice, listOf(carol, bob), listOf(bob, carol), mapOf(bob to aliceBob), null, random)
        val message = readGroup(created.text, alice)
        val bobs = openGroupKey(message, bob) { partner, keyId ->
            if (partner == alice && keyId == aliceBob.keyId) DmKey(aliceBob, true) else null
        }!!.session
        assertArrayEquals(created.session.secret, bobs.secret)
        assertEquals(members, bobs.allowedIds)
        assertNull(openGroupKey(message, carol) { _, _ -> DmKey(bobCarol, true) })

        val context = KeyContext(carol, 1, 1, start = listOf(bobs.keyId))
        val before = handleGroupKey(GroupChat(), message, null, context)
        assertNull(before.current)
        assertEquals(bobs.keyId, before.next!!.keyId)
        val share = readGroup(shareGroupKey(group, bob, bobs, mapOf(carol to bobCarol)), bob)
        val opened = openGroupKey(share, carol) { partner, _ -> if (partner == bob) DmKey(bobCarol, true) else null }!!
        assertArrayEquals(bobs.secret, opened.session.secret)
        assertSame(opened.session, handleGroupShare(before, share, opened, context).current)
        // Bob could have made this himself, and Discord could show it as sent by Alice
        assertNull(openGroupKey(message, alice) { _, _ -> DmKey(aliceBob, true) })
    }

    @Test
    fun `group keys can't be moved, changed, replaced or sent by others`() {
        val random = createRandom("group")
        val aliceBob = key("ab")
        val bobCarol = key("bc")
        val created = createGroupKey(group, alice, listOf(bob, carol), listOf(bob), mapOf(bob to aliceBob), null, random)
        val bytes = parse(created.text)!!.bytes

        fun open(message: GroupKeyMessage) = openGroupKey(message, bob) { partner, keyId ->
            if (partner == alice && keyId == aliceBob.keyId) DmKey(aliceBob, true) else null
        }
        assertNotNull(open(readGroupKey(bytes, Type.GROUP_KEY, group, alice)))
        assertNull(open(readGroupKey(bytes, Type.GROUP_KEY, dm, alice)))
        // She is in the group, but wasn't let in
        assertFails { readGroupKey(bytes, Type.GROUP_KEY, group, carol) }
        for (i in 7 until bytes.size) {
            val changed = bytes.copyOf().also { it[i] = (it[i].toInt() xor 1).toByte() }
            val opened = try {
                open(readGroupKey(changed, Type.GROUP_KEY, group, alice))
            } catch (_: ProtocolException) {
                null
            }
            assertNull("Byte $i", opened)
        }
        // Bob makes a copy for somebody who wasn't let in, and Discord shows it as sent by Alice
        val forged = bytes.copyOf().also { uint(carol, 8).copyInto(it, bytes.size - 64) }
        assertFails { readGroupKey(forged, Type.GROUP_KEY, group, alice) }

        fun shareWrongKey(session: GroupSession): String {
            val wrong = GroupSession(1, session.keyId, session.secret, session.replaces, members, members, alice, random(32), session.head)
            return shareGroupKey(group, bob, wrong, mapOf(carol to bobCarol))
        }
        assertFails { readGroup(shareWrongKey(created.session), bob) }
        val all = createGroupKey(group, alice, listOf(bob, carol), listOf(bob, carol), emptyMap(), null, random).session
        assertNull(openGroupKey(readGroup(shareWrongKey(all), bob), carol) { _, _ -> DmKey(bobCarol, true) })
    }

    private inner class TestKey(val session: GroupSession, val message: GroupKeyMessage, private val readerId: Long) {
        fun open(isCurrent: Boolean = true) = openGroupKey(message, readerId) { _, _ -> DmKey(key("ab"), isCurrent) }
    }

    @Test
    fun `everybody uses the newest group key of somebody who was let in, and only sends if it is safe`() {
        val random = createRandom("group")

        fun create(creator: Long, replaces: Replaced?, allowedIds: List<Long> = listOf(bob)): TestKey {
            val created = createGroupKey(group, creator, members - creator, allowedIds, mapOf(bob to key("ab")), replaces, random)
            return TestKey(created.session, readGroup(created.text, creator), bob)
        }
        val a = create(alice, null)
        val context = KeyContext(bob, 1, 1, start = listOf(a.session.keyId))
        val first = handleGroupKey(GroupChat(), a.message, a.open(), context)
        assertEquals(alice, first.current!!.creatorId)
        // Without knowing that this is the only chat, the user has to choose it
        val unclear = handleGroupKey(GroupChat(), a.message, a.open(), KeyContext(bob, 1, 1))
        assertTrue(unclear.current == null && unclear.next == null && unclear.isUnclear)
        assertEquals(alice, unclear.others[0].makerId)

        // Both replaced the first key, and the one that is later in the chat counts
        val b = create(alice, replace(a.session))
        val c = create(alice, replace(a.session))
        val state = listOf(b, c).fold(first) { chat, next -> handleGroupKey(chat, next.message, next.open(), context) }
        val current = state.current!!
        assertEquals(c.session.keyId, current.keyId)
        // Repeating an old one doesn't bring it back
        for (old in listOf(a, b)) assertEquals(state, handleGroupKey(state, old.message, old.open(), context))

        fun handleNext(next: TestKey, isCurrent: Boolean = true) = handleGroupKey(state, next.message, next.open(isCurrent), context)
        // A start by somebody who didn't know that there was one already
        assertSame(current, handleNext(create(alice, null)).current)
        // Somebody with an old key could have made it, so nothing can be sent
        val old = create(alice, replace(current))
        val waiting = handleNext(old, false)
        assertEquals(old.session.keyId, waiting.next!!.keyId)
        assertTrue(waiting.keys.any { it.keyId == old.session.keyId })
        // Carol wasn't let in
        assertSame(current, handleNext(create(carol, replace(current), listOf(alice, bob))).current)
        // The number can't be used up
        val high = create(alice, Replaced(MAX_EPOCH, a.session.keyId))
        assertEquals(MAX_EPOCH, high.message.epoch)
        assertSame(current, handleNext(high).current)
    }

    @Test
    fun `the biggest messages of a group fit in one message`() {
        val random = createRandom("group")
        val others = List(MAX_MEMBERS - 1) { carol + it }
        val keys = others.associateWith { key("ab") }
        val session = createGroupKey(group, alice, others, others, keys, null, random).session
        assertEquals(MAX_MEMBERS, session.allowedIds.size)
        shareGroupKey(group, alice, session, keys)
        val init = createInit(Chat(group, alice, 0), null, random).init
        toText(createJoin(group, alice, session.keyId, init, keys))
        createPair(alice, bob, init, session)
        createPair(bob, alice, createReply(Chat(group, bob, alice), null, readInit(init), random).bytes, session)
        createHistory(group, alice, bob, key("ab"), List(60) { GroupKey(it + 1L, toHex(random(8)), random(32), 1) }, random)

        val entry = Entry(EntryKind.READ_ONLY, false, 1, "0123456789abcdef", NO_KEY_ID, 1, ByteArray(32))
        createDevicesMessage(ByteArray(32) { 1 }, alice, dm, List(MAX_ENTRIES) { entry }, random)
        assertFails { createDevicesMessage(ByteArray(32), alice, dm, listOf(entry), random) }
    }

    @Test
    fun `joining and its keys can be read from the vectors`() {
        for (name in listOf("vectors.json", "vectorsWithoutPassword.json")) {
            val vectors = load(name)
            val vector = vectors["join"]
            val first = vectors["group"]

            fun bytesOf(text: String) = parse(text)!!.bytes
            val wish = readJoin(bytesOf(vector.text("message")))
            val bobCarol = first["bobAndCarolKey"].let { GroupKey(1, it.text("keyId"), fromHex(it.text("history")), 0) }
            assertTrue(hasJoinKey(wish, group, carol, bob, listOf(bobCarol)))
            assertFalse(hasJoinKey(wish, group, carol, alice, listOf(bobCarol)))
            val reply = readPair(bytesOf(vector.text("reply")), bob)
            val pending = Pending(wish.init, fromHex(vector.text("seed")), NO_KEY_ID, NO_KEY_ID)
            val session = acceptReply(Chat(group, carol, bob, isPair = true), null, pending, reply.bytes)!!
            checkSession(vector["session"], session)
            val opened = openGroupKey(readGroup(vector["groupKey"].text("message"), bob), carol) { _, _ -> DmKey(session, true) }!!.session
            assertEquals(vector["groupKey"].text("history"), toHex(opened.secret))
            val older = openHistory(readHistory(bytesOf(vector.text("groupHistory"))), group, bob, session).single()
            assertEquals(listOf<Any?>(first.text("keyId"), first.text("history"), bob), listOf<Any?>(older.keyId, toHex(older.secret), older.sharedBy))

            val pair = readPair(bytesOf(vectors["pairWithProof"].text("message")), alice)
            val reader = GroupChat(keys = listOf(GroupKey(2, opened.keyId, opened.secret, 0)), proofKeys = listOf(opened.keyId))
            assertEquals(vectors["pairWithProof"].text("proofKeyId"), checkProof(reader, pair.proof!!, alice, carol, pair.bytes))
            assertNull(checkProof(reader, pair.proof, bob, carol, pair.bytes))
            assertNull(checkProof(reader.copy(proofKeys = emptyList()), pair.proof, alice, carol, pair.bytes))

            val transfer = readTransfer(fromHex(vectors["groupTransfer"].text("bytes")))
            assertEquals(listOf(false, true), transfer.chats.map { isPairOf(transfer, it) })
            val linkKey = fromHex(vectors.text("linkKeyOfAlice"))
            val devices = bytesOf(vectors["groupTransfer"].text("devicesForPair"))
            val entry = openDevicesMessage(devices, linkKey, bob, group, carol).single()
            assertEquals(toHex(transfer.chats[1].entries.single().secret), toHex(entry.secret))
            assertFails { openDevicesMessage(devices, linkKey, bob, group) }
        }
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
            listOf(vectors.text("devices"), vectors.text("request"), vectors["group"].text("message")) +
            listOf("message", "reply", "groupHistory").map { vectors["join"].text(it) }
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
            for (read in listOf<(ByteArray) -> Any>(::readTransfer, { readChat(it, alice) }, { readAccount(it, alice) }, { openBackup(it, "") }, { addQrCode(null, toBase64(it)) })) {
                assertFails { read(changed) }
            }
        }
    }
}
