package com.github.secretnarwhal.securechats

import com.github.secretnarwhal.securechats.protocol.*
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.IOException
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

private fun createAesKey() = KeyGenerator.getInstance("AES").run {
    init(256)
    generateKey()
}

private class FakeKeystore : Keystore {
    private var saved: SecretKey? = null

    /** Nothing can be read */
    var isWrong = false
    var isBroken = false

    override fun getKey(): SecretKey? {
        if (isBroken) throw IOException("The Keystore doesn't answer")
        return if (isWrong) createAesKey() else saved
    }

    override fun createKey() = createAesKey().also { saved = it }
}

/** A device with real files */
private class Phone(val discord: FakeDiscord, val directory: File, userId: Long, name: String) : Storage {
    val keystore = FakeKeystore()
    val device = discord.addDevice(userId, name)
    lateinit var files: KeyFiles
    lateinit var saved: SavedKeys

    /** While the files are read */
    var isKeystoreWrong = false

    val names get() = directory.list().orEmpty().sorted()

    init {
        device.storage = this
        start()
    }

    fun start() {
        device.restart()
        discord.pass()
    }

    override fun load(): kotlin.Pair<Account, Map<Long, ChatRecord>> {
        files = KeyFiles(directory, device.userId, keystore) { _, _ -> }
        keystore.isWrong = isKeystoreWrong
        saved = files.load()
        keystore.isWrong = false
        return saved.account to saved.chats
    }

    override fun saveChat(channelId: Long, chat: ChatRecord) = files.saveChat(channelId, chat)

    override fun saveAccount(account: Account) = files.saveAccount(account)

    fun file(name: String) = File(directory, name)

    fun damage(name: String) = file(name).writeBytes(file(name).readBytes().also { it[20] = (it[20] + 1).toByte() })

    /** Starts while these files can't be read. They are fine again after that, whatever they are called then */
    fun startWithout(vararg names: String, action: () -> Unit = { }) {
        for (name in names) damage(name)
        val damaged = names.map { file(it).readBytes() }
        start()
        action()
        for (file in directory.listFiles()!!) {
            if (damaged.any { it.contentEquals(file.readBytes()) }) damage(file.name, -1)
        }
    }

    private fun damage(name: String, change: Int) =
        file(name).writeBytes(file(name).readBytes().also { it[20] = (it[20] + change).toByte() })

    /** What the plugin does with a message. Null if it refuses */
    fun send(channelId: Long, text: String): RawMessage? {
        val outbox = Outbox(
            device.engine,
            discord,
            object : Passwords {
                override fun encrypt(draft: Draft) = draft.text

                override fun decrypt(text: String): String? = null
            },
            { false },
            { it in saved.damaged && !device.isSecure(it) },
            { true },
        )
        val outgoing = try {
            discord.await(outbox.prepare(Draft(channelId, text)), 30_000)
        } catch (_: RefusedException) {
            return null
        }
        assertNotNull("Sent unencrypted", outgoing.key)
        return discord.send(channelId, device.userId, outgoing.text).also { discord.pass() }
    }
}

class RecoveryTest {
    @get:Rule
    val folder = TemporaryFolder()

    private val discord = FakeDiscord()
    private val dm = discord.getDm(ALICE, BOB)
    private val dmFile = "$dm.chat"
    private val groupFile = "$GROUP.chat"
    private val phone by lazy { Phone(discord, File(folder.root, "keys"), ALICE, "phone") }
    private val alice get() = phone.device
    private val bob = discord.addDevice(BOB, "bob")

    private fun see(message: RawMessage) = discord.see(alice, dm, message)

    private fun startDm(): RawMessage {
        discord.connect(alice, bob)
        discord.await(alice.engine.verify(dm, alice.getKeyId(dm)!!, null), 1000)
        return discord.say(bob, dm, "old")
    }

    // The link with other devices

    private val linkKey = ByteArray(32) { 1 }
    private val link get() = phone.saved.account.linkKey

    private fun startLinked() {
        phone.files.saveAccount(Account(linkKey, 5, mapOf(6L to 7L)))
        phone.start()
        assertArrayEquals(linkKey, link)
    }

    @Test
    fun `the link isn't lost if its file can't be read for a while`() {
        startLinked()
        for (times in listOf(1, 3)) {
            repeat(times) {
                phone.startWithout("link", "account") {
                    assertNull(link)
                    assertTrue(phone.saved.isLinkLost && !alice.engine.hasLinkKey)
                    phone.files.saveAccount(Account(null, 8, mapOf(1L to 2L)))
                }
            }
            phone.start()
            assertArrayEquals(linkKey, link)
            assertFalse(phone.saved.isLinkLost)
        }
        assertEquals(mapOf(1L to 2L), phone.saved.account.searched)
    }

    @Test
    fun `a link that is gone stays gone, and the user can link again`() {
        startLinked()
        phone.damage("link")
        repeat(3) {
            phone.start()
            phone.files.saveAccount(Account(null, 9))
            assertTrue(phone.saved.isLinkLost)
        }
        val before = phone.file("link").readBytes()
        val newKey = ByteArray(32) { 2 }
        phone.files.saveAccount(Account(newKey, 9))
        phone.start()
        assertArrayEquals(newKey, link)
        assertFalse(phone.saved.isLinkLost)
        // The old key isn't anywhere anymore, so it can't come back
        assertEquals(listOf("account", "link"), phone.names)
        assertFalse(before.contentEquals(phone.file("link").readBytes()))
    }

    @Test
    fun `a damaged account without a link asks for nothing`() {
        phone.files.saveAccount(Account(null, 5))
        phone.startWithout("account") { assertFalse(phone.saved.isLinkLost) }
        phone.start()
        assertFalse(phone.saved.isLinkLost)
    }

    /** Version 1.1 only had the file of the link, with the same content */
    @Test
    fun `the upgrade keeps a link that can't be read`() {
        startLinked()
        phone.file("account").delete()
        phone.startWithout("link") {
            assertTrue(phone.saved.isLinkLost)
            phone.files.saveAccount(Account(null, 8))
        }
        assertEquals(listOf("account", "link"), phone.names)
        phone.start()
        assertArrayEquals(linkKey, link)
        assertEquals(8L, phone.saved.account.checked)

        phone.file("account").delete()
        phone.start()
        assertArrayEquals(linkKey, link)
        phone.files.saveAccount(Account(link, 9))
        phone.start()
        assertArrayEquals(linkKey, link)
    }

    @Test
    fun `the app can stop between the two files of a new link`() {
        startLinked()
        val account = phone.file("account").readBytes()
        val newKey = ByteArray(32) { 2 }
        phone.files.saveAccount(Account(newKey, 9))
        phone.file("account").writeBytes(account)
        phone.start()
        assertArrayEquals(newKey, link)
        phone.file("link.new").writeBytes(ByteArray(3))
        phone.start()
        assertArrayEquals(newKey, link)
    }

    // Chats

    @Test
    fun `a chat goes on after its file couldn't be read for a while`() {
        for (times in listOf(1, 3)) {
            val old = if (times == 1) startDm() else discord.say(bob, dm, "old")
            val keyId = alice.getKeyId(dm)
            val missed = ArrayList<RawMessage>()
            repeat(times) {
                phone.startWithout(*phone.names.filter { it.startsWith("$dm.") }.toTypedArray()) {
                    missed += discord.say(bob, dm, "missed")
                    discord.pass()
                    assertTrue(alice.isSecure(dm))
                    assertEquals("MISSING", see(old))
                    assertNull(phone.send(dm, "secret"))
                }
                assertTrue("$dm.bad" in phone.names)
            }
            phone.start()
            assertEquals(listOf(dmFile), phone.names.filter { it.startsWith("$dm.") })
            assertEquals(keyId, alice.getKeyId(dm))
            assertTrue(alice.getRecord(dm).dm!!.isVerified)
            assertEquals(listOf("old") + missed.map { "missed" }, (listOf(old) + missed).map { see(it) })
            assertEquals("again", discord.see(bob, dm, phone.send(dm, "again")!!))
            assertTrue(alice.errors.isEmpty() && "WARNING" !in alice.events)
        }
    }

    @Test
    fun `a key that was replaced in the meantime is used`() {
        startDm()
        val keyId = alice.getKeyId(dm)
        lateinit var missed: RawMessage
        phone.startWithout(dmFile) {
            discord.pass(ROTATE_AFTER_MS)
            missed = discord.say(bob, dm, "new key")
            discord.pass()
            assertNull(phone.send(dm, "secret"))
        }
        phone.start()
        discord.pass()
        assertEquals("new key", see(missed))
        assertEquals("again", discord.see(bob, dm, phone.send(dm, "again")!!))
        assertFalse(alice.getKeyId(dm) == keyId)
        assertTrue(alice.getRecord(dm).dm!!.isVerified)
    }

    @Test
    fun `a chat that can't be read anymore only starts again if the user wants that`() {
        val old = startDm()
        phone.damage(dmFile)
        repeat(3) {
            phone.start()
            assertNull(phone.send(dm, "secret"))
            discord.say(bob, dm, "hi")
            discord.pass()
            assertTrue(dm in phone.saved.damaged)
        }
        alice.start(dm)
        discord.pass()
        discord.await(bob.engine.accept(dm, bob.getRecord(dm).dm!!.offer!!, null), 90_000)
        assertEquals("new", discord.see(bob, dm, phone.send(dm, "new")!!))
        phone.start()
        assertEquals("MISSING", see(old))
        assertFalse(alice.getRecord(dm).dm!!.isVerified)
        assertEquals("new", discord.see(bob, dm, phone.send(dm, "new")!!))
    }

    @Test
    fun `old keys are only for reading once there is a new one`() {
        val old = startDm()
        val oldKey = alice.getSession(dm)!!
        phone.startWithout(dmFile) {
            discord.say(bob, dm, "hi")
            alice.start(dm)
            discord.pass()
            discord.await(bob.engine.accept(dm, bob.getRecord(dm).dm!!.offer!!, null), 90_000)
            assertNotNull(phone.send(dm, "new"))
        }
        val newKeyId = alice.getKeyId(dm)
        assertFalse(newKeyId == oldKey.keyId)
        phone.start()
        assertEquals("old", see(old))
        assertEquals(newKeyId, alice.getKeyId(dm))
        assertFalse(alice.getRecord(dm).dm!!.isVerified)
        assertEquals(listOf(dmFile), phone.names.filter { it.startsWith("$dm.") })
        assertEquals("new", discord.see(bob, dm, phone.send(dm, "new")!!))

        // Whoever still has the old key can't pretend that this was written now
        val late = RawMessage(toSnowflake(discord.now), BOB, encryptText("late", discord.now, oldKey, Place(dm, BOB), bob.random))
        assertTrue((alice.engine.read(dm, late, discord.now) as ReadResult.Text).isOutdated)
    }

    @Test
    fun `decisions from the meantime stay`() {
        startDm()
        phone.startWithout(dmFile) {
            // Somebody else starts from the beginning, and the user doesn't want that
            val other = discord.addDevice(BOB, "other bob")
            bob.isOnline = false
            other.start(dm)
            discord.pass()
            val offer = alice.getRecord(dm).dm!!.offer!!
            discord.await(alice.engine.decline(dm, offer, null), 1000)
            other.engine.stop()
            discord.devices.remove(other)
            bob.isOnline = true
        }
        val keyId = bob.getKeyId(dm)
        phone.start()
        assertEquals(keyId, alice.getKeyId(dm))
        assertNull(alice.getRecord(dm).dm!!.offer)
        assertTrue(alice.getRecord(dm).dm!!.isVerified)
    }

    @Test
    fun `an open question from the meantime is asked again, with a warning`() {
        startDm()
        phone.startWithout(dmFile) {
            bob.engine.stop()
            discord.devices.remove(bob)
            discord.addDevice(BOB, "new phone").start(dm)
            discord.pass()
            assertTrue(alice.getRecord(dm).dm!!.offer is Offer.New)
        }
        phone.start()
        assertTrue(alice.getRecord(dm).dm!!.offer is Offer.New)
        assertNotNull(alice.getSession(dm))
        assertNull(phone.send(dm, "secret"))
    }

    @Test
    fun `a device that was unlinked in the meantime doesn't keep the key`() {
        startDm()
        phone.startWithout(dmFile) {
            discord.say(bob, dm, "hi")
            discord.pass()
            discord.await(alice.engine.unlinkDevices(), 3000)
        }
        val keyId = alice.getRecord(dm).dm?.session?.keyId
        assertNull(keyId)
        phone.start()
        assertFalse(alice.getKeyId(dm) == null)
        // It was replaced right away, because Bob is online
        assertNull(alice.getRecord(dm).unsafe)
        assertEquals(2L, alice.getSession(dm)!!.epoch)
    }

    @Test
    fun `an older file never replaces a newer one that can't be read`() {
        val old = startDm()
        phone.startWithout(dmFile) {
            discord.say(bob, dm, "hi")
            discord.pass()
        }
        assertEquals(listOf("$dm.bad", dmFile), phone.names.filter { it.startsWith("$dm.") }.sorted())
        // Now the newer one fails. What is in there isn't known, so the older one is only for reading
        phone.startWithout(dmFile) {
            assertEquals("old", see(old))
            assertNull(alice.getKeyId(dm))
            assertNull(phone.send(dm, "secret"))
            discord.say(bob, dm, "hi")
            discord.pass()
            assertTrue("$dm.1.bad" in phone.names)
        }
        // It had nothing new
        phone.start()
        assertEquals(listOf(dmFile), phone.names.filter { it.startsWith("$dm.") })
        assertEquals(bob.getKeyId(dm), alice.getKeyId(dm))
        assertNotNull(phone.send(dm, "secret"))
    }

    @Test
    fun `an old key isn't used while the file with a newer one can't be read`() {
        val old = startDm()
        lateinit var new: RawMessage
        phone.startWithout(dmFile) {
            alice.start(dm)
            discord.pass()
            discord.await(bob.engine.accept(dm, bob.getRecord(dm).dm!!.offer!!, null), 90_000)
            new = phone.send(dm, "new")!!
        }
        phone.startWithout(dmFile) {
            discord.say(bob, dm, "hi")
            discord.pass()
        }
        assertEquals(listOf("$dm.1.bad", "$dm.bad", dmFile), phone.names.filter { it.startsWith("$dm.") })
        phone.startWithout("$dm.1.bad") {
            assertNull(alice.getSession(dm))
            assertNull(phone.send(dm, "secret"))
            assertEquals("old", see(old))
        }
        phone.start()
        assertEquals(listOf("old", "new"), listOf(see(old), see(new)))
        assertEquals(listOf(dmFile), phone.names.filter { it.startsWith("$dm.") })
        assertTrue(alice.getKeyId(dm).let { it == null || it == bob.getKeyId(dm) })
    }

    @Test
    fun `the app can stop at any time`() {
        val old = startDm()
        val keyId = alice.getKeyId(dm)
        val good = phone.file(dmFile).readBytes()
        fun check() {
            phone.start()
            assertEquals("old", see(old))
            assertEquals(keyId, alice.getKeyId(dm))
            assertEquals(listOf(dmFile), phone.names.filter { it.startsWith("$dm.") })
            assertNotNull(phone.send(dm, "secret"))
        }

        // After the old file was put aside, and while the new one is written
        assertTrue(phone.file(dmFile).renameTo(phone.file("$dm.bad")))
        check()
        phone.file(dmFile).renameTo(phone.file("$dm.bad"))
        phone.file("$dmFile.new").writeBytes(good.copyOf(40))
        phone.start()
        phone.file("$dmFile.new").delete()
        check()

        // Also if the old one still can't be read then
        phone.file(dmFile).renameTo(phone.file("$dm.bad"))
        phone.startWithout("$dm.bad") { assertNull(phone.send(dm, "secret")) }
        check()

        // After the keys were taken over, but before the old file was deleted
        phone.file("$dm.bad").writeBytes(good)
        check()
    }

    @Test
    fun `nothing is sent or lost if the Keystore fails while a file is saved`() {
        val old = startDm()
        phone.startWithout(dmFile) {
            phone.load()
            val bytes = phone.file("$dm.bad").readBytes()
            phone.keystore.isBroken = true
            assertThrows(IOException::class.java) { phone.files.saveChat(dm, ChatRecord()) }
            phone.keystore.isBroken = false
            assertArrayEquals(bytes, phone.file("$dm.bad").readBytes())
            assertNull(phone.send(dm, "secret"))
        }
        phone.keystore.isBroken = true
        assertThrows(IOException::class.java) { phone.files.load() }
        phone.keystore.isBroken = false
        phone.start()
        assertEquals("old", see(old))
        assertNotNull(phone.send(dm, "secret"))
    }

    @Test
    fun `everything is back if the Keystore was wrong for some starts`() {
        startLinked()
        val old = startDm()
        discord.startGroup(alice, bob)
        val oldGroup = discord.say(bob, GROUP, "old group")
        phone.isKeystoreWrong = true
        repeat(3) {
            phone.start()
            assertNull(phone.send(dm, "secret"))
            assertNull(phone.send(GROUP, "secret"))
            assertTrue(phone.saved.isLinkLost)
        }
        phone.isKeystoreWrong = false
        phone.start()
        assertArrayEquals(linkKey, link)
        assertEquals(listOf("old", "old group"), listOf(see(old), discord.see(alice, GROUP, oldGroup)))
        assertNotNull(phone.send(dm, "secret"))
        assertEquals("again", discord.see(bob, GROUP, phone.send(GROUP, "again")!!))
        assertTrue(phone.names.none { it.endsWith(".bad") })
    }

    // Groups

    private val carol by lazy { discord.addDevice(CAROL, "carol") }

    private fun startGroup(): RawMessage {
        discord.setMembers(listOf(ALICE, BOB, CAROL))
        discord.startGroup(alice, bob, carol)
        discord.pass()
        return discord.say(bob, GROUP, "old")
    }

    @Test
    fun `a group goes on after its file couldn't be read for a while`() {
        val old = startGroup()
        val keyId = alice.current.keyId
        repeat(2) {
            phone.startWithout(groupFile) {
                discord.say(carol, GROUP, "hi")
                discord.pass()
                assertNull(phone.send(GROUP, "secret"))
                assertEquals("MISSING", discord.see(alice, GROUP, old))
            }
            phone.start()
            assertEquals(keyId, alice.current.keyId)
            assertEquals("old", discord.see(alice, GROUP, old))
            val message = phone.send(GROUP, "again")!!
            assertEquals(listOf("again", "again"), listOf(bob, carol).map { discord.see(it, GROUP, message) })
            assertEquals(listOf(groupFile), phone.names.filter { it.startsWith("$GROUP.") })
        }
    }

    @Test
    fun `nobody who was removed in the meantime is back in a group`() {
        val old = startGroup()
        phone.startWithout(groupFile) {
            discord.say(bob, GROUP, "hi")
            discord.removeMember(bob, CAROL)
            discord.pass()
            assertNull(phone.send(GROUP, "secret"))
            // Discord forgets how that happened
            val removal = discord.channels.getValue(GROUP).log.last { it.senderId == BOB && parse(it.text)?.type == Type.GROUP_KEY }
            discord.remove(GROUP, removal.id)
        }
        phone.start()
        assertEquals("old", discord.see(alice, GROUP, old))
        assertNull(alice.group.current)
        assertFalse(CAROL in getList(alice.group)!!)
        assertNull(phone.send(GROUP, "secret"))
        // Somebody lets the phone in again
        discord.askToJoin(alice)
        discord.letIn(bob, ALICE)
        discord.pass()
        val message = phone.send(GROUP, "without carol")!!
        assertEquals(listOf("without carol", "MISSING"), listOf(bob, carol).map { discord.see(it, GROUP, message) })
    }

    @Test
    fun `a group that the user left or asked again doesn't go on`() {
        startGroup()
        val group = alice.group
        val lost = GroupChat(isSecure = true, isUnclear = true)
        assertTrue(canGoOn(lost, group))
        assertFalse(canGoOn(stopReading(group, discord.now), group))
        assertFalse(canGoOn(lost.copy(others = listOf(OtherChat(NextKey(1, "left", 0, 0), BOB, emptyMap(), emptyList()))), group))
        assertFalse(canGoOn(lost.copy(decidedIds = listOf(BOB)), group))
        // What is taken over for reading never has more than that
        val recovered = addOlderKeys(stopReading(group, discord.now), group)
        assertNull(recovered.current)
        assertTrue(recovered.pairs.keys == group.pairs.keys && recovered.isSecure)
    }

    @Test
    fun `a group is replaced after a device was unlinked in the meantime`() {
        startGroup()
        val keyId = alice.current.keyId
        phone.startWithout(groupFile) {
            discord.say(bob, GROUP, "hi")
            discord.pass()
            discord.await(alice.engine.unlinkDevices(), 3000)
        }
        phone.start()
        assertTrue(alice.group.isStale || alice.current.keyId != keyId)
        discord.pass()
        val message = phone.send(GROUP, "new key")!!
        assertEquals(listOf("new key", "new key"), listOf(bob, carol).map { discord.see(it, GROUP, message) })
        assertFalse(alice.current.keyId == keyId)
        assertTrue(alice.group.pairs.values.all { it.unsafe == null })
    }

    @Test
    fun `old group keys are only for reading once there is a new one`() {
        val old = startGroup()
        phone.startWithout(groupFile) {
            discord.say(bob, GROUP, "hi")
            discord.askToJoin(alice)
            discord.letIn(bob, ALICE)
            discord.pass()
            assertNotNull(phone.send(GROUP, "new"))
            discord.removeMember(alice, CAROL)
            discord.pass()
        }
        val keyId = alice.current.keyId
        phone.start()
        assertEquals(keyId, alice.current.keyId)
        assertEquals("old", discord.see(alice, GROUP, old))
        assertFalse(CAROL in alice.current.allowedIds)
        val message = phone.send(GROUP, "without carol")!!
        assertEquals(listOf("without carol", "MISSING"), listOf(bob, carol).map { discord.see(it, GROUP, message) })
    }

    @Test
    fun `somebody who left Discord's group in the meantime is still out`() {
        startGroup()
        phone.startWithout(groupFile) {
            discord.say(bob, GROUP, "hi")
            bob.isOnline = false
            discord.setMembers(listOf(ALICE, BOB))
            discord.setMembers(listOf(ALICE, BOB, CAROL))
            discord.pass()
        }
        phone.start()
        val message = phone.send(GROUP, "without carol")
        if (message != null) assertEquals("MISSING", discord.see(carol, GROUP, message))
        assertFalse(isReader(alice.group, CAROL))
    }

    /** Starts at random times with random files that can't be read */
    @Test
    fun `random failures never lose a key or send anything unencrypted`() {
        var starts = 0
        for (seed in 1..(Integer.getInteger("runs") ?: 40)) {
            val test = RecoveryTest()
            val directory = File(folder.newFolder(), "keys")
            starts += test.runRandom(createNext("recovery $seed"), Phone(test.discord, directory, ALICE, "phone $seed"), seed)
            goesOn += test.goesOn
            stuck += test.stuck
        }
        println("$goesOn chats went on, $stuck need the user. $starts starts with files that couldn't be read")
    }

    private var goesOn = 0
    private var stuck = 0

    private fun runRandom(next: (Int) -> Int, phone: Phone, seed: Int): Int {
        val alice = phone.device
        discord.setMembers(listOf(ALICE, BOB))
        discord.connect(alice, bob)
        discord.startGroup(alice, bob)
        val seen = ArrayList<Triple<Long, RawMessage, String>>()
        var starts = 0
        fun talk(count: Int) = repeat(count) {
            val channelId = listOf(dm, GROUP)[next(2)]
            val text = "$seed ${seen.size}"
            val message = if (next(2) == 0) phone.send(channelId, text) else discord.trySay(bob, channelId, text).first
            if (message != null && discord.see(alice, channelId, message) == text) seen += Triple(channelId, message, text)
            if (next(4) == 0) discord.pass(ROTATE_AFTER_MS)
        }
        repeat(4) {
            talk(3)
            repeat(1 + next(3)) {
                val names = phone.names.filter { it.endsWith(".chat") || it.endsWith(".bad") }.filter { next(2) == 0 }
                starts++
                phone.startWithout(*names.toTypedArray()) { talk(next(4)) }
            }
            phone.start()
            for ((channelId, message, text) in seen) {
                assertEquals("run $seed, chat $channelId, ${phone.names}", text, discord.see(alice, channelId, message))
            }
            assertTrue("run $seed", phone.names.none { it.endsWith(".bad") })
            for (channelId in listOf(dm, GROUP)) {
                val message = phone.send(channelId, "go on")
                if (message != null) {
                    assertEquals("run $seed", "go on", discord.see(bob, channelId, message))
                    goesOn++
                } else {
                    stuck++
                }
            }
            assertEquals("run $seed", emptyList<Throwable>(), alice.errors)
        }
        return starts
    }
}
