package com.github.secretnarwhal.securechats.protocol

import java.util.ArrayDeque
import java.util.concurrent.Executor

const val ALICE = 100000000000000001
const val BOB = 100000000000000002
const val CAROL = 100000000000000003
const val DAVE = 100000000000000004
const val GROUP = 500L
const val PLAIN_RESULT = "plain"

/** Predictable, and the same as createRandom of PrivateCord */
fun createRandom(name: String): Random {
    var count = 0
    return { length ->
        concat(List((length + 31) / 32) { sha256("$name ${count++}".toByteArray()) }).copyOf(length)
    }
}

/** Somebody who uses a plugin. There is also one that uses PrivateCord's engine, which isn't part of these tests */
interface Device {
    val userId: Long
    var isOnline: Boolean
    val events: List<String>

    fun onMessage(channelId: Long, message: RawMessage)

    fun onDeleted(channelId: Long, messageId: Long)

    fun start(channelId: Long)

    fun reconnect(isRestart: Boolean)

    /** Returns null while the engine is still busy, otherwise the encrypted message or why there is none */
    fun startSending(channelId: Long, text: String): () -> Sent?

    fun read(channelId: Long, message: RawMessage, time: Long): String

    fun isSecure(channelId: Long): Boolean

    /** For the user or the partner, so nothing can be sent */
    fun isWaiting(channelId: Long): Boolean
}

/** [text] is null if it can't be sent, and then [problem] says why */
class Sent(val text: String?, val problem: String)

class FakeChannel(var userIds: List<Long>, val isGroup: Boolean) {
    val log = ArrayList<RawMessage>()
}

/** Discord with its own clock. Everything happens on one thread, when [run] or [pass] is called */
class FakeDiscord : Executor {
    val channels = LinkedHashMap<Long, FakeChannel>()
    val devices = ArrayList<Device>()
    var now = 1_798_761_600_000
        private set

    private class Timer(val time: Long, val task: Runnable)

    private val tasks = ArrayDeque<Runnable>()
    private val timers = ArrayList<Timer>()
    private var count = 0L

    /** Other processes that could still be busy. Return false if there was nothing to do */
    val others = ArrayList<() -> Boolean>()

    init {
        val people = listOf(ALICE, BOB, CAROL, DAVE)
        channels[GROUP] = FakeChannel(people, true)
        for (i in people.indices) {
            for (j in i + 1 until people.size) channels[700L + 10 * i + j] = FakeChannel(listOf(people[i], people[j]), false)
        }
    }

    override fun execute(task: Runnable) {
        tasks.add(task)
    }

    fun getDm(a: Long, b: Long) = channels.entries.first { !it.value.isGroup && a in it.value.userIds && b in it.value.userIds }.key

    fun getChannel(channelId: Long, userId: Long): Channel? {
        val channel = channels[channelId]?.takeIf { userId in it.userIds } ?: return null
        return Channel(channel.isGroup, channel.userIds.filter { it != userId }, channel.log.lastOrNull()?.id)
    }

    fun fetch(channelId: Long, after: Long?, limit: Int): List<RawMessage> {
        val log = channels.getValue(channelId).log.filter { isAfter(it.id, after) }
        return (if (after != null) log.take(limit) else log.takeLast(limit)).reversed()
    }

    fun send(channelId: Long, senderId: Long, text: String): RawMessage {
        val channel = channels.getValue(channelId)
        val message = RawMessage(toSnowflake(now) + count++, senderId, text)
        channel.log.add(message)
        for (device in devices) if (device.isOnline && device.userId in channel.userIds) device.onMessage(channelId, message)
        return message
    }

    fun remove(channelId: Long, messageId: Long) {
        channels.getValue(channelId).log.removeAll { it.id == messageId }
        for (device in devices) if (device.isOnline) device.onDeleted(channelId, messageId)
    }

    fun wait(ms: Long, task: Runnable) {
        timers.add(Timer(now + ms, task))
    }

    /** Does everything that doesn't need time */
    fun run() {
        do {
            while (tasks.isNotEmpty()) tasks.remove().run()
        } while (others.any { it() } || tasks.isNotEmpty())
    }

    fun pass(ms: Long = 90_000) {
        val end = now + ms
        while (true) {
            run()
            val next = timers.filter { it.time <= end }.minByOrNull { it.time } ?: break
            timers.remove(next)
            now = maxOf(now, next.time)
            next.task.run()
        }
        now = end
    }

    fun <T> await(promise: Promise<T>, ms: Long = 0): T {
        var get: (() -> T)? = null
        promise.whenDone({ value -> get = { value } }, { error -> get = { throw error } })
        if (ms == 0L) run() else pass(ms)
        return checkNotNull(get) { "Still waiting" }()
    }

    fun trySay(device: Device, channelId: Long, text: String): Pair<RawMessage?, String> {
        val sending = device.startSending(channelId, text)
        for (i in 0 until 60) {
            val sent = sending()
            if (sent != null) {
                return if (sent.text == null) null to sent.problem else send(channelId, device.userId, sent.text) to ""
            }
            pass(1000)
        }
        error("Still waiting")
    }

    fun say(device: Device, channelId: Long, text: String): RawMessage {
        val (message, problem) = trySay(device, channelId, text)
        return checkNotNull(message) { "Not sent: $problem" }
    }

    fun getProblem(device: Device, channelId: Long) = trySay(device, channelId, "hi").second

    fun see(device: Device, channelId: Long, message: RawMessage) = device.read(channelId, message, now)

    fun connect(a: Device, b: Device) {
        a.start(getDm(a.userId, b.userId))
        pass()
    }

    fun addDevice(userId: Long, name: String = "engine ${devices.size}") = KotlinDevice(this, userId, name).also { devices.add(it) }
}

class KotlinDevice(val discord: FakeDiscord, override val userId: Long, name: String) : Device, Platform {
    override var isOnline = true
    override val events = ArrayList<String>()
    val errors = ArrayList<Throwable>()
    val disk = HashMap<Long, ByteArray>()
    private var savedLinkKey: ByteArray? = null

    override val executor get() = discord
    override val random = createRandom(name)
    private val promises = Promises(discord)

    // What a test can change
    var clockDifference = 0L
    var onSave: () -> Unit = { }
    var onPost: ((channelId: Long, text: String) -> Unit)? = null
    var onFetch: (() -> Promise<List<RawMessage>>?)? = null
    var mustAsk = false

    var engine = open()
        private set

    private fun open() = Engine(this, userId, savedLinkKey, disk.mapValues { readChat(it.value) })

    fun restart(): Promise<Unit> {
        engine.stop()
        engine = open()
        return engine.onConnected()
    }

    override fun now() = discord.now + clockDifference

    override fun wait(ms: Long) = Promise<Unit>(discord).also { promise -> discord.wait(ms) { promise.resolve(Unit) } }

    override fun saveChat(channelId: Long, chat: ChatRecord) = promises.start {
        onSave()
        disk[channelId] = writeChat(chat)
        promises.done
    }

    override fun saveLinkKey(linkKey: ByteArray) = promises.start {
        savedLinkKey = linkKey
        promises.done
    }

    override fun post(channelId: Long, text: String) = promises.start {
        check(isOnline) { "Offline" }
        onPost?.invoke(channelId, text) ?: discord.send(channelId, userId, text)
        promises.done
    }

    override fun fetch(channelId: Long, after: Long?, limit: Int) = promises.start {
        onFetch?.invoke() ?: promises.resolved(discord.fetch(channelId, after, limit))
    }

    override fun exists(channelId: Long, messageId: Long) =
        promises.resolved(discord.channels.getValue(channelId).log.any { it.id == messageId })

    override fun getChannel(channelId: Long) = discord.getChannel(channelId, userId)

    override fun getDm(userId: Long) = discord.getDm(this.userId, userId)

    override fun mustAsk(channelId: Long, partnerId: Long) = mustAsk

    override fun onEvent(channelId: Long, event: Event) {
        events.add(event.name)
    }

    override fun onError(error: Throwable) {
        errors.add(error)
    }

    override fun onMessage(channelId: Long, message: RawMessage) = engine.onMessage(channelId, message)

    override fun onDeleted(channelId: Long, messageId: Long) = engine.onDeleted(channelId, messageId)

    override fun start(channelId: Long) {
        engine.start(channelId)
    }

    override fun reconnect(isRestart: Boolean) {
        if (isRestart) restart() else engine.onConnected()
    }

    override fun startSending(channelId: Long, text: String): () -> Sent? {
        var sent: Sent? = null
        engine.prepareSend(channelId).whenDone(
            { key ->
                sent = when (key) {
                    is SendKey.Key -> Sent(hide(engine.encrypt(channelId, text, key.key), "\uD83D\uDC4B"), "")
                    SendKey.None -> Sent(null, PLAIN_RESULT)
                    SendKey.Blocked -> Sent(null, "blocked")
                    SendKey.NoMembers -> Sent(null, "no-members")
                }
            },
            { sent = Sent(null, "failed: ${it.message}") },
        )
        return { sent }
    }

    override fun read(channelId: Long, message: RawMessage, time: Long) = when (val result = engine.read(channelId, message, time)) {
        null -> message.text
        is ReadResult.Text -> result.text
        is ReadResult.Failed -> result.problem.name
    }

    override fun isSecure(channelId: Long) = engine.isSecure(channelId)

    override fun isWaiting(channelId: Long) = engine.getRecord(channelId)?.dm.let { it?.offer != null || it?.pending != null }

    fun getRecord(channelId: Long) = checkNotNull(engine.getRecord(channelId))

    fun getSession(channelId: Long) = engine.getRecord(channelId)?.dm?.session

    fun getKeyId(channelId: Long) = getSession(channelId)?.keyId
}
