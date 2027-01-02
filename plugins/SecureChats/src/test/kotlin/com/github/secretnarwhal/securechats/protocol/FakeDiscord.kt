package com.github.secretnarwhal.securechats.protocol

import org.junit.Assert.assertEquals
import java.util.ArrayDeque
import java.util.concurrent.Executor

const val ALICE = 100000000000000001
const val BOB = 100000000000000002
const val CAROL = 100000000000000003
const val DAVE = 100000000000000004
const val ERIN = 100000000000000005
const val GROUP = 500L
const val PLAIN_RESULT = "plain"
private val PROBLEMS = mapOf(SendKey.Blocked to "blocked", SendKey.NotLetIn to "not-let-in", SendKey.NoCopy to "no-copy")
private const val MAX_STEPS = 3000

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

    /** What a Discord that lies doesn't show here */
    var hides: (RawMessage) -> Boolean
    val events: List<String>

    fun onMessage(channelId: Long, message: RawMessage)

    fun onDeleted(channelId: Long, messageId: Long)

    fun start(channelId: Long)

    fun reconnect(isRestart: Boolean)

    fun onShown(channelId: Long, messages: List<RawMessage>)

    /** Returns null while the engine is still busy, otherwise the encrypted message or why there is none */
    fun startSending(channelId: Long, text: String, editedId: Long = 0): () -> Sent?

    fun read(channelId: Long, message: RawMessage, time: Long): String

    fun isSecure(channelId: Long): Boolean

    /** For the user or the partner, so nothing can be sent */
    fun isWaiting(channelId: Long): Boolean

    fun getGroupInfo(): GroupInfo

    fun letIn(memberId: Long, withHistory: Boolean, wish: String? = null)

    fun removeMember(memberId: Long)

    fun askToJoin(otherId: String? = null)

    fun stay(otherIds: List<String>)

    /** Accepts the changed keys of these people in the group, except for those that an attacker made */
    fun answerOffers(memberIds: List<Long>, isFake: (Offer) -> Boolean = { false })
}

/** [keyId] and [allowedIds] are about the current key */
class GroupInfo(val keyId: String?, val allowedIds: List<Long>?, val view: GroupView) {
    val states get() = view.members.associate { it.id to it.state }
}

/** [text] is null if it can't be sent, and then [problem] says why. [allowedIds]: who was let in with the key in a group */
class Sent(val text: String?, val problem: String, val allowedIds: List<Long>? = null)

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

    /** Who was let in with the key of a message, by its id */
    val allowed = HashMap<Long, List<Long>?>()

    /** Other processes that could still be busy. Return false if there was nothing to do */
    val others = ArrayList<() -> Boolean>()

    init {
        val people = listOf(ALICE, BOB, CAROL, DAVE, ERIN)
        channels[GROUP] = FakeChannel(people.take(4), true)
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

    fun fetch(channelId: Long, device: Device, after: Long?, limit: Int, before: Long?): List<RawMessage> {
        val log = channels.getValue(channelId).log.filter {
            !device.hides(it) && isAfter(it.id, after) && (before == null || isAfter(before, it.id))
        }
        return (if (after != null) log.take(limit) else log.takeLast(limit)).reversed()
    }

    fun send(channelId: Long, senderId: Long, text: String, movedIds: List<Long>? = null): RawMessage {
        val channel = channels.getValue(channelId)
        val message = RawMessage(toSnowflake(now) + count++, senderId, text, movedIds = movedIds)
        channel.log.add(message)
        for (device in devices) {
            if (device.isOnline && device.userId in channel.userIds && !device.hides(message)) device.onMessage(channelId, message)
        }
        return message
    }

    /** Like in Discord, the group says who leaves and comes back, except for somebody who leaves silently */
    fun setMembers(userIds: List<Long>, isSilent: Boolean = false) {
        val channel = channels.getValue(GROUP)
        val before = channel.userIds
        channel.userIds = userIds
        if (devices.isEmpty()) return
        for (id in if (isSilent) emptyList() else before - userIds) send(GROUP, id, "", listOf(id))
        for (id in userIds - before) send(GROUP, id, "", listOf(id))
    }

    fun edit(channelId: Long, message: RawMessage, text: String): RawMessage {
        val edited = message.copy(text = text, isEdited = true)
        channels.getValue(channelId).log.replaceAll { if (it.id == message.id) edited else it }
        return edited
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
        for (i in 0..MAX_STEPS) {
            check(i < MAX_STEPS) { "This goes on forever" }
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

    /** [edited] is a message that the device sent before */
    fun trySay(device: Device, channelId: Long, text: String, edited: RawMessage? = null): kotlin.Pair<RawMessage?, String> {
        val sending = device.startSending(channelId, text, edited?.id ?: 0)
        for (i in 0 until 600) {
            run()
            val sent = sending()
            if (sent != null) {
                val message = sent.text?.let { if (edited != null) edit(channelId, edited, it) else send(channelId, device.userId, it) }
                if (message != null) allowed[message.id] = sent.allowedIds
                pass(1000)
                return message to sent.problem
            }
            pass(100)
        }
        error("Still waiting")
    }

    fun say(device: Device, channelId: Long, text: String): RawMessage {
        val (message, problem) = trySay(device, channelId, text)
        return checkNotNull(message) { "Not sent: $problem" }
    }

    fun getProblem(device: Device, channelId: Long): String {
        val (message, problem) = trySay(device, channelId, "hi")
        // It has to be known before the next try, because the text only stays in the text box then
        if (device is KotlinDevice && (message != null || problem in PROBLEMS.values)) {
            assertEquals(problem, PROBLEMS[device.engine.getProblem(channelId)].orEmpty())
        }
        return problem
    }

    fun see(device: Device, channelId: Long, message: RawMessage) = device.read(channelId, message, now)

    fun connect(a: Device, b: Device) {
        a.start(getDm(a.userId, b.userId))
        pass()
    }

    fun addDevice(userId: Long, name: String = "engine ${devices.size}") =
        KotlinDevice(this, userId, name).also { devices.add(it) }
}

/** In place of the memory */
interface Storage {
    fun load(): kotlin.Pair<Account, Map<Long, ChatRecord>>

    fun saveChat(channelId: Long, chat: ChatRecord)

    fun saveAccount(account: Account)
}

class KotlinDevice(val discord: FakeDiscord, override val userId: Long, name: String) : Device, Platform {
    override var isOnline = true
    override var hides: (RawMessage) -> Boolean = { false }
    override val events = ArrayList<String>()
    val errors = ArrayList<Throwable>()
    val disk = HashMap<Long, ByteArray>()
    private var savedAccount = writeAccount(Account())

    override val executor get() = discord
    override val random = createRandom(name)
    private val promises = Promises(discord)

    // What a test can change
    var clockDifference = 0L
    var onSave: (ChatRecord) -> Unit = { }
    var onPost: ((channelId: Long, text: String) -> Unit)? = null
    var onFetch: (() -> Promise<List<RawMessage>>?)? = null
    var closedDmWith: Long? = null
    var isOff = false
    var mustAsk = false

    /** Has a version that only knows the long form of messages */
    var isOld = false
    var storage: Storage? = null

    var engine = open()
        private set

    private fun open(): Engine {
        val (account, chats) = storage?.load()
            ?: (readAccount(savedAccount, userId) to disk.mapValues { readChat(it.value, userId) })
        return Engine(this, userId, account, chats)
    }

    fun restart(): Promise<Unit> {
        engine.stop()
        engine = open()
        return engine.onConnected()
    }

    override fun now() = discord.now + clockDifference

    override fun wait(ms: Long) = Promise<Unit>(discord).also { promise -> discord.wait(ms) { promise.resolve(Unit) } }

    override fun saveChat(channelId: Long, chat: ChatRecord) = promises.start {
        onSave(chat)
        storage?.saveChat(channelId, chat) ?: disk.set(channelId, writeChat(chat))
        promises.done
    }

    override fun saveAccount(account: Account) = promises.start {
        storage?.saveAccount(account)
        savedAccount = writeAccount(account)
        promises.done
    }

    override fun post(channelId: Long, text: String) = promises.start {
        check(isOnline) { "Offline" }
        onPost?.invoke(channelId, text) ?: discord.send(channelId, userId, if (isOld) expand(text) else text)
        promises.done
    }

    override fun fetch(channelId: Long, after: Long?, limit: Int, before: Long?) = promises.start {
        onFetch?.invoke() ?: promises.resolved(discord.fetch(channelId, this, after, limit, before).map(::toView))
    }

    override fun exists(channelId: Long, messageId: Long) =
        promises.resolved(discord.channels.getValue(channelId).log.any { it.id == messageId })

    override fun getChannel(channelId: Long) = discord.getChannel(channelId, userId)

    override fun getDm(userId: Long) = if (userId == closedDmWith) null else discord.getDm(this.userId, userId)

    override fun getChannelIds() = discord.channels.filterValues { userId in it.userIds }.keys.toList()

    override fun isOff(channelId: Long) = isOff

    override fun mustAsk(channelId: Long, partnerId: Long) = mustAsk

    override fun onEvent(channelId: Long, event: Event, memberId: Long?) {
        events.add(event.name)
    }

    override fun onError(error: Throwable) {
        errors.add(error)
    }

    override fun onMessage(channelId: Long, message: RawMessage) = engine.onMessage(channelId, toView(message))

    override fun onDeleted(channelId: Long, messageId: Long) = engine.onDeleted(channelId, messageId)

    /** Older versions see text that they don't know instead of short messages */
    private fun toView(message: RawMessage) = if (isOld && expand(message.text) != message.text) message.copy(text = ".") else message

    private var sent = 0

    /** Not each message has a phrase */
    private fun hideOrNot(text: String) =
        (if (sent++ % 3 != 0) hide(text, "\uD83D\uDC4B", Method.DENSE) else null) ?: if (isOld) text else shorten(text)

    override fun start(channelId: Long) {
        engine.start(channelId)
    }

    override fun reconnect(isRestart: Boolean) {
        if (isRestart) restart() else engine.onConnected()
    }

    override fun onShown(channelId: Long, messages: List<RawMessage>) = engine.onShown(channelId, messages)

    override fun startSending(channelId: Long, text: String, editedId: Long): () -> Sent? {
        var sent: Sent? = null
        engine.prepareSend(channelId).whenDone(
            { key ->
                sent = when (key) {
                    is SendKey.Key -> {
                        val allowedIds = engine.getRecord(channelId)?.group?.current?.takeIf { it.keyId == key.key.keyId }?.allowedIds
                        Sent(hideOrNot(engine.encrypt(channelId, text, key.key, editedId)), "", allowedIds)
                    }
                    SendKey.None -> Sent(null, PLAIN_RESULT)
                    else -> Sent(null, PROBLEMS.getValue(key))
                }
            },
            { sent = Sent(null, "failed: ${it.message}") },
        )
        return { sent }
    }

    override fun read(channelId: Long, message: RawMessage, time: Long) = when (val result = engine.read(channelId, toView(message), time)) {
        null -> message.text
        is ReadResult.Text -> result.text
        is ReadResult.Failed -> result.problem.name
    }

    override fun isSecure(channelId: Long) = engine.isSecure(channelId)

    /** Like somebody who changes the files */
    fun changeSaved(channelId: Long, change: (ChatRecord) -> ChatRecord) {
        disk[channelId] = writeChat(change(readChat(disk.getValue(channelId), userId)))
    }

    override fun isWaiting(channelId: Long) = engine.getRecord(channelId)?.dm.let { it?.offer != null || it?.pending != null }

    override fun getGroupInfo(): GroupInfo {
        val current = engine.getRecord(GROUP)?.group?.current
        return GroupInfo(current?.keyId, current?.allowedIds, engine.getGroupView(GROUP))
    }

    override fun letIn(memberId: Long, withHistory: Boolean, wish: String?) {
        engine.letIn(GROUP, memberId, withHistory, wish)
    }

    override fun removeMember(memberId: Long) {
        engine.removeMember(GROUP, memberId)
    }

    override fun askToJoin(otherId: String?) {
        engine.askToJoin(GROUP, otherId)
    }

    override fun stay(otherIds: List<String>) {
        engine.stay(GROUP, otherIds)
    }

    override fun answerOffers(memberIds: List<Long>, isFake: (Offer) -> Boolean) {
        for (member in engine.getGroupView(GROUP).members) {
            val exchange = member.exchange ?: continue
            val offer = exchange.dm.offer ?: continue
            if (member.id !in memberIds) continue
            if (isFake(offer)) {
                engine.decline(exchange.channelId, offer, exchange.partnerId)
            } else {
                engine.accept(exchange.channelId, offer, exchange.partnerId)
            }
        }
    }

    fun getRecord(channelId: Long) = checkNotNull(engine.getRecord(channelId))

    fun getSession(channelId: Long) = engine.getRecord(channelId)?.dm?.session

    fun getKeyId(channelId: Long) = getSession(channelId)?.keyId
}
