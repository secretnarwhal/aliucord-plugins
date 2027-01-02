package com.github.secretnarwhal.securechats.protocol

import java.io.ByteArrayOutputStream

// How chats are saved. New fields go at the end, with a higher version

/** Version 1 was before 1.2, which has other group keys, and version 2 before 1.2.3 */
private const val VERSION = 3
private const val ACCOUNT_VERSION = 2

fun writeChat(chat: ChatRecord) = Writer().apply {
    int(VERSION)
    optional(chat.dm) { dm(it) }
    optional(chat.group) { group(it) }
    optional(chat.cursor) { long(it) }
    map(chat.posted, { long(it) }, { text(it) })
    map(chat.requests, { text(it) }) {
        long(it.since)
        int(it.count)
        long(it.time)
    }
    optional(chat.active) { long(it) }
    boolean(chat.hasPlugin)
    optional(chat.unsafe) { texts(it) }
    optional(chat.secureSince) { long(it) }
    optional(chat.unknownKeyId) { text(it) }
    optional(chat.partnerId) { long(it) }
    boolean(chat.readsShort)
}.toByteArray()

fun readChat(bytes: ByteArray, userId: Long): ChatRecord {
    val reader = StorageReader(bytes, userId)
    return reader.chat(reader.int()).also { reader.end() }
}

fun writeAccount(account: Account) = Writer().apply {
    int(ACCOUNT_VERSION)
    optional(account.linkKey) { bytes(it) }
    optional(account.checked) { long(it) }
    map(account.searched, { long(it) }, { long(it) })
}.toByteArray()

fun readAccount(bytes: ByteArray, userId: Long): Account {
    val reader = StorageReader(bytes, userId)
    if (reader.int() != ACCOUNT_VERSION) throw ProtocolException("Saved by a newer version")
    return with(reader) {
        Account(optional { bytes() }, optional { long() }, map({ long() }, { long() })).also { end() }
    }
}

/** If this changes, then what was sent before the update isn't checked anymore */
private const val DELIVERY_VERSION = 1

fun writeDelivery(state: DeliveryState) = Writer().apply {
    int(DELIVERY_VERSION)
    list(state.pending) { entry ->
        long(entry.channelId)
        text(entry.text)
        text(entry.content)
        text(entry.method)
        long(entry.sentAt)
        long(entry.after)
        optional(entry.messageId) { long(it) }
        optional(entry.nonce) { text(it) }
        boolean(entry.hasFailed)
        boolean(entry.isCancelled)
        boolean(entry.isBroken)
        optional(entry.withPing) { boolean(it) }
    }
    map(state.methods, { text(it) }) { method ->
        int(method.worked)
        optional(method.failed) { int(it) }
    }
    optional(state.lastPhrase) { text(it) }
}.toByteArray()

fun readDelivery(bytes: ByteArray): DeliveryState = with(StorageReader(bytes, 0)) {
    if (int() != DELIVERY_VERSION) throw ProtocolException("Saved by another version")
    DeliveryState(list { undelivered() }, map({ text() }, { MethodState(int(), optional { int() }) }), optional { text() }).also { end() }
}

internal class Writer {
    private val out = ByteArrayOutputStream()

    fun toByteArray(): ByteArray = out.toByteArray()

    fun long(value: Long) {
        val bytes = uint(value, 8)
        out.write(bytes, 0, bytes.size)
    }

    fun int(value: Int) {
        val bytes = uint(value.toLong() and 0xffffffff, 4)
        out.write(bytes, 0, bytes.size)
    }

    fun boolean(value: Boolean) = out.write(if (value) 1 else 0)

    fun bytes(value: ByteArray) {
        int(value.size)
        out.write(value, 0, value.size)
    }

    fun text(value: String) = bytes(value.toByteArray())

    fun texts(value: List<String>) = list(value) { text(it) }

    fun <T : Any> optional(value: T?, write: (T) -> Unit) {
        boolean(value != null)
        if (value != null) write(value)
    }

    fun <T> list(values: Collection<T>, write: (T) -> Unit) {
        int(values.size)
        for (value in values) write(value)
    }

    fun <K, V> map(values: Map<K, V>, writeKey: (K) -> Unit, writeValue: (V) -> Unit) = list(values.entries) {
        writeKey(it.key)
        writeValue(it.value)
    }

    fun key(key: MessageKey) {
        long(key.epoch)
        text(key.keyId)
        bytes(key.secret)
    }

    fun session(session: Session) {
        key(session)
        bytes(session.root)
        text(session.base)
        long(session.initiatorId)
    }

    fun offer(offer: Offer) = when (offer) {
        is Offer.New -> {
            int(1)
            bytes(offer.init)
            text(offer.hash)
        }
        is Offer.Old -> {
            int(2)
            bytes(offer.init)
            text(offer.hash)
        }
        is Offer.Device -> {
            int(3)
            session(offer.session)
        }
        is Offer.Confirmed -> {
            int(4)
            session(offer.session)
        }
        is Offer.Unlinked -> int(5)
        is Offer.Answer -> {
            int(6)
            session(offer.session)
            bytes(offer.confirm)
        }
        is Offer.Previous -> {
            int(7)
            session(offer.session)
        }
    }

    fun pending(pending: Pending) {
        bytes(pending.init)
        bytes(pending.seed)
        text(pending.base)
        text(pending.previous)
        boolean(pending.isPosted)
    }

    fun dm(dm: DmState) {
        optional(dm.session) { session(it) }
        text(dm.previous)
        long(dm.since)
        int(dm.messages)
        boolean(dm.isVerified)
        boolean(dm.isSecure)
        optional(dm.pending) { pending(it) }
        optional(dm.ready) {
            session(it.session)
            bytes(it.confirm)
        }
        optional(dm.otherInit) {
            text(it.base)
            long(it.time)
        }
        map(dm.replies, { text(it) }) {
            session(it.session)
            bytes(it.bytes)
            text(it.replyHash)
            text(it.previous)
            long(it.time)
            boolean(it.isMine)
            boolean(it.isPosted)
            boolean(it.isDeclined)
            boolean(it.isReplaced)
        }
        int(dm.answers.count)
        long(dm.answers.since)
        optional(dm.offer) { offer(it) }
        optional(dm.approval) { approval -> optional(approval.init) { text(it) } }
        list(dm.history) {
            key(it)
            text(it.previous)
            long(it.until)
            boolean(it.isRevoked)
        }
        texts(dm.seen)
        texts(dm.open)
        optional(dm.unanswered) {
            text(it.hash)
            bytes(it.init)
            boolean(it.isAsked)
        }
        map(dm.replyInits, { text(it) }, { text(it) })
        texts(dm.mine)
        optional(dm.lastConfirm) {
            text(it.replyHash)
            bytes(it.bytes)
        }
        optional(dm.missing) { text(it) }
        boolean(dm.isRestored)
        list(dm.resend) { bytes(it) }
        map(dm.resent, { text(it) }, { int(it) })
    }

    fun ids(ids: List<Long>) = list(ids) { long(it) }

    fun groupSession(session: GroupSession) {
        key(session)
        text(session.replaces)
        ids(session.memberIds)
        ids(session.allowedIds)
        long(session.creatorId)
        bytes(session.key)
        bytes(session.head)
    }

    fun nextKey(next: NextKey) {
        long(next.epoch)
        text(next.keyId)
        long(next.time)
        long(next.since)
        optional(next.creatorId) { long(it) }
        optional(next.head) { bytes(it) }
        optional(next.allowedIds) { ids(it) }
        boolean(next.isLocked)
    }

    fun message(message: RawMessage) {
        long(message.id)
        long(message.senderId)
        text(message.text)
    }

    fun out(out: Map<Long, List<String>>) = map(out, { long(it) }, { texts(it) })

    fun pair(pair: Pair) {
        dm(pair.dm)
        map(pair.proofs, { text(it) }, { text(it) })
        map(pair.posted, { long(it) }, { text(it) })
        long(pair.startedAt)
        optional(pair.active) { long(it) }
        optional(pair.waiting) { message(it) }
        optional(pair.replacesDm) { text(it) }
        optional(pair.unsafe) { texts(it) }
    }

    fun asked(asked: Asked) {
        bytes(asked.init)
        text(asked.hash)
        long(asked.messageId)
        boolean(asked.hasKey)
        boolean(asked.hasDmKey)
        boolean(asked.isIgnored)
        boolean(asked.isAnnounced)
    }

    fun change(change: Change) {
        boolean(change.isLetIn)
        boolean(change.withHistory)
        optional(change.keyId) { text(it) }
        boolean(change.isShared)
    }

    fun join(join: Join) {
        list(join.pending) { pending(it) }
        long(join.time)
        long(join.since)
        list(join.answers) {
            long(it.memberId)
            text(it.text)
            long(it.id)
        }
        int(join.count)
        bytes(join.bytes)
        text(join.keyId)
        optional(join.messageId) { long(it) }
    }

    fun group(group: GroupChat) {
        optional(group.current) { groupSession(it) }
        optional(group.next) { nextKey(it) }
        list(group.keys) {
            key(it)
            long(it.until)
            optional(it.sharedBy) { id -> long(id) }
        }
        list(group.made) { groupSession(it) }
        texts(group.seen)
        texts(group.seenJoins)
        texts(group.proofKeys)
        optional(group.linked) {
            text(it.keyId)
            bytes(it.key)
        }
        optional(group.importedUntil) { long(it) }
        map(group.pairs, { long(it) }, { pair(it) })
        map(group.asked, { long(it) }, { asked(it) })
        map(group.changes, { long(it) }, { change(it) })
        ids(group.lacking)
        out(group.out)
        ids(group.doubted)
        ids(group.withPlugin)
        optional(group.join) { join(it) }
        list(group.others) {
            nextKey(it.newest)
            long(it.makerId)
            out(it.out)
            texts(it.seen)
            optional(it.message) { message -> message(message) }
            boolean(it.isUndecided)
        }
        ids(group.decidedIds)
        boolean(group.isUnclear)
        optional(group.restart) { text(it) }
        optional(group.legacyIds) { ids(it) }
        boolean(group.isSecure)
        boolean(group.isStale)
        long(group.since)
        int(group.messages)
    }
}

private class StorageReader(bytes: ByteArray, private val userId: Long) {
    private val reader = Reader(bytes)

    fun end() = reader.end()

    fun long() = reader.number(8)

    fun int() = reader.int(4)

    fun boolean() = reader.int(1) != 0

    fun bytes() = reader.bytes(int())

    fun text() = toUtf8(bytes())

    fun texts() = list { text() }

    fun <T> optional(read: () -> T) = if (boolean()) read() else null

    fun <T> list(read: () -> T) = reader.list(int(), read)

    fun <K, V> map(readKey: () -> K, readValue: () -> V): Map<K, V> {
        val out = LinkedHashMap<K, V>()
        repeat(int()) {
            val key = readKey()
            out[key] = readValue()
        }
        return out
    }

    fun session() = Session(
        epoch = long(),
        keyId = text(),
        secret = bytes(),
        root = bytes(),
        base = text(),
        initiatorId = long(),
    )

    fun offer(): Offer = when (int()) {
        1 -> Offer.New(bytes(), text())
        2 -> Offer.Old(bytes(), text())
        3 -> Offer.Device(session())
        4 -> Offer.Confirmed(session())
        5 -> Offer.Unlinked()
        6 -> Offer.Answer(session(), bytes())
        7 -> Offer.Previous(session())
        else -> throw ProtocolException("Unknown offer")
    }

    fun chat(version: Int): ChatRecord {
        if (version !in 1..VERSION) throw ProtocolException("Saved by a newer version")
        return ChatRecord(
            dm = optional { dm() },
            group = optional { if (version == 1) oldGroup() else group() },
            cursor = optional { long() },
            posted = map({ long() }, { text() }),
            requests = map({ text() }, { Tries(since = long(), count = int(), time = long()) }),
            active = optional { long() },
            hasPlugin = boolean(),
            unsafe = optional { texts() },
            secureSince = optional { long() },
            unknownKeyId = optional { text() },
            partnerId = if (version == 1) null else optional { long() },
            readsShort = version >= 3 && boolean(),
        )
    }

    private fun pending() = Pending(init = bytes(), seed = bytes(), base = text(), previous = text(), isPosted = boolean())

    fun dm() = DmState(
        session = optional { session() },
        previous = text(),
        since = long(),
        messages = int(),
        isVerified = boolean(),
        isSecure = boolean(),
        pending = optional { pending() },
        ready = optional { Ready(session(), bytes()) },
        otherInit = optional { OtherInit(text(), long()) },
        replies = map({ text() }, { reply() }),
        answers = Answers(int(), long()),
        offer = optional { offer() },
        approval = optional { Approval(optional { text() }) },
        history = list {
            OldKey(epoch = long(), keyId = text(), secret = bytes(), previous = text(), until = long(), isRevoked = boolean())
        },
        seen = texts(),
        open = texts(),
        unanswered = optional { Unanswered(hash = text(), init = bytes(), isAsked = boolean()) },
        replyInits = map({ text() }, { text() }),
        mine = texts(),
        lastConfirm = optional { LastConfirm(text(), bytes()) },
        missing = optional { text() },
        isRestored = boolean(),
        resend = list { bytes() },
        resent = map({ text() }, { int() }),
    )

    fun undelivered() = Undelivered(
        channelId = long(),
        text = text(),
        content = text(),
        method = text(),
        sentAt = long(),
        after = long(),
        messageId = optional { long() },
        nonce = optional { text() },
        hasFailed = boolean(),
        isCancelled = boolean(),
        isBroken = boolean(),
        withPing = optional { boolean() },
    )

    private fun reply() = SentReply(
        session = session(),
        bytes = bytes(),
        replyHash = text(),
        previous = text(),
        time = long(),
        isMine = boolean(),
        isPosted = boolean(),
        isDeclined = boolean(),
        isReplaced = boolean(),
    )

    private fun ids() = list { long() }

    /** Of version 1. Only the ids and the keys to read old messages are still needed */
    private fun oldGroup(): GroupChat {
        fun oldSession(): List<Long> {
            long()
            text()
            bytes()
            long()
            ids()
            return ids().also {
                bytes()
                bytes()
                boolean()
            }
        }

        var readerIds: List<Long>? = null
        var seen = emptyList<String>()
        if (boolean()) {
            long()
            text()
            ids()
            readerIds = optional { oldSession() }
            seen = texts()
        }
        val keys = list { GroupKey(epoch = long(), keyId = text(), secret = bytes(), until = long()) }
        list { oldSession() }
        val isSecure = boolean()
        boolean()
        long()
        int()
        return upgradeGroup(keys, isSecure, seen, readerIds, userId)
    }

    private fun groupSession() = GroupSession(
        epoch = long(),
        keyId = text(),
        secret = bytes(),
        replaces = text(),
        memberIds = ids(),
        allowedIds = ids(),
        creatorId = long(),
        key = bytes(),
        head = bytes(),
    )

    private fun nextKey() = NextKey(
        epoch = long(),
        keyId = text(),
        time = long(),
        since = long(),
        creatorId = optional { long() },
        head = optional { bytes() },
        allowedIds = optional { ids() },
        isLocked = boolean(),
    )

    private fun message() = RawMessage(id = long(), senderId = long(), text = text())

    private fun out() = map({ long() }, { texts() })

    private fun pair() = Pair(
        dm = dm(),
        proofs = map({ text() }, { text() }),
        posted = map({ long() }, { text() }),
        startedAt = long(),
        active = optional { long() },
        waiting = optional { message() },
        replacesDm = optional { text() },
        unsafe = optional { texts() },
    )

    private fun asked() = Asked(
        init = bytes(),
        hash = text(),
        messageId = long(),
        hasKey = boolean(),
        hasDmKey = boolean(),
        isIgnored = boolean(),
        isAnnounced = boolean(),
    )

    private fun change() =
        Change(isLetIn = boolean(), withHistory = boolean(), keyId = optional { text() }, isShared = boolean())

    private fun join() = Join(
        pending = list { pending() },
        time = long(),
        since = long(),
        answers = list { Answer(memberId = long(), text = text(), id = long()) },
        count = int(),
        bytes = bytes(),
        keyId = text(),
        messageId = optional { long() },
    )

    private fun otherChat() = OtherChat(
        newest = nextKey(),
        makerId = long(),
        out = out(),
        seen = texts(),
        message = optional { message() },
        isUndecided = boolean(),
    )

    fun group() = GroupChat(
        current = optional { groupSession() },
        next = optional { nextKey() },
        keys = list {
            GroupKey(epoch = long(), keyId = text(), secret = bytes(), until = long(), sharedBy = optional { long() })
        },
        made = list { groupSession() },
        seen = texts(),
        seenJoins = texts(),
        proofKeys = texts(),
        linked = optional { LinkedKey(text(), bytes()) },
        importedUntil = optional { long() },
        pairs = map({ long() }, { pair() }),
        asked = map({ long() }, { asked() }),
        changes = map({ long() }, { change() }),
        lacking = ids(),
        out = out(),
        doubted = ids(),
        withPlugin = ids(),
        join = optional { join() },
        others = list { otherChat() },
        decidedIds = ids(),
        isUnclear = boolean(),
        restart = optional { text() },
        legacyIds = optional { ids() },
        isSecure = boolean(),
        isStale = boolean(),
        since = long(),
        messages = int(),
    )
}
