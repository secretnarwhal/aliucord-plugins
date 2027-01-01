package com.github.secretnarwhal.securechats.protocol

import java.io.ByteArrayOutputStream

// How chats are saved. New fields go at the end, with a higher version

private const val VERSION = 1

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
}.toByteArray()

fun readChat(bytes: ByteArray): ChatRecord {
    val reader = StorageReader(bytes)
    if (reader.int() != VERSION) throw ProtocolException("Saved by a newer version")
    return reader.chat().also { reader.end() }
}

private class Writer {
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
    }

    fun dm(dm: DmState) {
        optional(dm.session) { session(it) }
        text(dm.previous)
        long(dm.since)
        int(dm.messages)
        boolean(dm.isVerified)
        boolean(dm.isSecure)
        optional(dm.pending) {
            bytes(it.init)
            bytes(it.seed)
            text(it.base)
            text(it.previous)
            boolean(it.isPosted)
        }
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

    fun groupSession(session: GroupSession) {
        key(session)
        long(session.creatorId)
        list(session.memberIds) { long(it) }
        list(session.readerIds) { long(it) }
        bytes(session.key)
        bytes(session.head)
        boolean(session.canSend)
    }

    fun group(group: GroupChat) {
        optional(group.state) { state ->
            long(state.epoch)
            text(state.keyId)
            list(state.memberIds) { long(it) }
            optional(state.session) { groupSession(it) }
            texts(state.seen)
        }
        list(group.keys) {
            key(it)
            long(it.until)
        }
        list(group.made) { groupSession(it) }
        boolean(group.isSecure)
        boolean(group.isStale)
        long(group.since)
        int(group.messages)
    }
}

private class StorageReader(bytes: ByteArray) {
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
        else -> throw ProtocolException("Unknown offer")
    }

    fun chat() = ChatRecord(
        dm = optional { dm() },
        group = optional { group() },
        cursor = optional { long() },
        posted = map({ long() }, { text() }),
        requests = map({ text() }, { Asked(since = long(), count = int(), time = long()) }),
        active = optional { long() },
        hasPlugin = boolean(),
        unsafe = optional { texts() },
        secureSince = optional { long() },
        unknownKeyId = optional { text() },
    )

    fun dm() = DmState(
        session = optional { session() },
        previous = text(),
        since = long(),
        messages = int(),
        isVerified = boolean(),
        isSecure = boolean(),
        pending = optional { Pending(init = bytes(), seed = bytes(), base = text(), previous = text(), isPosted = boolean()) },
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

    private fun groupSession() = GroupSession(
        epoch = long(),
        keyId = text(),
        secret = bytes(),
        creatorId = long(),
        memberIds = list { long() },
        readerIds = list { long() },
        key = bytes(),
        head = bytes(),
        canSend = boolean(),
    )

    fun group() = GroupChat(
        state = optional {
            GroupState(
                epoch = long(),
                keyId = text(),
                memberIds = list { long() },
                session = optional { groupSession() },
                seen = texts(),
            )
        },
        keys = list { GroupKey(epoch = long(), keyId = text(), secret = bytes(), until = long()) },
        made = list { groupSession() },
        isSecure = boolean(),
        isStale = boolean(),
        since = long(),
        messages = int(),
    )
}
