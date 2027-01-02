package com.github.secretnarwhal.securechats.protocol

import java.util.concurrent.Executor

/** [userIds] are the others, [lastMessageId] is null if there is none */
class Channel(val isGroup: Boolean, val userIds: List<Long>, val lastMessageId: Long?)

/** What the engine needs from the chat app */
interface Platform {
    /** Has to have a single thread */
    val executor: Executor
    val random: Random

    fun now(): Long

    fun wait(ms: Long): Promise<Unit>

    fun saveChat(channelId: Long, chat: ChatRecord): Promise<Unit>

    fun saveAccount(account: Account): Promise<Unit>

    fun post(channelId: Long, text: String): Promise<Unit>

    /** The oldest messages after an id, or the newest ones without one. With [before]: the newest ones before that id */
    fun fetch(channelId: Long, after: Long?, limit: Int, before: Long? = null): Promise<List<RawMessage>>

    fun exists(channelId: Long, messageId: Long): Promise<Boolean>

    /** Returns null for everything that isn't a DM or group DM */
    fun getChannel(channelId: Long): Channel?

    fun getDm(userId: Long): Long?

    /** All DMs and group DMs, the ones that were used last first */
    fun getChannelIds(): List<Long>

    /** Whether the user turned encryption off in this chat */
    fun isOff(channelId: Long): Boolean

    /** Whether the user has to agree before a first secure chat with this person */
    fun mustAsk(channelId: Long, partnerId: Long): Boolean

    /** [memberId] is who it is about in a group */
    fun onEvent(channelId: Long, event: Event, memberId: Long? = null)

    fun onError(error: Throwable)
}

/** What is saved once for all chats */
class Account(
    /** Shared by the user's own devices */
    val linkKey: ByteArray? = null,
    /** Everything up to this message was checked in chats without a record */
    val checked: Long? = null,
    /** Groups without a secure chat up to these messages */
    val searched: Map<Long, Long> = emptyMap(),
)

/** How often something was asked for. [since] is the last message before that */
data class Tries(val since: Long, val count: Int, val time: Long)

data class ChatRecord(
    val dm: DmState? = null,
    val group: GroupChat? = null,
    /** Everything up to this message was handled */
    val cursor: Long? = null,
    /** Own messages that the partner needs, by id */
    val posted: Map<Long, String> = emptyMap(),
    val requests: Map<String, Tries> = emptyMap(),
    /** The last message of somebody else */
    val active: Long? = null,
    val hasPlugin: Boolean = false,
    /** Keys that an unlinked device has */
    val unsafe: List<String>? = null,
    /** When this device learned that the chat is encrypted */
    val secureSince: Long? = null,
    /** Somebody wrote with this key, and it isn't known yet whether this device just missed it */
    val unknownKeyId: String? = null,
    /** Of a 1:1 chat. Discord doesn't know it anymore if the user closed the DM */
    val partnerId: Long? = null,
    /** Not in what versions before 1.2.3 saved */
    val readsShort: Boolean = true,
) {
    val isSecure get() = dm?.isSecure == true || group?.isSecure == true
}

enum class Problem { MISSING, INVALID, NEWER, HIDDEN }

sealed class ReadResult {
    class Text(
        val text: String,
        override val time: Long,
        override val epoch: Long,
        override val keyId: String,
        override val isOutdated: Boolean,
        override val isWrongTime: Boolean,
        override val isCopy: Boolean,
        override val sharedBy: Long?,
    ) : ReadResult(), Decrypted

    class Failed(val problem: Problem) : ReadResult()
}

/** What is needed to decrypt a file. [key] is null if this device doesn't have it */
class OpenedFile(val key: FileKey?, val epoch: Long, val keyId: String, val isOutdated: Boolean, val sharedBy: Long?)

// What the menu of a group shows

enum class MemberState {
    VERIFIED,
    IN,

    /** Somebody says that they are in, but this device can't check that */
    LISTED,

    /** Wants to join */
    ASKS,

    /** Wants to join, but not with the key that they had before */
    ASKS_AGAIN,
    IGNORED,

    /** The user let them in or removed them, and that isn't in the chat yet */
    JOINING,
    LEAVING,

    /** Uses this plugin, but didn't ask */
    PLUGIN,
    NONE,
}

/** The keys of the user and a member. [partnerId] is set if they are only for this group */
class Exchange(val channelId: Long, val partnerId: Long?, val dm: DmState)

class Member(
    val id: Long,
    val state: MemberState,
    val exchange: Exchange?,
    /** There is a key with them, or they sent one, so they can be let in now */
    val canLetIn: Boolean,
    /** What they sent when they asked, see [Engine.letIn] */
    val wish: String?,
    /** They were let in, but weren't online since then */
    val isWaiting: Boolean,
    /** Whether this device can lock something for them. Somebody else can have let them in */
    val isConnected: Boolean,
    /** An unlinked device has the key with them. They get nothing before there is a new one, which needs both to be online */
    val isUnsafe: Boolean,
    /** The code of the exchange is that of the key that group keys are locked with for them. Otherwise comparing it says nothing */
    val canCompare: Boolean,
)

enum class GroupState {
    NONE,
    IN,

    /** Somebody has to let the user in */
    OUT,

    /** And it was somebody's decision */
    REMOVED,

    /** The newest key is on its way */
    NO_COPY,

    /** The user is in, but not with this device */
    LOST,

    /** The user is in, but one of the others may be what this chat became, so they have to stay in this one or go there */
    CHOOSE,
}

/** Another secure chat in the group, see [Engine.askToJoin]. [memberIds]: who is in there, but only according to [makerId] */
class OtherView(val id: String, val makerId: Long, val memberIds: List<Long>)

class GroupView(
    val state: GroupState,
    /** Whether the user can ask to be let in (again) */
    val canAsk: Boolean,
    /** The user's wish to join is in the chat */
    val hasAsked: Boolean,
    /**
     * Whether it is clear which secure chat the user follows. Otherwise there are several or its start is missing, and the
     * user has to choose one
     */
    val hasChat: Boolean,
    /** Whether the user can start another one instead of joining, because they are in none or nobody answers */
    val canStart: Boolean,
    val others: List<OtherView>,
    /** Who can read the chat that the user follows, whatever else they asked for */
    val memberIds: List<Long>,
    val members: List<Member>,
) {
    /** The user is alone in their chat, and others are in another one. Both would only write to themselves */
    val isSplit get() = state == GroupState.IN && memberIds.size == 1 && others.isNotEmpty()
}

/** How many people wait for the user's answer in a chat, and whether there is a warning */
class Attention(val count: Int, val hasWarning: Boolean, val isSplit: Boolean = false)
