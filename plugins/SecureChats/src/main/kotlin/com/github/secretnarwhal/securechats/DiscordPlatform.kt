package com.github.secretnarwhal.securechats

import com.aliucord.Http
import com.aliucord.Utils
import com.aliucord.utils.RxUtils.await
import com.aliucord.wrappers.ChannelWrapper.Companion.id
import com.aliucord.wrappers.ChannelWrapper.Companion.lastMessageId
import com.discord.stores.StoreChannels
import com.discord.stores.StoreStream
import com.discord.utilities.rest.RestAPI
import com.github.secretnarwhal.securechats.protocol.Account
import com.github.secretnarwhal.securechats.protocol.Channel
import com.github.secretnarwhal.securechats.protocol.ChatRecord
import com.github.secretnarwhal.securechats.protocol.Event
import com.github.secretnarwhal.securechats.protocol.Platform
import com.github.secretnarwhal.securechats.protocol.Promise
import com.github.secretnarwhal.securechats.protocol.isAfter
import rx.Observable
import java.io.IOException
import java.security.SecureRandom
import java.util.Collections
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import com.discord.api.channel.Channel as DiscordChannel
import com.discord.api.message.Message as ApiMessage

private const val FRIEND = 1
private const val SUPPRESS_NOTIFICATIONS = 1 shl 12
private const val TIMEOUT_MS = 30_000

/** What the protocol needs from Discord. Discord's stores give out copies, so they can be read on every thread */
class DiscordPlatform(
    override val executor: ScheduledExecutorService,
    private val files: KeyFiles,
    /** Chats where the user turned encryption off */
    @Volatile var off: Set<Long>,
    private val onChat: (channelId: Long, event: Event, memberId: Long?) -> Unit,
    private val onFailure: (Throwable) -> Unit,
) : Platform {
    private val secureRandom = SecureRandom()

    /** Chats where a message of the user was seen */
    private val answered = Collections.synchronizedSet(HashSet<Long>())

    override val random = { length: Int -> ByteArray(length).also { secureRandom.nextBytes(it) } }

    override fun now() = System.currentTimeMillis()

    override fun wait(ms: Long): Promise<Unit> {
        val result = Promise<Unit>(executor)
        executor.schedule({ result.resolve(run { }) }, ms, TimeUnit.MILLISECONDS)
        return result
    }

    override fun saveChat(channelId: Long, chat: ChatRecord) = attempt { files.saveChat(channelId, chat) }

    override fun saveAccount(account: Account) = attempt { files.saveAccount(account) }

    /** Runs right away, because the engine is already on its own thread */
    private fun attempt(task: () -> Unit): Promise<Unit> {
        val result = Promise<Unit>(executor)
        try {
            result.resolve(task())
        } catch (e: Exception) {
            result.reject(e)
        }
        return result
    }

    fun <T> inBackground(task: () -> T): Promise<T> {
        val result = Promise<T>(executor)
        Utils.threadPool.execute {
            try {
                result.resolve(task())
            } catch (e: Throwable) {
                result.reject(e)
            }
        }
        return result
    }

    // Discord's own function can't send a message without a notification
    override fun post(channelId: Long, text: String) = inBackground {
        val body = mapOf("content" to text, "flags" to SUPPRESS_NOTIFICATIONS, "tts" to false)
        Http.Request.newDiscordRequest("/channels/$channelId/messages", "POST")
            .setRequestTimeout(TIMEOUT_MS)
            .executeWithJson(body)
            .use { it.assertOk() }
    }

    override fun fetch(channelId: Long, after: Long?, limit: Int, before: Long?) = inBackground {
        load(RestAPI.api.getChannelMessages(channelId, before, after, limit)).map { toRaw(it) }
    }

    override fun exists(channelId: Long, messageId: Long) = inBackground {
        load(RestAPI.api.getChannelMessagesAround(channelId, 1, messageId)).any { it.o() == messageId }
    }

    override fun getChannel(channelId: Long): Channel? {
        val channel = findChannel(channelId)?.takeIf { isPrivate(it) } ?: return null
        val last = getLastMessageId(channel, StoreStream.getMessagesMostRecent().mostRecentIds)
        return Channel(isGroup(channel), getRecipientIds(channel), last)
    }

    private fun getLastMessageId(channel: DiscordChannel, recentIds: Map<Long, Long>): Long? {
        val saved = channel.lastMessageId.takeIf { it != 0L }
        val recent = recentIds[channel.id]
        return if (recent == null || saved != null && isAfter(saved, recent)) saved else recent
    }

    private fun getPrivateChannels() =
        StoreStream.getChannels().getChannelsForGuild(StoreChannels.PRIVATE_CHANNELS_ID).values.filter { isPrivate(it) }

    override fun getChannelIds(): List<Long> {
        val recentIds = StoreStream.getMessagesMostRecent().mostRecentIds
        return getPrivateChannels().sortedByDescending { getLastMessageId(it, recentIds) ?: 0 }.map { it.id }
    }

    override fun isOff(channelId: Long) = channelId in off

    override fun getDm(userId: Long): Long? =
        getPrivateChannels().find { !isGroup(it) && getRecipientIds(it) == listOf(userId) }?.id

    override fun mustAsk(channelId: Long, partnerId: Long) =
        StoreStream.getUserRelationships().relationships[partnerId] != FRIEND && channelId !in answered

    fun addAnswered(channelId: Long) {
        answered.add(channelId)
    }

    override fun onEvent(channelId: Long, event: Event, memberId: Long?) = onChat(channelId, event, memberId)

    override fun onError(error: Throwable) = onFailure(error)
}

fun load(request: Observable<List<ApiMessage>>): List<ApiMessage> {
    val (messages, error) = request.await()
    return messages ?: throw IOException("The messages couldn't be loaded", error)
}
