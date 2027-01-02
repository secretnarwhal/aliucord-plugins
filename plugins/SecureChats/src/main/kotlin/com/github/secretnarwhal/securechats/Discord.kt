package com.github.secretnarwhal.securechats

import com.aliucord.Http
import com.aliucord.Utils
import com.aliucord.api.PatcherAPI
import com.aliucord.utils.ReflectUtils
import com.aliucord.wrappers.ChannelWrapper.Companion.id
import com.aliucord.wrappers.ChannelWrapper.Companion.isDM
import com.aliucord.wrappers.ChannelWrapper.Companion.name
import com.aliucord.wrappers.ChannelWrapper.Companion.recipients
import com.aliucord.wrappers.ChannelWrapper.Companion.type
import com.discord.api.channel.Channel
import com.discord.models.message.Message
import com.discord.stores.StoreMessagesHolder
import com.discord.stores.StoreStream
import com.discord.widgets.chat.list.WidgetChatList
import com.github.secretnarwhal.securechats.protocol.SentMessage
import com.github.secretnarwhal.securechats.protocol.createRaw
import de.robv.android.xposed.XC_MethodHook
import org.json.JSONObject
import rx.subjects.Subject
import java.lang.reflect.Member
import java.lang.reflect.Modifier
import com.discord.api.message.Message as ApiMessage

private const val DM = 1
private const val GROUP_DM = 3
private const val TIMEOUT_MS = 15_000

fun isPrivate(channel: Channel) = channel.type == DM || channel.type == GROUP_DM

fun isGroup(channel: Channel) = channel.type == GROUP_DM

/** Also finds threads. Returns null for channels that aren't loaded */
fun findChannel(channelId: Long): Channel? = StoreStream.getChannels().findChannelById(channelId)

/** Secure chats are never in servers. Channels that aren't loaded could be anything */
fun isPublic(channelId: Long) = findChannel(channelId)?.let { !isPrivate(it) } ?: false

fun getMyId(): Long = StoreStream.getUsers().me?.id ?: 0

fun getUserName(userId: Long): String = StoreStream.getUsers().users[userId]?.username ?: userId.toString()

fun getNames(userIds: List<Long>) = userIds.joinToString { getUserName(it) }

fun getRecipientIds(channel: Channel): List<Long> = channel.recipients.orEmpty().map { it.id }

fun getChatName(channelId: Long): String {
    val channel = findChannel(channelId) ?: return channelId.toString()
    val name = channel.name.orEmpty()
    return if (isGroup(channel) && name.isNotEmpty()) name else getNames(getRecipientIds(channel))
}

/** When it was sent or last edited */
fun getTime(message: Message): Long = (message.editedTimestamp ?: message.timestamp)?.g() ?: 0

fun toRaw(message: Message) = createRaw(
    message.id,
    message.author?.id ?: 0,
    message.content,
    message.type,
    message.mentions.orEmpty().map { it.id },
    message.editedTimestamp != null,
)

/** As it comes from Discord's servers */
fun toRaw(message: ApiMessage) = createRaw(
    message.o(),
    message.e()?.id ?: 0,
    message.i(),
    message.F(),
    message.t().orEmpty().map { it.id },
    message.j() != null,
)

/** For comparing it with what was sent */
fun toSent(message: ApiMessage) = SentMessage(
    message.o(),
    message.e()?.id,
    message.i(),
    message.v(),
    message.t().orEmpty().map { it.id },
    message.y()?.e()?.id,
)

/** Like copy() of data classes, whose parameters have no names in Discord's classes */
fun <T : Any> T.with(field: String, value: Any?): T {
    val copy = ReflectUtils.allocateInstance(javaClass)
    var type: Class<*>? = javaClass
    while (type != null) {
        for (it in type.declaredFields) {
            if (Modifier.isStatic(it.modifiers)) continue
            it.isAccessible = true
            it.set(copy, if (it.name == field) value else it.get(this))
        }
        type = type.superclass
    }
    return copy
}

/** Runs before the original method, but after the hooks of other plugins, so they can't add plaintext after it */
fun PatcherAPI.last(method: Member, callback: (XC_MethodHook.MethodHookParam) -> Unit) {
    patch(
        method,
        object : XC_MethodHook(PRIORITY_LOWEST) {
            override fun beforeHookedMethod(param: MethodHookParam) = callback(param)
        },
    )
}

/** Asks Discord for a link to one of its files that works for another day */
fun signAgain(url: String): String {
    val request = Http.Request.newDiscordRequest("/attachments/refresh-urls", "POST").setRequestTimeout(TIMEOUT_MS)
    return request.executeWithJson(mapOf("attachment_urls" to listOf(url))).use {
        it.assertOk()
        JSONObject(it.text()).getJSONArray("refreshed_urls").getJSONObject(0).getString("refreshed")
    }
}

/** Draws the messages on the screen again. [onError] is called if their files and previews can't be updated */
fun refreshMessages(onError: (Throwable) -> Unit = { }) {
    Utils.mainThread.post {
        try {
            publishMessages()
        } catch (e: Throwable) {
            onError(e)
        }
        Utils.widgetChatList?.let { WidgetChatList.`access$getAdapter$p`(it)?.notifyDataSetChanged() }
    }
}

/** Discord only makes the list with files and previews again if it gets a new list of messages */
private fun publishMessages() {
    val holder = ReflectUtils.getField(StoreStream.getMessages(), "holder") as StoreMessagesHolder
    synchronized(holder) {
        @Suppress("UNCHECKED_CAST")
        val snapshot = ReflectUtils.getField(holder, "messagesSnapshot") as Map<Long, List<Message>>
        val channelId = StoreStream.getChannelsSelected().id
        val messages = snapshot[channelId] ?: return
        @Suppress("UNCHECKED_CAST")
        val publisher = holder.messagesPublisher as Subject<Map<Long, List<Message>>, *>
        publisher.onNext(HashMap(snapshot).apply { put(channelId, ArrayList(messages)) })
    }
}
