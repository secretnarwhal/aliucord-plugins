package com.github.secretnarwhal.securechats

import com.aliucord.Logger
import com.aliucord.api.PatcherAPI
import com.aliucord.patcher.Hook
import com.aliucord.patcher.PreHook
import com.discord.models.domain.ModelMessageDelete
import com.discord.models.domain.ModelPayload
import com.discord.stores.StoreMessagesLoader
import com.discord.stores.StoreStream
import com.github.secretnarwhal.securechats.protocol.isAfter
import com.github.secretnarwhal.securechats.protocol.isHidden
import de.robv.android.xposed.XC_MethodHook.MethodHookParam
import com.discord.api.message.Message as ApiMessage

private const val CONNECTED_DELAY_MS = 1000L

/** Passes on what happens in the chats, and removes messages of key exchanges from them */
class Receiving(private val chats: Chats, private val patcher: PatcherAPI, private val logger: Logger) {
    fun start() {
        before("handleMessageCreate", ApiMessage::class.java) { param ->
            if (receive(param.args[0] as ApiMessage)) param.result = null
        }
        before("handleMessageUpdate", ApiMessage::class.java) { param ->
            val message = param.args[0] as ApiMessage
            if (isPrivate(message.g())) chats.onSent(message)
            // Without these it is only about something like its previews
            if (message.e() != null && !message.i().isNullOrEmpty() && isPrivate(message.g())) chats.onEdited(message.g(), toRaw(message))
        }
        before("handleMessagesLoaded", StoreMessagesLoader.ChannelChunk::class.java) { param ->
            param.args[0] = filter(param.args[0] as StoreMessagesLoader.ChannelChunk)
        }
        before("handleMessageDelete", ModelMessageDelete::class.java) { param ->
            val event = param.args[0] as ModelMessageDelete
            if (isPrivate(event.channelId)) for (id in event.messageIds) chats.onDeleted(event.channelId, id)
        }
        before("handlePreLogout") { chats.unload() }
        patcher.patch(
            StoreStream::class.java.getDeclaredMethod("handleConnectionOpen", ModelPayload::class.java),
            Hook { chats.onConnected(CONNECTED_DELAY_MS) },
        )
        // Discord is usually connected already if the plugin was just installed
        if (getMyId() != 0L) chats.onConnected(0)
    }

    private fun before(name: String, vararg types: Class<*>, callback: (MethodHookParam) -> Unit) {
        patcher.patch(
            StoreStream::class.java.getDeclaredMethod(name, *types),
            PreHook {
                try {
                    callback(it)
                } catch (e: Throwable) {
                    logger.error("$name failed", e)
                }
            },
        )
    }

    private fun isPrivate(channelId: Long) = findChannel(channelId)?.let { isPrivate(it) } ?: false

    /** Returns whether to hide it */
    private fun receive(message: ApiMessage): Boolean {
        val channelId = message.g()
        if (!isPrivate(channelId)) return false
        chats.onMessage(channelId, toRaw(message))
        chats.onSent(message)
        return isHidden(message.i().orEmpty())
    }

    private fun filter(chunk: StoreMessagesLoader.ChannelChunk): StoreMessagesLoader.ChannelChunk {
        val channelId = chunk.channelId
        if (!isPrivate(channelId)) return chunk
        chats.onLoaded(channelId, chunk.messages.map { toRaw(it) })

        val (hidden, shown) = chunk.messages.partition { isHidden(it.content.orEmpty()) }
        if (hidden.isEmpty()) return chunk
        val cursor = chats.engine?.getRecord(channelId)?.cursor
        if (hidden.any { cursor == null || isAfter(it.id, cursor) }) chats.sync(channelId)
        // Discord loads what is before the oldest message that it has, so there has to be one
        return chunk.with("messages", shown.ifEmpty { listOf(hidden.reduce { a, b -> if (isAfter(a.id, b.id)) b else a }) })
    }
}
