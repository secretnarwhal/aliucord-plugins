package com.github.secretnarwhal.securechats

import com.aliucord.Http
import com.discord.utilities.rest.RestAPI
import com.github.secretnarwhal.securechats.protocol.DeliveryPlatform
import com.github.secretnarwhal.securechats.protocol.DeliveryState
import com.github.secretnarwhal.securechats.protocol.Engine
import com.github.secretnarwhal.securechats.protocol.PhraseSettings
import com.github.secretnarwhal.securechats.protocol.Promise
import com.github.secretnarwhal.securechats.protocol.RawMessage
import com.github.secretnarwhal.securechats.protocol.ReadResult
import com.github.secretnarwhal.securechats.protocol.SentMessage
import com.github.secretnarwhal.securechats.protocol.isSecureText
import com.github.secretnarwhal.securechats.protocol.writeDelivery
import org.json.JSONObject
import retrofit2.HttpException

private const val TIMEOUT_MS = 30_000
private const val FORBIDDEN = 403
private const val NOT_FOUND = 404

/** What the delivery of hidden messages needs from Discord */
class DiscordDelivery(
    private val platform: DiscordPlatform,
    private val files: KeyFiles,
    private val engine: Engine,
    private val phrases: () -> PhraseSettings,
    private val onChanged: () -> Unit,
) : DeliveryPlatform {
    override fun now() = platform.now()

    override fun wait(ms: Long) = platform.wait(ms)

    override fun save(state: DeliveryState): Promise<Unit> {
        // It can change while the other thread waits for the disk
        val bytes = writeDelivery(state)
        return platform.inBackground { files.saveDelivery(bytes) }
    }

    override fun fetchAfter(channelId: Long, after: Long, limit: Int): Promise<List<SentMessage>> = platform.inBackground {
        load(RestAPI.api.getChannelMessages(channelId, null, after, limit)).map { toSent(it) }
    }

    override fun fetchMessage(channelId: Long, messageId: Long): Promise<SentMessage?> = platform.inBackground {
        load(RestAPI.api.getChannelMessagesAround(channelId, 1, messageId)).find { it.o() == messageId }?.let { toSent(it) }
    }

    // Not with Discord's own function, because that one is for edits of the user
    override fun edit(channelId: Long, messageId: Long, text: String, withPing: Boolean?): Promise<String?> = platform.inBackground {
        check(isSecureText(text)) { "Only encrypted messages can be repaired" }
        val body = HashMap<String, Any>()
        body["content"] = text
        if (withPing != null) body["allowed_mentions"] = mapOf("parse" to emptyList<String>(), "replied_user" to withPing)
        Http.Request.newDiscordRequest("/channels/$channelId/messages/$messageId", "PATCH")
            .setRequestTimeout(TIMEOUT_MS)
            .executeWithJson(body)
            .use {
                it.assertOk()
                JSONObject(it.text()).getString("content")
            }
    }

    override fun isGone(error: Throwable): Boolean {
        val status = when (error) {
            is Http.HttpException -> error.statusCode
            is HttpException -> error.a()
            else -> return error.cause?.let { isGone(it) } == true
        }
        return status == FORBIDDEN || status == NOT_FOUND
    }

    override fun getLastMessageId(channelId: Long) = platform.getChannel(channelId)?.lastMessageId

    override fun canRead(channelId: Long, text: String, messageId: Long) =
        engine.read(channelId, RawMessage(messageId, engine.userId, text), now()) is ReadResult.Text

    override fun getPhrases() = phrases()

    override fun onChange() = onChanged()

    override fun onError(error: Throwable) = platform.onError(error)
}
