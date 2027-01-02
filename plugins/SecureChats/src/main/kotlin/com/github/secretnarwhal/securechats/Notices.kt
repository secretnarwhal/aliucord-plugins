package com.github.secretnarwhal.securechats

import com.aliucord.Logger
import com.aliucord.Utils
import com.aliucord.api.NotificationsAPI
import com.aliucord.entities.NotificationData
import com.discord.stores.StoreStream
import com.discord.utilities.icon.IconUtils
import com.github.secretnarwhal.securechats.protocol.Event
import com.github.secretnarwhal.securechats.protocol.UNREAD

/** How long something stays that the user should decide about. The bubble on the button stays until then */
private const val QUESTION_SECONDS = 15
private const val NEWS_SECONDS = 5

/** Tells the user what happened in a chat. A tap opens its menu */
class Notices(private val logger: Logger, private val openChat: (channelId: Long) -> Unit) {
    private class Notice(val title: String, val text: String, val seconds: Int = NEWS_SECONDS)

    /** [memberId] is who it is about in a group */
    fun show(channelId: Long, event: Event, memberId: Long? = null) {
        if (event == Event.FAILED) {
            return Utils.showToast("A message of the key exchange couldn't be sent. SecureChats tries again later", true)
        }
        show(channelId, describe(event, getChatName(channelId), memberId) ?: return, memberId)
    }

    private fun show(channelId: Long, notice: Notice, memberId: Long? = null) {
        Utils.mainThread.post {
            try {
                val data = NotificationData()
                    .setTitle(notice.title)
                    .setBody(notice.text)
                    .setAutoDismissPeriodSecs(notice.seconds)
                    .setOnClick { openChat(channelId) }
                getIcon(channelId, memberId)?.let { data.setIconUrl(it) }
                NotificationsAPI.display(data)
            } catch (e: Throwable) {
                logger.error("A notice couldn't be shown", e)
                Utils.showToast("${notice.title}. ${notice.text}", true)
            }
        }
    }

    /** The user wrote in a secure chat that nobody else can read */
    fun showUnread(channelId: Long) = show(channelId, Notice(getChatName(channelId), UNREAD, QUESTION_SECONDS))

    private fun describe(event: Event, name: String, memberId: Long?) = when (event) {
        Event.WARNING ->
            Notice("Key changed: $name", "Nothing is sent in this chat until you decide. Tap to see why", QUESTION_SECONDS)
        Event.ASKED -> Notice("$name wants to start a secure chat", "Tap to answer", QUESTION_SECONDS)
        Event.WANTS_IN ->
            Notice("${getUserName(memberId ?: 0)} wants to join $name", "Tap to let them in or to ignore it", QUESTION_SECONDS)
        Event.ESTABLISHED -> Notice("Secure chat with $name", "New messages are encrypted. Tap to compare codes")
        Event.GROUP_SECURED ->
            Notice("$name is encrypted now", "Only people who are let in can read new messages. Tap to see who can")
        Event.LET_IN -> Notice("You were let into $name", "You can read and write encrypted messages there now")
        else -> null
    }

    private fun getIcon(channelId: Long, memberId: Long?): String? = if (memberId != null) {
        IconUtils.getForUser(StoreStream.getUsers().users[memberId])
    } else {
        findChannel(channelId)?.let { IconUtils.getForChannel(it, null) }
    }
}
