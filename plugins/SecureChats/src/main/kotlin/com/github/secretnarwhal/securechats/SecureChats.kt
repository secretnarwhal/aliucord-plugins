package com.github.secretnarwhal.securechats

import android.content.Context
import com.aliucord.Utils
import com.aliucord.annotations.AliucordPlugin
import com.aliucord.entities.Plugin
import com.aliucord.widgets.BottomSheet
import com.discord.models.message.Message
import com.github.secretnarwhal.securechats.menu.ChatButton
import com.github.secretnarwhal.securechats.menu.DetailsSheet
import com.github.secretnarwhal.securechats.menu.SecureChatSheet
import com.github.secretnarwhal.securechats.previews.LinkPreviews
import com.github.secretnarwhal.securechats.previews.Player
import com.github.secretnarwhal.securechats.previews.Web
import com.github.secretnarwhal.securechats.protocol.isSecureText
import java.util.concurrent.atomic.AtomicBoolean

private const val REFRESH_DELAY_MS = 500L
private const val SHEET = "SecureChat"
private const val SECURE_TEXT =
    "Start a secure chat here without a password, let people in, compare codes, or answer a warning"

@AliucordPlugin(requiresRestart = false)
@Suppress("unused")
class SecureChats : Plugin() {
    private class Running(
        val chats: Chats,
        val files: Files,
        val previews: LinkPreviews,
        val rendering: Rendering,
        val sending: Sending,
        val notifications: Notifications,
        val button: ChatButton,
    )

    @Volatile private var running: Running? = null
    private val isRefreshing = AtomicBoolean()

    override fun start(context: Context) {
        val chats = Chats(context, settings, logger, EncryptDMsLink, ::openChat)
        val web = Web()
        val player = Player(web)
        val files = Files(context, chats, player, logger, ::refresh)
        val previews = LinkPreviews(context, web, player, ::signAgain, ::refresh)
        val rendering = Rendering(chats, files, previews, patcher, logger, ::openDetails)
        val sending = Sending(chats, files, patcher, logger, ::openChat)
        val notifications = Notifications(chats, patcher)
        val button = ChatButton(chats, patcher, logger, ::openChat)
        running = Running(chats, files, previews, rendering, sending, notifications, button)

        // First, so that nothing is sent unencrypted if something else fails
        sending.start()
        chats.addListener(::refresh)
        // Without these messages and keys are missed, so nothing may be sent in secure chats
        if (!tryStart(Receiving(chats, patcher, logger)::start)) chats.isBroken = true
        tryStart { player.start(patcher) }
        tryStart(previews::start)
        tryStart(rendering::start)
        tryStart(files::start)
        tryStart(button::start)
        commands.registerCommand("secure", SECURE_TEXT, emptyList()) {
            openChat(it.channelId)
            null
        }
        settingsTab = SettingsTab(SettingsPage::class.java).withArgs(chats, files, logger)
        tryStart(notifications::start)
    }

    /** The command and the settings have to work even if Discord changed something */
    private fun tryStart(start: () -> Unit): Boolean = try {
        start()
        true
    } catch (e: Throwable) {
        logger.error("This version of Discord isn't supported", e)
        false
    }

    override fun stop(context: Context) {
        patcher.unpatchAll()
        commands.unregisterAll()
        running?.chats?.stop()
        running?.files?.stop()
        running?.previews?.stop()
        running?.rendering?.stop()
        running?.button?.stop()
        running = null
        refreshMessages()
    }

    /** For EncryptDMs: whether this plugin decides how messages are encrypted in this channel */
    fun handles(channelId: Long): Boolean = running?.sending?.isReady == true && !isPublic(channelId)

    /** For EncryptDMs: whether this is encrypted already */
    fun isSecureMessage(content: String): Boolean = isSecureText(content)

    private fun openChat(channelId: Long) = openSheet { SecureChatSheet(it.chats, logger, channelId) }

    private fun openDetails(message: Message) = openSheet { running -> running.files.describe(message)?.let { DetailsSheet(it) } }

    private fun openSheet(create: (Running) -> BottomSheet?) {
        Utils.mainThread.post {
            val running = running ?: return@post
            val manager = Utils.appActivity.supportFragmentManager
            // There is no window while Discord is in the background
            if (manager.isStateSaved || manager.findFragmentByTag(SHEET) != null) return@post
            create(running)?.show(manager, SHEET)
        }
    }

    /** Many things change at once when a chat is loaded */
    private fun refresh() {
        if (!isRefreshing.compareAndSet(false, true)) return
        Utils.mainThread.postDelayed({
            isRefreshing.set(false)
            try {
                running?.button?.update()
                running?.notifications?.update()
            } catch (e: Throwable) {
                logger.error("The button or the notifications couldn't be changed", e)
            }
            refreshMessages { logger.warn("Files and previews may be missing", it) }
        }, REFRESH_DELAY_MS)
    }
}
