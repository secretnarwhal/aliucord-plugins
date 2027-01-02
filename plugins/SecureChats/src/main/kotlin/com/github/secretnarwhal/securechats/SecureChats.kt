package com.github.secretnarwhal.securechats

import android.content.Context
import com.aliucord.Utils
import com.aliucord.annotations.AliucordPlugin
import com.aliucord.entities.Plugin
import com.github.secretnarwhal.securechats.previews.LinkPreviews
import com.github.secretnarwhal.securechats.previews.Player
import com.github.secretnarwhal.securechats.previews.Web
import java.util.concurrent.atomic.AtomicBoolean

private const val REFRESH_DELAY_MS = 500L
private const val SHEET = "SecureChat"

@AliucordPlugin(requiresRestart = false)
@Suppress("unused")
class SecureChats : Plugin() {
    private class Running(
        val chats: Chats,
        val files: Files,
        val previews: LinkPreviews,
        val sending: Sending,
        val notifications: Notifications,
    )

    @Volatile private var running: Running? = null
    private val isRefreshing = AtomicBoolean()

    override fun start(context: Context) {
        val chats = Chats(context, settings, logger, EncryptDMsLink)
        val web = Web()
        val player = Player(web)
        val files = Files(context, chats, player, logger, ::refresh)
        val previews = LinkPreviews(context, web, player, ::signAgain, ::refresh)
        val sending = Sending(chats, files, patcher, logger, ::openChat)
        val notifications = Notifications(chats, patcher)
        running = Running(chats, files, previews, sending, notifications)

        // First, so that nothing is sent unencrypted if something else fails
        sending.start()
        chats.addListener(::refresh)
        // Without these messages and keys are missed, so nothing may be sent in secure chats
        if (!tryStart(Receiving(chats, patcher, logger)::start)) chats.isBroken = true
        tryStart { player.start(patcher) }
        tryStart(previews::start)
        tryStart(Rendering(chats, files, previews, patcher, logger)::start)
        tryStart(files::start)
        commands.registerCommand("secure", "Start a secure chat here, compare codes, or answer a warning", emptyList()) {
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
        running = null
        refreshMessages()
    }

    /** For EncryptDMs: whether this plugin decides how messages are encrypted in this channel */
    fun handles(channelId: Long): Boolean = running?.sending?.isReady == true && !isPublic(channelId)

    /** For EncryptDMs: whether this is encrypted already */
    fun isSecureMessage(content: String): Boolean = isSecureText(content)

    private fun openChat(channelId: Long) {
        Utils.mainThread.post {
            val chats = running?.chats ?: return@post
            val manager = Utils.appActivity.supportFragmentManager
            // There is no window while Discord is in the background
            if (manager.isStateSaved || manager.findFragmentByTag(SHEET) != null) return@post
            SecureChatSheet(chats, logger, channelId).show(manager, SHEET)
        }
    }

    /** Many things change at once when a chat is loaded */
    private fun refresh() {
        if (!isRefreshing.compareAndSet(false, true)) return
        Utils.mainThread.postDelayed({
            isRefreshing.set(false)
            try {
                running?.notifications?.update()
            } catch (e: Throwable) {
                logger.error("The notifications couldn't be changed", e)
            }
            refreshMessages { logger.warn("Files and previews may be missing", it) }
        }, REFRESH_DELAY_MS)
    }
}
