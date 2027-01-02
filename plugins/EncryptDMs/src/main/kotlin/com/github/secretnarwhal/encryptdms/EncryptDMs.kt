package com.github.secretnarwhal.encryptdms

import android.content.Context
import android.text.InputType
import com.aliucord.PluginManager
import com.aliucord.Utils
import com.aliucord.annotations.AliucordPlugin
import com.aliucord.api.CommandsAPI.CommandResult
import com.aliucord.entities.Plugin
import com.aliucord.fragments.InputDialog
import com.aliucord.patcher.*
import com.aliucord.utils.ReflectUtils
import com.discord.api.activity.Activity
import com.discord.api.application.Application
import com.discord.api.commands.ApplicationCommandType
import com.discord.api.message.MessageReference
import com.discord.api.message.activity.MessageActivity
import com.discord.api.message.allowedmentions.MessageAllowedMentions
import com.discord.models.domain.emoji.EmojiSet
import com.discord.models.guild.Guild
import com.discord.models.user.User
import com.discord.restapi.RestAPIParams
import com.discord.stores.StoreMessages
import com.discord.stores.StoreStream
import com.discord.stores.StoreThreadDraft
import com.discord.utilities.captcha.CaptchaHelper
import com.discord.utilities.rest.RestAPI
import com.discord.utilities.rest.SendUtils
import com.discord.utilities.textprocessing.DiscordParser
import com.discord.utilities.textprocessing.MessagePreprocessor
import com.discord.utilities.textprocessing.MessageRenderContext
import com.discord.utilities.textprocessing.MessageUnparser
import com.discord.utilities.user.UserUtils
import com.discord.widgets.chat.MessageManager
import com.discord.widgets.chat.list.WidgetChatList
import com.discord.widgets.forums.ForumPostCreateManager
import com.facebook.drawee.span.DraweeSpanStringBuilder
import de.robv.android.xposed.XC_MethodHook.MethodHookParam
import rx.Observable

private const val LOCK = " \uD83D\uDD12"
private const val SHORT_SECRET_LENGTH = 16
private const val SECURE_CHATS = "SecureChats"

private class BlockedException(message: String) : Exception(message)

@AliucordPlugin(requiresRestart = false)
@Suppress("unused")
class EncryptDMs : Plugin() {
    private val keys by lazy { KeyStore(settings) }

    override fun start(context: Context) {
        patchChatInput()
        patchOtherSenders()
        patchForumPosts()
        patchRendering()
        registerCommands()
        Utils.threadPool.execute {
            keys.loadKeys()
            refreshChat()
        }
    }

    override fun stop(context: Context) {
        patcher.unpatchAll()
        commands.unregisterAll()
        refreshChat()
    }

    /**
     * Returns the text to send. Throws if the channel is encrypted but the message can't be,
     * in which case the caller must not let it through.
     */
    private fun encryptOutgoing(channelId: Long, content: String, hasAttachments: Boolean = false): String {
        if (!keys.isEnabled(channelId)) return content
        if (hasAttachments) {
            throw BlockedException("Attachments can't be encrypted. Remove them, or turn encryption off with /encrypt")
        }
        // Stickers have no text.
        if (isEmptyText(content)) return content

        val key = keys.key(channelId)
        // Resent messages, and messages that already went through an earlier hook.
        if (Crypto.decrypt(content, key) != null) return content
        return Crypto.encrypt(content, key)
    }

    // isBlank() fails, because Discord has its own version of the ranges that it uses
    private fun isEmptyText(content: String) = content.all { it.isWhitespace() }

    private fun encryptEdit(channelId: Long, messageId: Long, content: String): String {
        if (keys.isEnabled(channelId)) return encryptOutgoing(channelId, content)
        if (isEmptyText(content)) return content
        // The edit box shows the decrypted text, so an encrypted message has to stay
        // encrypted even if encryption was turned off since.
        val original = StoreStream.getMessages().getMessage(channelId, messageId)?.content
        return original?.let(keys::decrypt)?.let { Crypto.encrypt(content, it.key) } ?: content
    }

    /**
     * SecureChats decides how messages in DMs and groups are encrypted, because a chat can become secure at any time.
     * For those that aren't secure it calls [encryptFor].
     */
    private fun isLeftToSecureChats(channelId: Long) = askSecureChats("handles", Long::class.javaPrimitiveType!!, channelId)

    private fun askSecureChats(method: String, type: Class<*>, argument: Any): Boolean {
        val plugin = PluginManager.plugins[SECURE_CHATS] ?: return false
        return try {
            PluginManager.isPluginEnabled(SECURE_CHATS) && plugin.javaClass.getMethod(method, type).invoke(plugin, argument) as Boolean
        } catch (e: Throwable) {
            logger.error("SecureChats can't be asked", e)
            false
        }
    }

    /** For SecureChats. [editedId] is 0 for new messages. */
    fun encryptFor(channelId: Long, editedId: Long, content: String, hasAttachments: Boolean): String {
        if (editedId != 0L) return encryptEdit(channelId, editedId, content)
        val encrypted = encryptOutgoing(channelId, content, hasAttachments)
        val isPremium = UserUtils.INSTANCE.isPremiumTier2(StoreStream.getUsers().me)
        val limit = if (isPremium) SendUtils.MAX_MESSAGE_CHARACTER_COUNT_PREMIUM else SendUtils.MAX_MESSAGE_CHARACTER_COUNT
        if (encrypted != content && encrypted.length > limit) throw BlockedException("it is too long to encrypt")
        return encrypted
    }

    /** For SecureChats. */
    fun decryptText(content: String): String? = keys.decrypt(content)?.text

    /** Aliucord ignores exceptions in hooks and runs the original method, which would send plaintext. */
    private inline fun MethodHookParam.blockOnFailure(blockedResult: (Throwable) -> Any?, block: () -> Unit) {
        try {
            block()
        } catch (e: Throwable) {
            if (e !is BlockedException) logger.error("Failed to encrypt message", e)
            Utils.showToast("Message not sent: ${(e as? BlockedException)?.message ?: "encryption failed"}", true)
            result = blockedResult(e)
        }
    }

    // Runs before Discord checks the message length, so messages that become too long show the usual warning.
    private fun patchChatInput() {
        patcher.before<MessageManager>(
            "sendMessage",
            String::class.java,
            List::class.java,
            MessageManager.AttachmentsRequest::class.java,
            Long::class.javaObjectType,
            List::class.java,
            Boolean::class.javaPrimitiveType!!,
            Function2::class.java,
            Function2::class.java,
            Function1::class.java,
        ) { param ->
            param.blockOnFailure({ false }) {
                val attachments = (param.args[2] as MessageManager.AttachmentsRequest?)?.attachments
                val channelId = param.args[3] as Long? ?: StoreStream.getChannelsSelected().id
                if (!isLeftToSecureChats(channelId)) {
                    param.args[0] = encryptOutgoing(channelId, param.args[0] as String, !attachments.isNullOrEmpty())
                }
            }
        }

        patcher.before<MessageManager>(
            "editMessage",
            Long::class.javaPrimitiveType!!,
            Long::class.javaPrimitiveType!!,
            String::class.java,
            Function2::class.java,
            Int::class.javaObjectType,
        ) { param ->
            param.blockOnFailure({ false }) {
                val channelId = param.args[1] as Long
                if (!isLeftToSecureChats(channelId)) {
                    param.args[2] = encryptEdit(channelId, param.args[0] as Long, param.args[2] as String)
                }
            }
        }
    }

    // The share sheet, invites and notification replies don't use MessageManager.
    private fun patchOtherSenders() {
        patcher.before<StoreMessages>(
            "sendMessage",
            Long::class.javaPrimitiveType!!,
            User::class.java,
            String::class.java,
            List::class.java,
            List::class.java,
            List::class.java,
            MessageReference::class.java,
            MessageAllowedMentions::class.java,
            Application::class.java,
            Activity::class.java,
            MessageActivity::class.java,
            Long::class.javaObjectType,
            Long::class.javaObjectType,
            Int::class.javaObjectType,
            CaptchaHelper.CaptchaPayload::class.java,
        ) { param ->
            param.blockOnFailure(::observableError) {
                val channelId = param.args[0] as Long
                if (!isLeftToSecureChats(channelId)) {
                    val attachments = param.args[4] as List<*>?
                    param.args[2] = encryptOutgoing(channelId, param.args[2] as String, !attachments.isNullOrEmpty())
                }
            }
        }

        patcher.before<RestAPI>(
            "sendMessage",
            Long::class.javaPrimitiveType!!,
            RestAPIParams.Message::class.java,
        ) { param ->
            param.blockOnFailure(::observableError) {
                val message = param.args[1]
                val content = ReflectUtils.getField(message, "content") as String?
                if (content != null && !askSecureChats("isSecureMessage", String::class.java, content)) {
                    val encrypted = encryptOutgoing(param.args[0] as Long, content)
                    if (encrypted != content) ReflectUtils.setFinalField(message, "content", encrypted)
                }
            }
        }
    }

    // Rx's Observable.error, renamed by Discord's obfuscation.
    private fun observableError(e: Throwable): Any? = Observable.x<Any>(e)

    private fun patchForumPosts() {
        patcher.before<ForumPostCreateManager>(
            "createForumPostWithMessage",
            Context::class.java,
            MessageManager::class.java,
            Long::class.javaPrimitiveType!!,
            Int::class.javaPrimitiveType!!,
            String::class.java,
            StoreThreadDraft.ThreadDraftState::class.java,
            MessageManager.AttachmentsRequest::class.java,
            Function2::class.java,
            Function2::class.java,
        ) { param ->
            param.blockOnFailure({ null }) {
                if (keys.isEnabled(param.args[2] as Long)) {
                    throw BlockedException("Forum posts can't be encrypted. Turn encryption off with /encrypt")
                }
            }
        }
    }

    private fun patchRendering() {
        // Set between the before and after hooks of the same call.
        val decrypted = ThreadLocal<Boolean>()

        // Used for messages, replies, pins and search results. Replacing the text before
        // it's parsed keeps markdown, mentions and emojis working.
        val parameters = arrayOf(
            Context::class.java,
            String::class.java,
            MessageRenderContext::class.java,
            MessagePreprocessor::class.java,
            DiscordParser.ParserOptions::class.java,
            Boolean::class.javaPrimitiveType!!,
        )
        val parse = DiscordParser::class.java.getDeclaredMethod("parseChannelMessage", *parameters)
        patcher.patch(parse, PreHook { param ->
            val message = (param.args[1] as String?)?.let(keys::decrypt)
            decrypted.set(message != null)
            if (message != null) param.args[1] = message.text
        })
        patcher.patch(parse, Hook { param ->
            if (decrypted.get() == true) (param.result as DraweeSpanStringBuilder?)?.append(LOCK)
            decrypted.remove()
        })

        // Fills the edit box.
        val unparse = MessageUnparser::class.java.getDeclaredMethod(
            "unparse",
            String::class.java,
            Guild::class.java,
            Map::class.java,
            Map::class.java,
            EmojiSet::class.java,
        )
        patcher.patch(unparse, PreHook { param ->
            keys.decrypt(param.args[0] as String)?.let { param.args[0] = it.text }
        })
    }

    private fun refreshChat() {
        Utils.mainThread.post {
            Utils.widgetChatList?.let { WidgetChatList.`access$getAdapter$p`(it)?.notifyDataSetChanged() }
        }
    }

    private fun registerCommands() {
        commands.registerCommand(
            "encryptkey",
            "Set or remove the encryption key for this channel",
            listOf(
                Utils.createCommandOption(ApplicationCommandType.BOOLEAN, "remove", "Remove the key instead"),
            ),
        ) { ctx ->
            val channelId = ctx.channelId
            if (ctx.getBoolOrDefault("remove", false)) {
                keys.removeSecret(channelId)
                refreshChat()
                CommandResult("\uD83D\uDD13 Key removed. Messages you send here are **not** encrypted.", null, false)
            } else {
                Utils.mainThread.post { showKeyDialog(channelId) }
                null
            }
        }

        commands.registerCommand(
            "encrypt",
            "Turn encryption on or off for this channel",
            listOf(
                Utils.createCommandOption(ApplicationCommandType.BOOLEAN, "enabled", "Leave empty to switch"),
            ),
        ) { ctx ->
            val channelId = ctx.channelId
            val status = if (!keys.hasKey(channelId)) {
                "This channel has no key yet. Set one with `/encryptkey`."
            } else {
                val enabled = ctx.getBoolOrDefault("enabled", !keys.isEnabled(channelId))
                keys.setEnabled(channelId, enabled)
                if (enabled) {
                    "\uD83D\uDD12 Messages you send here are encrypted."
                } else {
                    "\uD83D\uDD13 Messages you send here are **not** encrypted."
                }
            }
            CommandResult(status, null, false)
        }
    }

    // A dialog rather than a command option, so a mistyped command can't send the key to the chat.
    private fun showKeyDialog(channelId: Long) {
        val dialog = InputDialog()
            .setTitle("Encryption key")
            .setDescription("Both sides must enter the same key. It replaces this channel's current key.")
            .setPlaceholderText("Key")
            .setInputType(InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD)

        dialog.setOnOkListener {
            val secret = dialog.input.trim()
            if (secret.isEmpty()) return@setOnOkListener
            dialog.dismiss()

            Utils.threadPool.execute {
                keys.setSecret(channelId, secret)
                refreshChat()
                Utils.showToast(
                    if (secret.length < SHORT_SECRET_LENGTH) {
                        "Encryption is on, but this key is short and could be guessed"
                    } else {
                        "Encryption is on for this channel"
                    },
                    true,
                )
            }
        }
        dialog.show(Utils.appActivity.supportFragmentManager, "EncryptDMsKey")
    }
}
