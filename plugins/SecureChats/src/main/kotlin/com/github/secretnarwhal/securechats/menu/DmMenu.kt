package com.github.secretnarwhal.securechats.menu

import com.aliucord.Logger
import com.github.secretnarwhal.securechats.Chats
import com.github.secretnarwhal.securechats.getChatName
import com.github.secretnarwhal.securechats.protocol.DmState
import com.github.secretnarwhal.securechats.protocol.Engine
import com.github.secretnarwhal.securechats.protocol.NO_KEY_ID
import com.github.secretnarwhal.securechats.protocol.Offer
import com.github.secretnarwhal.securechats.protocol.Session
import com.github.secretnarwhal.securechats.protocol.describeOffer

/** The secure chat with one person */
class DmMenu(
    chats: Chats,
    channelId: Long,
    logger: Logger,
    private val onPhrases: () -> Unit,
    onChange: () -> Unit,
) : Menu(chats, channelId, logger, onChange) {
    override fun show(views: Views, engine: Engine) = with(views) {
        val record = engine.getRecord(channelId)
        val state = record?.dm ?: DmState()
        val name = getChatName(channelId)
        val isFirstExchange = state.pending?.base == NO_KEY_ID || state.ready?.session?.base == NO_KEY_ID

        title("Secure chat: $name")
        if (engine.isSecure(channelId) || chats.isDamaged(channelId)) showOffWarning()
        showLostLink()
        when {
            state.offer != null -> showOffer(engine, state, state.offer, name)
            isFirstExchange || state.approval != null -> showWaiting(engine, state, name)
            state.session != null -> showSession(engine, state, state.session, name, record?.unsafe != null)
            else -> showStart(engine, state, name)
        }
        if (engine.isSecure(channelId)) showPhrasesEntry(chats, onPhrases)
        if (engine.isSecure(channelId) || chats.isDamaged(channelId)) showTurnOff()
    }

    private fun Views.showOffer(engine: Engine, state: DmState, offer: Offer, name: String) {
        val question = describeOffer(offer, state, name)
        body(question.text + if (state.isSecure) " Nothing is sent in this chat until you decide." else "")
        action(question.accept, if (state.isSecure) ButtonStyle.DANGER else ButtonStyle.PRIMARY) { engine.accept(channelId, offer) }
        action(question.decline, ButtonStyle.SECONDARY) { engine.decline(channelId, offer) }
    }

    private fun Views.showWaiting(engine: Engine, state: DmState, name: String) {
        body(
            "Waiting for $name. Both of you need SecureChats, and this continues by itself once they are online." +
                if (state.isSecure) " Nothing is sent in this chat until then." else " Until then this chat works like before.",
        )
        if (state.ready == null) {
            val text = if (state.session != null) "Keep the old key" else "Cancel"
            action(text, ButtonStyle.SECONDARY) { engine.decline(channelId, null) }
        }
    }

    private fun Views.showStart(engine: Engine, state: DmState, name: String) {
        body(
            when {
                chats.isDamaged(channelId) && !chats.isOff(channelId) -> DAMAGED_TEXT
                state.isSecure ->
                    "Somebody writes encrypted here, but this phone doesn't have the key. If your computer does, link them or " +
                        "restore a backup in the plugin's settings. You can also start with a new key."
                else ->
                    "Agree on a key with $name, without sending a password. It's safe against quantum computers, and Discord " +
                        "can't read what you write."
            },
        )
        action("Start secure chat") { engine.start(channelId) }
    }

    private fun Views.showSession(engine: Engine, state: DmState, session: Session, name: String, isUnsafe: Boolean) {
        title(if (state.isVerified) "Verified" else "Encrypted")
        if (state.isRestored) {
            body("This key is from a backup. Messages can be sent once there is a new one.")
        } else if (!chats.isOff(channelId)) {
            body("New messages and files are encrypted. Keys are replaced by themselves every week.")
        }
        if (isUnsafe) body("A device that you unlinked can still read this chat until $name is online and the key was replaced.")
        showCode(engine, state, session, name)
        body("Something doesn't work? You can start again with a new key. $name is asked whether that's right.")
        action("Start again", ButtonStyle.DANGER) { engine.start(channelId) }
    }
}
