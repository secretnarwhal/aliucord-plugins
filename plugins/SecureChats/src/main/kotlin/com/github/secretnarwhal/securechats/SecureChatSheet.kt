package com.github.secretnarwhal.securechats

import android.graphics.Typeface
import android.os.Bundle
import android.view.Gravity
import android.view.View
import com.aliucord.Logger
import com.aliucord.Utils
import com.aliucord.utils.DimenUtils
import com.aliucord.widgets.BottomSheet
import com.github.secretnarwhal.securechats.protocol.DmState
import com.github.secretnarwhal.securechats.protocol.Engine
import com.github.secretnarwhal.securechats.protocol.NO_KEY_ID
import com.github.secretnarwhal.securechats.protocol.SendKey
import com.github.secretnarwhal.securechats.protocol.Session
import com.github.secretnarwhal.securechats.protocol.getSafetyCode
import com.github.secretnarwhal.securechats.protocol.getWarning

private const val CODE_LINE = 4 * 6
private const val DAMAGED_TEXT =
    "The saved keys of this chat are damaged, so nothing is sent here. Start again with a new key, or restore a backup in the " +
        "plugin's settings. Without one, old messages can't be read on this phone."

/** Everything about the secure chat of one channel. It has the same texts as in PrivateCord */
class SecureChatSheet(private val chats: Chats, private val logger: Logger, private val channelId: Long) : BottomSheet() {
    private val onChange: () -> Unit = {
        Utils.mainThread.post { if (view != null) render() }
    }

    override fun onViewCreated(view: View, bundle: Bundle?) {
        super.onViewCreated(view, bundle)
        setPadding(DimenUtils.defaultPadding)
        render()
        chats.addListener(onChange)
    }

    override fun onDestroyView() {
        chats.removeListener(onChange)
        super.onDestroyView()
    }

    private fun render() {
        clear()
        val channel = findChannel(channelId)
        val engine = chats.engine
        with(Views(requireContext(), linearLayout, logger)) {
            title("Secure chat: ${getChatName(channelId)}")
            when {
                channel == null || !isPrivate(channel) -> body("Only direct messages and groups can have a secure chat.")
                engine == null -> body(getLoadingText())
                isGroup(channel) -> showGroup(engine, getRecipientIds(channel))
                else -> showDm(engine)
            }
        }
    }

    private fun getLoadingText() = if (chats.hasFailed) {
        "Your keys couldn't be loaded, so nothing is sent in direct messages and groups. Restart Discord to try again."
    } else {
        "Loading…"
    }

    private fun Views.showDm(engine: Engine) {
        val record = engine.getRecord(channelId)
        val state = record?.dm ?: DmState()
        val name = getChatName(channelId)
        val isFirstExchange = state.pending?.base == NO_KEY_ID || state.ready?.session?.base == NO_KEY_ID
        when {
            state.offer != null -> showOffer(engine, state, name)
            isFirstExchange || state.approval != null -> showWaiting(engine, state, name)
            state.session != null -> showSession(engine, state, state.session, name, record?.unsafe != null)
            else -> showStart(engine, state, name)
        }
    }

    private fun Views.showOffer(engine: Engine, state: DmState, name: String) {
        val offer = state.offer ?: return
        val warning = getWarning(offer, name, !state.isSecure)
        body(warning.text + if (state.isSecure) " Nothing is sent in this chat until you decide." else "")
        action(warning.accept, state.isSecure) { engine.accept(channelId, offer) }
        action(if (state.session != null) "Keep the old key" else "Not now") { engine.decline(channelId, offer) }
    }

    private fun Views.showWaiting(engine: Engine, state: DmState, name: String) {
        body(
            "Waiting for $name. Both of you need SecureChats, and this continues by itself once they are online." +
                if (state.isSecure) " Nothing is sent in this chat until then." else " Until then this chat works like before.",
        )
        if (state.ready == null) {
            action(if (state.session != null) "Keep the old key" else "Cancel") { engine.decline(channelId, null) }
        }
    }

    private fun Views.showStart(engine: Engine, state: DmState, name: String) {
        val isDamaged = chats.isDamaged(channelId)
        body(
            if (isDamaged) {
                DAMAGED_TEXT
            } else if (state.isSecure) {
                "Somebody writes encrypted here, but this phone doesn't have the key. If your computer does, link them or " +
                    "restore a backup in the plugin's settings. You can also start with a new key."
            } else {
                "Agree on a key with $name, without sending a password. It's safe against quantum computers, and Discord " +
                    "can't read what you write."
            },
        )
        action("Start secure chat") { engine.start(channelId) }
        if (state.isSecure || isDamaged) showTurnOff()
    }

    private fun Views.showSession(engine: Engine, state: DmState, session: Session, name: String, isUnsafe: Boolean) {
        title(if (state.isVerified) "Verified" else "Encrypted")
        if (chats.isOff(channelId)) {
            showOffWarning()
        } else if (state.isRestored) {
            body("This key is from a backup. Messages can be sent once there is a new one.")
        } else {
            body("New messages and files are encrypted. Keys are replaced by themselves every week.")
        }
        if (isUnsafe) body("A device that you unlinked can still read this chat until $name is online and the key was replaced.")

        title("Code of key ${session.epoch}")
        body(
            if (state.isVerified) {
                "You compared the code of this chat. It changes with every new key, and the chat stays verified."
            } else {
                "Compare this code with $name, best in person or in a call, and not in this chat. If both of you see the " +
                    "same one, nobody is in between."
            },
        )
        showCode(getSafetyCode(session))
        if (!state.isVerified) action("The codes are the same") { engine.verify(channelId, session.keyId) }

        body("Something doesn't work? You can start again with a new key. $name is asked whether that's right.")
        action("Start again", true) { engine.start(channelId) }
        if (!chats.isOff(channelId)) button("Turn encryption off here", true) { chats.setOff(channelId, true) }
    }

    private fun Views.showCode(code: String) {
        val lines = ArrayList<String>()
        for (start in code.indices step CODE_LINE) lines.add(code.substring(start, minOf(start + CODE_LINE, code.length)).trim())
        val view = title(lines.joinToString("\n"))
        view.typeface = Typeface.MONOSPACE
        view.gravity = Gravity.CENTER_HORIZONTAL
    }

    private fun Views.showGroup(engine: Engine, memberIds: List<Long>) {
        val group = engine.getRecord(channelId)?.group
        if (group == null || !group.isSecure) {
            body(
                "Everybody who has a secure chat with you gets a key for this group. People who join or leave get no access " +
                    "to what was written before or after.",
            )
            if (chats.isDamaged(channelId)) body(DAMAGED_TEXT)
            action("Encrypt this group") {
                engine.start(channelId).map {
                    if (it === SendKey.NoMembers) Utils.showToast("Start a secure chat with at least one person in this group first", true)
                }
            }
            if (chats.isDamaged(channelId)) showTurnOff()
            return
        }

        title("Encrypted")
        if (chats.isOff(channelId)) showOffWarning()
        val session = group.state?.session
        if (session == null) {
            body("This device doesn't have the newest key. Others are asked for it, and a new one is made when you write.")
        } else {
            body("Everybody uses key ${session.epoch}.")
            val without = memberIds.filter { it !in session.readerIds }
            if (without.isNotEmpty()) {
                body(
                    "Can't read new messages: ${getNames(without)}. They need SecureChats, and a secure chat " +
                        "with somebody in this group.",
                )
            }
        }
        if (!chats.isOff(channelId)) button("Turn encryption off here", true) { chats.setOff(channelId, true) }
    }

    /** For chats without a key, because anybody can write something that looks encrypted */
    private fun Views.showTurnOff() {
        if (chats.isOff(channelId)) return showOffWarning()
        body("Nothing is sent here without a key. If you don't want to encrypt this chat, you can turn that off.")
        button("Turn encryption off here", true) { chats.setOff(channelId, true) }
    }

    private fun Views.showOffWarning() {
        body("You turned encryption off in this chat. Discord can read what you send.")
        button("Turn encryption on") { chats.setOff(channelId, false) }
    }
}
