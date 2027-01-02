package com.github.secretnarwhal.securechats.menu

import com.aliucord.Logger
import com.aliucord.Utils
import com.github.secretnarwhal.securechats.Chats
import com.github.secretnarwhal.securechats.protocol.DmState
import com.github.secretnarwhal.securechats.protocol.Engine
import com.github.secretnarwhal.securechats.protocol.Promise
import com.github.secretnarwhal.securechats.protocol.Session
import com.github.secretnarwhal.securechats.protocol.describeFailure
import com.github.secretnarwhal.securechats.protocol.getSafetyCode

const val DAMAGED_TEXT =
    "The saved keys of this chat are damaged, so nothing is sent here. Start again with a new key, or restore a backup in the " +
        "plugin's settings. Without one, old messages can't be read on this phone."
const val LINK_LOST_TEXT =
    "The link with your computer can't be read, so this phone doesn't get new keys from there. Restart Discord to try again. If " +
        "that doesn't help, link your computer again in the plugin's settings."
private const val CODE_ROWS = 3

/** 4 times 5 digits with a space */
private const val CODE_ROW_LENGTH = 24

/** What is in the sheet of one chat. It has the same texts as in PrivateCord. [onChange] draws it again */
abstract class Menu(
    protected val chats: Chats,
    protected val channelId: Long,
    private val logger: Logger,
    protected val onChange: () -> Unit,
) {
    /** Texts of buttons that are still working. They can't be pressed again */
    private val running = HashSet<String>()

    abstract fun show(views: Views, engine: Engine)

    /** Returns false if this is the first page */
    open fun goBack() = false

    protected fun Views.action(text: String, style: ButtonStyle = ButtonStyle.PRIMARY, onPress: () -> Promise<*>) {
        button(text, style, text !in running) {
            if (!running.add(text)) return@button
            onChange()
            onPress().whenDone({ finish(text) }, { error ->
                logger.error("An action failed", error)
                Utils.showToast(describeFailure(error))
                finish(text)
            })
        }
    }

    private fun finish(text: String) {
        Utils.mainThread.post {
            running.remove(text)
            onChange()
        }
    }

    protected fun Views.showLostLink() {
        if (chats.isLinkLost) body(LINK_LOST_TEXT)
    }

    protected fun Views.showOffWarning() {
        if (!chats.isOff(channelId)) return
        body("You turned encryption off in this chat. Discord can read what you send.")
        button("Turn encryption on") { chats.setOff(channelId, false) }
    }

    /** Also for chats without a key, because anybody can write something that looks encrypted */
    protected fun Views.showTurnOff() {
        if (chats.isOff(channelId)) return
        body("If you don't want to encrypt this chat, you can turn that off. Discord can read what you send then.")
        showOffButton()
    }

    protected fun Views.showOffButton() =
        button("Turn encryption off here", ButtonStyle.SECONDARY) { chats.setOff(channelId, true) }

    /** [memberId] is only for the keys of a group, and [isGroup] is for members whose code isn't the one of a whole chat */
    protected fun Views.showCode(
        engine: Engine,
        state: DmState,
        session: Session,
        name: String,
        isGroup: Boolean = false,
        codeChannelId: Long = channelId,
        memberId: Long? = null,
    ) {
        title(if (isGroup) "Make sure that it's really $name" else "Code of key ${session.epoch}")
        body(
            when {
                !state.isVerified ->
                    "Compare this code with $name, best in person or in a call, and not in this chat. If both of you see the " +
                        "same one, nobody is in between."
                isGroup -> "You compared this code with $name. It changes from time to time, and $name stays verified."
                else -> "You compared the code of this chat. It changes with every new key, and the chat stays verified."
            },
        )
        val code = getSafetyCode(session) + " "
        code(List(CODE_ROWS) { code.substring(it * CODE_ROW_LENGTH, (it + 1) * CODE_ROW_LENGTH - 1) })
        if (!state.isVerified) action("The codes are the same") { engine.verify(codeChannelId, session.keyId, memberId) }
    }
}
