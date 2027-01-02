package com.github.secretnarwhal.securechats.menu

import android.os.Bundle
import android.view.KeyEvent
import android.view.View
import com.aliucord.Logger
import com.aliucord.Utils
import com.aliucord.utils.DimenUtils
import com.aliucord.widgets.BottomSheet
import com.github.secretnarwhal.securechats.Chats
import com.github.secretnarwhal.securechats.findChannel
import com.github.secretnarwhal.securechats.isGroup
import com.github.secretnarwhal.securechats.isPrivate

/** Everything about the secure chat of one channel */
class SecureChatSheet(private val chats: Chats, private val logger: Logger, private val channelId: Long) : BottomSheet() {
    private val onChange: () -> Unit = {
        Utils.mainThread.post { if (view != null) render() }
    }
    private val menu = when (val channel = findChannel(channelId)?.takeIf { isPrivate(it) }) {
        null -> null
        else -> if (isGroup(channel)) {
            GroupMenu(chats, channelId, logger, ::showPhrases, onChange)
        } else {
            DmMenu(chats, channelId, logger, ::showPhrases, onChange)
        }
    }

    override fun onViewCreated(view: View, bundle: Bundle?) {
        super.onViewCreated(view, bundle)
        setPadding(DimenUtils.defaultPadding)
        render()
        chats.addListener(onChange)
        // It would close the whole menu
        dialog?.setOnKeyListener { _, key, event ->
            key == KeyEvent.KEYCODE_BACK && event.action == KeyEvent.ACTION_UP && menu?.goBack() == true
        }
    }

    override fun onDestroyView() {
        chats.removeListener(onChange)
        super.onDestroyView()
    }

    private fun render() {
        clear()
        val views = Views(requireContext(), linearLayout)
        val engine = chats.engine
        when {
            menu == null -> views.body("Only direct messages and groups can have a secure chat.")
            engine == null -> views.body(getLoadingText())
            else -> menu.show(views, engine)
        }
    }

    private fun showPhrases() = openPhrases(chats, parentFragmentManager)

    private fun getLoadingText() = if (chats.hasFailed) {
        "Your keys couldn't be loaded, so nothing is sent in direct messages and groups. Restart Discord to try again."
    } else {
        "Loading…"
    }
}
