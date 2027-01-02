package com.github.secretnarwhal.securechats

import android.Manifest
import android.text.Editable
import android.text.InputFilter
import android.text.InputType
import android.view.View
import androidx.activity.result.ActivityResultCallback
import androidx.activity.result.contract.ActivityResultContract
import androidx.activity.result.contract.ActivityResultContracts
import com.aliucord.Logger
import com.aliucord.Utils
import com.aliucord.fragments.ConfirmDialog
import com.aliucord.fragments.InputDialog
import com.aliucord.utils.DimenUtils
import com.aliucord.views.TextInput
import com.discord.utilities.view.text.TextWatcher
import com.github.secretnarwhal.securechats.protocol.DEFAULT_COVER
import com.github.secretnarwhal.securechats.protocol.Engine
import com.github.secretnarwhal.securechats.protocol.MAX_COVER
import com.github.secretnarwhal.securechats.protocol.ProtocolException
import com.github.secretnarwhal.securechats.protocol.QrProgress
import com.github.secretnarwhal.securechats.protocol.Transfer
import com.github.secretnarwhal.securechats.protocol.addQrCode
import com.github.secretnarwhal.securechats.protocol.createBackup
import com.github.secretnarwhal.securechats.protocol.openBackup
import com.github.secretnarwhal.securechats.protocol.readQrTransfer
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import com.aliucord.fragments.SettingsPage as AliucordPage

private const val MIN_PASSWORD_LENGTH = 12
private const val TAG = "SecureChats"

class SettingsPage(private val chats: Chats, private val files: Files, private val logger: Logger) : AliucordPage() {
    private val onChange: () -> Unit = {
        Utils.mainThread.post { if (view != null && getState() != shownState) reRender() }
    }
    private var shownState: String? = null

    override fun onViewBound(view: View) {
        super.onViewBound(view)
        setActionBarTitle("SecureChats")
        setPadding(DimenUtils.defaultPadding)
        val views = Views(view.context, linearLayout, logger)

        views.title("Secure chats")
        views.body("Open a direct message or a group and use /secure to start a secure chat, compare codes or answer a warning.")

        views.title("What others see")
        views.body(
            "Messages of secure chats look like this for everybody who can't read them. It can be a phrase or an emoji. " +
                "If it is empty, they see “$DEFAULT_COVER”.",
        )
        val input = TextInput(
            view.context,
            DEFAULT_COVER,
            chats.cover,
            object : TextWatcher() {
                override fun afterTextChanged(text: Editable) {
                    chats.cover = text.toString()
                }
            },
        )
        input.editText.filters = arrayOf(InputFilter.LengthFilter(MAX_COVER))
        addView(input)

        views.title("Link previews")
        views.switch(
            "Link previews from every site",
            "Your phone loads previews in secure chats itself, so the site sees your IP address. When this is off, only well-known " +
                "sites have them.",
            chats.isEverySiteAllowed,
        ) { chats.isEverySiteAllowed = it }

        views.title("Your devices")
        showDevices(views)
        shownState = getState()
    }

    /** It is only drawn again if this changes, because that closes the keyboard */
    private fun getState() = "${chats.hasFailed} ${chats.engine?.hasLinkKey}"

    override fun onResume() {
        super.onResume()
        chats.addListener(onChange)
    }

    override fun onPause() {
        chats.removeListener(onChange)
        super.onPause()
    }

    private fun showDevices(views: Views) {
        val engine = chats.engine
        if (engine == null) {
            views.body(if (chats.hasFailed) "Your keys couldn't be loaded. Restart Discord to try again." else "Loading…")
            return
        }
        views.body("Scan codes on your computer to use the same secure chats on both")
        views.button("Link with computer") { scan() }
        views.body("A file with all your keys, in case you lose your devices")
        views.button("Save backup") { askToSave() }
        views.button("Restore backup") { pickBackup() }
        if (engine.hasLinkKey) views.button("Unlink devices", true) { askToUnlink() }
    }

    private fun fail(text: String, error: Throwable) {
        logger.error(text, error)
        Utils.showToast(text, true)
    }

    private fun confirm(title: String, text: String, isDangerous: Boolean = false, onConfirm: () -> Unit) {
        val dialog = ConfirmDialog().setTitle(title).setDescription(text).setIsDangerous(isDangerous)
        dialog.setOnOkListener {
            dialog.dismiss()
            onConfirm()
        }
        dialog.show(parentFragmentManager, TAG)
    }

    /** Android only calls back once. It has to be registered again for each time */
    private fun <I, O> ask(contract: ActivityResultContract<I, O>, input: I, onResult: (O) -> Unit) {
        val registry = Utils.appActivity.activityResultRegistry
        val callback = ActivityResultCallback<O> { result ->
            registry.unregister(TAG)
            onResult(result)
        }
        registry.register(TAG, contract, callback).launch(input)
    }

    // Linking

    private fun scan() = ask(ActivityResultContracts.RequestPermission(), Manifest.permission.CAMERA) { isAllowed ->
        if (isAllowed == true) openScanner() else Utils.showToast("The camera is needed to scan the codes")
    }

    private fun openScanner() {
        var progress: QrProgress? = null
        val scanner = QrScanner(Utils.appActivity)
        scanner.open("Open SecureChats on your computer, press “Link phone” and point the camera at the codes") { text ->
            val next = try {
                addQrCode(progress, text)
            } catch (_: Exception) {
                scanner.update("This isn't a code of SecureChats")
                return@open
            }
            progress = next
            scanner.update("${next.parts.size} of ${next.total} codes")
            val transfer = next.transfer ?: return@open
            scanner.close()
            readTransfer(transfer)
        }
    }

    private fun readTransfer(bytes: ByteArray) {
        val engine = chats.engine ?: return
        try {
            confirmLink(readQrTransfer(bytes, engine.userId, System.currentTimeMillis()))
        } catch (e: ProtocolException) {
            Utils.showToast(e.message ?: "These codes don't work", true)
        } catch (_: Exception) {
            Utils.showToast("These codes don't work", true)
        }
    }

    private fun confirmLink(transfer: Transfer) {
        val count = if (transfer.chats.size == 1) "for 1 chat" else "for ${transfer.chats.size} chats"
        confirm(
            "Are these codes on your own computer?",
            "Your phone then uses the same keys, $count. If somebody else sent you these codes, they could read your secure chats.",
        ) {
            chats.engine?.importTransfer(transfer)
                ?.whenDone({ Utils.showToast("Your phone and computer are linked") }, { fail("The phone couldn't be linked", it) })
        }
    }

    private fun askToUnlink() = confirm(
        "Unlink all other devices?",
        "All your keys are replaced, so other devices can't read new messages. In each chat that happens once the other " +
            "person is online. Devices that you want to keep have to be linked again.",
        true,
    ) {
        chats.engine?.unlinkDevices()?.whenDone({ Utils.showToast("Other devices are unlinked") }, { fail("That didn't work", it) })
    }

    // Backups

    private fun askPassword(title: String, text: String, onConfirm: (String) -> Unit) {
        val dialog = InputDialog()
            .setTitle(title)
            .setDescription(text)
            .setPlaceholderText("Password")
            .setInputType(InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD)
        dialog.setOnOkListener {
            val password = dialog.input
            dialog.dismiss()
            onConfirm(password)
        }
        dialog.show(parentFragmentManager, TAG)
    }

    private fun askToSave() = askPassword(
        "Save a backup",
        "The file has all your keys and can read all your secure chats, so it needs a strong password with at least " +
            "$MIN_PASSWORD_LENGTH characters. Without it nobody can open the file, also not you.",
    ) { password ->
        val engine = chats.engine
        if (password.length < MIN_PASSWORD_LENGTH) {
            Utils.showToast("Not saved: use at least $MIN_PASSWORD_LENGTH characters")
        } else if (engine != null) {
            askPassword("Repeat the password", "With a typing mistake you couldn't open the backup.") { repeated ->
                if (repeated == password) save(engine, password) else Utils.showToast("Not saved: the passwords are different", true)
            }
        }
    }

    private fun save(engine: Engine, password: String) {
        Utils.showToast("Saving…")
        engine.getTransfer().then { transfer ->
            chats.inBackground {
                val backup = createBackup(transfer, password, engine.random)
                val date = SimpleDateFormat("yyyy-MM-dd", Locale.ROOT).format(Date())
                files.save("secure-chats-$date.vcbak") { it.write(backup) }
            }
        }.whenDone({ Utils.showToast("Saved to your downloads") }, { fail("The backup couldn't be saved", it) })
    }

    private fun pickBackup() = ask(ActivityResultContracts.GetContent(), "*/*") { uri ->
        if (uri != null) {
            chats.inBackground { files.readBackup(uri) }
                .whenDone({ Utils.mainThread.post { askToRestore(it) } }, { fail("This file can't be a backup", it) })
        }
    }

    private fun askToRestore(backup: ByteArray) = askPassword(
        "Restore a backup",
        "Old messages can be read right away. Before you can write in a secure chat, a new key is made with the other person, " +
            "and they may see a warning.",
    ) { password ->
        Utils.showToast("Restoring…")
        chats.inBackground { openBackup(backup, password) }.then { transfer ->
            val engine = checkNotNull(chats.engine) { "The keys aren't loaded" }
            check(transfer.userId == engine.userId) { "This backup is from another account" }
            engine.importTransfer(transfer)
        }.whenDone({ Utils.showToast("Your keys are back") }, { fail("Wrong password, or this file isn't a backup of this account", it) })
    }
}
