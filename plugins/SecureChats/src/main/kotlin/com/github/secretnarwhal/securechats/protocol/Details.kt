package com.github.secretnarwhal.securechats.protocol

import java.text.DateFormat
import java.util.Date
import java.util.Locale

/** What is known about something that was decrypted, a text or a file */
interface Decrypted {
    val epoch: Long
    val keyId: String
    val time: Long
    val isOutdated: Boolean
    val isWrongTime: Boolean
    val isCopy: Boolean

    /** See [GroupKey.sharedBy] */
    val sharedBy: Long?
}

/** Anybody can use the name of an encrypted file, so [SEALED] only means that it looks like one */
enum class FileState { OPENED, SEALED, PLAIN }

/** As Discord has it */
class DetailsFile(val name: String, val size: Long, val state: FileState)

class DetailsSender(val name: String, val isSelf: Boolean, val isVerified: Boolean)

class DetailsInput(
    /** What Discord has */
    val content: String,
    val result: ReadResult?,
    /** It looks like something that EncryptDMs encrypted */
    val hasPassword: Boolean,
    val files: List<DetailsFile>,
    val openedFiles: List<Decrypted>,
    val sender: DetailsSender,
    /** Whether this is the key that is used now. Verifying says less about older ones */
    val isCurrentKey: Boolean,
    /** The other person of a 1:1 chat */
    val partner: String?,
    val getName: (Long) -> String,
)

class Summary(val title: String, val text: String, val tone: Tone)

class Row(val label: String, val value: String)

/** What the user can see about one message. There is never a key or anything secret in it */
class Details(
    val summary: Summary,
    /** Things that matter for trust */
    val notes: List<String>,
    val rows: List<Row>,
    /** What people without the plugin see, if the message is hidden in it */
    val phrase: String?,
    /** What Discord has, without the phrase */
    val raw: String?,
    val files: List<Row>,
)

private fun getHelp(problem: Problem) = when (problem) {
    Problem.MISSING ->
        "It may be from before you were let in, or from before you had SecureChats on this device. If another device of yours can read " +
            "it, link the two in the plugin's settings. Somebody who lets you into a group can also share older messages with you."
    Problem.INVALID -> "Ask the sender to send it again."
    Problem.NEWER -> "Update SecureChats to read it."
    Problem.HIDDEN -> "There is nothing to read in it."
}

private fun formatTime(time: Long) = DateFormat.getDateTimeInstance().format(Date(time))

fun formatSize(bytes: Long) = when {
    bytes < 1000 -> "$bytes bytes"
    bytes < 1_000_000 -> String.format(Locale.US, "%.1f KB", bytes / 1000.0)
    else -> String.format(Locale.US, "%.1f MB", bytes / 1_000_000.0)
}

private fun describeDecrypted(opened: Decrypted, getName: (Long) -> String) = listOfNotNull(
    if (opened.isOutdated) "This was sent after its key was replaced. Somebody who stole that old key could have written it." else null,
    if (opened.isWrongTime) {
        "This was encrypted on ${formatTime(opened.time)}, which isn't when Discord says it was sent. It could be something older that is shown again."
    } else {
        null
    },
    opened.sharedBy?.let {
        "${if (it == 0L) "Somebody in this group" else getName(it)} shared the key of this with you, because you weren't in this chat " +
            "at that time. You rely on them that it's the right one."
    },
    if (opened.isCopy) "The same encrypted message was already in this chat earlier, so somebody may have posted it again." else null,
)

private fun describeSender(sender: DetailsSender, isCurrentKey: Boolean, isOutdated: Boolean) = when {
    sender.isSelf -> "You"
    isOutdated -> "${sender.name}, but that isn't certain with an old key"
    !sender.isVerified -> "${sender.name}, not verified. Compare codes in the secure chat to be sure that nobody is in between"
    isCurrentKey -> "${sender.name}, verified"
    else -> "${sender.name}, verified now. This has an older key"
}

private fun getSummary(input: DetailsInput): Summary = with(input) {
    val readers = if (partner != null) "Only you and $partner can read this." else "Only people who were let into this secure chat can read this."
    val encrypted = Summary("Encrypted", "$readers Discord only sees what is below.", Tone.GOOD)
    when {
        result is ReadResult.Text -> encrypted
        result is ReadResult.Failed -> {
            val isHidden = result.problem == Problem.HIDDEN
            val title = if (isHidden) "Part of a key exchange" else "Can't be read here"
            Summary(title, "${getProblem(result.problem)}. ${getHelp(result.problem)}", if (isHidden) Tone.MUTED else Tone.WAITING)
        }
        hasPassword -> Summary(
            "Not from this secure chat",
            "This looks like something that the EncryptDMs plugin encrypted with a password. Everybody who knows the password can read it.",
            Tone.MUTED,
        )
        content.isNotEmpty() || files.isEmpty() || files.any { it.state == FileState.PLAIN } ->
            Summary("Not encrypted", "Discord can read this message.", Tone.WARNING)
        files.any { it.state == FileState.OPENED } -> encrypted
        else -> Summary(
            "Not opened here",
            "This looks like an encrypted file. This device doesn't have its key, or the file wasn't loaded yet.",
            Tone.WAITING,
        )
    }
}

private fun describeFiles(content: String, files: List<DetailsFile>, isEncrypted: Boolean): List<String> {
    fun count(state: FileState) = files.count { it.state == state }
    val plain = count(FileState.PLAIN)
    val sealed = count(FileState.SEALED)
    return listOfNotNull(
        when {
            !isEncrypted || plain == 0 -> null
            plain == files.size -> "The files aren't encrypted, so Discord can see them."
            else -> "Some of the files aren't encrypted, so Discord can see them."
        },
        when {
            sealed == 0 || content.isEmpty() && sealed == files.size -> null
            sealed == files.size -> "The files couldn't be opened here yet."
            else -> "Some of the files couldn't be opened here yet."
        },
        if (!isEncrypted && content.isNotEmpty() && files.isNotEmpty() && count(FileState.OPENED) == files.size) {
            "The files are encrypted, only the text isn't."
        } else {
            null
        },
    )
}

fun describeDetails(input: DetailsInput): Details = with(input) {
    val summary = getSummary(input)
    val text = result as? ReadResult.Text
    val opened = listOfNotNull<Decrypted>(text) + openedFiles
    val raw = if (result == null || isBare(content)) content else reveal(content)
    val main = opened.firstOrNull()
    val rows = if (main == null) {
        emptyList()
    } else {
        listOfNotNull(
            Row("From", describeSender(sender, isCurrentKey, opened.any { it.isOutdated })),
            Row("Encrypted on", formatTime(main.time)),
            Row("Encryption", "End-to-end with AES-256. The keys are safe against quantum computers"),
            Row("Key", "Number ${main.epoch}"),
            if (text == null) null else Row("Hidden", if (raw == content) "No, others see random letters" else "Yes, others see a phrase"),
        )
    }
    Details(
        summary,
        (opened.flatMap { describeDecrypted(it, getName) } + describeFiles(content, files, summary.tone == Tone.GOOD)).distinct(),
        rows,
        if (result == null) null else getPhrase(content),
        raw.ifEmpty { null },
        files.map { Row("File, ${formatSize(it.size)}", it.name) },
    )
}
