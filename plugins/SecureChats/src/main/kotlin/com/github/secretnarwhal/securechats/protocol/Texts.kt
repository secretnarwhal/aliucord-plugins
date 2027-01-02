package com.github.secretnarwhal.securechats.protocol

import java.text.DateFormat
import java.util.Date

/** What to tell the user about an offer, and the texts of the two buttons */
class Warning(val text: String, val accept: String, val decline: String)

/** The question of an offer and its two answers */
fun describeOffer(offer: Offer, dm: DmState, name: String): Warning {
    val decline = if (dm.session != null) "Keep the old key" else "Not now"
    return when (offer) {
        is Offer.New -> if (!dm.isSecure) {
            Warning("$name wants to start a secure chat with you.", "Start secure chat", decline)
        } else {
            Warning(
                "$name's key changed. They may have a new device or installed Discord again. " +
                    "It could also be somebody who has their account, so ask them in another way, for example in a call.",
                "Use the new key",
                decline,
            )
        }
        is Offer.Old -> Warning(
            "$name uses an old key, maybe from a backup. " +
                "Ask them in another way whether that's right, because somebody could have stolen it.",
            "Make a new key",
            decline,
        )
        is Offer.Device -> Warning(
            "Another device of yours uses a different key in this chat. Use it only if you accepted it there.",
            "Use that key here too",
            decline,
        )
        is Offer.Answer -> Warning(
            "$name let you in, but with another key than before. They may have a new device or installed Discord again. " +
                "It could also be somebody who has their account, so ask them in another way, for example in a call.",
            "Use the new key",
            decline,
        )
        is Offer.Confirmed -> Warning("$name uses the key that you didn't want to keep.", "Use it after all", decline)
        is Offer.Previous -> Warning(
            "$name still uses the key from before you let them in again. Maybe somebody else asked in their name, " +
                "so ask $name in another way, for example in a call: did they ask to join again?",
            "No, they didn't",
            "Yes, they did",
        )
        is Offer.Unlinked -> Warning(
            "A device of yours that isn't linked started a secure chat here. If that wasn't you, change your Discord password.",
            "Make a new key",
            decline,
        )
    }
}

const val PLAIN = "Not encrypted"
private const val ENCRYPTED = "Encrypted"
private const val SEE_DETAILS = "$ENCRYPTED · See details"

/** Somebody who knows the password could have written it */
const val PASSWORD_ONLY = "Encrypted · Password only"

/** Shown once when somebody writes in a group where nobody else is let in */
const val UNREAD =
    "Nobody else can read this yet, because somebody has another secure chat in this group. Open the secure chat to join it"

fun getProblem(problem: Problem) = when (problem) {
    Problem.MISSING -> "This device doesn't have the key of this message"
    Problem.INVALID -> "This message couldn't be decrypted. It may have been changed or moved from another chat"
    Problem.NEWER -> "Made by a newer version of SecureChats"
    Problem.HIDDEN -> "Part of a key exchange, with a text that others can see"
}

/** What the user should know before trusting a message or file of a secure chat. Usually nothing */
fun getNotes(
    isOutdated: Boolean,
    isWrongTime: Boolean,
    isCopy: Boolean = false,
    sharedBy: Long? = null,
    getName: (Long) -> String,
): List<String> = listOfNotNull(
    if (isOutdated) "Old key: somebody who stole it could have written this" else null,
    if (isWrongTime) "Wrong time: Discord shows a different one" else null,
    sharedBy?.let { "Shared by ${if (it == 0L) "somebody in this group" else getName(it)}" },
    if (isCopy) "Copy of an earlier message" else null,
)

/** What is shown under a message or file of a secure chat. Its details have the [notes] */
fun getLabel(notes: List<String>) = if (notes.isEmpty()) ENCRYPTED else SEE_DETAILS

/** The text of a message and its files can have different labels */
fun joinLabels(labels: List<String>): String {
    val isUnusual = labels.any { it.startsWith("$ENCRYPTED · ") }
    return labels.distinct().filter { it != ENCRYPTED || !isUnusual }.joinToString(", ")
}

/** How something is colored. It always has an icon and a text too */
enum class Tone { GOOD, WAITING, QUESTION, WARNING, MUTED }

class Status(val text: String, val tone: Tone)

private val NEEDS_PLUGIN = Status("Needs SecureChats to join", Tone.MUTED)

/** The line under the name of a member */
fun describeMember(member: Member, groupState: GroupState, hasChat: Boolean = true): Status {
    val isPlugin = member.state == MemberState.PLUGIN
    val isIn = member.state == MemberState.IN
    return when {
        member.exchange?.dm?.offer != null -> Status("Something changed, so check who this is", Tone.WARNING)
        groupState == GroupState.NONE -> when {
            member.exchange?.dm?.session != null -> Status("Can read it right away", Tone.GOOD)
            isPlugin -> Status("Can ask to join", Tone.MUTED)
            else -> NEEDS_PLUGIN
        }
        // Who can read depends on the chat that the user chooses
        !hasChat && (isPlugin || isIn(member) || member.state == MemberState.LISTED) -> Status("Has SecureChats", Tone.MUTED)
        isIn && member.isUnsafe -> Status("Gets a new key first, because you unlinked a device", Tone.WAITING)
        isIn && member.isWaiting -> Status("Let in, waiting for them to come online", Tone.WAITING)
        isIn && !member.isConnected && groupState == GroupState.IN ->
            Status("Let in, but not connected with you yet", Tone.WAITING)
        else -> describeState(member.state)
    }
}

private fun describeState(state: MemberState) = when (state) {
    MemberState.VERIFIED -> Status("Can read this chat, verified", Tone.GOOD)
    MemberState.IN -> Status("Can read this chat", Tone.GOOD)
    MemberState.LISTED -> Status("Should be able to read this chat", Tone.MUTED)
    MemberState.ASKS -> Status("Wants to join", Tone.QUESTION)
    MemberState.ASKS_AGAIN -> Status("Wants to join with a new device", Tone.QUESTION)
    MemberState.IGNORED -> Status("Wanted to join, and you ignored that", Tone.MUTED)
    MemberState.JOINING -> Status("Being let in…", Tone.WAITING)
    MemberState.LEAVING -> Status("Being removed…", Tone.WAITING)
    MemberState.PLUGIN -> Status("Has SecureChats, but can't read this chat", Tone.MUTED)
    MemberState.NONE -> NEEDS_PLUGIN
}

/** They can be removed, and not be let in */
fun isIn(member: Member) = member.state == MemberState.VERIFIED || member.state == MemberState.IN

/** Whether the user has to decide something about this member */
fun needsAnswer(member: Member, groupState: GroupState): Boolean {
    val isAsking = member.state == MemberState.ASKS || member.state == MemberState.ASKS_AGAIN
    return member.exchange?.dm?.offer != null || groupState == GroupState.IN && isAsking
}

/** [START] makes a new secure chat, [ASK] posts a wish to join */
enum class GroupAction { START, ASK }

class GroupStatus(val title: String, val text: String, val tone: Tone, val action: GroupAction? = null)

private const val MUST_BE_LET_IN = "Somebody in this chat has to let you in."

/** The line at the top of the menu of a group */
fun describeGroup(view: GroupView): GroupStatus {
    fun ask(title: String, text: String) =
        if (view.hasAsked) GroupStatus(title, text, Tone.WAITING) else GroupStatus(title, text, Tone.MUTED, GroupAction.ASK)

    val canAskAgain = view.canAsk && !view.hasAsked
    return when (view.state) {
        GroupState.NONE -> GroupStatus(
            "Not encrypted",
            "Discord can read what is written here. If you encrypt this group, only people that are let in can read new messages.",
            Tone.MUTED,
            GroupAction.START,
        )
        GroupState.IN -> if (view.isSplit) {
            GroupStatus(
                "You're alone in your secure chat",
                "There is another one in this group, and you can't read each other. Ask to join that one, or agree that they ask " +
                    "to join yours.",
                Tone.QUESTION,
            )
        } else {
            GroupStatus("Encrypted", describeReaders(view), Tone.GOOD)
        }
        GroupState.NO_COPY -> GroupStatus(
            "You're in",
            "New messages can be read once somebody else in this chat is online. This happens by itself." +
                if (canAskAgain) " If it takes too long, you can also ask to be let in again." else "",
            Tone.WAITING,
            if (canAskAgain) GroupAction.ASK else null,
        )
        GroupState.REMOVED -> if (view.hasAsked) {
            ask("You asked to join again", MUST_BE_LET_IN)
        } else {
            ask(
                "You were removed from this chat",
                "You can still read older messages. To read new ones, somebody has to let you in again.",
            )
        }
        GroupState.LOST -> if (view.hasAsked) {
            ask("You asked to join", MUST_BE_LET_IN)
        } else {
            ask(
                "This device can't read this chat",
                "If another device of yours can, link the two in the plugin's settings. Otherwise ask to be let in again.",
            )
        }
        GroupState.CHOOSE -> GroupStatus(
            "Which secure chat is the right one?",
            "Somebody may have been removed from yours while you were away. If you aren't sure, ask your friends in another way " +
                "first. Nothing is sent until you choose.",
            Tone.WARNING,
        )
        GroupState.OUT -> when {
            !view.hasChat && view.others.size > 1 -> GroupStatus(
                "Which secure chat do you want to join?",
                "There are several in this group. If you aren't sure which one is right, ask your friends in another way first.",
                Tone.QUESTION,
            )
            !view.hasChat && view.others.isNotEmpty() -> GroupStatus(
                "Do you want to join this secure chat?",
                "This device can't check how it started. If you aren't sure that it's the right one, ask your friends in " +
                    "another way first.",
                Tone.QUESTION,
            )
            view.hasAsked ->
                ask("You asked to join", "$MUST_BE_LET_IN You don't have to wait here, and it continues by itself.")
            else -> ask("You can't read this chat yet", MUST_BE_LET_IN)
        }
    }
}

private const val ONLY_YOU = "Only you can read new messages so far."
private const val CAN_SHARE = "When you let somebody in, you can also share older messages."

private fun describeReaders(view: GroupView): String {
    val readers = view.members.count { isIn(it) } + 1
    return when {
        readers > 1 -> "$readers of ${view.members.size + 1} people can read new messages."
        view.members.any { needsAnswer(it, view.state) } -> "$ONLY_YOU You decide who can join. $CAN_SHARE"
        else -> "$ONLY_YOU Others ask to join by themselves once they have SecureChats. $CAN_SHARE"
    }
}

private fun listPeople(ids: List<Long>, userId: Long, getName: (Long) -> String): String {
    val names = ids.map { if (it == userId) "you" else getName(it) }
    return if (names.size > 1) "${names.dropLast(1).joinToString(", ")} and ${names.last()}" else names.firstOrNull().orEmpty()
}

/** [warning] is null if the user leaves nothing for it */
class ChatText(val title: String, val text: String, val warning: String?, val button: String)

/** The one that the user is in, next to the others that it may have become */
fun describeCurrent(view: GroupView, userId: Long, getName: (Long) -> String) = ChatText(
    title = "Your secure chat so far",
    text = "Who can read it: ${listPeople(view.memberIds, userId, getName)}.",
    warning = null,
    button = "Stay in this one",
)

/** Another secure chat in the group. Only the user can decide to join that one */
fun describeOther(other: OtherView, view: GroupView, userId: Long, getName: (Long) -> String): ChatText {
    val people = listPeople(other.memberIds, userId, getName)
    val isOwn = other.makerId == userId
    val maker = getName(other.makerId)
    return ChatText(
        title = if (isOwn) "Yours, from another device" else "$maker's secure chat",
        text = if (isOwn) "Who can read it: $people." else "According to $maker, this is who can read it: $people.",
        warning = if (view.state == GroupState.IN) {
            "If you ask to join this one, you leave the one that you're in now."
        } else {
            null
        },
        button = when {
            view.state == GroupState.CHOOSE -> "Switch to this one"
            view.others.size > 1 || view.hasChat -> "Ask to join this one"
            else -> "Ask to join"
        },
    )
}

/** What to tell the user if something in the menu fails */
fun describeFailure(error: Throwable) = if (error.message == ASKED_AGAIN) {
    "They asked again just now, so this was stopped to be safe. Look at it again and press the button once more"
} else {
    "That didn't work. Check your connection and try again"
}

/** For the bubble on the button. Returns null if there is nothing to answer */
fun describeAttention(attention: Attention): String? {
    val people = when (attention.count) {
        0 -> null
        1 -> "1 person wants to join"
        else -> "${attention.count} people want to join"
    }
    return listOfNotNull(
        if (attention.hasWarning) "Security warning" else null,
        if (attention.isSplit) "Somebody has another secure chat in this group" else null,
        people,
    ).joinToString(", ").ifEmpty { null }
}

fun getHistoryQuestion(name: String) = "$name can read everything that is written from now on. What about older messages?"

const val HISTORY_WARNING = "Sharing older messages can't be undone."
const val ONLY_NEW = "Only new messages"
const val ALSO_OLD = "Also share older messages"

fun getAsksAgain(name: String) =
    "$name uses a new device, or installed Discord again. It could also be somebody who got into their account, " +
        "so ask $name in another way first, for example in a call."

fun getRemoveText(name: String) =
    "$name won't be able to read new messages, but keeps what they could read before. They stay in the Discord group."

const val NO_ANSWER_TITLE = "Nobody answers?"

fun describeNoAnswer(view: GroupView) =
    (if (view.canStart) "You can start a new secure chat and let the others in there. " else "") +
        "Nothing that you write here is sent until you can read this chat. If you turn encryption off, Discord and everybody " +
        "in this group can read what you write."

private val ORDER = listOf(
    MemberState.VERIFIED,
    MemberState.IN,
    MemberState.LISTED,
    MemberState.JOINING,
    MemberState.LEAVING,
    MemberState.PLUGIN,
    MemberState.IGNORED,
    MemberState.NONE,
)

/** First the ones who can read this chat */
fun sortMembers(members: List<Member>) = members.sortedBy { ORDER.indexOf(it.state) }

// The details of a message

private fun formatTime(time: Long) = DateFormat.getDateTimeInstance().format(Date(time))

/** What is known about the encryption of a text or file. Never has the key itself */
class Details(
    val status: Status,
    val warnings: List<String> = emptyList(),
    val facts: List<String> = emptyList(),
    /** Whether it was decrypted. Everything else could be from anybody */
    val isOpened: Boolean = false,
)

fun describePlain(isFile: Boolean) =
    Details(Status(if (isFile) "Not encrypted: Discord can open this file" else "Not encrypted: Discord can read this message", Tone.WARNING))

fun describePassword() =
    Details(Status("Encrypted with a password only. Everybody who knows it could have written this message", Tone.WAITING))

/** [epoch] is the number of its key */
fun describeEncrypted(isFile: Boolean, epoch: Long, time: Long, notes: List<String>) = Details(
    Status(if (isFile) "Encrypted: Discord can't open this file" else "Encrypted: Discord can't read this message", Tone.GOOD),
    notes,
    listOf("Key number: $epoch", "${if (isFile) "Encrypted" else "Written"} on ${formatTime(time)}"),
    isOpened = true,
)

/** [problem] says why it can't be read */
fun describeFailed(problem: String, epoch: Long? = null) =
    Details(Status(problem, Tone.WARNING), facts = listOfNotNull(epoch?.let { "Key number: $it" }))

/** [name] is null if the user wrote it */
fun describeSender(name: String?, isVerified: Boolean) = when {
    name == null -> Status("Sent with your account", Tone.MUTED)
    isVerified -> Status("$name is verified, because you compared codes", Tone.GOOD)
    else -> Status("$name isn't verified. Compare codes to be sure that it's really them", Tone.MUTED)
}
