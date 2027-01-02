package com.github.secretnarwhal.securechats.protocol

import java.text.DateFormat
import java.util.Date

/** [accept] is the text of the button */
class Warning(val text: String, val accept: String)

/** What to tell the user about an offer. [isNew] is true if the chat never had a key */
fun getWarning(offer: Offer, name: String, isNew: Boolean) = when (offer) {
    is Offer.New -> if (isNew) {
        Warning("$name wants to start a secure chat with you.", "Start secure chat")
    } else {
        Warning(
            "$name's key changed. They may have a new device or installed Discord again. " +
                "It could also be somebody who has their account, so ask them in another way, for example in a call.",
            "Use the new key",
        )
    }
    is Offer.Old -> Warning(
        "$name uses an old key, maybe from a backup. " +
            "Ask them in another way whether that's right, because somebody could have stolen it.",
        "Make a new key",
    )
    is Offer.Device -> Warning(
        "Another device of yours uses a different key in this chat. Use it only if you accepted it there.",
        "Use that key here too",
    )
    is Offer.Confirmed -> Warning("$name uses the key that you didn't want to keep.", "Use it after all")
    is Offer.Unlinked -> Warning(
        "A device of yours that isn't linked started a secure chat here. If that wasn't you, change your Discord password.",
        "Make a new key",
    )
}

const val PLAIN = "Not encrypted"
const val PASSWORD_ONLY = "Password only"

fun getProblem(problem: Problem) = when (problem) {
    Problem.MISSING -> "This device doesn't have the key of this message"
    Problem.INVALID -> "This message couldn't be decrypted. It may have been changed or moved from another chat"
    Problem.NEWER -> "Made by a newer version of SecureChats"
    Problem.HIDDEN -> "Part of a key exchange, with a text that others can see"
}

/** What is shown under a message or file of a secure chat */
fun getLabel(epoch: Long, time: Long, isOutdated: Boolean, isWrongTime: Boolean, isCopy: Boolean = false): String {
    val parts = arrayListOf("Encrypted with key $epoch")
    if (isOutdated) parts.add("Old key: somebody who stole it could have written this")
    if (isWrongTime) parts.add("Written on ${DateFormat.getDateTimeInstance().format(Date(time))}")
    if (isCopy) parts.add("Copy of an earlier message")
    return parts.joinToString(" · ")
}
