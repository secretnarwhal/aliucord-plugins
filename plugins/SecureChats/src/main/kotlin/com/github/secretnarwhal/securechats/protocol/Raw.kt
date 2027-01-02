package com.github.secretnarwhal.securechats.protocol

// "X added Y to the group." and "X removed Y from the group.", also if Y left. Nobody can delete those
private const val RECIPIENT_ADD = 1
private const val RECIPIENT_REMOVE = 2

data class RawMessage(
    val id: Long,
    val senderId: Long,
    val text: String,
    /** Hidden messages only count as they were sent. Otherwise an old one could become part of something newer */
    val isEdited: Boolean = false,
    /** Discord itself says here that these people were added to the group, or aren't in it anymore */
    val movedIds: List<Long>? = null,
)

/** From Discord's servers, or as its app keeps it */
fun createRaw(id: Long, senderId: Long, text: String?, type: Int?, mentionIds: List<Long>, isEdited: Boolean): RawMessage {
    val isMove = type == RECIPIENT_ADD || type == RECIPIENT_REMOVE
    return RawMessage(id, senderId, if (isMove) "" else text.orEmpty(), isEdited, if (isMove) mentionIds else null)
}
