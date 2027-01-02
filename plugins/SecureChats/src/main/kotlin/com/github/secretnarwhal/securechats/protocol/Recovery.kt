package com.github.secretnarwhal.securechats.protocol

/** The keys of [older] are only for reading in this one */
private fun addOlderKeys(chat: ChatRecord, older: ChatRecord, now: Long) = chat.copy(
    dm = if (older.dm == null) chat.dm else addOlderKeys(chat.dm ?: DmState(), older.dm, now),
    group = if (older.group == null) chat.group else addOlderKeys(chat.group ?: GroupChat(), older.group),
)

/**
 * Brings back what was saved in [older], which couldn't be read when [newer] was made without it. An old state never replaces a
 * newer one, so then only its keys for reading count. If there is no newer one, the chat goes on where it was: all messages since
 * then are handled again. [isComplete]: nothing is missing between the two
 */
fun recover(newer: ChatRecord?, older: ChatRecord, isComplete: Boolean, now: Long): ChatRecord {
    if (newer == null && isComplete) return older
    val isUnlinked = newer?.unsafe != null
    val canGoOn = newer != null && isComplete &&
        (newer.dm == null || canGoOn(newer.dm, older.dm ?: DmState())) &&
        (newer.group == null || canGoOn(newer.group, older.group ?: GroupChat()))
    val chat = if (newer == null || !canGoOn) {
        addOlderKeys(newer ?: ChatRecord(), older, now)
    } else {
        older.copy(
            dm = if (newer.dm == null) older.dm else goOn(newer.dm, older.dm ?: DmState()),
            group = if (newer.group == null) older.group else goOn(newer.group, older.group ?: GroupChat()),
            unsafe = if (isUnlinked) getKeyIds(older.dm).orEmpty() else older.unsafe,
        )
    }
    return chat.copy(
        hasPlugin = older.hasPlugin || newer?.hasPlugin == true,
        secureSince = listOfNotNull(older.secureSince, newer?.secureSince).minOrNull(),
        partnerId = newer?.partnerId ?: older.partnerId,
    )
}
