package com.github.secretnarwhal.securechats.protocol

/** Discord's own queue waits for its rate limit, so an answer can take a while */
private const val ANSWER_LIMIT_MS = 60_000L

/** How one text is sent, with as many messages as it needs */
interface Parts<P> {
    /** Encrypts as much of the text as fits. The user has to get the text back if this rejects */
    fun prepare(text: String, isFirst: Boolean): Promise<P>

    /** What comes after this part, or null if it is the last one */
    fun getRest(prepared: P): String?

    /** Resolves with whether Discord accepted the message */
    fun post(prepared: P, isFirst: Boolean, isLast: Boolean): Promise<Boolean>

    /** Discord refused a part of [text], or didn't say what happened to it. Returns what to tell the caller */
    fun giveBack(prepared: P, text: String, rest: String, isUnanswered: Boolean): Throwable
}

/** Messages in the same chat wait for each other until they are handed over to Discord, and for all parts of a long one */
class Sender(private val promises: Promises, private val wait: (ms: Long) -> Promise<Unit>) {
    private val turns = HashMap<Long, Promise<Unit>>()

    /** Resolves with Discord's answer to the last part */
    fun <P> send(channelId: Long, text: String, parts: Parts<P>): Promise<Boolean> {
        val turn = promises.create<Unit>()
        val before = synchronized(turns) { turns.put(channelId, turn) } ?: promises.done
        val finish = {
            synchronized(turns) { if (turns[channelId] === turn) turns.remove(channelId) }
            turn.resolve(run { })
        }
        val sent = before.then { sendPart(text, true, parts, finish) }
        sent.whenDone({ finish() }, { finish() })
        return sent
    }

    private fun <P> sendPart(text: String, isFirst: Boolean, parts: Parts<P>, finish: () -> Unit): Promise<Boolean> =
        parts.prepare(text, isFirst).then { prepared ->
            val rest = parts.getRest(prepared)
            if (rest == null) {
                val answer = parts.post(prepared, isFirst, true)
                // Discord's queue keeps the order from here on
                finish()
                return@then answer
            }
            withLimit(promises.start { parts.post(prepared, isFirst, false) }).then { isSent ->
                if (isSent == true) {
                    sendPart(rest, false, parts, finish)
                } else {
                    promises.rejected(parts.giveBack(prepared, text, rest, isSent == null))
                }
            }
        }

    /** Resolves with null if there is no answer in time */
    private fun withLimit(answer: Promise<Boolean>): Promise<Boolean?> {
        val result = promises.create<Boolean?>()
        answer.whenDone({ result.resolve(it) }, { result.resolve(false) })
        wait(ANSWER_LIMIT_MS).whenDone({ result.resolve(null) }, { })
        return result
    }
}
