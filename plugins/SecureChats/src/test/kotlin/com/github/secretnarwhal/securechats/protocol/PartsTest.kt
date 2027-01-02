package com.github.secretnarwhal.securechats.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

private const val CHAT = 1L

/** A port of parts.test.ts. Every part has three characters */
class PartsTest {
    private class Prepared(val part: String, val rest: String?)

    private val discord = FakeDiscord()
    private val promises = Promises(discord)
    private val sender = Sender(promises) { wait(it) }
    private val log = ArrayList<String>()

    private fun wait(ms: Long) = promises.create<Unit>().also { promise -> discord.wait(ms) { promise.resolve(Unit) } }

    /** Discord's answer to each text comes from [getAnswer] */
    private fun send(
        channelId: Long,
        text: String,
        canPrepare: (String) -> Boolean = { true },
        getAnswer: (String) -> Promise<Boolean> = { promises.resolved(true) },
    ) = sender.send(
        channelId,
        text,
        object : Parts<Prepared> {
            override fun prepare(text: String, isFirst: Boolean) = wait(2).map {
                check(canPrepare(text)) { "refused $text" }
                Prepared(text.take(3), if (text.length > 3) text.drop(3) else null)
            }

            override fun getRest(prepared: Prepared) = prepared.rest

            override fun post(prepared: Prepared, isFirst: Boolean, isLast: Boolean): Promise<Boolean> {
                log += prepared.part + (if (isFirst) " first" else "") + if (isLast) " last" else ""
                return getAnswer(prepared.part)
            }

            override fun giveBack(prepared: Prepared, text: String, rest: String, isUnanswered: Boolean): Throwable {
                log += "back $text, rest $rest" + if (isUnanswered) ", unanswered" else ""
                return IllegalStateException("stopped")
            }
        },
    )

    private fun getError(promise: Promise<*>): String? {
        var message: String? = null
        promise.whenDone({ }, { message = it.message })
        discord.pass()
        return message
    }

    @Test
    fun `a text that fits is one message, and the caller gets Discord's answer`() {
        for (answer in listOf(true, false)) {
            var result: Boolean? = null
            send(CHAT, "abc") { promises.resolved(answer) }.whenDone({ result = it }, { })
            discord.pass()
            assertEquals(answer, result)
        }
        assertEquals(listOf("abc first last", "abc first last"), log)
    }

    @Test
    fun `the next part waits until the one before was accepted`() {
        var isAccepted = false
        val sent = send(CHAT, "abcdefg") { part ->
            if (part == "def") assertTrue(isAccepted)
            wait(20).map {
                isAccepted = true
                true
            }
        }
        assertNull(getError(sent))
        assertEquals(listOf("abc first", "def", "g last"), log)
    }

    @Test
    fun `other messages in the same chat come after all parts, but other chats don't wait`() {
        val answer = { _: String -> wait(10).map { true } }
        for (text in listOf("abcdef", "ghijkl", "m")) send(CHAT, text, getAnswer = answer)
        send(2, "x", getAnswer = answer)
        discord.pass()
        assertEquals(listOf("abc first", "def last", "ghi first", "jkl last", "m first last"), log.filter { it[0] != 'x' })
        assertTrue(log.indexOf("x first last") < log.indexOf("def last"))
    }

    @Test
    fun `nothing is sent after a part that failed, and the next message still is`() {
        val answers = listOf<() -> Promise<Boolean>>({ promises.rejected(Exception("offline")) }, { promises.resolved(false) }, { error("broken") })
        for (answer in answers) {
            log.clear()
            val sent = send(CHAT, "abcdefghi") { if (it == "def") answer() else promises.resolved(true) }
            send(CHAT, "x")
            assertEquals("stopped", getError(sent))
            assertEquals(listOf("abc first", "def", "back defghi, rest ghi", "x first last"), log)
        }
    }

    @Test
    fun `a part that can't be prepared stops the message`() {
        val sent = send(CHAT, "abcdef", { it != "def" })
        send(CHAT, "x")
        assertEquals("refused def", getError(sent))
        assertEquals(listOf("abc first", "x first last"), log)
    }

    @Test
    fun `the last part that fails is a normal failed message`() {
        val sent = send(CHAT, "abcdef") { if (it == "def") promises.rejected(Exception("offline")) else promises.resolved(true) }
        assertEquals("offline", getError(sent))
        assertEquals(listOf("abc first", "def last"), log)
    }

    @Test
    fun `no answer after a minute counts as unknown, also if it comes later`() {
        val sent = send(CHAT, "abcdef") { wait(70_000).map { true } }
        assertEquals("stopped", getError(sent))
        assertEquals(listOf("abc first", "back abcdef, rest def, unanswered"), log)
    }
}
