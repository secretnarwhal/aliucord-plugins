package com.github.secretnarwhal.securechats.previews

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.net.URL
import kotlin.concurrent.thread

class WebTest {
    private class Answer(override val code: Int, private val headers: Map<String, String> = emptyMap(), body: String = "") : Connection {
        override val stream = body.byteInputStream()
        var isClosed = false

        override fun getHeader(name: String) = headers[name]

        override fun close() {
            isClosed = true
        }
    }

    private val answers = HashMap<String, Answer>()
    private val asked = ArrayList<String>()
    private val web = Web({ it != "private.x.com" }) { url, _ ->
        asked.add(url.toString())
        answers.getValue(url.toString())
    }

    private fun open(url: String, position: Long = 0) = web.open(url, position, ::isKnownSite)

    private fun redirect(from: String, to: String) {
        answers[from] = Answer(302, mapOf("Location" to to))
    }

    private fun refuses(url: String, position: Long = 0) {
        assertThrows(IOException::class.java) { open(url, position) }
    }

    @Test fun followsAllowedRedirects() {
        redirect("https://x.com/a", "/b")
        redirect("https://x.com/b", "https://media.tenor.com/c")
        answers["https://media.tenor.com/c"] = Answer(200, mapOf("Content-Type" to "Image/PNG; a=b", "Content-Length" to "3"), "abc")
        val response = open("https://x.com/a")
        assertEquals("https://media.tenor.com/c", response.url.toString())
        assertEquals("image/png", response.mimeType)
        assertEquals(3L, response.length)
        assertTrue(answers.getValue("https://x.com/a").isClosed && !answers.getValue("https://media.tenor.com/c").isClosed)
    }

    @Test fun refusesOtherAddresses() {
        val addresses = listOf(
            "http://x.com/a", "https://evil.org/a", "https://private.x.com/a", "https://user@x.com/a", "https://x.com\\@evil.org/a",
            "https://evil.org#@x.com/a", "https://[::1]/a", "https:///a", "file:///etc/hosts", "ftp://x.com/a",
        )
        for (address in addresses) {
            refuses(address)
            redirect("https://x.com/start", address)
            refuses("https://x.com/start")
        }
        assertEquals(setOf("https://x.com/start"), asked.toSet())
    }

    @Test fun stopsAfterSomeRedirects() {
        redirect("https://x.com/a", "https://x.com/a")
        refuses("https://x.com/a")
        assertEquals(5, asked.size)
    }

    @Test fun refusesErrors() {
        answers["https://x.com/a"] = Answer(404)
        answers["https://x.com/b"] = Answer(302)
        refuses("https://x.com/a")
        refuses("https://x.com/b")
        assertTrue(answers.values.all { it.isClosed })
    }

    @Test fun checksRanges() {
        answers["https://x.com/whole"] = Answer(200)
        answers["https://x.com/part"] = Answer(206, mapOf("Content-Range" to "bytes 5-9/10", "Content-Length" to "5"))
        assertEquals(10L, open("https://x.com/part", 5).length)
        refuses("https://x.com/whole", 5)
        refuses("https://x.com/part", 4)
    }

    @Test fun limitsSizes() {
        fun copy(limit: Int): Pair<Boolean, String> {
            val output = ByteArrayOutputStream()
            val isWhole = Response(URL("https://x.com"), Answer(200, body = "abcdef")).copyTo(output, limit)
            return isWhole to output.toString()
        }
        assertEquals(true to "abcdef", copy(6))
        assertEquals(false to "abcde", copy(5))
    }

    @Test fun knowsPublicAddresses() {
        for (address in listOf("1.1.1.1", "100.63.0.1", "172.32.0.1", "2606:4700::1111", "64:ff9b::101:101")) {
            assertTrue(address, isPublic(InetAddress.getByName(address)))
        }
        val others = listOf(
            "0.0.0.0", "0.1.2.3", "10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.1.1", "172.16.0.1", "192.168.1.1", "198.18.0.1", "224.0.0.1",
            "255.255.255.255", "::", "::1", "::ffff:10.0.0.1", "::10.0.0.1", "64:ff9b::a00:1", "2002:a00:1::", "fc00::1", "fd00::1", "fe80::1", "ff02::1",
        )
        for (address in others) assertFalse(address, isPublic(InetAddress.getByName(address)))
    }

    @Test(timeout = 10_000) fun checksTheAddressThatIsUsed() {
        ServerSocket(0, 1, InetAddress.getLoopbackAddress()).use { server ->
            var received = -2
            val reader = thread { received = server.accept().use { it.getInputStream().read() } }
            assertThrows(IOException::class.java) { Web({ true }).open("https://localhost:${server.localPort}/a") { true } }
            reader.join()
            assertEquals(-1, received)
        }
    }
}
