package com.github.secretnarwhal.securechats.previews

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class LinksTest {
    @Test fun findsLinks() {
        assertEquals(listOf("https://x.com/a"), getLinks("look: https://x.com/a."))
        assertEquals(listOf("https://x.com/a", "https://x.com/b"), getLinks("(https://x.com/a) \"https://x.com/b\", https://x.com/a"))
        assertEquals(listOf("https://x.com/a"), getLinks("||https://x.com/a||"))
        assertEquals(emptyList<String>(), getLinks("<https://x.com/a> http://x.com/a x.com/a"))
        assertEquals(5, getLinks((1..9).joinToString(" ") { "https://x.com/$it" }).size)
    }

    @Test fun knowsSites() {
        for (host in listOf("x.com", "media.tenor.com", "images-ext-1.discordapp.net", "WWW.YouTube.com", "i.ytimg.com")) assertTrue(host, isKnownSite(host))
        for (host in listOf("netflix.com", "x.com.evil.org", "evilx.com", "evilytimg.com", "com", "", "x.com.")) assertFalse(host, isKnownSite(host))
    }

    @Test fun knowsGifs() {
        assertTrue(isGifLink("https://tenor.com/view/cat-1"))
        assertTrue(isGifLink("https://images-ext-1.discordapp.net/external/abc/https/media.tenor.com/x/cat.mp4"))
        assertTrue(isGifLink("https://images-ext-1.discordapp.net/external/abc/%3Fa%3Db/https/media.giphy.com/cat.mp4"))
        assertFalse(isGifLink("https://images-ext-1.discordapp.net/external/abc/https/example.org/cat.mp4"))
        assertFalse(isGifLink("https://example.org/external/abc/https/media.tenor.com/x/cat.mp4"))
    }

    @Test fun signsLinksToDiscordAgain() {
        val now = 0x6000_0000 * 1000L
        val file = "https://cdn.discordapp.com/attachments/1/2/cat.gif"
        val hour = 60 * 60
        fun expiresIn(seconds: Int) = "?ex=${(0x6000_0000 + seconds).toString(16)}&is=1&hm=2"

        for (end in listOf("", "?", "?ex=", "?ex=zz", "?ex=0", "?hex=7fffffff", "?ex=fffffffffffff", expiresIn(-5), expiresIn(hour - 1))) {
            assertTrue(end, mustSignAgain(file + end, now))
        }
        for (end in listOf(expiresIn(hour), "?is=1&ex=7fffffff", "?ex=7fffffff#498x280")) assertFalse(end, mustSignAgain(file + end, now))
        assertTrue(mustSignAgain("https://media.discordapp.net/ephemeral-attachments/1/2/cat.gif", now))

        val others = listOf(
            "https://cdn.discordapp.com/emojis/1.png", "https://media.discordapp.net/external/a/https/x.com/attachments/",
            "http://cdn.discordapp.com/attachments/1", "https://cdn.discordapp.com.evil.org/attachments/1",
            "https://evil.org/https://cdn.discordapp.com/attachments/1", "https://cdn-discordapp.com/attachments/1",
        )
        for (url in others) assertFalse(url, mustSignAgain(url, now))
    }

    @Test fun readsSizes() {
        val size = getLinkSize("https://media.tenor.com/cat.mp4#498x280")!!
        assertEquals(498 to 280, size.width to size.height)
        for (end in listOf("", "#", "#0x5", "#5x", "#99999x5", "#9999x5", "#5x5x5")) assertNull(end, getLinkSize("https://x.com/a$end"))
    }
}
