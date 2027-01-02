package com.github.secretnarwhal.securechats.previews

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.URL

class PageTest {
    private fun read(html: String) = Page(URL("https://x.com/a/b"), html) { it.replace("&amp;", "&") }

    @Test fun readsTags() {
        val page = read(
            """<head><title>Other</title><META content='Tom &amp; "Co"' property="og:title">
            <meta name="twitter:description" content="It's text"/><meta property="og:site_name" content="Site">
            <meta property="og:image" content="../c.png"><meta property="og:title" content="Second">
            <meta name="twitter:card" content="summary_large_image">""",
        )
        assertEquals("Tom & \"Co\"", page.title)
        assertEquals("It's text", page.description)
        assertEquals("Site", page.siteName)
        assertEquals("https://x.com/c.png", page.imageUrl)
        assertTrue(page.hasLargeImage)
        assertNull(page.videoUrl)
    }

    @Test fun readsVideos() {
        val page = read(
            """<meta property="og:video" content="https://x.com/v.mp4"><meta property="og:video:type" content="text/html">
            <meta property="og:video:width" content="640"><meta property="og:video:height" content="-5">""",
        )
        assertEquals("https://x.com/v.mp4", page.videoUrl)
        assertTrue(page.isPlayer)
        assertEquals(640 to 720, page.videoSize.width to page.videoSize.height)
    }

    @Test fun usesTheTitleOfThePage() {
        assertEquals("Plain", read("<title lang=en> Plain </title>").title)
        assertEquals("Plain", read("<meta property=\"og:title\" content=\" \"><title>Plain</title>").title)
        assertNull(read("<titles>No</titles>").title)
    }

    @Test fun survivesBrokenPages() {
        val pages = listOf(
            "", "<", "<meta ", "<title", "<title>", "<title>a", "<meta >", "<meta content>", "<meta property=og:title content=a>",
            "<meta property=\"og:title\" content=\"a", "<meta property=\"og:title\">", "\u0000\uffff<meta \u0000=\"\">",
        )
        for (html in pages) assertNull(html, read(html).title)
        assertNull(read("<meta property=\"og:image\" content=\"nothing://[\">").imageUrl)
    }

    @Test fun limitsTexts() {
        val long = "a".repeat(10_000)
        val page = read("<meta property=\"og:title\" content=\"$long\"><meta property=\"og:description\" content=\"$long\">")
        assertEquals(256, page.title!!.length)
        assertEquals(350, page.description!!.length)
        assertFalse(page.hasLargeImage)
    }

    @Test(timeout = 10_000) fun isFastForHostilePages() {
        val size = 512 * 1024
        for (part in listOf("<meta ", "<meta a=\"", "<title ", "<meta" + " ".repeat(20), "a=\"", "<meta a='b' ", "<", "a", "a =")) {
            val many = part.repeat(size / part.length)
            read(many)
            read("<meta $many>")
            read("<meta " + many.take(16_000) + ">")
        }
    }
}
