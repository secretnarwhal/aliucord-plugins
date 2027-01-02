package com.github.secretnarwhal.securechats.previews

import com.github.secretnarwhal.securechats.Size
import java.net.MalformedURLException
import java.net.URL
import java.util.Locale
import java.util.regex.Pattern

private const val MAX_TITLE = 256
private const val MAX_DESCRIPTION = 350
private const val MAX_TAGS = 500
private const val MAX_TAG = 16 * 1024
private const val MAX_VALUE = 4096
private const val MAX_SIDE = 10_000
private const val DEFAULT_WIDTH = 1280
private const val DEFAULT_HEIGHT = 720

private val META = Pattern.compile("<meta\\s", Pattern.CASE_INSENSITIVE)
private val TITLE = Pattern.compile("<title[\\s>]", Pattern.CASE_INSENSITIVE)

/** Never tries the same characters twice, because pages can be made to take forever */
private val ATTRIBUTE = Pattern.compile("(?<![a-z:-])([a-z:-]++)\\s*+=\\s*+(?:\"([^\"]*+)\"|'([^']*+)')", Pattern.CASE_INSENSITIVE)

/** What a page says about itself for previews. [decode] replaces things like &amp;amp; */
class Page(private val url: URL, html: String, private val decode: (String) -> String) {
    private val tags = readTags(html)

    val title = (get("og:title", "twitter:title") ?: readTitle(html))?.take(MAX_TITLE)
    val description = get("og:description", "twitter:description")?.take(MAX_DESCRIPTION)
    val siteName = get("og:site_name")?.take(MAX_TITLE)
    val imageUrl = getUrl("og:image:secure_url", "og:image", "og:image:url", "twitter:image", "twitter:image:src")
    val videoUrl = getUrl("og:video:secure_url", "og:video:url", "og:video")
    val videoSize = Size(getSide("og:video:width") ?: DEFAULT_WIDTH, getSide("og:video:height") ?: DEFAULT_HEIGHT)

    /** The video is a page with a player, and not a file */
    val isPlayer = get("og:video:type") == "text/html"
    val hasLargeImage = get("twitter:card") == "summary_large_image"

    private fun readTags(html: String): Map<String, String> {
        val tags = HashMap<String, String>()
        val start = META.matcher(html)
        var position = 0
        var count = 0
        while (count++ < MAX_TAGS && start.find(position)) {
            val end = html.indexOf('>', start.end())
            if (end < 0) break
            position = end
            if (end - start.start() > MAX_TAG) continue

            val attributes = HashMap<String, String>()
            val matcher = ATTRIBUTE.matcher(html.substring(start.start(), end))
            while (matcher.find()) attributes[matcher.group(1)!!.lowercase(Locale.ROOT)] = matcher.group(2) ?: matcher.group(3)!!
            val name = (attributes["property"] ?: attributes["name"] ?: continue).lowercase(Locale.ROOT)
            val value = clean(attributes["content"] ?: continue)
            // The first one counts
            if (value.isNotEmpty() && name !in tags) tags[name] = value
        }
        return tags
    }

    private fun readTitle(html: String): String? {
        val matcher = TITLE.matcher(html)
        if (!matcher.find()) return null
        val start = html.indexOf('>', matcher.end() - 1)
        if (start < 0) return null
        val end = html.indexOf('<', start)
        return if (end < 0) null else clean(html.substring(start + 1, end)).ifEmpty { null }
    }

    private fun clean(text: String) = decode(text.take(MAX_VALUE)).trim()

    private fun get(vararg names: String): String? {
        for (name in names) return tags[name] ?: continue
        return null
    }

    private fun getUrl(vararg names: String) = try {
        get(*names)?.let { URL(url, it).toString() }
    } catch (_: MalformedURLException) {
        null
    }

    private fun getSide(name: String) = get(name)?.toIntOrNull()?.takeIf { it in 1..MAX_SIDE }
}
