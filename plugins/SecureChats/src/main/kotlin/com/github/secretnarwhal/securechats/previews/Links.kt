package com.github.secretnarwhal.securechats.previews

import com.github.secretnarwhal.securechats.Size
import java.net.URL
import java.util.Locale
import java.util.regex.Pattern

private const val MAX_LINKS = 5
private const val MAX_GIF_SIDE = 4096

/** Who sent the link can't see who opens these, unlike a site of their own */
private val KNOWN_SITES = listOf(
    "discordapp.com", "discordapp.net", "tenor.com", "giphy.com", "klipy.com", "imgur.com", "youtube.com", "youtu.be",
    "x.com", "twitter.com", "fxtwitter.com", "fixupx.com", "vxtwitter.com", "fixvx.com", "reddit.com", "redd.it",
    "tiktok.com", "instagram.com", "twitch.tv", "spotify.com", "steampowered.com", "steamcommunity.com", "github.com",
    "wikipedia.org", "bsky.app",
    // Where they have their pictures
    "twimg.com", "ytimg.com", "redditmedia.com", "redditstatic.com", "tiktokcdn.com", "cdninstagram.com", "jtvnw.net", "scdn.co",
    "steamstatic.com", "githubassets.com", "githubusercontent.com", "wikimedia.org",
)

private val GIF_SITES = listOf("tenor.com", "giphy.com", "klipy.com")
private val YOUTUBE = listOf("youtube.com", "youtu.be")

/** Links in <> have no preview, like in other messages */
private val LINK = Pattern.compile("(<?)(https://[^\\s<>|]+)")
private const val EXPIRY_MARGIN_MS = 60 * 60 * 1000
private const val AFTER_LINK = ".,!?)]}'\""

/** Discord's proxy has the address of the file in the path: /external/hash/https/media.tenor.com/file.mp4 */
private val PROXIED_HOST = Pattern.compile("^/external/[^/]+/(?:[^/]+/)?https?/([^/]+)/")

/** Links to files on Discord stop working after a day, unless Discord signs them again */
private val DISCORD_FILE = Pattern.compile("^https://(?:cdn\\.discordapp\\.com|media\\.discordapp\\.net)/(?:ephemeral-)?attachments/")
private val EXPIRY = Pattern.compile("[?&]ex=([0-9a-f]{1,10})(?:[&#]|$)")

/** GIFs that are copied from Discord end with their size, like #498x280 */
private val SIZE = Pattern.compile("^(\\d{1,4})x(\\d{1,4})$")

fun getLinks(text: String): List<String> {
    val links = LinkedHashSet<String>()
    val matcher = LINK.matcher(text)
    while (matcher.find() && links.size < MAX_LINKS) {
        if (matcher.group(1)!!.isEmpty()) links.add(matcher.group(2)!!.trimEnd { it in AFTER_LINK })
    }
    return links.toList()
}

private fun isOneOf(host: String, sites: List<String>) = sites.any { host == it || host.endsWith(".$it") }

fun isKnownSite(host: String) = isOneOf(host.lowercase(Locale.ROOT), KNOWN_SITES)

fun isYouTube(url: URL) = isOneOf(url.host.lowercase(Locale.ROOT), YOUTUBE)

fun isGifLink(url: String): Boolean {
    val parsed = URL(url)
    val host = parsed.host.lowercase(Locale.ROOT)
    val proxied = PROXIED_HOST.matcher(parsed.path)
    val isProxied = isOneOf(host, listOf("discordapp.net")) && proxied.find()
    return isOneOf(if (isProxied) proxied.group(1)!!.lowercase(Locale.ROOT) else host, GIF_SITES)
}

fun mustSignAgain(url: String, now: Long): Boolean {
    if (!DISCORD_FILE.matcher(url).find()) return false
    val expiry = EXPIRY.matcher(url)
    return !expiry.find() || expiry.group(1)!!.toLong(16) * 1000 < now + EXPIRY_MARGIN_MS
}

fun getLinkSize(url: String): Size? {
    val matcher = SIZE.matcher(url.substringAfter('#', ""))
    if (!matcher.find()) return null
    val size = Size(matcher.group(1)!!.toInt(), matcher.group(2)!!.toInt())
    return size.takeIf { it.width in 1..MAX_GIF_SIDE && it.height in 1..MAX_GIF_SIDE }
}
