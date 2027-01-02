package com.github.secretnarwhal.securechats.previews

import android.net.Uri
import com.aliucord.utils.ReflectUtils
import com.discord.api.message.embed.EmbedProvider
import com.discord.api.message.embed.EmbedThumbnail
import com.discord.api.message.embed.EmbedType
import com.discord.api.message.embed.EmbedVideo
import com.discord.api.message.embed.MessageEmbed
import com.github.secretnarwhal.securechats.Media

private val TYPES = mapOf(
    PreviewType.IMAGE to EmbedType.IMAGE,
    PreviewType.GIF to EmbedType.GIFV,
    PreviewType.VIDEO to EmbedType.VIDEO,
    PreviewType.ARTICLE to EmbedType.ARTICLE,
    PreviewType.LINK to EmbedType.LINK,
)

/** Discord only makes these from JSON */
private fun <T> create(type: Class<T>, vararg fields: Pair<String, Any?>): T {
    val result = ReflectUtils.allocateInstance(type)
    for ((name, value) in fields) {
        val field = type.getDeclaredField(name)
        field.isAccessible = true
        field.set(result, value)
    }
    return result
}

private fun createThumbnail(picture: Media): EmbedThumbnail {
    val url = Uri.fromFile(picture.file).toString()
    return create(
        EmbedThumbnail::class.java,
        "url" to url,
        "proxyUrl" to url,
        "width" to picture.width,
        "height" to picture.height,
    )
}

/** Discord opens the url in the browser, and plays the proxyUrl */
private fun createVideo(video: Video) = create(
    EmbedVideo::class.java,
    (if (video.isPage) "url" else "proxyUrl") to video.url,
    "width" to video.size.width,
    "height" to video.size.height,
)

fun createEmbed(preview: Preview): MessageEmbed = create(
    MessageEmbed::class.java,
    "type" to TYPES[preview.type],
    "url" to preview.link,
    "provider" to preview.siteName?.let { create(EmbedProvider::class.java, "name" to it) },
    "title" to preview.title,
    "description" to preview.description,
    "thumbnail" to preview.picture?.let(::createThumbnail),
    "video" to preview.video?.let(::createVideo),
    "fields" to emptyList<Any>(),
)
