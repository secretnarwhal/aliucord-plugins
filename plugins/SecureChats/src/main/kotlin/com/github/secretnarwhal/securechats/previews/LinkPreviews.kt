package com.github.secretnarwhal.securechats.previews

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Color
import android.media.MediaDataSource
import android.media.MediaMetadataRetriever
import android.net.Uri
import android.text.Html
import com.github.secretnarwhal.securechats.IMAGE_TYPES
import com.github.secretnarwhal.securechats.Media
import com.github.secretnarwhal.securechats.Size
import com.github.secretnarwhal.securechats.VIDEO_TYPES
import com.github.secretnarwhal.securechats.createFile
import com.github.secretnarwhal.securechats.deleteFiles
import com.github.secretnarwhal.securechats.getSize
import com.github.secretnarwhal.securechats.preparePicture
import com.github.secretnarwhal.securechats.readVideo
import com.github.secretnarwhal.securechats.savePicture
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.util.Collections
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

private const val MAX_PAGE_BYTES = 512 * 1024

/** They are loaded without asking, like small attachments */
private const val MAX_FILE_BYTES = 8 * 1024 * 1024
private const val MAX_READS = 20

/** Pictures need much memory while they are made smaller */
private const val MAX_PARALLEL = 2
private const val KEEP_THREADS_S = 30L
private const val FAILED_DELAY_MS = 30_000
private const val THUMBNAIL_PIXELS = 720
private const val EMPTY_THUMBNAIL_PIXELS = 16

enum class PreviewType { IMAGE, GIF, VIDEO, ARTICLE, LINK }

/** An address that only Discord's player opens, or [isPage] if it's for the browser */
class Video(val url: String, val size: Size, val isPage: Boolean = false)

/** Discord would load a video itself to show it, so those always have a [picture] */
class Preview(
    val link: String,
    val type: PreviewType,
    val picture: Media? = null,
    val video: Video? = null,
    val siteName: String? = null,
    val title: String? = null,
    val description: String? = null,
)

/** Makes the previews that Discord can't, because it doesn't know the links in encrypted messages */
class LinkPreviews(
    context: Context,
    private val web: Web,
    private val player: Player,
    private val signAgain: (url: String) -> String,
    private val onLoaded: () -> Unit,
) {
    private class Loaded(val preview: Preview?, val failedAt: Long?)

    private val directory = File(context.cacheDir, "securechats-previews")
    private val loaded = ConcurrentHashMap<String, Loaded>()
    private val loading: MutableSet<String> = Collections.synchronizedSet(HashSet<String>())
    private val executor = ThreadPoolExecutor(
        MAX_PARALLEL,
        MAX_PARALLEL,
        KEEP_THREADS_S,
        TimeUnit.SECONDS,
        LinkedBlockingQueue(),
        ThreadPoolExecutor.DiscardPolicy(),
    ).apply { allowCoreThreadTimeOut(true) }

    /** Before anything is shown, so that no new files are deleted */
    fun start() = deleteFiles(directory)

    fun stop() {
        executor.shutdownNow()
        loaded.clear()
        deleteFiles(directory)
    }

    /** Empty until all of them are there. Then [onLoaded] is called */
    fun get(text: String, isEverySiteAllowed: Boolean): List<Preview> {
        val results = getLinks(text).map { find(it, isEverySiteAllowed) }
        return if (results.any { it == null }) emptyList() else results.mapNotNull { it?.preview }
    }

    private fun find(link: String, isEverySiteAllowed: Boolean): Loaded? {
        val key = "$isEverySiteAllowed $link"
        // Android can delete cached files at any time
        if (loaded[key]?.preview?.picture?.file?.isFile == false) loaded.remove(key)
        val last = loaded[key]
        val canRetry = last?.failedAt != null && System.currentTimeMillis() - last.failedAt > FAILED_DELAY_MS
        if ((last == null || canRetry) && loading.add(key)) executor.execute { load(key, link, isEverySiteAllowed) }
        return last
    }

    /** The errors aren't logged, because they have addresses in them */
    private fun load(key: String, link: String, isEverySiteAllowed: Boolean) {
        val last = loaded[key]
        val result = try {
            val loader = Loader(link) { isEverySiteAllowed || isKnownSite(it) }
            Loaded(loader.load(), null)
        } catch (_: Throwable) {
            Loaded(null, System.currentTimeMillis())
        }
        loaded[key] = result
        loading.remove(key)
        if (last == null || result.preview != null) onLoaded()
    }

    /** The file of a preview that is shown, to save it */
    fun findFile(url: String): File? {
        val path = Uri.parse(url).takeIf { it.scheme == "file" }?.path ?: return null
        return File(path).takeIf { it.parentFile == directory && it.isFile }
    }

    private inner class Loader(private val link: String, private val isAllowed: (host: String) -> Boolean) {
        private val isGif = isGifLink(link)

        /** Returns null if there is nothing to show */
        fun load(): Preview? = web.open(getAddress(), 0, isAllowed).use { response ->
            when {
                response.mimeType.startsWith("image/") -> loadPicture(response)?.let { Preview(link, PreviewType.IMAGE, it) }
                response.mimeType.startsWith("video/") -> loadVideo(response, getLinkSize(link))?.toPreview()
                "html" in response.mimeType -> loadPage(response)
                else -> null
            }
        }

        private fun getAddress() = try {
            if (mustSignAgain(link, System.currentTimeMillis())) signAgain(link) else link
        } catch (_: Exception) {
            link
        }

        private fun save(response: Response, extension: String): File? {
            val file = createFile(directory, extension)
            val isWhole = try {
                file.outputStream().use { response.copyTo(it, MAX_FILE_BYTES) }
            } catch (e: IOException) {
                file.delete()
                throw e
            }
            if (!isWhole) file.delete()
            return file.takeIf { isWhole }
        }

        private fun loadPicture(response: Response): Media? {
            val file = save(response, IMAGE_TYPES[response.mimeType] ?: return null) ?: return null
            val picture = preparePicture(file)
            if (picture?.file != file) file.delete()
            return picture
        }

        private inner class LoadedVideo(val video: Video, val frame: Media?) {
            fun toPreview(picture: Media? = null, siteName: String? = null, title: String? = null, description: String? = null) =
                if (isGif) {
                    Preview(link, PreviewType.GIF, frame ?: picture ?: createEmptyPicture(), video)
                } else {
                    Preview(link, PreviewType.VIDEO, picture ?: frame ?: createEmptyPicture(), video, siteName, title, description)
                }
        }

        /** GIFs are saved because they play by themselves. Others are only loaded once they are tapped */
        private fun loadVideo(response: Response, knownSize: Size?): LoadedVideo? {
            val extension = VIDEO_TYPES[response.mimeType]
            if (extension == null || !player.isReady) return null
            val file = if (isGif) save(response, extension) ?: return null else null
            val url = if (file == null) response.url.toString().substringBefore('#') else Uri.fromFile(file).toString()
            if (file == null) player.allow(url, isAllowed)

            var size = knownSize
            val frame = RemoteVideo(web, url, isAllowed).use { remote ->
                readVideo({ if (file == null) it.setDataSource(remote) else it.setDataSource(file.path) }) {
                    size = it.getSize() ?: knownSize
                    it.getFrameAtTime(0, MediaMetadataRetriever.OPTION_CLOSEST_SYNC)?.let(::saveFrame)
                }
            }
            return LoadedVideo(Video(url, size ?: return null), frame)
        }

        private fun loadPage(response: Response): Preview? {
            val output = ByteArrayOutputStream()
            response.copyTo(output, MAX_PAGE_BYTES)
            val page = Page(response.url, output.toString("UTF-8")) { decode(it) }

            val video = page.videoUrl?.takeIf { !page.isPlayer }?.let { url -> tryLoad(url) { loadVideo(it, page.videoSize) } }
            if (isGif && video != null) return video.toPreview()
            val picture = page.imageUrl?.let { url -> tryLoad(url, ::loadPicture) }
            if (video != null) return video.toPreview(picture, page.siteName, page.title, page.description)
            if (page.title == null && page.description == null && picture == null) return null

            val hasPlayer = page.isPlayer && page.videoUrl != null && page.title != null && picture != null && isYouTube(response.url)
            val type = when {
                hasPlayer -> PreviewType.VIDEO
                page.hasLargeImage -> PreviewType.ARTICLE
                else -> PreviewType.LINK
            }
            val player = if (hasPlayer) Video(link, page.videoSize, isPage = true) else null
            return Preview(link, type, picture, player, page.siteName, page.title, page.description)
        }

        /** The rest of the page is still shown without it */
        private fun <T> tryLoad(url: String, load: (Response) -> T?): T? = try {
            web.open(url, 0, isAllowed).use(load)
        } catch (_: Exception) {
            null
        }
    }

    private fun saveFrame(frame: Bitmap): Media {
        val scale = minOf(1f, THUMBNAIL_PIXELS.toFloat() / maxOf(frame.width, frame.height))
        val width = maxOf(1, (frame.width * scale).toInt())
        val height = maxOf(1, (frame.height * scale).toInt())
        return savePicture(Bitmap.createScaledBitmap(frame, width, height, true), directory)
    }

    private fun createEmptyPicture(): Media {
        val bitmap = Bitmap.createBitmap(EMPTY_THUMBNAIL_PIXELS, EMPTY_THUMBNAIL_PIXELS, Bitmap.Config.RGB_565)
        bitmap.eraseColor(Color.BLACK)
        return savePicture(bitmap, directory)
    }

    @Suppress("DEPRECATION")
    private fun decode(text: String) = Html.fromHtml(text).toString()
}

/** Lets Android read the start of a video with the same rules as everything else */
private class RemoteVideo(private val web: Web, private val url: String, private val isAllowed: (host: String) -> Boolean) :
    MediaDataSource() {
    private var response: Response? = null
    private var next = 0L
    private var reads = 0
    private var rest = MAX_FILE_BYTES

    override fun getSize(): Long = open(next).length

    override fun readAt(position: Long, buffer: ByteArray, offset: Int, size: Int): Int {
        if (size == 0) return 0
        val current = open(position)
        if (current.length in 0..position) return -1
        val count = current.stream.read(buffer, offset, size)
        if (count < 0) return -1
        rest -= count
        if (rest < 0) throw IOException("The video is too big")
        next += count
        return count
    }

    private fun open(position: Long): Response {
        response?.let { if (position == next || position >= it.length && it.length >= 0) return it }
        if (++reads > MAX_READS) throw IOException("The video can't be read")
        close()
        return web.open(url, position, isAllowed).also {
            response = it
            next = position
        }
    }

    override fun close() {
        response?.close()
        response = null
    }
}
