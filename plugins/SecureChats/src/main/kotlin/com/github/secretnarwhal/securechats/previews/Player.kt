package com.github.secretnarwhal.securechats.previews

import android.net.Uri
import com.aliucord.api.PatcherAPI
import com.aliucord.patcher.Hook
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.util.concurrent.ConcurrentHashMap
import b.a.p.j as CachedSourceFactory
import b.i.a.c.e3.a0 as TransferListener
import b.i.a.c.e3.l as DataSource
import b.i.a.c.e3.n as DataSpec

private const val UNKNOWN_LENGTH = -1L

/**
 * Lets Discord's player play decrypted files and the videos of previews. It would put both into a cache that is kept,
 * and load videos from every address that a site redirects to.
 */
class Player(private val web: Web) {
    /** Whether the host of a redirect is allowed, by the address of the video */
    private val videos = ConcurrentHashMap<String, (host: String) -> Boolean>()

    /** Videos may only be given to Discord if this is true */
    @Volatile var isReady = false
        private set

    fun start(patcher: PatcherAPI) {
        val create = CachedSourceFactory::class.java.getDeclaredMethod("a")
        patcher.patch(create, Hook { it.result = Source(it.result as DataSource) })
        isReady = true
    }

    fun allow(url: String, isAllowed: (host: String) -> Boolean) {
        videos[url] = isAllowed
    }

    private fun open(uri: Uri, position: Long): Opened? {
        val path = uri.path
        if (uri.scheme == "file" && path != null) {
            val stream = File(path).inputStream()
            stream.channel.position(position)
            return Opened(stream, stream.channel.size() - position) { stream.close() }
        }
        val response = web.open(uri.toString(), position, videos[uri.toString()] ?: return null)
        val length = if (response.length < 0) UNKNOWN_LENGTH else response.length - position
        return Opened(response.stream, length) { response.close() }
    }

    private class Opened(val stream: InputStream, val length: Long, val close: () -> Unit)

    /** Uses [other] for everything else */
    private inner class Source(private val other: DataSource) : DataSource {
        private var opened: Opened? = null
        private var uri: Uri? = null
        private var rest = UNKNOWN_LENGTH

        override fun a(spec: DataSpec): Long {
            val result = quietly { open(spec.a, spec.f) } ?: return other.a(spec)
            opened = result
            uri = spec.a
            rest = if (spec.g == UNKNOWN_LENGTH) result.length else spec.g
            return rest
        }

        override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
            val stream = (opened ?: return other.read(buffer, offset, length)).stream
            if (length == 0) return 0
            if (rest == 0L) return -1
            val count = quietly { stream.read(buffer, offset, if (rest < 0) length else minOf(length.toLong(), rest).toInt()) }
            if (count > 0 && rest > 0) rest -= count
            return count
        }

        override fun close() {
            val last = opened ?: return other.close()
            opened = null
            uri = null
            quietly { last.close() }
        }

        override fun n(): Uri? = if (opened == null) other.n() else uri

        override fun j(): Map<String, List<String>> = if (opened == null) other.j() else emptyMap()

        override fun d(listener: TransferListener) = other.d(listener)

        /** The errors have addresses in them, and the player writes them to the log */
        private fun <T> quietly(action: () -> T): T = try {
            action()
        } catch (_: Exception) {
            throw IOException("The video can't be loaded")
        }
    }
}
