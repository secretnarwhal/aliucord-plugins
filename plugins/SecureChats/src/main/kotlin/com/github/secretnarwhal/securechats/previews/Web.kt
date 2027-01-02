package com.github.secretnarwhal.securechats.previews

import java.io.Closeable
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.HttpURLConnection
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.Socket
import java.net.URL
import java.util.Locale
import java.util.regex.Pattern
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocketFactory

private const val TIMEOUT_MS = 15_000
private const val MAX_READ_MS = 60_000L
private const val MAX_REDIRECTS = 4
private const val BUFFER_BYTES = 64 * 1024

/** Sites give bots the preview information that they give Discord */
private const val USER_AGENT = "Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)"

private val HOST = Pattern.compile("^[a-z0-9._-]+$", Pattern.CASE_INSENSITIVE)
private val RANGE = Pattern.compile("^bytes (\\d+)-\\d+/(\\d+)$")

/** What a server answers, without following redirects */
interface Connection : Closeable {
    val code: Int
    val stream: InputStream

    fun getHeader(name: String): String?
}

class Response(val url: URL, private val connection: Connection) : Closeable by connection {
    val mimeType = connection.getHeader("Content-Type").orEmpty().substringBefore(';').trim().lowercase(Locale.ROOT)
    val stream get() = connection.stream

    /** How long the whole file is, or -1 */
    val length: Long

    init {
        val range = RANGE.matcher(connection.getHeader("Content-Range").orEmpty())
        val length = if (range.matches()) range.group(2) else connection.getHeader("Content-Length")
        this.length = length?.toLongOrNull() ?: -1
    }

    /** Returns false if there is more than [limit] bytes. Only those are copied then */
    fun copyTo(output: OutputStream, limit: Int): Boolean {
        val end = System.nanoTime() + MAX_READ_MS * 1_000_000
        val buffer = ByteArray(BUFFER_BYTES)
        var rest = limit
        while (true) {
            val count = stream.read(buffer)
            if (count < 0) return true
            output.write(buffer, 0, minOf(count, rest))
            if (count > rest) return false
            rest -= count
            if (System.nanoTime() > end) throw IOException("This takes too long")
        }
    }
}

/** Loads what links lead to. None of the errors say which links, because they could get into logs */
class Web(
    private val isPublic: (host: String) -> Boolean = { host -> InetAddress.getAllByName(host).all { isPublic(it) } },
    private val connect: (url: URL, position: Long) -> Connection = ::HttpsConnection,
) {
    /** Every address on the way has to be [isAllowed] and in the internet, so a link can't reach into the user's network */
    fun open(url: String, position: Long = 0, isAllowed: (host: String) -> Boolean): Response {
        var current = URL(url)
        var redirects = 0
        while (true) {
            check(current, isAllowed)
            val connection = connect(current, position)
            try {
                val location = connection.getHeader("Location")
                if (connection.code !in 300..399 || location == null) return accept(current, connection, position)
                current = URL(current, location)
            } catch (e: Throwable) {
                connection.close()
                throw e
            }
            connection.close()
            if (++redirects > MAX_REDIRECTS) throw IOException("Too many redirects")
        }
    }

    private fun check(url: URL, isAllowed: (host: String) -> Boolean) {
        // Android reads some of these as a different host than Java
        val isClear = url.userInfo == null && '\\' !in url.toString() && HOST.matcher(url.host).matches()
        if (url.protocol != "https" || !isClear || !isAllowed(url.host) || !isPublic(url.host)) throw IOException("Not allowed")
    }

    private fun accept(url: URL, connection: Connection, position: Long): Response {
        val range = RANGE.matcher(connection.getHeader("Content-Range").orEmpty())
        val isRight = when (connection.code) {
            HttpURLConnection.HTTP_OK -> position == 0L
            HttpURLConnection.HTTP_PARTIAL -> range.matches() && range.group(1)!!.toLongOrNull() == position
            else -> false
        }
        if (!isRight) throw IOException("The server answered ${connection.code}")
        return Response(url, connection)
    }
}

private class HttpsConnection(url: URL, position: Long) : Connection {
    private val connection = (url.openConnection() as HttpsURLConnection).apply {
        instanceFollowRedirects = false
        useCaches = false
        connectTimeout = TIMEOUT_MS
        readTimeout = TIMEOUT_MS
        sslSocketFactory = PublicSockets
        setRequestProperty("User-Agent", USER_AGENT)
        setRequestProperty("Accept-Encoding", "identity")
        if (position > 0) setRequestProperty("Range", "bytes=$position-")
    }
    override val code get() = connection.responseCode
    override val stream: InputStream get() = connection.inputStream

    override fun getHeader(name: String): String? = connection.getHeaderField(name)

    override fun close() = connection.disconnect()
}

/** Checks the address again that is really used, because a name can change to another address after it was checked */
internal object PublicSockets : SSLSocketFactory() {
    private val sockets = HttpsURLConnection.getDefaultSSLSocketFactory()

    override fun createSocket(socket: Socket, host: String, port: Int, autoClose: Boolean): Socket {
        if (!isPublic(socket.inetAddress)) {
            socket.close()
            throw IOException("Not allowed")
        }
        return sockets.createSocket(socket, host, port, autoClose)
    }

    override fun createSocket(host: String, port: Int): Socket = refuse()

    override fun createSocket(host: String, port: Int, localHost: InetAddress, localPort: Int): Socket = refuse()

    override fun createSocket(host: InetAddress, port: Int): Socket = refuse()

    override fun createSocket(address: InetAddress, port: Int, localAddress: InetAddress, localPort: Int): Socket = refuse()

    private fun refuse(): Nothing = throw IOException("Not supported")

    override fun getDefaultCipherSuites(): Array<String> = sockets.defaultCipherSuites

    override fun getSupportedCipherSuites(): Array<String> = sockets.supportedCipherSuites
}

fun isPublic(address: InetAddress): Boolean {
    if (address.isLoopbackAddress || address.isSiteLocalAddress || address.isLinkLocalAddress) return false
    if (address.isAnyLocalAddress || address.isMulticastAddress) return false
    val bytes = address.address.map { it.toInt() and 0xff }
    return when (address) {
        is Inet4Address -> isPublic4(bytes)
        is Inet6Address -> isPublic6(bytes)
        else -> false
    }
}

private fun isPublic4(bytes: List<Int>): Boolean {
    val (first, second, third) = bytes
    val isShared = first == 100 && second and 0xc0 == 64
    val isForTests = first == 198 && second and 0xfe == 18
    return first != 0 && first < 240 && !isShared && !isForTests && !(first == 192 && second == 0 && third == 0)
}

private fun isPublic6(bytes: List<Int>): Boolean {
    // Addresses that are only for the user's network, and those that lead to an IPv4 address
    if (bytes[0] and 0xfe == 0xfc) return false
    val inside = when {
        bytes.subList(0, 12) == NAT64 -> bytes.subList(12, 16)
        bytes[0] == 0x20 && bytes[1] == 0x02 -> bytes.subList(2, 6)
        bytes.subList(0, 12).all { it == 0 } -> return false
        else -> return true
    }
    return isPublic(InetAddress.getByAddress(ByteArray(4) { inside[it].toByte() }))
}

private val NAT64 = listOf(0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0)
