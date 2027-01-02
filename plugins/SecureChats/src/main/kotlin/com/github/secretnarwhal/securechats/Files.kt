package com.github.secretnarwhal.securechats

import android.content.ContentValues
import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Matrix
import android.media.ExifInterface
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import com.aliucord.Http
import com.aliucord.Logger
import com.aliucord.Utils
import com.aliucord.utils.ReflectUtils
import com.aliucord.wrappers.messages.AttachmentWrapper.Companion.filename
import com.aliucord.wrappers.messages.AttachmentWrapper.Companion.proxyUrl
import com.aliucord.wrappers.messages.AttachmentWrapper.Companion.size
import com.aliucord.wrappers.messages.AttachmentWrapper.Companion.url
import com.discord.api.message.attachment.MessageAttachment
import com.discord.models.message.Message
import com.discord.utilities.attachments.AttachmentUtilsKt
import com.discord.utilities.rest.RestAPI
import com.github.secretnarwhal.securechats.protocol.FILE_HEADER_BYTES
import com.github.secretnarwhal.securechats.protocol.FileContent
import com.github.secretnarwhal.securechats.protocol.MessageKey
import com.github.secretnarwhal.securechats.protocol.WRONG_TIME_MS
import com.github.secretnarwhal.securechats.protocol.concat
import com.github.secretnarwhal.securechats.protocol.getLabel
import com.github.secretnarwhal.securechats.protocol.openFile
import com.github.secretnarwhal.securechats.protocol.readFileHeader
import com.github.secretnarwhal.securechats.protocol.sealFile
import com.lytefast.flexinput.model.Attachment
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.util.Collections
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.regex.Pattern
import kotlin.math.abs

private const val EXTENSION = ".vcenc"
private const val SPOILER = "SPOILER_"
private const val FAILED_FILE = "Not sent: a file couldn't be encrypted. It may be too big"
private const val OLD_FILE = "Not sent: the files were encrypted with an older key. Attach them again"

/** All of it has to be in the memory at once */
private const val MAX_BYTES = 64 * 1024 * 1024

/** Bigger files are only downloaded once they are tapped */
private const val MAX_AUTOMATIC_BYTES = 8 * 1024 * 1024
private const val MAX_BACKUP_BYTES = 16 * 1024 * 1024
private const val OVERHEAD_BYTES = 128 * 1024
private const val BUFFER_BYTES = 64 * 1024
private const val TIMEOUT_MS = 60_000
private const val FAILED_DELAY_MS = 30_000
private const val KEEP_SEALED_MS = 24 * 60 * 60 * 1000L

/** Bigger pictures are shown smaller, because Discord expects that its server does that */
private const val MAX_PIXELS = 2048
private const val JPEG_QUALITY = 90

private val HOSTS = listOf("cdn.discordapp.com", "media.discordapp.net")
private val IMAGE_TYPES = mapOf("image/png" to "png", "image/jpeg" to "jpg", "image/gif" to "gif", "image/webp" to "webp")
private val SEALED_NAME = Pattern.compile("filename=\"(?:$SPOILER)?([0-9a-f-]{36}\\$EXTENSION)\"")

fun isSealed(attachment: MessageAttachment) = attachment.filename.endsWith(EXTENSION)

/** Discord has no getter for it */
private val MessageAttachment.id get() = ReflectUtils.getField(this, "id") as Long

private fun InputStream.readUpTo(limit: Int): ByteArray {
    val output = ByteArrayOutputStream()
    val buffer = ByteArray(BUFFER_BYTES)
    while (true) {
        val count = read(buffer)
        if (count < 0) return output.toByteArray()
        if (output.size() + count > limit) throw IOException("The file is too big")
        output.write(buffer, 0, count)
    }
}

/** Encrypts files that are sent, and loads and decrypts those of others. Decrypted ones are only kept until the next start */
class Files(private val context: Context, private val chats: Chats, private val logger: Logger, private val onOpened: () -> Unit) {
    private class Opened(val attachment: MessageAttachment, val label: String, val file: File, val name: String)

    private val sealedFiles = File(context.cacheDir, "securechats-sealed")
    private val openedFiles = File(context.cacheDir, "securechats-opened")
    private val opened = ConcurrentHashMap<Long, Opened>()

    /** Messages by the id of their attachments */
    private val messages = ConcurrentHashMap<Long, Message>()
    private val failed = ConcurrentHashMap<Long, Long>()
    private val loading: MutableSet<Long> = Collections.synchronizedSet(HashSet<Long>())

    /** One after the other, because a file needs several times its size in memory */
    private val loader = Executors.newSingleThreadExecutor()

    fun start() = Utils.threadPool.execute {
        deleteOpened()
        // Discord may still have to send the others again
        for (file in sealedFiles.listFiles().orEmpty()) {
            if (System.currentTimeMillis() - file.lastModified() > KEEP_SEALED_MS) file.delete()
        }
    }

    fun stop() {
        loader.shutdownNow()
        opened.clear()
        messages.clear()
        failed.clear()
        deleteOpened()
    }

    private fun deleteOpened() {
        for (file in openedFiles.listFiles().orEmpty()) file.delete()
    }

    private fun createFile(directory: File, extension: String): File {
        if (!directory.isDirectory && !directory.mkdirs()) throw IOException("The folder couldn't be created")
        return File(directory, "${UUID.randomUUID()}$extension")
    }

    // Sending

    fun encrypt(channelId: Long, attachments: List<Attachment<*>>, key: MessageKey): List<Attachment<*>> = try {
        attachments.map { encrypt(channelId, it, key) }
    } catch (e: RefusedException) {
        throw e
    } catch (e: Throwable) {
        throw RefusedException(FAILED_FILE, e)
    }

    private fun encrypt(channelId: Long, attachment: Attachment<*>, key: MessageKey): Attachment<*> {
        val engine = chats.engine ?: throw IllegalStateException("The keys aren't there anymore")
        val resolver = context.contentResolver
        val path = attachment.uri.path
        if (attachment.uri.scheme == "file" && path != null && File(path).parentFile == sealedFiles) {
            // Discord sends failed messages again as they are
            val header = readFileHeader(File(path).inputStream().use { it.readUpToHeader() })
            if (header?.keyId != key.keyId) throw RefusedException(OLD_FILE)
            return attachment
        }

        val bytes = (resolver.openInputStream(attachment.uri) ?: throw IOException("The file can't be read")).use { it.readUpTo(MAX_BYTES) }
        val meta = JSONObject()
            .put("filename", attachment.displayName)
            .put("mimeType", AttachmentUtilsKt.getMimeType(attachment, resolver))
            .toString()
        val content = FileContent(System.currentTimeMillis(), meta, bytes)
        val file = createFile(sealedFiles, EXTENSION)
        file.writeBytes(sealFile(engine.startFile(channelId, key), content, engine.random))
        return Attachment<Any?>(attachment.id, Uri.fromFile(file), file.name, null, attachment.spoiler)
    }

    private fun InputStream.readUpToHeader(): ByteArray {
        val head = ByteArray(FILE_HEADER_BYTES)
        var length = 0
        while (length < head.size) {
            val count = read(head, length, head.size - length)
            if (count < 0) return head.copyOf(length)
            length += count
        }
        return head
    }

    /** Whether the description of an upload is that of a file that was encrypted here */
    fun isEncryptedUpload(headers: String): Boolean {
        val matcher = SEALED_NAME.matcher(headers)
        return matcher.find() && File(sealedFiles, matcher.group(1)!!).isFile
    }

    // Receiving

    /** The decrypted file, or null if it isn't there yet. Then it is loaded, and [onOpened] is called after that */
    fun open(message: Message, attachment: MessageAttachment): MessageAttachment? {
        if (!isSealed(attachment) || chats.engine?.getRecord(message.channelId) == null) return null
        val id = attachment.id
        opened[id]?.let { return it.attachment }
        messages[id] = message
        val lastFailure = failed[id] ?: 0
        if (attachment.size <= MAX_AUTOMATIC_BYTES && System.currentTimeMillis() - lastFailure > FAILED_DELAY_MS) load(message, attachment) { }
        return null
    }

    fun getLabels(message: Message) = message.attachments.orEmpty().mapNotNull { opened[it.id]?.label }.distinct()

    /** Returns whether this took care of it */
    fun onTap(attachment: MessageAttachment): Boolean {
        if (find(attachment.url) != null) return !isImage(attachment) && save(attachment.url)
        val message = messages[attachment.id] ?: return false
        Utils.showToast("Decrypting…")
        load(message, attachment) { isDone ->
            if (!isDone) Utils.showToast("The file couldn't be loaded, or has a different key")
        }
        return true
    }

    private fun isImage(attachment: MessageAttachment) = IMAGE_TYPES.values.any { attachment.url.endsWith(".$it") }

    private fun load(message: Message, attachment: MessageAttachment, onDone: (Boolean) -> Unit) {
        val id = attachment.id
        if (!loading.add(id)) return
        loader.execute {
            try {
                val result = download(message, attachment)?.let { decrypt(message, attachment, it) }
                if (result == null) failed[id] = System.currentTimeMillis() else opened[id] = result
                onDone(result != null)
            } catch (e: Throwable) {
                logger.warn("A file couldn't be opened", e)
                failed[id] = System.currentTimeMillis()
                onDone(false)
            } finally {
                loading.remove(id)
            }
            if (opened.containsKey(id)) onOpened()
        }
    }

    /** Returns null if there is no key for it */
    private fun download(message: Message, attachment: MessageAttachment): ByteArray? = try {
        download(message, attachment.url)
    } catch (_: Http.HttpException) {
        // The links only work for a day
        val current = load(RestAPI.api.getChannelMessagesAround(message.channelId, 1, message.id)).find { it.o() == message.id }
        val url = current?.d().orEmpty().find { it.id == attachment.id }?.url ?: throw IOException("The file was deleted")
        download(message, url)
    }

    private fun download(message: Message, url: String): ByteArray? {
        val uri = Uri.parse(url)
        if (uri.scheme != "https" || uri.host !in HOSTS) throw IOException("The file isn't on Discord's server")
        return Http.Request(url).setFollowRedirects(false).setRequestTimeout(TIMEOUT_MS).execute().use {
            it.assertOk()
            val stream = it.stream()
            val head = stream.readUpToHeader()
            // Without the key the rest isn't needed
            val found = chats.engine?.openFile(message.channelId, message.author?.id ?: 0, head, getTime(message))
            if (found?.key == null) null else concat(head, stream.readUpTo(MAX_BYTES + OVERHEAD_BYTES))
        }
    }

    private fun decrypt(message: Message, attachment: MessageAttachment, bytes: ByteArray): Opened? {
        val time = getTime(message)
        val found = chats.engine?.openFile(message.channelId, message.author?.id ?: 0, bytes, time) ?: return null
        val content = openFile(found.key ?: return null, bytes)
        val meta = JSONObject(content.meta)
        val name = File(meta.optString("filename")).name.ifEmpty { "file" }
        val extension = IMAGE_TYPES[meta.optString("mimeType")]
        val file = createFile(openedFiles, if (extension == null) ".bin" else ".$extension")
        file.writeBytes(content.bytes)

        val picture = if (extension == null) null else preparePicture(file)
        val url = Uri.fromFile(picture?.file ?: file).toString()
        val shownName = if (attachment.filename.startsWith(SPOILER)) SPOILER + name else name
        val shown = attachment
            .with("filename", shownName)
            .with("url", if (picture == null && extension != null) "$url.bin" else url)
            .with("proxyUrl", url)
            .with("size", content.bytes.size.toLong())
            .with("width", picture?.width)
            .with("height", picture?.height)
        val label = getLabel(found.epoch, content.time, found.isOutdated, abs(time - content.time) > WRONG_TIME_MS)
        return Opened(shown, label, file, name)
    }

    private class Picture(val file: File, val width: Int, val height: Int)

    /** Returns null if it can't be shown */
    private fun preparePicture(file: File): Picture? {
        val options = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeFile(file.path, options)
        val (width, height) = options.outWidth to options.outHeight
        if (width <= 0 || height <= 0) return null
        val degrees = getRotation(file)
        if (maxOf(width, height) <= MAX_PIXELS) {
            return if (degrees % 180 == 0) Picture(file, width, height) else Picture(file, height, width)
        }

        var sample = 2
        while (maxOf(width, height) / sample > MAX_PIXELS) sample *= 2
        val small = BitmapFactory.decodeFile(file.path, BitmapFactory.Options().apply { inSampleSize = sample }) ?: return null
        val turned = Bitmap.createBitmap(small, 0, 0, small.width, small.height, Matrix().apply { postRotate(degrees.toFloat()) }, true)
        val format = if (turned.hasAlpha()) Bitmap.CompressFormat.PNG else Bitmap.CompressFormat.JPEG
        val preview = createFile(openedFiles, if (turned.hasAlpha()) ".png" else ".jpg")
        preview.outputStream().use { turned.compress(format, JPEG_QUALITY, it) }
        return Picture(preview, turned.width, turned.height)
    }

    private fun getRotation(file: File) = try {
        when (ExifInterface(file.path).getAttributeInt(ExifInterface.TAG_ORIENTATION, 0)) {
            ExifInterface.ORIENTATION_ROTATE_90, ExifInterface.ORIENTATION_TRANSPOSE -> 90
            ExifInterface.ORIENTATION_ROTATE_180, ExifInterface.ORIENTATION_FLIP_VERTICAL -> 180
            ExifInterface.ORIENTATION_ROTATE_270, ExifInterface.ORIENTATION_TRANSVERSE -> 270
            else -> 0
        }
    } catch (_: IOException) {
        0
    }

    // Saving

    private fun find(url: String): Opened? {
        val path = Uri.parse(url).takeIf { it.scheme == "file" }?.path ?: return null
        return opened.values.find { Uri.parse(it.attachment.url).path == path || Uri.parse(it.attachment.proxyUrl).path == path }
    }

    /** Saves a decrypted file in the phone's downloads. Returns false if it isn't one */
    fun save(url: String): Boolean {
        val found = find(url) ?: return false
        Utils.threadPool.execute {
            val text = try {
                save(found.name) { output -> found.file.inputStream().use { it.copyTo(output) } }
                "Saved to your downloads"
            } catch (e: Exception) {
                logger.error("A file couldn't be saved", e)
                "The file couldn't be saved"
            }
            Utils.showToast(text)
        }
        return true
    }

    fun save(name: String, write: (java.io.OutputStream) -> Unit) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val values = ContentValues().apply { put(MediaStore.MediaColumns.DISPLAY_NAME, name) }
            val target = context.contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                ?: throw IOException("The file couldn't be created")
            (context.contentResolver.openOutputStream(target) ?: throw IOException("The file can't be written")).use(write)
            return
        }
        val downloads = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
        var file = File(downloads, name)
        var count = 1
        while (!file.createNewFile()) file = File(downloads, "${name.substringBeforeLast('.')} (${count++}).${name.substringAfterLast('.', "bin")}")
        file.outputStream().use(write)
    }

    fun readBackup(uri: Uri): ByteArray =
        (context.contentResolver.openInputStream(uri) ?: throw IOException("The file can't be read")).use { it.readUpTo(MAX_BACKUP_BYTES) }
}
