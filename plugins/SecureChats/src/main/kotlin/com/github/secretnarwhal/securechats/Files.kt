package com.github.secretnarwhal.securechats

import android.content.ContentValues
import android.content.Context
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
import com.aliucord.wrappers.messages.AttachmentWrapper.Companion.width
import com.discord.api.message.attachment.MessageAttachment
import com.discord.models.message.Message
import com.discord.utilities.attachments.AttachmentUtilsKt
import com.discord.utilities.rest.RestAPI
import com.github.secretnarwhal.securechats.previews.Player
import com.github.secretnarwhal.securechats.protocol.Details
import com.github.secretnarwhal.securechats.protocol.FILE_HEADER_BYTES
import com.github.secretnarwhal.securechats.protocol.FileContent
import com.github.secretnarwhal.securechats.protocol.MessageKey
import com.github.secretnarwhal.securechats.protocol.Status
import com.github.secretnarwhal.securechats.protocol.Tone
import com.github.secretnarwhal.securechats.protocol.WRONG_TIME_MS
import com.github.secretnarwhal.securechats.protocol.concat
import com.github.secretnarwhal.securechats.protocol.describeEncrypted
import com.github.secretnarwhal.securechats.protocol.describeFailed
import com.github.secretnarwhal.securechats.protocol.describePlain
import com.github.secretnarwhal.securechats.protocol.getLabel
import com.github.secretnarwhal.securechats.protocol.getNotes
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
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.regex.Pattern
import kotlin.math.abs

private const val EXTENSION = "vcenc"
private const val SPOILER = "SPOILER_"
private const val FAILED_FILE = "Not sent: a file couldn't be encrypted. It may be too big"
private const val FAILED_TO_OPEN = "The file couldn't be loaded, or has a different key"
private const val NOT_LOADED = "The file isn't loaded yet. Tap it to open it"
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

private val HOSTS = listOf("cdn.discordapp.com", "media.discordapp.net")
private val SEALED_NAME = Pattern.compile("filename=\"(?:$SPOILER)?([0-9a-f-]{36}\\.$EXTENSION)\"")

fun isSealed(attachment: MessageAttachment) = attachment.filename.endsWith(".$EXTENSION")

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
class Files(
    private val context: Context,
    private val chats: Chats,
    private val player: Player,
    private val logger: Logger,
    private val onOpened: () -> Unit,
) {
    private class Opened(
        val attachment: MessageAttachment,
        val file: File,
        val name: String,
        val epoch: Long,
        val time: Long,
        /** See [getNotes] */
        val notes: List<String>,
    )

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
        deleteFiles(openedFiles)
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
        deleteFiles(openedFiles)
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
            if (header?.keyId != key.keyId) throw RefusedException(OLD_FILE, isAboutFiles = true)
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

    fun getLabels(message: Message) = message.attachments.orEmpty().mapNotNull { file -> opened[file.id]?.let { getLabel(it.notes) } }

    fun describe(attachment: MessageAttachment): Details {
        if (!isSealed(attachment)) return describePlain(true)
        val id = attachment.id
        val found = opened[id]
        return when {
            found != null -> describeEncrypted(true, found.epoch, found.time, found.notes)
            failed.containsKey(id) -> describeFailed(FAILED_TO_OPEN)
            else -> Details(Status(NOT_LOADED, Tone.WAITING))
        }
    }

    /** Returns whether this took care of it */
    fun onTap(attachment: MessageAttachment): Boolean {
        // Discord can show the pictures and videos
        if (find(attachment.url) != null) return attachment.width == null && save(attachment.url)
        val message = messages[attachment.id] ?: return false
        Utils.showToast("Decrypting…")
        load(message, attachment) { isDone ->
            if (!isDone) Utils.showToast(FAILED_TO_OPEN)
        }
        return true
    }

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
        val mimeType = meta.optString("mimeType")
        val videoType = if (player.isReady) VIDEO_TYPES[mimeType] else null
        val extension = IMAGE_TYPES[mimeType] ?: videoType
        var file = createFile(openedFiles, extension ?: "bin")
        file.writeBytes(content.bytes)

        val media = when {
            extension == null -> null
            videoType == null -> preparePicture(file)
            else -> readVideo({ it.setDataSource(file.path) }) { it.getSize() }?.let { Media(file, it.width, it.height) }
        }
        if (media == null && extension != null) {
            // Discord decides by the name whether it's a picture or video
            val other = createFile(openedFiles, "bin")
            if (!file.renameTo(other)) throw IOException("The file couldn't be renamed")
            file = other
        }
        val url = Uri.fromFile(media?.file ?: file).toString()
        val shownName = if (attachment.filename.startsWith(SPOILER)) SPOILER + name else name
        val shown = attachment
            .with("filename", shownName)
            .with("url", url)
            .with("proxyUrl", url)
            .with("size", content.bytes.size.toLong())
            .with("width", media?.width)
            .with("height", media?.height)
        val isWrongTime = abs(time - content.time) > WRONG_TIME_MS
        val notes = getNotes(found.isOutdated, isWrongTime, sharedBy = found.sharedBy, getName = ::getUserName)
        return Opened(shown, file, name, found.epoch, content.time, notes)
    }

    // Saving

    private fun find(url: String): Opened? {
        val path = Uri.parse(url).takeIf { it.scheme == "file" }?.path ?: return null
        return opened.values.find { Uri.parse(it.attachment.url).path == path || Uri.parse(it.attachment.proxyUrl).path == path }
    }

    /** Saves a decrypted file in the phone's downloads. Returns false if it isn't one */
    fun save(url: String): Boolean {
        val found = find(url) ?: return false
        save(found.name, found.file)
        return true
    }

    fun save(name: String, file: File) {
        Utils.threadPool.execute {
            val text = try {
                save(name) { output -> file.inputStream().use { it.copyTo(output) } }
                "Saved to your downloads"
            } catch (e: Exception) {
                logger.error("A file couldn't be saved", e)
                "The file couldn't be saved"
            }
            Utils.showToast(text)
        }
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
