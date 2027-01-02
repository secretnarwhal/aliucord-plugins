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
import com.github.secretnarwhal.securechats.protocol.Decrypted
import com.github.secretnarwhal.securechats.protocol.Details
import com.github.secretnarwhal.securechats.protocol.DetailsFile
import com.github.secretnarwhal.securechats.protocol.FILE_HEADER_BYTES
import com.github.secretnarwhal.securechats.protocol.FileContent
import com.github.secretnarwhal.securechats.protocol.FileState
import com.github.secretnarwhal.securechats.protocol.MessageKey
import com.github.secretnarwhal.securechats.protocol.OpenedFile
import com.github.secretnarwhal.securechats.protocol.WRONG_TIME_MS
import com.github.secretnarwhal.securechats.protocol.concat
import com.github.secretnarwhal.securechats.protocol.getLabel
import com.github.secretnarwhal.securechats.protocol.openFile
import com.github.secretnarwhal.securechats.protocol.readFileHeader
import com.github.secretnarwhal.securechats.protocol.sealFile
import com.lytefast.flexinput.model.Attachment
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.util.Collections
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.regex.Pattern
import kotlin.math.abs
import org.json.JSONObject

private const val EXTENSION = "vcenc"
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

/** What is shown instead of a file that isn't decrypted */
enum class Waiting(val text: String) {
    LOADING("Loading…"),
    FAILED("Couldn't load this file. Tap to try again"),
    TOO_BIG("Encrypted file. Tap to open"),
}

/** How a file looks in the chat. [waiting] is null if it's decrypted */
class ShownFile(val attachment: MessageAttachment, val waiting: Waiting? = null)

/** Encrypts files that are sent, and loads and decrypts those of others. Decrypted ones are only kept until the next start */
class Files(
    private val context: Context,
    private val chats: Chats,
    private val player: Player,
    private val logger: Logger,
    private val onChanged: () -> Unit,
) {
    private class OpenedAttachment(
        val attachment: MessageAttachment,
        val file: File,
        val name: String,
        override val time: Long,
        override val isWrongTime: Boolean,
        found: OpenedFile,
    ) : Decrypted {
        override val epoch = found.epoch
        override val keyId = found.keyId
        override val isOutdated = found.isOutdated
        override val isCopy = false
        override val sharedBy = found.sharedBy

        /** Android can delete cached files at any time */
        val isThere get() = file.isFile && Uri.parse(attachment.url).path?.let { File(it).isFile } == true
    }

    private val sealedFiles = File(context.cacheDir, "securechats-sealed")
    private val openedFiles = File(context.cacheDir, "securechats-opened")
    private val opened = ConcurrentHashMap<Long, OpenedAttachment>()

    /** Messages by the id of their attachments */
    private val messages = ConcurrentHashMap<Long, Message>()

    /** When it was tried the last time */
    private val failed = ConcurrentHashMap<Long, Long>()
    private val loading: MutableSet<Long> = Collections.synchronizedSet(HashSet<Long>())

    /** The ones that were tapped */
    private val requested: MutableSet<Long> = Collections.synchronizedSet(HashSet<Long>())

    /** The ones that aren't from secure chats, for example from EncryptDMs */
    private val foreign: MutableSet<Long> = Collections.synchronizedSet(HashSet<Long>())

    /** One after the other, because a file needs several times its size in memory */
    private val loader = Executors.newSingleThreadExecutor()

    /** Before any file is loaded, so that no new ones are deleted */
    fun start() = loader.execute {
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
        requested.clear()
        foreign.clear()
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

    /** Returns null if Discord can show it. Loads the file if it isn't there yet, and [onChanged] is called after that */
    fun show(message: Message, attachment: MessageAttachment): ShownFile? {
        val id = attachment.id
        if (!isSealed(attachment) || id in foreign || chats.engine?.getRecord(message.channelId) == null) return null
        opened[id]?.let { if (it.isThere) return ShownFile(it.attachment) else opened.remove(id) }
        messages[id] = message

        val failedAt = failed[id]
        val isWanted = attachment.size <= MAX_AUTOMATIC_BYTES || id in requested
        if (isWanted && (failedAt == null || System.currentTimeMillis() - failedAt > FAILED_DELAY_MS)) load(message, attachment)
        val waiting = if (failedAt != null) Waiting.FAILED else if (isWanted) Waiting.LOADING else Waiting.TOO_BIG
        return ShownFile(attachment.with("filename", waiting.text), waiting)
    }

    fun getLabels(message: Message) = getOpened(message).map { getLabel(it) }

    private fun getOpened(message: Message) = message.attachments.orEmpty().mapNotNull { opened[it.id] }

    fun describe(message: Message): Details? {
        val all = message.attachments.orEmpty().map {
            val state = if (opened.containsKey(it.id)) FileState.OPENED else if (isSealed(it)) FileState.SEALED else FileState.PLAIN
            DetailsFile(it.filename, it.size, state)
        }
        return chats.describe(message, all, getOpened(message))
    }

    /** Returns whether this took care of it */
    fun onTap(attachment: MessageAttachment): Boolean {
        // Discord can show the pictures and videos
        if (find(attachment.url) != null) return attachment.width == null && save(attachment.url)
        val id = attachment.id
        val message = messages[id] ?: return false
        // The one that was tapped has another name
        val original = message.attachments.orEmpty().find { it.id == id }
        if (original == null || id in foreign) return false
        requested.add(id)
        failed.remove(id)
        load(message, original)
        onChanged()
        return true
    }

    private fun load(message: Message, attachment: MessageAttachment) {
        val id = attachment.id
        if (!loading.add(id)) return
        loader.execute {
            val result = try {
                download(message, attachment)?.let { decrypt(message, attachment, it) }
            } catch (e: Throwable) {
                logger.warn("A file couldn't be opened", e)
                null
            }
            val isNew = if (result == null) {
                failed.put(id, System.currentTimeMillis()) == null
            } else {
                failed.remove(id)
                opened.put(id, result) == null
            }
            loading.remove(id)
            // Drawing everything again loads the ones that failed again, which would never end
            if (isNew) onChanged()
        }
    }

    /** Returns null if there is no key for it */
    private fun download(message: Message, attachment: MessageAttachment): ByteArray? = try {
        download(message, attachment.id, attachment.url)
    } catch (_: Http.HttpException) {
        // The links only work for a day
        val current = load(RestAPI.api.getChannelMessagesAround(message.channelId, 1, message.id)).find { it.o() == message.id }
        val url = current?.d().orEmpty().find { it.id == attachment.id }?.url ?: throw IOException("The file was deleted")
        download(message, attachment.id, url)
    }

    private fun download(message: Message, attachmentId: Long, url: String): ByteArray? {
        val uri = Uri.parse(url)
        if (uri.scheme != "https" || uri.host !in HOSTS) throw IOException("The file isn't on Discord's server")
        return Http.Request(url).setFollowRedirects(false).setRequestTimeout(TIMEOUT_MS).execute().use {
            it.assertOk()
            val stream = it.stream()
            val head = stream.readUpToHeader()
            // Without the key the rest isn't needed
            val engine = chats.engine ?: throw IllegalStateException("The keys aren't there anymore")
            val found = engine.openFile(message.channelId, message.author?.id ?: 0, head, getTime(message))
            if (found == null) foreign.add(attachmentId)
            if (found?.key == null) null else concat(head, stream.readUpTo(MAX_BYTES + OVERHEAD_BYTES))
        }
    }

    private fun decrypt(message: Message, attachment: MessageAttachment, bytes: ByteArray): OpenedAttachment? {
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
            else -> prepareVideo(file)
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
        return OpenedAttachment(shown, file, name, content.time, abs(time - content.time) > WRONG_TIME_MS, found)
    }

    // Saving

    private fun find(url: String): OpenedAttachment? {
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
