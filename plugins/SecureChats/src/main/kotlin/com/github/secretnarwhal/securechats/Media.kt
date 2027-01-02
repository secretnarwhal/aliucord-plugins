package com.github.secretnarwhal.securechats

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Matrix
import android.media.ExifInterface
import android.media.MediaMetadataRetriever
import java.io.File
import java.io.IOException
import java.util.UUID

/** Bigger pictures are shown smaller, because Discord expects that its server does that */
private const val MAX_PIXELS = 2048
private const val JPEG_QUALITY = 90

/** Enough to know whether a picture can be drawn */
private const val CHECK_PIXELS = 256

/** The types that Discord can show. It knows them by their extension */
val IMAGE_TYPES = mapOf("image/png" to "png", "image/jpeg" to "jpg", "image/gif" to "gif", "image/webp" to "webp")
val VIDEO_TYPES = mapOf("video/mp4" to "mp4", "video/webm" to "webm", "video/quicktime" to "mov")

/** A file that Discord can show with this size */
class Media(val file: File, val width: Int, val height: Int)

fun createFile(directory: File, extension: String): File {
    if (!directory.isDirectory && !directory.mkdirs()) throw IOException("The folder couldn't be created")
    return File(directory, "${UUID.randomUUID()}.$extension")
}

fun deleteFiles(directory: File) {
    for (file in directory.listFiles().orEmpty()) file.delete()
}

/** Returns null if it can't be shown. Makes a smaller one next to it if it's too big */
fun preparePicture(file: File): Media? {
    val options = BitmapFactory.Options().apply { inJustDecodeBounds = true }
    BitmapFactory.decodeFile(file.path, options)
    val (width, height) = options.outWidth to options.outHeight
    if (width <= 0 || height <= 0) return null
    val degrees = getRotation(file)
    if (maxOf(width, height) <= MAX_PIXELS) {
        // Discord would show an empty box
        if (decode(file, maxOf(width, height) / CHECK_PIXELS) == null) return null
        return if (degrees % 180 == 0) Media(file, width, height) else Media(file, height, width)
    }

    var sample = 2
    while (maxOf(width, height) / sample > MAX_PIXELS) sample *= 2
    val small = decode(file, sample) ?: return null
    val turned = Bitmap.createBitmap(small, 0, 0, small.width, small.height, Matrix().apply { postRotate(degrees.toFloat()) }, true)
    return savePicture(turned, file.parentFile!!)
}

private fun decode(file: File, sample: Int): Bitmap? =
    BitmapFactory.decodeFile(file.path, BitmapFactory.Options().apply { inSampleSize = sample })

/** Returns null if Discord can't show a picture of it */
fun prepareVideo(file: File): Media? = readVideo({ it.setDataSource(file.path) }) { retriever ->
    val frame = retriever.getFrameAtTime(0, MediaMetadataRetriever.OPTION_CLOSEST_SYNC)
    if (frame == null) null else retriever.getSize()?.let { Media(file, it.width, it.height) }
}

fun savePicture(bitmap: Bitmap, directory: File): Media {
    val file = createFile(directory, if (bitmap.hasAlpha()) "png" else "jpg")
    val format = if (bitmap.hasAlpha()) Bitmap.CompressFormat.PNG else Bitmap.CompressFormat.JPEG
    file.outputStream().use { bitmap.compress(format, JPEG_QUALITY, it) }
    return Media(file, bitmap.width, bitmap.height)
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

/** Returns null if it isn't a video that Android can read */
fun <T> readVideo(open: (MediaMetadataRetriever) -> Unit, read: (MediaMetadataRetriever) -> T?): T? {
    val retriever = MediaMetadataRetriever()
    return try {
        open(retriever)
        read(retriever)
    } catch (_: RuntimeException) {
        null
    } finally {
        retriever.release()
    }
}

fun MediaMetadataRetriever.getSize(): Size? {
    fun get(key: Int) = extractMetadata(key)?.toIntOrNull() ?: 0
    val width = get(MediaMetadataRetriever.METADATA_KEY_VIDEO_WIDTH)
    val height = get(MediaMetadataRetriever.METADATA_KEY_VIDEO_HEIGHT)
    if (width <= 0 || height <= 0) return null
    return if (get(MediaMetadataRetriever.METADATA_KEY_VIDEO_ROTATION) % 180 == 0) Size(width, height) else Size(height, width)
}

class Size(val width: Int, val height: Int)
