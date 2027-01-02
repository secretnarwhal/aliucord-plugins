package com.github.secretnarwhal.securechats

import android.app.Activity
import android.app.Dialog
import android.graphics.Color
import android.hardware.Camera
import android.view.Gravity
import android.view.Surface
import android.view.SurfaceHolder
import android.view.SurfaceView
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.view.WindowManager
import android.widget.FrameLayout
import android.widget.TextView
import b.i.e.a as BarcodeFormat
import b.i.e.c as BinaryBitmap
import b.i.e.d as DecodeHintType
import b.i.e.g as MultiFormatReader
import b.i.e.h as PlanarYUVLuminanceSource
import b.i.e.n.h as HybridBinarizer
import com.aliucord.Utils
import com.aliucord.utils.DimenUtils
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException

private const val PREVIEW_PIXELS = 1280 * 720
private const val PADDING_DP = 24
private const val TEXT_SP = 18f

/**
 * The codes hold private keys, so they don't go to another app, and nothing is saved. Discord has ZXing
 * with other names. Discord's own scanner only knows login codes.
 */
@Suppress("DEPRECATION")
class QrScanner(private val activity: Activity) {
    private val main = Utils.mainThread
    private var dialog: Dialog? = null
    private var label: TextView? = null

    fun open(text: String, onScan: (String) -> Unit) {
        var error = ""
        val preview = Preview(onScan) {
            error = it
            dialog?.dismiss()
        }
        val padding = DimenUtils.dpToPx(PADDING_DP)
        label = TextView(activity).apply {
            this.text = text
            textSize = TEXT_SP
            gravity = Gravity.CENTER
            setTextColor(Color.WHITE)
            setBackgroundColor(0xCC000000.toInt())
            setPadding(padding, padding, padding, padding * 2)
        }
        val content = FrameLayout(activity).apply {
            addView(preview.view, FrameLayout.LayoutParams(MATCH_PARENT, MATCH_PARENT, Gravity.CENTER))
            addView(label, FrameLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT, Gravity.BOTTOM))
        }
        dialog = Dialog(activity, android.R.style.Theme_Black_NoTitleBar_Fullscreen).apply {
            window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE or WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
            setContentView(content)
            setOnDismissListener {
                preview.stop()
                dialog = null
                label = null
                if (error.isNotEmpty()) Utils.showToast(error)
            }
            show()
        }
    }

    fun update(text: String) {
        label?.text = text
    }

    fun close() {
        dialog?.dismiss()
    }

    private inner class Preview(private val onScan: (String) -> Unit, private val onError: (String) -> Unit) : SurfaceHolder.Callback {
        val view = SurfaceView(activity).also { it.holder.addCallback(this) }
        private val worker = Executors.newSingleThreadExecutor()
        private val reader = MultiFormatReader().apply { c(mapOf(DecodeHintType.valueOf("POSSIBLE_FORMATS") to listOf(BarcodeFormat.valueOf("QR_CODE")))) }
        private var camera: Camera? = null
        private var lastText = ""

        override fun surfaceCreated(holder: SurfaceHolder) {
            try {
                start(holder)
            } catch (_: RuntimeException) {
                stop()
                main.post { onError("The camera couldn't be opened") }
            }
        }

        override fun surfaceChanged(holder: SurfaceHolder, format: Int, width: Int, height: Int) = run { }

        override fun surfaceDestroyed(holder: SurfaceHolder) = stopCamera()

        fun stop() {
            stopCamera()
            worker.shutdownNow()
        }

        private fun start(holder: SurfaceHolder) {
            val cameraId = (0 until Camera.getNumberOfCameras()).firstOrNull { getInfo(it).facing == Camera.CameraInfo.CAMERA_FACING_BACK } ?: 0
            val opened = Camera.open(cameraId).also { camera = it }
            val parameters = opened.parameters
            val size = parameters.supportedPreviewSizes.minByOrNull { kotlin.math.abs(it.width * it.height - PREVIEW_PIXELS) } ?: error("No sizes")
            parameters.setPreviewSize(size.width, size.height)
            listOf(Camera.Parameters.FOCUS_MODE_CONTINUOUS_PICTURE, Camera.Parameters.FOCUS_MODE_AUTO)
                .firstOrNull { it in parameters.supportedFocusModes }?.let { parameters.focusMode = it }
            opened.parameters = parameters

            val rotation = getRotation(cameraId)
            opened.setDisplayOrientation(rotation)
            val (width, height) = if (rotation % 180 == 0) size.width to size.height else size.height to size.width
            fit(width, height)

            opened.setPreviewDisplay(holder)
            opened.setOneShotPreviewCallback { bytes, _ -> scan(bytes, size.width, size.height) }
            opened.startPreview()
        }

        private fun stopCamera() {
            camera?.setPreviewCallback(null)
            camera?.release()
            camera = null
        }

        private fun scan(bytes: ByteArray, width: Int, height: Int) {
            try {
                worker.execute {
                    val text = decode(bytes, width, height)
                    main.post {
                        if (text != null && text != lastText) {
                            lastText = text
                            onScan(text)
                        }
                        camera?.setOneShotPreviewCallback { next, _ -> scan(next, width, height) }
                    }
                }
            } catch (_: RejectedExecutionException) {
                // It was closed
            }
        }

        private fun decode(bytes: ByteArray, width: Int, height: Int): String? {
            val source = PlanarYUVLuminanceSource(bytes, width, height, 0, 0, width, height, false)
            return try {
                reader.b(BinaryBitmap(HybridBinarizer(source))).a
            } catch (_: Exception) {
                // Usually there just is no code in the picture, but some also lead to other errors
                null
            }
        }

        private fun getInfo(cameraId: Int) = Camera.CameraInfo().also { Camera.getCameraInfo(cameraId, it) }

        private fun getRotation(cameraId: Int): Int {
            val degrees = when (activity.windowManager.defaultDisplay.rotation) {
                Surface.ROTATION_90 -> 90
                Surface.ROTATION_180 -> 180
                Surface.ROTATION_270 -> 270
                else -> 0
            }
            val info = getInfo(cameraId)
            return if (info.facing == Camera.CameraInfo.CAMERA_FACING_FRONT) (720 - info.orientation - degrees) % 360 else (info.orientation - degrees + 360) % 360
        }

        /** The picture would be stretched otherwise */
        private fun fit(width: Int, height: Int) {
            val parent = view.parent as FrameLayout
            val scale = minOf(parent.width / width.toFloat(), parent.height / height.toFloat())
            view.layoutParams = FrameLayout.LayoutParams((width * scale).toInt(), (height * scale).toInt(), Gravity.CENTER)
        }
    }
}
