package dev.tailremote.host.capture

import android.hardware.display.DisplayManager
import android.hardware.display.VirtualDisplay
import android.media.MediaCodec
import android.media.MediaCodecInfo
import android.media.MediaFormat
import android.media.projection.MediaProjection
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.util.Log
import android.view.Surface
import dev.tailremote.host.P0Stats
import java.nio.ByteBuffer
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

data class EncodedFrame(
    val data: ByteArray,
    val ptsUs: Long,
    val keyframe: Boolean,
    val sps: ByteArray?,
    val pps: ByteArray?
)

/**
 * MediaProjection -> VirtualDisplay -> MediaCodec (surface input, H.264 Annex-B output).
 *
 * The encoder output is drained on a dedicated thread; all MediaCodec.setParameters calls
 * are serialized onto that same thread via atomics to avoid concurrent codec access.
 * SPS/PPS are stored as raw NAL units without start codes for tailrtc's frame struct, and
 * are only attached to a keyframe that does not carry in-band SPS/PPS itself.
 */
class CaptureController(
    private val onFrame: (EncodedFrame) -> Unit,
    private val onStopped: () -> Unit
) {
    companion object {
        private const val TAG = "TailRemoteP0"
        private const val HEX = "0123456789abcdef"
    }

    private val syncRequested = AtomicBoolean(false)
    private val pendingBitrate = AtomicInteger(0)
    @Volatile private var running = false
    @Volatile private var stopped = false
    private val stopLock = Any()
    private var codec: MediaCodec? = null
    private var virtualDisplay: VirtualDisplay? = null
    private var projection: MediaProjection? = null
    private var drainThread: Thread? = null
    @Volatile private var spsNal: ByteArray? = null
    @Volatile private var ppsNal: ByteArray? = null
    private var keyframePayloadLogged = false
    private var firstFrameLogged = false
    private var frameCount = 0L
    private var lastFrameLogMs = 0L
    private val bufferInfo = MediaCodec.BufferInfo()

    private val projectionCallback = object : MediaProjection.Callback() {
        override fun onStop() {
            Log.i(TAG, "P0_STAGE projection_on_stop")
            P0Stats.projectionStops = P0Stats.projectionStops + 1
            val first = stopInternal(fromProjection = true)
            if (first) {
                onStopped()
            }
        }
    }

    fun start(
        projection: MediaProjection,
        width: Int,
        height: Int,
        densityDpi: Int,
        fps: Int,
        bitrate: Int
    ) {
        if (running) throw IllegalStateException("capture already running")
        this.projection = projection
        // Android 14+ requires the callback to be registered before createVirtualDisplay().
        projection.registerCallback(projectionCallback, Handler(Looper.getMainLooper()))

        val c = MediaCodec.createEncoderByType(MediaFormat.MIMETYPE_VIDEO_AVC)
        codec = c
        try {
            val info = c.codecInfo
            P0Stats.encoderName = info.name
            val caps = info.getCapabilitiesForType(MediaFormat.MIMETYPE_VIDEO_AVC)
            val profiles = caps.profileLevels
            P0Stats.encoderProfiles = profiles.joinToString(";") {
                "${profileName(it.profile)}(${it.profile})/level(${it.level})"
            }
            var chosenProfile: Int? = null
            if (profiles.any { it.profile == MediaCodecInfo.CodecProfileLevel.AVCProfileHigh }) {
                chosenProfile = MediaCodecInfo.CodecProfileLevel.AVCProfileHigh
            } else if (profiles.any { it.profile == MediaCodecInfo.CodecProfileLevel.AVCProfileMain }) {
                chosenProfile = MediaCodecInfo.CodecProfileLevel.AVCProfileMain
            } else if (profiles.any { it.profile == MediaCodecInfo.CodecProfileLevel.AVCProfileBaseline }) {
                chosenProfile = MediaCodecInfo.CodecProfileLevel.AVCProfileBaseline
            }
            val chosenLevel: Int? = if (chosenProfile != null) {
                profiles.filter { it.profile == chosenProfile }.map { it.level }.maxOrNull()
            } else {
                null
            }
            val profileToUse: Int? = chosenProfile
            val levelToUse: Int? = chosenLevel
            P0Stats.chosenProfile = chosenProfile?.let { profileName(it) } ?: "none"
            P0Stats.chosenLevel = chosenLevel?.let { "0x" + Integer.toHexString(it) } ?: "none"

            fun buildFormat(withProfile: Boolean): MediaFormat {
                val f = MediaFormat.createVideoFormat(MediaFormat.MIMETYPE_VIDEO_AVC, width, height)
                f.setInteger(MediaFormat.KEY_COLOR_FORMAT, MediaCodecInfo.CodecCapabilities.COLOR_FormatSurface)
                f.setInteger(MediaFormat.KEY_BIT_RATE, bitrate)
                f.setInteger(MediaFormat.KEY_FRAME_RATE, fps)
                f.setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, 2)
                if (withProfile && profileToUse != null) {
                    f.setInteger(MediaFormat.KEY_PROFILE, profileToUse)
                    if (levelToUse != null) f.setInteger(MediaFormat.KEY_LEVEL, levelToUse)
                }
                return f
            }

            var configured = false
            try {
                c.configure(buildFormat(true), null, null, MediaCodec.CONFIGURE_FLAG_ENCODE)
                configured = true
            } catch (t: Throwable) {
                Log.w(TAG, "P0_STAGE encoder_profile_configure_failed ${t.javaClass.simpleName}: ${t.message}")
            }
            if (!configured) {
                try {
                    c.reset()
                } catch (_: Throwable) {
                }
                try {
                    c.configure(buildFormat(false), null, null, MediaCodec.CONFIGURE_FLAG_ENCODE)
                    P0Stats.chosenProfile = "default"
                    P0Stats.chosenLevel = "default"
                    configured = true
                } catch (t: Throwable) {
                    Log.e(TAG, "P0_STAGE encoder_configure_failed ${t.javaClass.simpleName}: ${t.message}")
                    throw IllegalStateException("MediaCodec configure failed: ${t.message}", t)
                }
            }
            val surface: Surface = c.createInputSurface()
            c.start()
            val vd = projection.createVirtualDisplay(
                "TailRemoteP0",
                width,
                height,
                densityDpi,
                DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR,
                surface,
                null,
                null
            )
            virtualDisplay = vd
            running = true
            val t = Thread({ drainLoop(c) }, "p0-encoder-drain")
            drainThread = t
            t.start()
            Log.i(
                TAG,
                "P0_STAGE capture_started encoder=${info.name} size=${width}x${height} density=$densityDpi fps=$fps bitrate=$bitrate profile=${P0Stats.chosenProfile} level=${P0Stats.chosenLevel} profiles=${P0Stats.encoderProfiles}"
            )
        } catch (t: Throwable) {
            Log.e(TAG, "P0_STAGE capture_start_error ${t.javaClass.simpleName}: ${t.message}")
            try {
                projection.unregisterCallback(projectionCallback)
            } catch (_: Throwable) {
            }
            try {
                virtualDisplay?.release()
            } catch (_: Throwable) {
            }
            virtualDisplay = null
            try {
                c.stop()
            } catch (_: Throwable) {
            }
            try {
                c.release()
            } catch (_: Throwable) {
            }
            codec = null
            this.projection = null
            throw t
        }
    }

    fun requestKeyframe() {
        syncRequested.set(true)
    }

    fun setBitrate(bps: Int) {
        pendingBitrate.set(bps)
    }

    /** External stop (service teardown); does not invoke the onStopped callback. */
    fun stop() {
        stopInternal(fromProjection = false)
    }

    private fun stopInternal(fromProjection: Boolean): Boolean {
        synchronized(stopLock) {
            if (stopped) return false
            stopped = true
        }
        running = false
        Log.i(TAG, "P0_STAGE capture_stopping fromProjection=$fromProjection")
        val c = codec
        val vd = virtualDisplay
        val p = projection
        val t = drainThread
        codec = null
        virtualDisplay = null
        projection = null
        drainThread = null
        if (vd != null) {
            try {
                vd.release()
            } catch (_: Throwable) {
            }
        }
        if (t != null) {
            try {
                t.join(2000)
            } catch (_: Throwable) {
            }
        }
        if (c != null) {
            try {
                c.stop()
            } catch (_: Throwable) {
            }
            try {
                c.release()
            } catch (_: Throwable) {
            }
        }
        if (p != null) {
            try {
                p.unregisterCallback(projectionCallback)
            } catch (_: Throwable) {
            }
            if (!fromProjection) {
                try {
                    p.stop()
                } catch (_: Throwable) {
                }
            }
        }
        P0Stats.captureActive = false
        Log.i(TAG, "P0_STAGE capture_stopped")
        return true
    }

    private fun drainLoop(c: MediaCodec) {
        while (running) {
            try {
                if (syncRequested.compareAndSet(true, false)) {
                    try {
                        val p = Bundle()
                        p.putInt(MediaCodec.PARAMETER_KEY_REQUEST_SYNC_FRAME, 0)
                        c.setParameters(p)
                    } catch (t: Throwable) {
                        Log.w(TAG, "P0_STAGE sync_frame_param_error ${t.message}")
                    }
                }
                val br = pendingBitrate.getAndSet(0)
                if (br > 0) {
                    try {
                        val p = Bundle()
                        p.putInt(MediaCodec.PARAMETER_KEY_VIDEO_BITRATE, br.coerceIn(300_000, 8_000_000))
                        c.setParameters(p)
                    } catch (t: Throwable) {
                        Log.w(TAG, "P0_STAGE bitrate_param_error ${t.message}")
                    }
                }
                val idx = c.dequeueOutputBuffer(bufferInfo, 8_000L)
                when {
                    idx == MediaCodec.INFO_TRY_AGAIN_LATER -> Unit
                    idx == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED -> {
                        val f = c.outputFormat
                        P0Stats.csdSummary = P0Stats.csdSummary + "format:" + describeFormat(f) + "|"
                        Log.i(TAG, "P0_STAGE encoder_format ${describeFormat(f)}")
                        extractCsdFromFormat(f)
                    }
                    idx >= 0 -> handleOutput(c, idx)
                }
            } catch (t: Throwable) {
                if (running) {
                    Log.e(TAG, "P0_STAGE drain_error ${t.javaClass.simpleName}: ${t.message}")
                }
                break
            }
        }
    }

    private fun handleOutput(c: MediaCodec, index: Int) {
        val info = bufferInfo
        try {
            val out = c.getOutputBuffer(index)
            if (out == null || info.size <= 0) return
            val data = ByteArray(info.size)
            try {
                out.position(info.offset)
                out.limit(info.offset + info.size)
                out.get(data, 0, info.size)
            } catch (t: Throwable) {
                Log.e(TAG, "P0_STAGE output_buffer_error ${t.javaClass.simpleName}: ${t.message}")
                return
            }
            if ((info.flags and MediaCodec.BUFFER_FLAG_CODEC_CONFIG) != 0) {
                parseParameterSets(data, "codec-config")
                return
            }
            if (data.isEmpty()) return
            var keyframe = (info.flags and MediaCodec.BUFFER_FLAG_KEY_FRAME) != 0
            var nals: List<ByteArray>? = null
            if (!keyframe) {
                nals = splitAnnexB(data)
                if (nals.any { (it[0].toInt() and 0x1f) == 5 }) keyframe = true
            }
            var inBand = false
            if (keyframe) {
                val keyNals = nals ?: splitAnnexB(data)
                val types = keyNals.map { it[0].toInt() and 0x1f }
                inBand = types.contains(7) && types.contains(8)
                if (!keyframePayloadLogged) {
                    keyframePayloadLogged = true
                    P0Stats.firstKeyframeInBandSpsPps = inBand
                    P0Stats.firstKeyframeNalTypes = types.joinToString(",")
                    Log.i(TAG, "P0_STAGE first_keyframe inband_sps_pps=$inBand nalTypes=$types size=${data.size}")
                }
            }
            val sps = if (keyframe && !inBand) spsNal else null
            val pps = if (keyframe && !inBand) ppsNal else null
            frameCount++
            if (!firstFrameLogged) {
                firstFrameLogged = true
                Log.i(TAG, "P0_STAGE first_frame ptsUs=${info.presentationTimeUs} size=${data.size} keyframe=$keyframe")
            }
            val now = System.currentTimeMillis()
            if (now - lastFrameLogMs >= 2000) {
                lastFrameLogMs = now
                Log.i(
                    TAG,
                    "P0_STAGE encoded count=$frameCount ptsUs=${info.presentationTimeUs} lastSize=${data.size} lastKeyframe=$keyframe spsStored=${spsNal != null} ppsStored=${ppsNal != null}"
                )
            }
            onFrame(EncodedFrame(data, info.presentationTimeUs, keyframe, sps, pps))
        } catch (t: Throwable) {
            Log.e(TAG, "P0_STAGE output_handle_error ${t.javaClass.simpleName}: ${t.message}")
        } finally {
            try {
                c.releaseOutputBuffer(index, false)
            } catch (_: Throwable) {
            }
        }
    }

    private fun extractCsdFromFormat(f: MediaFormat) {
        val csd0 = try {
            f.getByteBuffer("csd-0")
        } catch (_: Throwable) {
            null
        }
        val csd1 = try {
            f.getByteBuffer("csd-1")
        } catch (_: Throwable) {
            null
        }
        var found = false
        if (csd0 != null) found = parseParameterSets(copyBytes(csd0), "csd-0") || found
        if (csd1 != null) found = parseParameterSets(copyBytes(csd1), "csd-1") || found
        if (!found) Log.w(TAG, "P0_STAGE csd_missing")
    }

    private fun parseParameterSets(data: ByteArray, source: String): Boolean {
        val nals = splitAnnexB(data)
        val sb = StringBuilder()
        var found = false
        for (nal in nals) {
            if (nal.isEmpty()) continue
            val type = nal[0].toInt() and 0x1f
            sb.append("type=").append(type).append(",len=").append(nal.size).append(';')
            if (type == 7 && nal.size > 3) {
                spsNal = nal
                P0Stats.spsProfileIdc = nal[1].toInt() and 0xff
                P0Stats.spsConstraint = nal[2].toInt() and 0xff
                P0Stats.spsLevelIdc = nal[3].toInt() and 0xff
                found = true
            } else if (type == 8 && nal.size > 1) {
                ppsNal = nal
                found = true
            }
        }
        if (sb.isNotEmpty()) {
            P0Stats.csdSummary = P0Stats.csdSummary + source + ":" + sb.toString() + "|"
            Log.i(TAG, "P0_STAGE params_$source $sb")
        }
        return found
    }

    private fun describeFormat(f: MediaFormat): String {
        val sb = StringBuilder()
        fun add(key: String, value: String?) {
            if (sb.isNotEmpty()) sb.append(',')
            sb.append(key).append('=').append(value ?: "null")
        }
        // MediaFormat.keySet()/get() are hidden APIs; use the typed public getters for
        // the keys the encoder actually reports.
        for (k in listOf(
            "mime", "width", "height", "profile", "level", "bitrate", "frame-rate",
            "i-frame-interval", "color-format", "bitrate-mode", "max-input-size"
        )) {
            if (!f.containsKey(k)) continue
            val value = try {
                f.getInteger(k).toString()
            } catch (_: Throwable) {
                try {
                    f.getString(k)
                } catch (_: Throwable) {
                    "?"
                }
            }
            add(k, value)
        }
        for (k in listOf("csd-0", "csd-1")) {
            if (!f.containsKey(k)) continue
            val buf = try {
                f.getByteBuffer(k)
            } catch (_: Throwable) {
                null
            }
            add(k, if (buf == null) "null" else "buf[" + buf.remaining() + "]=" + hex(buf))
        }
        return sb.toString()
    }

    private fun copyBytes(buf: ByteBuffer): ByteArray {
        val d = buf.duplicate()
        val b = ByteArray(d.remaining())
        d.get(b)
        return b
    }

    private fun hex(buf: ByteBuffer): String {
        val bytes = copyBytes(buf)
        val sb = StringBuilder(bytes.size * 2)
        for (b in bytes) {
            sb.append(HEX[(b.toInt() shr 4) and 0x0f])
            sb.append(HEX[b.toInt() and 0x0f])
        }
        return sb.toString()
    }

    /** Split Annex-B byte stream into NAL units (start codes removed, trailing zero pad stripped). */
    private fun splitAnnexB(data: ByteArray): List<ByteArray> {
        val out = ArrayList<ByteArray>()
        var i = 0
        var nalStart = -1
        while (i + 2 < data.size) {
            val sc3 = data[i].toInt() == 0 && data[i + 1].toInt() == 0 && data[i + 2].toInt() == 1
            if (sc3) {
                if (nalStart >= 0) addNal(out, data, nalStart, i)
                i += 3
                nalStart = i
            } else {
                i++
            }
        }
        if (nalStart >= 0 && nalStart < data.size) addNal(out, data, nalStart, data.size)
        return out
    }

    private fun addNal(out: MutableList<ByteArray>, data: ByteArray, from: Int, to: Int) {
        var end = to
        while (end > from && data[end - 1].toInt() == 0) end--
        if (end > from) out.add(data.copyOfRange(from, end))
    }

    private fun profileName(profile: Int): String = when (profile) {
        MediaCodecInfo.CodecProfileLevel.AVCProfileBaseline -> "Baseline"
        MediaCodecInfo.CodecProfileLevel.AVCProfileMain -> "Main"
        MediaCodecInfo.CodecProfileLevel.AVCProfileExtended -> "Extended"
        MediaCodecInfo.CodecProfileLevel.AVCProfileHigh -> "High"
        MediaCodecInfo.CodecProfileLevel.AVCProfileHigh10 -> "High10"
        MediaCodecInfo.CodecProfileLevel.AVCProfileHigh422 -> "High422"
        MediaCodecInfo.CodecProfileLevel.AVCProfileHigh444 -> "High444"
        else -> "profile$profile"
    }
}
