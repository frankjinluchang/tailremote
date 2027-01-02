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
import dev.tailremote.host.HostConfig
import dev.tailremote.host.HostLog
import android.view.Surface
import dev.tailremote.host.HostStats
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
 *
 * Rotation/resize: MediaProjection.Callback.onCapturedContentResize (API 34+) and the
 * service's DisplayManager fallback (API 29-33) call [resize], which recreates the encoder
 * at the new even dimensions (long edge capped by setting), resizes the VirtualDisplay,
 * keeps the same MediaProjection/consent, and asks for a new keyframe.
 */
class CaptureController(
    private val onFrame: (EncodedFrame) -> Unit,
    private val onStopped: () -> Unit,
    private val onResize: (Int, Int) -> Unit = { _, _ -> }
) {
    companion object {
        private const val TAG = HostLog.TAG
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
    private var inputSurface: Surface? = null
    private var codecWidth: Int = 0
    private var codecHeight: Int = 0
    private var densityDpi: Int = 0
    private var fps: Int = 30
    private var bitrate: Int = 4_000_000
    @Volatile private var drainGen: Int = 0
    @Volatile private var spsNal: ByteArray? = null
    @Volatile private var ppsNal: ByteArray? = null
    private var keyframePayloadLogged = false
    private var firstFrameLogged = false
    private var frameCount = 0L
    private var lastFrameLogMs = 0L
    private val bufferInfo = MediaCodec.BufferInfo()

    private val projectionCallback = object : MediaProjection.Callback() {
        override fun onStop() {
            HostLog.stage("projection_on_stop")
            HostStats.projectionStops = HostStats.projectionStops + 1
            val first = stopInternal(fromProjection = true)
            if (first) {
                onStopped()
            }
        }

        override fun onCapturedContentResize(width: Int, height: Int) {
            HostLog.stage("projection_content_resize content=${width}x${height}")
            try {
                resize(width, height)
            } catch (t: Throwable) {
                HostLog.error("STAGE capture_resize_exception ${t.javaClass.simpleName}: ${t.message}", t)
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
        stopped = false
        this.projection = projection
        this.densityDpi = densityDpi
        this.fps = fps
        this.bitrate = bitrate
        // Android 14+ requires the callback to be registered before createVirtualDisplay().
        projection.registerCallback(projectionCallback, Handler(Looper.getMainLooper()))

        var c: MediaCodec? = null
        var surface: Surface? = null
        try {
            val pair = createEncoder(width, height, fps, bitrate)
            c = pair.first
            surface = pair.second
            val vd = projection.createVirtualDisplay(
                "TailRemote",
                width,
                height,
                densityDpi,
                DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR,
                surface,
                null,
                null
            )
            virtualDisplay = vd
            codec = c
            inputSurface = surface
            codecWidth = width
            codecHeight = height
            running = true
            val gen = ++drainGen
            val t = Thread({ drainLoop(c, gen) }, "tailremote-encoder-drain")
            drainThread = t
            t.start()
            HostLog.stage(
                "capture_started encoder=${HostStats.encoderName} size=${width}x${height} density=$densityDpi fps=$fps bitrate=$bitrate profile=${HostStats.chosenProfile} level=${HostStats.chosenLevel} profiles=${HostStats.encoderProfiles}"
            )
        } catch (t: Throwable) {
            HostLog.error("STAGE capture_start_error ${t.javaClass.simpleName}: ${t.message}")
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
                surface?.release()
            } catch (_: Throwable) {
            }
            try {
                c?.stop()
            } catch (_: Throwable) {
            }
            try {
                c?.release()
            } catch (_: Throwable) {
            }
            codec = null
            inputSurface = null
            this.projection = null
            throw t
        }
    }

    /** Creates, configures and starts an H.264 encoder with a surface input. */
    private fun createEncoder(width: Int, height: Int, fps: Int, bitrate: Int): Pair<MediaCodec, Surface> {
        val c = MediaCodec.createEncoderByType(MediaFormat.MIMETYPE_VIDEO_AVC)
        try {
            val info = c.codecInfo
            HostStats.encoderName = info.name
            val caps = info.getCapabilitiesForType(MediaFormat.MIMETYPE_VIDEO_AVC)
            val profiles = caps.profileLevels
            HostStats.encoderProfiles = profiles.joinToString(";") {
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
            HostStats.chosenProfile = chosenProfile?.let { profileName(it) } ?: "none"
            HostStats.chosenLevel = chosenLevel?.let { "0x" + Integer.toHexString(it) } ?: "none"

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
                HostLog.warn("STAGE encoder_profile_configure_failed ${t.javaClass.simpleName}: ${t.message}")
            }
            if (!configured) {
                try {
                    c.reset()
                } catch (_: Throwable) {
                }
                try {
                    c.configure(buildFormat(false), null, null, MediaCodec.CONFIGURE_FLAG_ENCODE)
                    HostStats.chosenProfile = "default"
                    HostStats.chosenLevel = "default"
                } catch (t: Throwable) {
                    HostLog.error("STAGE encoder_configure_failed ${t.javaClass.simpleName}: ${t.message}")
                    throw IllegalStateException("MediaCodec configure failed: ${t.message}", t)
                }
            }
            val surface: Surface = c.createInputSurface()
            c.start()
            return c to surface
        } catch (t: Throwable) {
            try {
                c.stop()
            } catch (_: Throwable) {
            }
            try {
                c.release()
            } catch (_: Throwable) {
            }
            throw t
        }
    }

    fun requestKeyframe() {
        syncRequested.set(true)
    }

    fun setBitrate(bps: Int) {
        pendingBitrate.set(bps)
    }

    /**
     * Resize the capture to the new content dimensions, keeping the long edge at most the
     * configured maxEdge and both dimensions even. Keeps the projection/consent; re-creates
     * the encoder and switches the VirtualDisplay surface. Called from the projection
     * resize callback or the display listener; safe to call from the main thread.
     */
    fun resize(contentWidth: Int, contentHeight: Int) {
        if (contentWidth <= 0 || contentHeight <= 0) return
        val (wantW, wantH) = CaptureGeometry.compute(contentWidth, contentHeight, HostConfig.captureMaxEdge)
        var notify = false
        synchronized(stopLock) {
            if (stopped || !running) return
            if (wantW == codecWidth && wantH == codecHeight) return
            val vd = virtualDisplay ?: return
            val oldCodec = codec
            val oldSurface = inputSurface
            val oldThread = drainThread
            HostLog.stage(
                "capture_resize from=${codecWidth}x${codecHeight} to=${wantW}x${wantH} content=${contentWidth}x${contentHeight}"
            )
            drainGen += 1
            running = false
            try {
                oldThread?.join(2000)
            } catch (_: Throwable) {
            }
            var newCodec: MediaCodec? = null
            var newSurface: Surface? = null
            var surfaceInstalled = false
            val oldSps = spsNal
            val oldPps = ppsNal
            try {
                val pair = createEncoder(wantW, wantH, fps, bitrate)
                newCodec = pair.first
                newSurface = pair.second
                // Install the new output surface before resizing the virtual display.
                // WindowManager's ContentRecorder recomputes its mirror transform during
                // the resize notification and reads the current output surface size; with
                // resize first, that recompute can cache a transform for the old surface
                // and the stream stays cropped because a non-null surface swap emits no
                // further display-change event.
                vd.setSurface(newSurface)
                surfaceInstalled = true
                vd.resize(wantW, wantH, densityDpi)
                spsNal = null
                ppsNal = null
                codec = newCodec
                inputSurface = newSurface
                codecWidth = wantW
                codecHeight = wantH
                running = true
                val gen = ++drainGen
                val t = Thread({ drainLoop(newCodec, gen) }, "tailremote-encoder-drain")
                drainThread = t
                t.start()
                HostStats.captureResizes = HostStats.captureResizes + 1
                HostStats.captureWidth = wantW
                HostStats.captureHeight = wantH
                HostLog.stage("capture_resized size=${wantW}x${wantH}")
                try {
                    oldThread?.join(500)
                } catch (_: Throwable) {
                }
                try {
                    oldSurface?.release()
                } catch (_: Throwable) {
                }
                try {
                    oldCodec?.stop()
                } catch (_: Throwable) {
                }
                try {
                    oldCodec?.release()
                } catch (_: Throwable) {
                }
                notify = true
            } catch (t: Throwable) {
                HostLog.error("STAGE capture_resize_failed ${t.javaClass.simpleName}: ${t.message}", t)
                // Take the new surface off the VirtualDisplay and put the old one back
                // before releasing the new surface, so a failed resize cannot leave the
                // display pointing at a released surface.
                if (surfaceInstalled) {
                    try {
                        vd.setSurface(oldSurface)
                    } catch (_: Throwable) {
                    }
                }
                try {
                    newCodec?.stop()
                } catch (_: Throwable) {
                }
                try {
                    newCodec?.release()
                } catch (_: Throwable) {
                }
                try {
                    newSurface?.release()
                } catch (_: Throwable) {
                }
                spsNal = oldSps
                ppsNal = oldPps
                // Resume the old encoder/drain so sharing continues at the old size.
                val oc = oldCodec
                if (oc != null) {
                    if (!surfaceInstalled) {
                        try {
                            vd.setSurface(oldSurface)
                        } catch (_: Throwable) {
                        }
                    }
                    running = true
                    val gen = ++drainGen
                    val t2 = Thread({ drainLoop(oc, gen) }, "tailremote-encoder-drain")
                    drainThread = t2
                    t2.start()
                }
            }
        }
        if (notify) {
            try {
                onResize(wantW, wantH)
            } catch (t: Throwable) {
                HostLog.error("STAGE capture_resize_callback_error ${t.javaClass.simpleName}: ${t.message}", t)
            }
            requestKeyframe()
        }
    }

    /** External stop (service teardown); does not invoke the onStopped callback. */
    fun stop() {
        stopInternal(fromProjection = false)
    }

    private fun stopInternal(fromProjection: Boolean): Boolean {
        synchronized(stopLock) {
            if (stopped) return false
            stopped = true
            running = false
            drainGen += 1
        }
        HostLog.stage("capture_stopping fromProjection=$fromProjection")
        val c = codec
        val vd = virtualDisplay
        val p = projection
        val t = drainThread
        val s = inputSurface
        codec = null
        virtualDisplay = null
        projection = null
        drainThread = null
        inputSurface = null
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
        if (s != null) {
            try {
                s.release()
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
        HostStats.captureActive = false
        HostLog.stage("capture_stopped")
        return true
    }

    private fun drainLoop(c: MediaCodec, gen: Int) {
        while (running && drainGen == gen) {
            try {
                if (syncRequested.compareAndSet(true, false)) {
                    try {
                        val p = Bundle()
                        p.putInt(MediaCodec.PARAMETER_KEY_REQUEST_SYNC_FRAME, 0)
                        c.setParameters(p)
                    } catch (t: Throwable) {
                        HostLog.warn("STAGE sync_frame_param_error ${t.message}")
                    }
                }
                val br = pendingBitrate.getAndSet(0)
                if (br > 0) {
                    try {
                        val p = Bundle()
                        p.putInt(MediaCodec.PARAMETER_KEY_VIDEO_BITRATE, br.coerceIn(300_000, 8_000_000))
                        c.setParameters(p)
                    } catch (t: Throwable) {
                        HostLog.warn("STAGE bitrate_param_error ${t.message}")
                    }
                }
                val idx = c.dequeueOutputBuffer(bufferInfo, 8_000L)
                when {
                    idx == MediaCodec.INFO_TRY_AGAIN_LATER -> Unit
                    idx == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED -> {
                        val f = c.outputFormat
                        HostStats.csdSummary = HostStats.csdSummary + "format:" + describeFormat(f) + "|"
                        HostLog.stage("encoder_format ${describeFormat(f)}")
                        extractCsdFromFormat(f)
                    }
                    idx >= 0 -> handleOutput(c, idx)
                }
            } catch (t: Throwable) {
                if (running && drainGen == gen) {
                    HostLog.error("STAGE drain_error ${t.javaClass.simpleName}: ${t.message}")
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
                HostLog.error("STAGE output_buffer_error ${t.javaClass.simpleName}: ${t.message}")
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
                    HostStats.firstKeyframeInBandSpsPps = inBand
                    HostStats.firstKeyframeNalTypes = types.joinToString(",")
                    HostLog.stage("first_keyframe inband_sps_pps=$inBand nalTypes=$types size=${data.size}")
                }
            }
            val sps = if (keyframe && !inBand) spsNal else null
            val pps = if (keyframe && !inBand) ppsNal else null
            frameCount++
            if (!firstFrameLogged) {
                firstFrameLogged = true
                HostLog.stage("first_frame ptsUs=${info.presentationTimeUs} size=${data.size} keyframe=$keyframe")
            }
            val now = System.currentTimeMillis()
            if (now - lastFrameLogMs >= 2000) {
                lastFrameLogMs = now
                HostLog.stage("encoded count=$frameCount ptsUs=${info.presentationTimeUs} lastSize=${data.size} lastKeyframe=$keyframe spsStored=${spsNal != null} ppsStored=${ppsNal != null}"
                )
            }
            onFrame(EncodedFrame(data, info.presentationTimeUs, keyframe, sps, pps))
        } catch (t: Throwable) {
            HostLog.error("STAGE output_handle_error ${t.javaClass.simpleName}: ${t.message}")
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
        if (!found) HostLog.warn("STAGE csd_missing")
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
                HostStats.spsProfileIdc = nal[1].toInt() and 0xff
                HostStats.spsConstraint = nal[2].toInt() and 0xff
                HostStats.spsLevelIdc = nal[3].toInt() and 0xff
                found = true
            } else if (type == 8 && nal.size > 1) {
                ppsNal = nal
                found = true
            }
        }
        if (sb.isNotEmpty()) {
            HostStats.csdSummary = HostStats.csdSummary + source + ":" + sb.toString() + "|"
            HostLog.stage("params_$source $sb")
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
