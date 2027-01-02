package dev.tailremote.host.capture

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioPlaybackCaptureConfiguration
import android.media.AudioRecord
import android.media.projection.MediaProjection
import dev.tailremote.host.BuildConfig
import dev.tailremote.host.HostConfig
import dev.tailremote.host.HostLog
import dev.tailremote.host.HostStats

/**
 * System-playback-only audio capture (never the microphone).
 *
 * Uses the active MediaProjection token with AudioPlaybackCaptureConfiguration for
 * USAGE_MEDIA / USAGE_GAME / USAGE_UNKNOWN and an AudioRecord at 48 kHz stereo PCM16.
 * A dedicated thread assembles 960-frame (20 ms) blocks, encodes them with TailOpus and
 * fans each packet to [onPacket] (which must be SessionManager.onAudioPacket, so the
 * native handle is dereferenced only under the session-manager lock).
 *
 * Fail-closed: missing RECORD_AUDIO, a missing/stopped projection, unsupported AudioRecord
 * formats or read errors leave video untouched and disable audio with a status/log note.
 * Capture is also gated by [shouldCapture] before the encoder is called.
 *
 * Debug builds only: [toneHz] > 0 replaces AudioRecord with a deterministic 48 kHz stereo
 * sine source. The generated PCM still goes through the same 20 ms assembler, Opus
 * encoder and [onPacket] path. Release builds never enable the tone.
 */
internal class PlaybackAudioCapture(
    private val context: Context,
    private val projection: MediaProjection?,
    private val toneHz: Int = HostConfig.audioToneHz,
    private val encoderFactory: () -> AudioEncoder? = { OpusEncoder() },
    private val shouldCapture: () -> Boolean = { true },
    private val onPacket: (ByteArray, Int) -> Unit,
    private val onFatalError: (String) -> Unit = {}
) {
    companion object {
        private const val SAMPLE_RATE = 48000
        private const val FRAME_SAMPLES = 960
        private const val CHANNELS = 2
        private const val FRAME_BYTES = FRAME_SAMPLES * CHANNELS * 2 // PCM16
        private const val MAX_ZERO_READS = 50
    }

    /** Serializes setActive/close/failClosed; capture threads never take this lock. */
    private val lifecycleLock = Any()
    @Volatile private var closed = false
    @Volatile private var captureActive = false
    @Volatile private var generation = 0
    @Volatile private var permanentlyUnavailable = false
    @Volatile private var lastError: String = ""
    private var thread: Thread? = null
    private var recorder: AudioRecord? = null
    private var encoder: AudioEncoder? = null

    init {
        HostStats.audioPermissionGranted = permissionGranted()
        HostStats.audioAvailable = availableLocked()
    }

    val capturing: Boolean
        get() = captureActive

    /**
     * Runtime availability for /api/status. True while RECORD_AUDIO is granted, the
     * MediaProjection token exists and capture has not failed/closed. A denied permission
     * can therefore become available on a later sharing start without restarting the app.
     */
    val available: Boolean
        get() = synchronized(lifecycleLock) { availableLocked() }

    val lastErrorText: String
        get() = lastError

    private fun permissionGranted(): Boolean =
        context.checkSelfPermission(Manifest.permission.RECORD_AUDIO) ==
            PackageManager.PERMISSION_GRANTED

    private fun availableLocked(): Boolean =
        !closed && !permanentlyUnavailable && projection != null && permissionGranted()

    private fun toneEnabled(): Boolean = BuildConfig.DEBUG && toneHz > 0

    /** Start or stop capture; idempotent and safe to call from any thread. */
    fun setActive(active: Boolean) {
        synchronized(lifecycleLock) {
            if (closed) {
                if (active) markUnavailableLocked("closed")
                return
            }
            if (active) startLocked() else stopLocked("inactive")
        }
    }

    /** Explicit teardown (Stop sharing / service destroy / projection stop). */
    fun close() {
        synchronized(lifecycleLock) {
            closed = true
            stopLocked("closed")
            configureTone(0)
            HostStats.audioCaptureAvailable = false
        }
    }

    /**
     * The capture thread hit a fatal AudioRecord error. Runs on a non-capture thread
     * (HostService posts this to the main handler) and tears capture down while leaving
     * the video pipeline alone.
     */
    fun failClosed(error: String) {
        synchronized(lifecycleLock) {
            if (closed) return
            permanentlyUnavailable = true
            lastError = error
            stopLocked("capture_failed")
            HostStats.audioCaptureAvailable = false
            HostStats.audioLastError = error
            HostStats.audioLastStage = "audio_failed"
            HostLog.error("STAGE audio_failed reason=$error")
        }
    }

    private fun configureTone(value: Int) {
        HostStats.audioSource = when {
            value > 0 -> "tone"
            else -> "playback"
        }
    }

    private fun startLocked() {
        if (captureActive || thread != null) return
        if (permanentlyUnavailable) {
            markUnavailableLocked("permanently_unavailable")
            return
        }
        val permission = permissionGranted()
        HostStats.audioPermissionGranted = permission
        if (!permission) {
            markUnavailableLocked("permission_denied")
            return
        }
        if (projection == null) {
            markUnavailableLocked("projection_unavailable")
            return
        }
        // Entry into capture is only ever requested for an active audio session; this
        // second gate prevents an encoder call after the last audio session disappears.
        if (!safeShouldCapture()) return

        val tone = if (toneEnabled()) toneHz else 0
        configureTone(tone)
        HostLog.stage(
            "audio_starting source=${if (tone > 0) "tone" else "playback"} " +
                "toneHz=$tone sampleRate=$SAMPLE_RATE channels=$CHANNELS"
        )

        var enc: AudioEncoder? = null
        var rec: AudioRecord? = null
        try {
            enc = encoderFactory() ?: throw IllegalStateException("Opus encoder create failed")
            if (tone <= 0) {
                val minBuffer = AudioRecord.getMinBufferSize(
                    SAMPLE_RATE,
                    AudioFormat.CHANNEL_IN_STEREO,
                    AudioFormat.ENCODING_PCM_16BIT
                )
                if (minBuffer <= 0) {
                    throw IllegalStateException("AudioRecord minBuffer=$minBuffer")
                }
                val config = AudioPlaybackCaptureConfiguration.Builder(projection)
                    .addMatchingUsage(AudioAttributes.USAGE_MEDIA)
                    .addMatchingUsage(AudioAttributes.USAGE_GAME)
                    .addMatchingUsage(AudioAttributes.USAGE_UNKNOWN)
                    .build()
                val format = AudioFormat.Builder()
                    .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                    .setSampleRate(SAMPLE_RATE)
                    .setChannelMask(AudioFormat.CHANNEL_IN_STEREO)
                    .build()
                rec = AudioRecord.Builder()
                    .setAudioPlaybackCaptureConfig(config)
                    .setAudioFormat(format)
                    .setBufferSizeInBytes(maxOf(minBuffer * 2, 4 * FRAME_BYTES))
                    .build()
                if (rec.state != AudioRecord.STATE_INITIALIZED) {
                    throw IllegalStateException("AudioRecord state=${rec.state}")
                }
                rec.startRecording()
                if (rec.recordingState != AudioRecord.RECORDSTATE_RECORDING) {
                    throw IllegalStateException("AudioRecord recordingState=${rec.recordingState}")
                }
            }
            val gen = ++generation
            encoder = enc
            recorder = rec
            val t = Thread({ captureLoop(gen, enc, rec, tone) }, "tailremote-audio-capture")
            thread = t
            captureActive = true
            t.start()
            lastError = ""
            HostStats.audioCaptureStarts += 1
            HostStats.audioCaptureActive = true
            HostStats.audioCaptureAvailable = true
            HostStats.audioLastError = ""
            HostStats.audioLastStage = "audio_started"
            HostStats.audioSource = if (tone > 0) "tone" else "playback"
            HostLog.stage(
                "audio_started source=${if (tone > 0) "tone" else "playback"} " +
                    "toneHz=$tone bufferBytes=${if (rec != null) maxOf(AudioRecord.getMinBufferSize(SAMPLE_RATE, AudioFormat.CHANNEL_IN_STEREO, AudioFormat.ENCODING_PCM_16BIT) * 2, 4 * FRAME_BYTES) else 0}"
            )
        } catch (t: Throwable) {
            if (rec != null) {
                try {
                    rec.stop()
                } catch (_: Throwable) {
                }
                try {
                    rec.release()
                } catch (_: Throwable) {
                }
            }
            try {
                enc?.close()
            } catch (_: Throwable) {
            }
            recorder = null
            encoder = null
            thread = null
            captureActive = false
            generation++
            // A bad format/init condition is a persistent device limitation for this
            // sharing period; keep video running and report audio as unavailable.
            permanentlyUnavailable = true
            lastError = "${t.javaClass.simpleName}: ${t.message}"
            HostStats.audioCaptureActive = false
            HostStats.audioCaptureAvailable = false
            HostStats.audioLastError = lastError
            HostStats.audioLastStage = "audio_unavailable"
            HostLog.error("STAGE audio_start_failed ${t.javaClass.simpleName}: ${t.message}", t)
        }
    }

    private fun stopLocked(reason: String) {
        val hadResources = captureActive || thread != null || recorder != null || encoder != null
        captureActive = false
        generation++
        val rec = recorder
        val t = thread
        if (rec != null) {
            try {
                rec.stop()
            } catch (_: Throwable) {
            }
        }
        if (t != null && t !== Thread.currentThread()) {
            try {
                t.join(2500)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
            if (t.isAlive) {
                // release() can unblock a read even if stop() did not.
                try {
                    rec?.release()
                } catch (_: Throwable) {
                }
                try {
                    t.join(1000)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                }
            }
        }
        val stillAlive = t != null && t.isAlive
        if (stillAlive) {
            // Never close the encoder under a live capture thread. Mark unavailable and
            // leave the thread reference for a later close() retry.
            permanentlyUnavailable = true
            lastError = "capture_thread_did_not_stop"
            HostStats.audioLastError = lastError
            HostLog.error("STAGE audio_stop_timeout reason=$reason thread=${t?.name}")
        } else {
            if (rec != null) {
                try {
                    rec.stop()
                } catch (_: Throwable) {
                }
                try {
                    rec.release()
                } catch (_: Throwable) {
                }
            }
            try {
                encoder?.close()
            } catch (_: Throwable) {
            }
            recorder = null
            encoder = null
            thread = null
        }
        if (hadResources) {
            HostStats.audioCaptureStops += 1
            HostStats.audioCaptureActive = false
            HostStats.audioLastStage = "audio_stopped:$reason"
            HostLog.stage("audio_stopped reason=$reason")
        }
    }

    private fun markUnavailableLocked(reason: String) {
        lastError = reason
        HostStats.audioCaptureActive = false
        HostStats.audioCaptureAvailable = false
        HostStats.audioLastError = reason
        HostStats.audioLastStage = "audio_unavailable"
        HostLog.stage("audio_unavailable reason=$reason permission=${permissionGranted()} hasProjection=${projection != null}")
    }

    private fun runActive(gen: Int): Boolean = !closed && captureActive && generation == gen

    private fun safeShouldCapture(): Boolean =
        try {
            shouldCapture()
        } catch (t: Throwable) {
            HostLog.error("STAGE audio_should_capture_error ${t.javaClass.simpleName}: ${t.message}")
            false
        }

    private fun captureLoop(gen: Int, enc: AudioEncoder, rec: AudioRecord?, tone: Int) {
        try {
            android.os.Process.setThreadPriority(android.os.Process.THREAD_PRIORITY_AUDIO)
        } catch (_: Throwable) {
        }
        try {
            if (tone > 0) {
                toneLoop(gen, enc, tone)
            } else if (rec != null) {
                recordLoop(gen, enc, rec)
            } else {
                reportFatal(gen, "capture_source_missing")
            }
        } catch (t: Throwable) {
            reportFatal(gen, "capture_loop ${t.javaClass.simpleName}: ${t.message}")
        }
    }

    private fun recordLoop(gen: Int, enc: AudioEncoder, rec: AudioRecord) {
        val assembler = PcmFrameAssembler(FRAME_SAMPLES, CHANNELS)
        val clock = AudioRtpClock(FRAME_SAMPLES)
        val input = ShortArray(OpusEncoder.PCM_SAMPLES)
        var zeroReads = 0
        while (runActive(gen)) {
            val n = try {
                rec.read(input, 0, input.size, AudioRecord.READ_BLOCKING)
            } catch (t: Throwable) {
                reportFatal(gen, "read_exception ${t.javaClass.simpleName}: ${t.message}")
                return
            }
            if (!runActive(gen)) return
            if (n > 0) {
                zeroReads = 0
                val frames = assembler.add(input, 0, n)
                for (frame in frames) {
                    HostStats.audioPcmFrames += 1
                    sendFrame(gen, enc, clock, frame)
                }
            } else if (n == 0) {
                zeroReads++
                if (zeroReads >= MAX_ZERO_READS) {
                    reportFatal(gen, "read_zero_consecutive=$zeroReads")
                    return
                }
                try {
                    Thread.sleep(10)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    return
                }
            } else {
                reportFatal(gen, "read_error=$n")
                return
            }
        }
    }

    private fun toneLoop(gen: Int, enc: AudioEncoder, toneHz: Int) {
        val clock = AudioRtpClock(FRAME_SAMPLES)
        val pcm = ShortArray(OpusEncoder.PCM_SAMPLES)
        val step = 2.0 * Math.PI * toneHz / SAMPLE_RATE
        var phase = 0.0
        val periodNs = 20_000_000L
        var next = System.nanoTime()
        while (runActive(gen)) {
            if (safeShouldCapture()) {
                for (i in 0 until FRAME_SAMPLES) {
                    val sample = (Math.sin(phase) * 0.2 * 32767.0).toInt().toShort()
                    pcm[i * 2] = sample
                    pcm[i * 2 + 1] = sample
                    phase += step
                    if (phase >= 2.0 * Math.PI) phase -= 2.0 * Math.PI
                }
                HostStats.audioPcmFrames += 1
                sendFrame(gen, enc, clock, pcm)
            }
            next += periodNs
            val waitNs = next - System.nanoTime()
            if (waitNs > 0) {
                try {
                    Thread.sleep(waitNs / 1_000_000L, (waitNs % 1_000_000L).toInt())
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    return
                }
            }
            if (waitNs < -5 * periodNs) next = System.nanoTime()
        }
    }

    private fun sendFrame(gen: Int, enc: AudioEncoder, clock: AudioRtpClock, pcm: ShortArray) {
        if (!runActive(gen) || !safeShouldCapture()) return
        val packet = enc.encode(pcm) ?: run {
            HostStats.audioPacketsEncodedDropped += 1
            return
        }
        val rtpTs = clock.next()
        HostStats.audioPacketsEncoded += 1
        HostStats.audioPacketsDispatched += 1
        HostStats.audioBytesDispatched += packet.size.toLong()
        HostStats.audioLastRtpTimestamp = rtpTs
        try {
            onPacket(packet, rtpTs)
        } catch (t: Throwable) {
            HostStats.audioPacketsDispatchedDropped += 1
            HostStats.audioLastError = "dispatch ${t.javaClass.simpleName}: ${t.message}"
            HostLog.error("STAGE audio_dispatch_error ${t.javaClass.simpleName}: ${t.message}", t)
        }
    }

    /**
     * Called from the capture thread on a fatal read/source error. It only sets flags and
     * reports through [onFatalError]; HostService serializes failClosed() on the main
     * thread so this thread never takes lifecycleLock while stopLocked() may join it.
     */
    private fun reportFatal(gen: Int, reason: String) {
        if (!runActive(gen)) return
        captureActive = false
        permanentlyUnavailable = true
        lastError = reason
        HostStats.audioCaptureActive = false
        HostStats.audioCaptureAvailable = false
        HostStats.audioLastError = reason
        HostStats.audioLastStage = "audio_failed"
        HostLog.error("STAGE audio_capture_failed gen=$gen reason=$reason")
        try {
            onFatalError(reason)
        } catch (t: Throwable) {
            HostLog.error("STAGE audio_fatal_callback_error ${t.javaClass.simpleName}: ${t.message}", t)
        }
    }
}
