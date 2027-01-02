package dev.tailremote.host.capture

/** Thin encoder interface so the capture path and JVM tests can use a fake encoder. */
internal interface AudioEncoder {
    /** Encode exactly one 20 ms 48 kHz stereo PCM16 frame; null on rejection/failure. */
    fun encode(pcm: ShortArray): ByteArray?

    fun close()
}

/** Native calls behind [OpusEncoder], injectable for pure-JVM tests. */
internal interface OpusNative {
    fun create(): Long
    fun encode(encoder: Long, pcm: ShortArray, out: ByteArray): Int
    fun destroy(encoder: Long)
}

internal object JniOpusNative : OpusNative {
    override fun create(): Long = dev.tailremote.host.rtc.RtcNative.nativeAudioEncoderCreate()

    override fun encode(encoder: Long, pcm: ShortArray, out: ByteArray): Int =
        dev.tailremote.host.rtc.RtcNative.nativeAudioEncoderEncode(encoder, pcm, out)

    override fun destroy(encoder: Long) =
        dev.tailremote.host.rtc.RtcNative.nativeAudioEncoderDestroy(encoder)
}

/**
 * TailOpus wrapper: fixed 48 kHz stereo PCM16, 960 frames (1920 samples) per Opus packet,
 * 128 kbps target. The encoder handle is owned by the capture thread and closed after that
 * thread has stopped; it is deliberately separate from the tailrtc p0_rtc handle.
 */
internal class OpusEncoder(
    private val native: OpusNative = JniOpusNative
) : AudioEncoder {
    companion object {
        const val FRAME_SAMPLES = 960
        const val PCM_SAMPLES = FRAME_SAMPLES * 2
        const val MAX_PACKET_BYTES = 1200
    }

    private var handle: Long = native.create()
    private val out = ByteArray(MAX_PACKET_BYTES)

    override fun encode(pcm: ShortArray): ByteArray? {
        if (handle == 0L || pcm.size != PCM_SAMPLES) return null
        val n = try {
            native.encode(handle, pcm, out)
        } catch (_: Throwable) {
            -1
        }
        if (n <= 0 || n > out.size) return null
        return out.copyOf(n)
    }

    override fun close() {
        val h = handle
        handle = 0L
        if (h != 0L) {
            try {
                native.destroy(h)
            } catch (_: Throwable) {
            }
        }
    }
}
