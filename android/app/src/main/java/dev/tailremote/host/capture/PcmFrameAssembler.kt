package dev.tailremote.host.capture

/**
 * Accumulates arbitrarily chunked PCM16 samples into fixed-size 20 ms stereo frames.
 *
 * Android's AudioRecord may return a short read at any byte/sample boundary. Frames are
 * emitted only when a complete [frameSamples] x [channels] block has accumulated; no
 * resampling, padding or sample-rate conversion is done. The capture loop feeds short
 * reads here and only ever encodes full 960-frame stereo blocks.
 */
class PcmFrameAssembler(
    val frameSamples: Int = 960,
    val channels: Int = 2
) {
    init {
        require(frameSamples > 0) { "frameSamples must be positive" }
        require(channels > 0) { "channels must be positive" }
    }

    /** Number of Short samples in one complete frame (20 ms stereo = 1920). */
    val frameLength: Int = frameSamples * channels

    private val pending = ShortArray(frameLength)
    private var pendingCount = 0

    val bufferedSamples: Int
        get() = pendingCount

    /** Discard any partial frame, e.g. when capture stops or restarts. */
    fun reset() {
        pendingCount = 0
    }

    /**
     * Add [length] samples from [samples] starting at [offset].
     * Returns every complete frame that became available, oldest first. The returned
     * arrays are fresh [frameLength]-sample copies and are safe to hand to the encoder.
     */
    fun add(samples: ShortArray, offset: Int = 0, length: Int = samples.size): List<ShortArray> {
        require(offset >= 0 && length >= 0 && offset + length <= samples.size) {
            "invalid sample range offset=$offset length=$length size=${samples.size}"
        }
        if (length == 0) return emptyList()
        val out = ArrayList<ShortArray>(length / frameLength + 1)
        var pos = 0
        while (pos < length) {
            val take = minOf(frameLength - pendingCount, length - pos)
            System.arraycopy(samples, offset + pos, pending, pendingCount, take)
            pendingCount += take
            pos += take
            if (pendingCount == frameLength) {
                out.add(pending.copyOf())
                pendingCount = 0
            }
        }
        return out
    }
}

/**
 * 48 kHz RTP audio timestamp source. The first emitted frame starts at 0 for each
 * capture start and advances by the Opus frame size (960 samples = 20 ms). RTP
 * timestamps are 32-bit and wrap naturally; values are never derived from wall time.
 */
class AudioRtpClock(private val stepSamples: Int = 960) {
    private var counter: Long = 0L

    fun reset() {
        counter = 0L
    }

    /** Return the current timestamp and advance by one 20 ms frame. */
    fun next(): Int {
        val ts = counter.toInt()
        counter = (counter + stepSamples) and 0xffffffffL
        return ts
    }
}
