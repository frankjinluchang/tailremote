package dev.tailremote.host.rtc

/**
 * Native handle operations used by [SessionManager]. Production delegates to [RtcNative];
 * the indirection exists so JVM unit tests can substitute a fake and exercise the handle
 * lifetime locking without loading the native library (there is no native library on the
 * unit-test classpath).
 *
 * Lifetime contract: [destroy] frees the native `p0_rtc_t` for the handle, so every call
 * that takes a non-zero handle and [destroy] for the same handle must be serialized. The
 * caller ([SessionManager]) guarantees this by performing all of these calls under its
 * `lock`; a regression that moves `stats` or `destroy` outside the lock re-opens a native
 * use-after-free.
 */
internal interface RtcHandleOps {
    fun create(listener: RtcListener): Long
    fun preferCodec(handle: Long, codec: String)
    fun setTailscaleOnly(handle: Long, enabled: Boolean)
    fun setBitrateLimits(handle: Long, minBps: Int, maxBps: Int)
    fun handleOffer(handle: Long, offerSdp: String, hostIps: Array<String>): String?
    fun renegotiateOffer(handle: Long, offerSdp: String, hostIps: Array<String>): String?
    fun localPort(handle: Long): Int
    fun sendVideoFrame(
        handle: Long,
        data: ByteArray,
        ptsUs: Long,
        keyframe: Boolean,
        sps: ByteArray?,
        pps: ByteArray?
    ): Int
    /** Returns 1 when the packet was queued, 0 when not ready, or a negative error code. */
    fun sendAudioPacket(handle: Long, opus: ByteArray, rtpTs: Int): Int
    /** Send one reliable SCTP **text** message on the data channel; returns the native rc. */
    fun sendDataChannelText(handle: Long, text: String): Int
    fun stats(handle: Long): String
    fun destroy(handle: Long)
}

/** Production implementation: thin pass-through to the JNI bridge. */
internal object JniRtcHandleOps : RtcHandleOps {
    override fun create(listener: RtcListener): Long = RtcNative.nativeCreate(listener)

    override fun preferCodec(handle: Long, codec: String) = RtcNative.nativePreferredCodec(handle, codec)

    override fun setTailscaleOnly(handle: Long, enabled: Boolean) =
        RtcNative.nativeSetTailscaleOnly(handle, enabled)

    override fun setBitrateLimits(handle: Long, minBps: Int, maxBps: Int) =
        RtcNative.nativeSetBitrateLimits(handle, minBps, maxBps)

    override fun handleOffer(handle: Long, offerSdp: String, hostIps: Array<String>): String? =
        RtcNative.nativeHandleOffer(handle, offerSdp, hostIps)

    override fun renegotiateOffer(handle: Long, offerSdp: String, hostIps: Array<String>): String? =
        RtcNative.nativeRenegotiateOffer(handle, offerSdp, hostIps)

    override fun localPort(handle: Long): Int = RtcNative.nativeLocalPort(handle)

    override fun sendVideoFrame(
        handle: Long,
        data: ByteArray,
        ptsUs: Long,
        keyframe: Boolean,
        sps: ByteArray?,
        pps: ByteArray?
    ): Int = RtcNative.nativeSendVideoFrame(handle, data, ptsUs, keyframe, sps, pps)

    override fun sendAudioPacket(handle: Long, opus: ByteArray, rtpTs: Int): Int =
        RtcNative.nativeSendAudioPacket(handle, opus, rtpTs)

    override fun sendDataChannelText(handle: Long, text: String): Int =
        RtcNative.nativeSendDataChannel(handle, text)

    override fun stats(handle: Long): String = RtcNative.nativeStats(handle)

    override fun destroy(handle: Long) = RtcNative.nativeDestroy(handle)
}
