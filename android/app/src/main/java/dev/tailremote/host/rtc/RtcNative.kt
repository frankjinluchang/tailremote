package dev.tailremote.host.rtc

/** Callbacks invoked by tailrtc's I/O thread through the JNI bridge. */
interface RtcListener {
    fun onRtcConnected()
    fun onRtcDisconnected()
    fun onRtcKeyframeRequest()
    fun onRtcTargetBitrate(bitrateBps: Int)
    fun onRtcDataChannelOpen(label: String)
    fun onRtcDataChannelMessage(data: ByteArray)
}

/**
 * Kotlin binding for the thin JNI bridge in app/src/main/cpp/jni/tailremote_jni.c.
 * Declared as an object so the native symbol is Java_dev_tailremote_host_rtc_RtcNative_<fn>
 * with an instance (jobject) receiver.
 */
object RtcNative {
    init {
        System.loadLibrary("tailremote_host")
    }

    external fun nativeCreate(listener: RtcListener): Long
    external fun nativeDestroy(handle: Long)
    external fun nativePreferredCodec(handle: Long, codec: String)
    external fun nativeSetTailscaleOnly(handle: Long, enabled: Boolean)
    external fun nativeSetBitrateLimits(handle: Long, minBps: Int, maxBps: Int)
    external fun nativeHandleOffer(handle: Long, offerSdp: String, hostIps: Array<String>): String?
    external fun nativeRenegotiateOffer(handle: Long, offerSdp: String, hostIps: Array<String>): String?
    external fun nativeLocalPort(handle: Long): Int
    external fun nativeSendVideoFrame(
        handle: Long,
        data: ByteArray,
        ptsUs: Long,
        keyframe: Boolean,
        sps: ByteArray?,
        pps: ByteArray?
    ): Int
    external fun nativeStats(handle: Long): String
    external fun nativeSendDataChannel(handle: Long, text: String): Int
    external fun nativeSendAudioPacket(handle: Long, opus: ByteArray, rtpTimestamp: Int): Int
    external fun nativeAudioEncoderCreate(): Long
    external fun nativeAudioEncoderEncode(encoder: Long, pcm: ShortArray, out: ByteArray): Int
    external fun nativeAudioEncoderDestroy(encoder: Long)
}
