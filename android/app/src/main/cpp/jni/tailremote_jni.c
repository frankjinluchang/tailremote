/*
 * Thin JNI bridge between the Kotlin P0 host app and the existing tailrtc C engine.
 *
 * The bridge owns one tailrtc_t per handle and forwards the engine callbacks
 * (invoked on tailrtc's I/O thread) back to a Kotlin RtcListener. It performs no
 * media work of its own: Kotlin supplies Annex-B H.264 access units together with
 * raw (start-code-less) SPS/PPS NAL units and the engine handles SDP, ICE, DTLS,
 * SRTP, RTP packetization, congestion control and datachannels.
 */
#include <jni.h>
#include <android/log.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tailrtc.h"
#include "TailOpus.h"

#define TAG "TailRemote"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, TAG, __VA_ARGS__)

typedef struct p0_rtc {
    tailrtc_t *rtc;
    JavaVM *vm;
    jobject listener;
    jmethodID mid_connected;
    jmethodID mid_disconnected;
    jmethodID mid_keyframe;
    jmethodID mid_bitrate;
    jmethodID mid_dc_open;
    jmethodID mid_dc_message;
} p0_rtc_t;

static JavaVM *g_vm = NULL;

static JNIEnv *p0_get_env(p0_rtc_t *p)
{
    if (!p || !p->vm) {
        return NULL;
    }
    JNIEnv *env = NULL;
    jint rc = (*p->vm)->GetEnv(p->vm, (void **)&env, JNI_VERSION_1_6);
    if (rc == JNI_EDETACHED) {
        if ((*p->vm)->AttachCurrentThreadAsDaemon(p->vm, &env, NULL) != JNI_OK) {
            return NULL;
        }
    } else if (rc != JNI_OK) {
        return NULL;
    }
    return env;
}

static void p0_clear_exc(JNIEnv *env)
{
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
    }
}

static void p0_on_connected(void *user_data)
{
    p0_rtc_t *p = (p0_rtc_t *)user_data;
    JNIEnv *env = p0_get_env(p);
    if (!env || !p->listener || !p->mid_connected) {
        return;
    }
    (*env)->CallVoidMethod(env, p->listener, p->mid_connected);
    p0_clear_exc(env);
    LOGI("jni on_connected");
}

static void p0_on_disconnected(void *user_data)
{
    p0_rtc_t *p = (p0_rtc_t *)user_data;
    JNIEnv *env = p0_get_env(p);
    if (!env || !p->listener || !p->mid_disconnected) {
        return;
    }
    (*env)->CallVoidMethod(env, p->listener, p->mid_disconnected);
    p0_clear_exc(env);
    LOGI("jni on_disconnected");
}

static void p0_on_request_keyframe(void *user_data)
{
    p0_rtc_t *p = (p0_rtc_t *)user_data;
    JNIEnv *env = p0_get_env(p);
    if (!env || !p->listener || !p->mid_keyframe) {
        return;
    }
    (*env)->CallVoidMethod(env, p->listener, p->mid_keyframe);
    p0_clear_exc(env);
}

static void p0_on_target_bitrate(void *user_data, uint32_t bitrate_bps)
{
    p0_rtc_t *p = (p0_rtc_t *)user_data;
    JNIEnv *env = p0_get_env(p);
    if (!env || !p->listener || !p->mid_bitrate) {
        return;
    }
    (*env)->CallVoidMethod(env, p->listener, p->mid_bitrate, (jint)bitrate_bps);
    p0_clear_exc(env);
}

static void p0_on_datachannel_open(void *user_data, const char *label)
{
    p0_rtc_t *p = (p0_rtc_t *)user_data;
    JNIEnv *env = p0_get_env(p);
    if (!env || !p->listener || !p->mid_dc_open) {
        return;
    }
    jstring jlabel = (*env)->NewStringUTF(env, label ? label : "");
    if (!jlabel) {
        p0_clear_exc(env);
        return;
    }
    (*env)->CallVoidMethod(env, p->listener, p->mid_dc_open, jlabel);
    p0_clear_exc(env);
    (*env)->DeleteLocalRef(env, jlabel);
}

static void p0_on_datachannel_message(void *user_data, const uint8_t *data, size_t len)
{
    p0_rtc_t *p = (p0_rtc_t *)user_data;
    JNIEnv *env = p0_get_env(p);
    if (!env || !p->listener || !p->mid_dc_message) {
        return;
    }
    jbyteArray arr = (*env)->NewByteArray(env, (jsize)len);
    if (!arr) {
        p0_clear_exc(env);
        return;
    }
    if (len > 0 && data) {
        (*env)->SetByteArrayRegion(env, arr, 0, (jsize)len, (const jbyte *)data);
    }
    (*env)->CallVoidMethod(env, p->listener, p->mid_dc_message, arr);
    p0_clear_exc(env);
    (*env)->DeleteLocalRef(env, arr);
}

static p0_rtc_t *p0_from_handle(jlong handle)
{
    return (p0_rtc_t *)(intptr_t)handle;
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved)
{
    (void)reserved;
    g_vm = vm;
    JNIEnv *env = NULL;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) {
        return JNI_ERR;
    }
    LOGI("tailremote_host JNI loaded");
    return JNI_VERSION_1_6;
}

JNIEXPORT jlong JNICALL
Java_dev_tailremote_host_rtc_RtcNative_nativeCreate(JNIEnv *env, jobject thiz, jobject listener)
{
    (void)thiz;
    if (!listener) {
        return 0;
    }
    p0_rtc_t *p = (p0_rtc_t *)calloc(1, sizeof(*p));
    if (!p) {
        return 0;
    }
    if (g_vm) {
        p->vm = g_vm;
    } else if ((*env)->GetJavaVM(env, &p->vm) != JNI_OK) {
        free(p);
        return 0;
    }

    jclass cls = (*env)->GetObjectClass(env, listener);
    if (!cls) {
        p0_clear_exc(env);
        free(p);
        return 0;
    }
    p->mid_connected = (*env)->GetMethodID(env, cls, "onRtcConnected", "()V");
    p->mid_disconnected = (*env)->GetMethodID(env, cls, "onRtcDisconnected", "()V");
    p->mid_keyframe = (*env)->GetMethodID(env, cls, "onRtcKeyframeRequest", "()V");
    p->mid_bitrate = (*env)->GetMethodID(env, cls, "onRtcTargetBitrate", "(I)V");
    p->mid_dc_open = (*env)->GetMethodID(env, cls, "onRtcDataChannelOpen", "(Ljava/lang/String;)V");
    p->mid_dc_message = (*env)->GetMethodID(env, cls, "onRtcDataChannelMessage", "([B)V");
    (*env)->DeleteLocalRef(env, cls);
    if ((*env)->ExceptionCheck(env) || !p->mid_connected || !p->mid_disconnected ||
        !p->mid_keyframe || !p->mid_bitrate || !p->mid_dc_open || !p->mid_dc_message) {
        p0_clear_exc(env);
        LOGE("nativeCreate: RtcListener methods not found");
        free(p);
        return 0;
    }
    p->listener = (*env)->NewGlobalRef(env, listener);
    if (!p->listener) {
        p0_clear_exc(env);
        free(p);
        return 0;
    }

    tailrtc_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.user_data = p;
    cfg.on_connected = p0_on_connected;
    cfg.on_disconnected = p0_on_disconnected;
    cfg.on_request_keyframe = p0_on_request_keyframe;
    cfg.on_target_bitrate = p0_on_target_bitrate;
    cfg.on_datachannel_open = p0_on_datachannel_open;
    cfg.on_datachannel_message = p0_on_datachannel_message;
    cfg.min_bitrate_bps = 300000u;
    cfg.max_bitrate_bps = 6000000u;
    cfg.mtu = 1200;
    cfg.tailscale_only = 0;

    p->rtc = tailrtc_create(&cfg);
    if (!p->rtc) {
        LOGE("nativeCreate: tailrtc_create failed");
        (*env)->DeleteGlobalRef(env, p->listener);
        free(p);
        return 0;
    }
    LOGI("nativeCreate handle=%p", (void *)p);
    return (jlong)(intptr_t)p;
}

JNIEXPORT void JNICALL
Java_dev_tailremote_host_rtc_RtcNative_nativeDestroy(JNIEnv *env, jobject thiz, jlong handle)
{
    (void)thiz;
    p0_rtc_t *p = p0_from_handle(handle);
    if (!p) {
        return;
    }
    if (p->rtc) {
        tailrtc_destroy(p->rtc);
        p->rtc = NULL;
    }
    if (p->listener) {
        (*env)->DeleteGlobalRef(env, p->listener);
        p->listener = NULL;
    }
    free(p);
}

JNIEXPORT void JNICALL
Java_dev_tailremote_host_rtc_RtcNative_nativePreferredCodec(JNIEnv *env, jobject thiz, jlong handle,
                                                            jstring codec)
{
    (void)thiz;
    p0_rtc_t *p = p0_from_handle(handle);
    if (!p || !p->rtc || !codec) {
        return;
    }
    const char *c = (*env)->GetStringUTFChars(env, codec, NULL);
    if (!c) {
        p0_clear_exc(env);
        return;
    }
    tailrtc_set_preferred_codec(p->rtc, c);
    (*env)->ReleaseStringUTFChars(env, codec, c);
}

JNIEXPORT void JNICALL
Java_dev_tailremote_host_rtc_RtcNative_nativeSetTailscaleOnly(JNIEnv *env, jobject thiz, jlong handle,
                                                              jboolean enabled)
{
    (void)env;
    (void)thiz;
    p0_rtc_t *p = p0_from_handle(handle);
    if (!p || !p->rtc) {
        return;
    }
    tailrtc_set_tailscale_only(p->rtc, enabled ? 1 : 0);
}

JNIEXPORT void JNICALL
Java_dev_tailremote_host_rtc_RtcNative_nativeSetBitrateLimits(JNIEnv *env, jobject thiz, jlong handle,
                                                              jint min_bps, jint max_bps)
{
    (void)env;
    (void)thiz;
    p0_rtc_t *p = p0_from_handle(handle);
    if (!p || !p->rtc) {
        return;
    }
    tailrtc_set_bitrate_limits(p->rtc, (uint32_t)(min_bps < 0 ? 0 : min_bps),
                               (uint32_t)(max_bps < 0 ? 0 : max_bps));
}

JNIEXPORT jint JNICALL
Java_dev_tailremote_host_rtc_RtcNative_nativeLocalPort(JNIEnv *env, jobject thiz, jlong handle)
{
    (void)env;
    (void)thiz;
    p0_rtc_t *p = p0_from_handle(handle);
    if (!p || !p->rtc) {
        return 0;
    }
    return (jint)tailrtc_local_port(p->rtc);
}

JNIEXPORT jstring JNICALL
Java_dev_tailremote_host_rtc_RtcNative_nativeHandleOffer(JNIEnv *env, jobject thiz, jlong handle,
                                                         jstring offer_sdp, jobjectArray host_ips)
{
    (void)thiz;
    p0_rtc_t *p = p0_from_handle(handle);
    if (!p || !p->rtc || !offer_sdp) {
        return NULL;
    }
    const char *offer = (*env)->GetStringUTFChars(env, offer_sdp, NULL);
    if (!offer) {
        p0_clear_exc(env);
        return NULL;
    }

    const char *ips[8];
    char ipbuf[8][64];
    size_t ipc = 0;
    if (host_ips) {
        jsize n = (*env)->GetArrayLength(env, host_ips);
        if (n > 8) {
            n = 8;
        }
        for (jsize i = 0; i < n; i++) {
            jstring s = (jstring)(*env)->GetObjectArrayElement(env, host_ips, i);
            if (!s) {
                p0_clear_exc(env);
                continue;
            }
            const char *u = (*env)->GetStringUTFChars(env, s, NULL);
            if (u) {
                snprintf(ipbuf[ipc], sizeof(ipbuf[ipc]), "%s", u);
                ips[ipc] = ipbuf[ipc];
                ipc++;
                (*env)->ReleaseStringUTFChars(env, s, u);
            } else {
                p0_clear_exc(env);
            }
            (*env)->DeleteLocalRef(env, s);
        }
    }
    if (ipc == 0) {
        snprintf(ipbuf[0], sizeof(ipbuf[0]), "127.0.0.1");
        ips[0] = ipbuf[0];
        ipc = 1;
    }

    char answer[16384];
    answer[0] = '\0';
    int rc = tailrtc_handle_offer(p->rtc, offer, ips, ipc, answer, sizeof(answer));
    (*env)->ReleaseStringUTFChars(env, offer_sdp, offer);
    if (rc != 0) {
        LOGE("nativeHandleOffer: tailrtc_handle_offer rc=%d ips=%zu", rc, ipc);
        return NULL;
    }
    jstring out = (*env)->NewStringUTF(env, answer);
    if (!out) {
        p0_clear_exc(env);
    }
    return out;
}

JNIEXPORT jstring JNICALL
Java_dev_tailremote_host_rtc_RtcNative_nativeRenegotiateOffer(JNIEnv *env, jobject thiz,
                                                               jlong handle, jstring offer_sdp,
                                                               jobjectArray host_ips)
{
    (void)thiz;
    p0_rtc_t *p = p0_from_handle(handle);
    if (!p || !p->rtc || !offer_sdp) {
        return NULL;
    }
    const char *offer = (*env)->GetStringUTFChars(env, offer_sdp, NULL);
    if (!offer) {
        p0_clear_exc(env);
        return NULL;
    }

    const char *ips[8];
    char ipbuf[8][64];
    size_t ipc = 0;
    if (host_ips) {
        jsize n = (*env)->GetArrayLength(env, host_ips);
        if (n > 8) {
            n = 8;
        }
        for (jsize i = 0; i < n; i++) {
            jstring s = (jstring)(*env)->GetObjectArrayElement(env, host_ips, i);
            if (!s) {
                p0_clear_exc(env);
                continue;
            }
            const char *u = (*env)->GetStringUTFChars(env, s, NULL);
            if (u) {
                snprintf(ipbuf[ipc], sizeof(ipbuf[ipc]), "%s", u);
                ips[ipc] = ipbuf[ipc];
                ipc++;
                (*env)->ReleaseStringUTFChars(env, s, u);
            } else {
                p0_clear_exc(env);
            }
            (*env)->DeleteLocalRef(env, s);
        }
    }
    if (ipc == 0) {
        snprintf(ipbuf[0], sizeof(ipbuf[0]), "127.0.0.1");
        ips[0] = ipbuf[0];
        ipc = 1;
    }

    char answer[16384];
    answer[0] = '\0';
    int rc = tailrtc_renegotiate_offer(p->rtc, offer, ips, ipc, answer, sizeof(answer));
    (*env)->ReleaseStringUTFChars(env, offer_sdp, offer);
    if (rc != 0) {
        LOGE("nativeRenegotiateOffer: tailrtc_renegotiate_offer rc=%d ips=%zu", rc, ipc);
        return NULL;
    }
    jstring out = (*env)->NewStringUTF(env, answer);
    if (!out) {
        p0_clear_exc(env);
    }
    return out;
}

JNIEXPORT jint JNICALL
Java_dev_tailremote_host_rtc_RtcNative_nativeSendAudioPacket(JNIEnv *env, jobject thiz,
                                                             jlong handle, jbyteArray opus,
                                                             jint rtp_timestamp)
{
    (void)thiz;
    p0_rtc_t *p = p0_from_handle(handle);
    if (!p || !p->rtc || !opus) {
        return -1;
    }
    jsize len = (*env)->GetArrayLength(env, opus);
    if (len < 1 || len > 1200) {
        return -1;
    }
    jbyte *bytes = (*env)->GetByteArrayElements(env, opus, NULL);
    if (!bytes) {
        p0_clear_exc(env);
        return -1;
    }
    int rc = tailrtc_send_audio_packet(p->rtc, (const uint8_t *)bytes, (size_t)len,
                                       (uint32_t)rtp_timestamp);
    (*env)->ReleaseByteArrayElements(env, opus, bytes, JNI_ABORT);
    /*
     * tailrtc_send_audio_packet() returns 0 on success and a negative error code on
     * failure (see tailrtc.h). The Kotlin session manager treats a positive result as
     * "accepted" and counts non-positive results as drops, so translate the documented
     * success value to 1 here. The engine also returns 0 when the transport is not
     * connected or audio is not enabled; SessionManager only calls this for an active,
     * negotiated session, so that should only happen in a disconnect race.
     */
    return rc == 0 ? 1 : (jint)rc;
}

JNIEXPORT jlong JNICALL
Java_dev_tailremote_host_rtc_RtcNative_nativeAudioEncoderCreate(JNIEnv *env, jobject thiz)
{
    (void)env;
    (void)thiz;
    TailOpusEncoder *st = tailopus_create(48000, 2, 128000);
    return (jlong)(intptr_t)st;
}

JNIEXPORT jint JNICALL
Java_dev_tailremote_host_rtc_RtcNative_nativeAudioEncoderEncode(JNIEnv *env, jobject thiz,
                                                                jlong encoder,
                                                                jshortArray pcm,
                                                                jbyteArray out)
{
    (void)thiz;
    TailOpusEncoder *st = (TailOpusEncoder *)(intptr_t)encoder;
    if (!st || !pcm || !out) {
        return -1;
    }
    jsize pcm_len = (*env)->GetArrayLength(env, pcm);
    jsize out_len = (*env)->GetArrayLength(env, out);
    if (pcm_len != 1920 || out_len < 4) {
        return -1;
    }
    if (out_len > 1200) {
        out_len = 1200;
    }
    int16_t samples[1920];
    (*env)->GetShortArrayRegion(env, pcm, 0, 1920, samples);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        return -1;
    }
    uint8_t packet[1200];
    int rc = tailopus_encode_i16(st, samples, 960, packet, (int)out_len);
    if (rc <= 0 || rc > out_len) {
        return -1;
    }
    (*env)->SetByteArrayRegion(env, out, 0, (jsize)rc, (const jbyte *)packet);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        return -1;
    }
    return (jint)rc;
}

JNIEXPORT void JNICALL
Java_dev_tailremote_host_rtc_RtcNative_nativeAudioEncoderDestroy(JNIEnv *env, jobject thiz,
                                                                 jlong encoder)
{
    (void)env;
    (void)thiz;
    TailOpusEncoder *st = (TailOpusEncoder *)(intptr_t)encoder;
    if (st) {
        tailopus_destroy(st);
    }
}

JNIEXPORT jint JNICALL
Java_dev_tailremote_host_rtc_RtcNative_nativeSendVideoFrame(JNIEnv *env, jobject thiz, jlong handle,
                                                            jbyteArray data, jlong pts_us,
                                                            jboolean keyframe, jbyteArray sps,
                                                            jbyteArray pps)
{
    (void)thiz;
    p0_rtc_t *p = p0_from_handle(handle);
    if (!p || !p->rtc || !data) {
        return -1;
    }
    jsize len = (*env)->GetArrayLength(env, data);
    if (len <= 0) {
        return -1;
    }
    jbyte *bytes = (*env)->GetByteArrayElements(env, data, NULL);
    if (!bytes) {
        p0_clear_exc(env);
        return -1;
    }

    jbyte *sps_bytes = NULL;
    jbyte *pps_bytes = NULL;
    jsize sps_len = 0;
    jsize pps_len = 0;
    if (sps) {
        sps_len = (*env)->GetArrayLength(env, sps);
        if (sps_len > 0) {
            sps_bytes = (*env)->GetByteArrayElements(env, sps, NULL);
        }
    }
    if (pps) {
        pps_len = (*env)->GetArrayLength(env, pps);
        if (pps_len > 0) {
            pps_bytes = (*env)->GetByteArrayElements(env, pps, NULL);
        }
    }

    tailrtc_video_frame_t frame;
    memset(&frame, 0, sizeof(frame));
    frame.codec = TAILRTC_CODEC_H264;
    frame.data = (const uint8_t *)bytes;
    frame.len = (size_t)len;
    frame.is_avcc = 0;
    uint64_t ts_us = pts_us < 0 ? 0u : (uint64_t)pts_us;
    frame.rtp_timestamp_90khz = (uint32_t)((ts_us * 90ull) / 1000ull);
    frame.is_keyframe = keyframe ? 1 : 0;
    if (sps_bytes && pps_bytes && sps_len > 0 && pps_len > 0) {
        frame.sps = (const uint8_t *)sps_bytes;
        frame.sps_len = (size_t)sps_len;
        frame.pps = (const uint8_t *)pps_bytes;
        frame.pps_len = (size_t)pps_len;
    }

    int rc = tailrtc_send_video_frame_ex(p->rtc, &frame);

    if (pps_bytes) {
        (*env)->ReleaseByteArrayElements(env, pps, pps_bytes, JNI_ABORT);
    }
    if (sps_bytes) {
        (*env)->ReleaseByteArrayElements(env, sps, sps_bytes, JNI_ABORT);
    }
    (*env)->ReleaseByteArrayElements(env, data, bytes, JNI_ABORT);
    return (jint)rc;
}

JNIEXPORT jstring JNICALL
Java_dev_tailremote_host_rtc_RtcNative_nativeStats(JNIEnv *env, jobject thiz, jlong handle)
{
    (void)thiz;
    p0_rtc_t *p = p0_from_handle(handle);
    tailrtc_stats_t st;
    memset(&st, 0, sizeof(st));
    if (p && p->rtc) {
        tailrtc_get_stats(p->rtc, &st);
    }
    char buf[1280];
    snprintf(buf, sizeof(buf),
             "connected=%d;ice=%d;dtls=%d;sctp=%d;dc=%d;packets=%llu;bytes=%llu;frames=%llu;"
             "keyframes=%llu;pli=%llu;fir=%llu;nack=%llu;rtx_pkts=%llu;rtt_ms=%.1f;"
             "target_bps=%u;avail_bps=%u;codec=%d;pt=%u;rtx_pt=%u;twcc_ext=%u;"
             "profile=%s;fmtp_len=%u;audio_enabled=%d;audio_pt=%u;audio_stereo=%d;"
             "audio_pkts=%llu;audio_bytes=%llu",
             st.connected, st.ice_connected, st.dtls_connected, st.sctp_connected,
             st.datachannel_open, (unsigned long long)st.packets_sent,
             (unsigned long long)st.bytes_sent, (unsigned long long)st.frames_sent,
             (unsigned long long)st.keyframes_sent, (unsigned long long)st.pli_count,
             (unsigned long long)st.fir_count, (unsigned long long)st.nack_count,
             (unsigned long long)st.retransmitted_packets_sent, st.rtt_ms,
             (unsigned)st.target_bitrate_bps, (unsigned)st.available_outgoing_bitrate_bps,
             (int)st.negotiated_codec, (unsigned)st.negotiated_video_pt,
             (unsigned)st.negotiated_rtx_pt, (unsigned)st.negotiated_twcc_ext_id,
             st.negotiated_profile_level_id, (unsigned)strlen(st.negotiated_fmtp),
             st.audio_enabled, (unsigned)st.negotiated_audio_pt, st.audio_stereo,
             (unsigned long long)st.audio_packets_sent,
             (unsigned long long)st.audio_bytes_sent);
    jstring out = (*env)->NewStringUTF(env, buf);
    if (!out) {
        p0_clear_exc(env);
    }
    return out;
}

JNIEXPORT jint JNICALL
Java_dev_tailremote_host_rtc_RtcNative_nativeSendDataChannel(JNIEnv *env, jobject thiz, jlong handle,
                                                             jstring text)
{
    (void)thiz;
    p0_rtc_t *p = p0_from_handle(handle);
    if (!p || !p->rtc || !text) {
        return -1;
    }
    const char *s = (*env)->GetStringUTFChars(env, text, NULL);
    if (!s) {
        p0_clear_exc(env);
        return -1;
    }
    jsize len = (*env)->GetStringUTFLength(env, text);
    int rc = tailrtc_send_datachannel(p->rtc, s, (size_t)len);
    (*env)->ReleaseStringUTFChars(env, text, s);
    return (jint)rc;
}
