/*
 * Focused TailOpus check for the Android host audio path.
 * Verifies the 48 kHz stereo PCM16 -> 20 ms (960 frames) Opus packet contract that
 * JNI's nativeAudioEncoderEncode relies on. Run on the emulator by the existing
 * build-native-tests.sh / run-emulator-tests*.sh pipeline.
 */
#include "TailOpus.h"

#include <math.h>
#include <stdint.h>
#include <stdio.h>

int main(void)
{
    TailOpusEncoder *st = tailopus_create(48000, 2, 128000);
    if (!st) {
        fprintf(stderr, "tailopus_create(48000,2,128000) returned NULL\n");
        return 1;
    }

    int16_t pcm[1920];
    uint8_t packet[1400];
    for (int i = 0; i < 1920; i++) {
        pcm[i] = 0;
    }

    /* A silent 20 ms stereo frame still produces a valid Opus packet. */
    int n = tailopus_encode_i16(st, pcm, 960, packet, (int)sizeof(packet));
    if (n < 1 || n > 1200) {
        fprintf(stderr, "silence encode length=%d (expected 1..1200)\n", n);
        tailopus_destroy(st);
        return 2;
    }
    if (packet[0] != 0xFC) {
        fprintf(stderr, "silence TOC=0x%02x (expected 0xFC)\n", packet[0]);
        tailopus_destroy(st);
        return 3;
    }
    int silence_len = n;

    /* A 440 Hz stereo tone at 20% full scale must fit the 1200-byte audio ring payload. */
    const double pi = 3.14159265358979323846;
    for (int i = 0; i < 960; i++) {
        double sample = sin(2.0 * pi * 440.0 * (double)i / 48000.0) * 0.2 * 32767.0;
        int16_t s = (int16_t)sample;
        pcm[i * 2] = s;
        pcm[i * 2 + 1] = s;
    }
    n = tailopus_encode_i16(st, pcm, 960, packet, (int)sizeof(packet));
    if (n < 1 || n > 1200) {
        fprintf(stderr, "tone encode length=%d (expected 1..1200)\n", n);
        tailopus_destroy(st);
        return 4;
    }
    if (packet[0] != 0xFC) {
        fprintf(stderr, "tone TOC=0x%02x (expected 0xFC)\n", packet[0]);
        tailopus_destroy(st);
        return 5;
    }
    int tone_len = n;

    /* Wrong format parameters must be rejected rather than producing garbage. */
    if (tailopus_create(44100, 2, 128000) != NULL ||
        tailopus_create(48000, 1, 128000) != NULL) {
        fprintf(stderr, "tailopus_create accepted an unsupported format\n");
        tailopus_destroy(st);
        return 6;
    }
    n = tailopus_encode_i16(st, pcm, 480, packet, (int)sizeof(packet));
    if (n >= 0) {
        fprintf(stderr, "tailopus_encode_i16 accepted frame_size=480 (rc=%d)\n", n);
        tailopus_destroy(st);
        return 7;
    }

    tailopus_destroy(st);
    printf("test_tailopus PASS silence_len=%d tone_len=%d toc=0xFC\n", silence_len, tone_len);
    return 0;
}
