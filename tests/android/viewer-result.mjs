// Pure helpers shared by viewer-e2e.mjs so the /p0/debug payload handling and the
// assertion building can be checked locally without an emulator/Chrome.
//
// The P0 host's `GET /p0/debug` (Router.kt) returns the P0Stats fields at the TOP LEVEL
// (offerCount, streamingSessionIds, consentRequests, ...) plus top-level `rtcStats` and
// `session`; there is no `stats` wrapper. These helpers accept the flat shape (current)
// and a `{stats: {...}}` wrapper (older/mock payloads) so a future shape change or a
// stale mock cannot silently produce undefined assertions again.

export function debugStats(debug) {
  if (!debug || typeof debug !== 'object') return {};
  return debug.stats && typeof debug.stats === 'object' ? debug.stats : debug;
}

export function streamingSessionCount(debug) {
  const ids = debugStats(debug).streamingSessionIds;
  return Array.isArray(ids) ? ids.length : 0;
}

export function debugRtcStats(debug) {
  if (!debug || typeof debug !== 'object') return '';
  if (typeof debug.rtcStats === 'string') return debug.rtcStats;
  if (debug.stats && typeof debug.stats === 'object' && typeof debug.stats.rtcStats === 'string') {
    return debug.stats.rtcStats;
  }
  return '';
}

// The P0 host paints #1060A0 = rgb(16, 96, 160).
export function isTestBlue(rgb) {
  if (!Array.isArray(rgb) || rgb.length < 3) return false;
  return Math.abs(rgb[0] - 16) <= 45 && Math.abs(rgb[1] - 96) <= 45 && Math.abs(rgb[2] - 160) <= 45;
}

export function buildViewerAssertions({ codecs, round1, round2, audio1, audio2, debug1, debug2 }) {
  const d1 = debugStats(debug1);
  const d2 = debugStats(debug2);
  const streaming1 = Array.isArray(d1.streamingSessionIds) ? d1.streamingSessionIds : [];
  const streaming2 = Array.isArray(d2.streamingSessionIds) ? d2.streamingSessionIds : [];
  const rtc2 = debugRtcStats(debug2);
  return {
    h264ReceiverSupported: codecs?.h264 === true,
    round1VideoRendered: !!(round1?.video && round1.video.width > 0 && isTestBlue(round1.bg)),
    round2VideoRendered: !!(round2?.video && round2.video.width > 0 && isTestBlue(round2.bg)),
    round1SessionStreaming: streaming1.length >= 1,
    round2SessionsAtLeast2: streaming2.length >= 2,
    round2OffersAtLeast2: (d2.offerCount ?? 0) >= 2,
    distinctSessionIds: new Set(streaming2).size >= 2,
    consentRequestsOnce: (d2.consentRequests ?? 0) === 1,
    projectionStartsOnce: (d2.projectionStarts ?? 0) === 1,
    noUnexpectedProjectionStop: (d2.projectionStops ?? 0) === 0,
    captureStillActive: d2.captureActive === true,
    framesSent: (d2.framesSent ?? 0) > 0,
    rtcConnected: /(?:^|;)connected=1(?:;|$)/.test(rtc2),
    rtcDtlsConnected: /(?:^|;)dtls=1(?:;|$)/.test(rtc2),
    rtcSctpConnected: /(?:^|;)sctp=1(?:;|$)/.test(rtc2),
    rtcFramesSent: /frames=[1-9][0-9]*(?:;|$)/.test(rtc2),
    round1AudioReceived: (audio1?.inboundAudioReports ?? 0) > 0 &&
      (audio1?.packetsReceived ?? 0) > 0 && (audio1?.bytesReceived ?? 0) > 0,
    round2AudioReceived: (audio2?.inboundAudioReports ?? 0) > 0 &&
      (audio2?.packetsReceived ?? 0) > 0 && (audio2?.bytesReceived ?? 0) > 0,
  };
}
