// Local mock/static check for the /p0/debug payload handling in viewer-e2e.mjs.
// Run: node --test tests/android/viewer-result.test.mjs
import assert from 'node:assert/strict';
import test from 'node:test';
import {
  buildViewerAssertions,
  debugRtcStats,
  debugStats,
  isTestBlue,
  streamingSessionCount,
} from './viewer-result.mjs';

// Shape copied from the real `GET /p0/debug` response captured in CI (fork.16 round 1):
// P0Stats fields are top level and `rtcStats`/`session` are top-level siblings.
const FLAT_DEBUG_1 = {
  stage: 'http_ready',
  consentRequests: 1,
  projectionStarts: 1,
  projectionStops: 0,
  offerCount: 1,
  rtcConnectedCount: 1,
  framesSent: 7,
  keyframesSent: 1,
  captureActive: true,
  captureWidth: 320,
  captureHeight: 640,
  firstKeyframeInBandSpsPps: false,
  firstKeyframeNalTypes: '5',
  spsProfileIdc: 77,
  spsConstraint: 64,
  spsLevelIdc: 50,
  answerProfileLevelId: '4d001f',
  sdpProfileLevelId: '4d001f',
  sessionsStreaming: 1,
  sessionIds: ['a2dd6efe1cb1d9b94f68cfe14382db70'],
  streamingSessionIds: ['a2dd6efe1cb1d9b94f68cfe14382db70'],
  lastError: '',
  resultsOk: false,
  resultsWritten: false,
  rtcStats:
    'connected=1;ice=1;dtls=1;sctp=1;dc=1;packets=26;bytes=26323;frames=7;keyframes=1;pli=0;fir=0;nack=0;rtx_pkts=0;rtt_ms=2.7;target_bps=4000000;avail_bps=4000000;codec=0;pt=116;rtx_pt=117;twcc_ext=4;profile=4d001f;fmtp_len=70',
  session: {
    handleActive: true,
    currentSessionId: 'a2dd6efe1cb1d9b94f68cfe14382db70',
    connected: true,
    awaitingKeyframe: false,
    streamingSessionIds: ['a2dd6efe1cb1d9b94f68cfe14382db70'],
  },
};

const FLAT_DEBUG_2 = {
  ...FLAT_DEBUG_1,
  offerCount: 2,
  rtcConnectedCount: 2,
  framesSent: 8,
  keyframesSent: 2,
  sessionsStreaming: 2,
  sessionIds: ['a2dd6efe1cb1d9b94f68cfe14382db70', '52bdccd3236366f38725aba264e90cff'],
  streamingSessionIds: ['a2dd6efe1cb1d9b94f68cfe14382db70', '52bdccd3236366f38725aba264e90cff'],
  session: {
    handleActive: true,
    currentSessionId: '52bdccd3236366f38725aba264e90cff',
    connected: true,
    awaitingKeyframe: false,
    streamingSessionIds: ['a2dd6efe1cb1d9b94f68cfe14382db70', '52bdccd3236366f38725aba264e90cff'],
  },
};

const ROUND_1 = { video: { width: 320, height: 640, currentTime: 1.39, paused: false }, bg: [15, 96, 157] };
const ROUND_2 = { video: { width: 320, height: 640, currentTime: 0.8, paused: false }, bg: [15, 96, 157] };
const AUDIO_1 = { pcs: 1, audioReceivers: 1, inboundAudioReports: 1, packetsReceived: 42, bytesReceived: 4200 };
const AUDIO_2 = { pcs: 1, audioReceivers: 1, inboundAudioReports: 1, packetsReceived: 21, bytesReceived: 2100 };
const CODECS = { h264: true };

test('flat /p0/debug shape (current host) yields all-true assertions after round 2', () => {
  const assertions = buildViewerAssertions({
    codecs: CODECS,
    round1: ROUND_1,
    round2: ROUND_2,
    audio1: AUDIO_1,
    audio2: AUDIO_2,
    debug1: FLAT_DEBUG_1,
    debug2: FLAT_DEBUG_2,
  });
  assert.deepEqual(Object.keys(assertions), [
    'h264ReceiverSupported',
    'round1VideoRendered',
    'round2VideoRendered',
    'round1SessionStreaming',
    'round2SessionsAtLeast2',
    'round2OffersAtLeast2',
    'distinctSessionIds',
    'consentRequestsOnce',
    'projectionStartsOnce',
    'noUnexpectedProjectionStop',
    'captureStillActive',
    'framesSent',
    'rtcConnected',
    'rtcDtlsConnected',
    'rtcSctpConnected',
    'rtcFramesSent',
    'round1AudioReceived',
    'round2AudioReceived',
  ]);
  assert.equal(Object.values(assertions).every(Boolean), true);
  assert.equal(debugStats(FLAT_DEBUG_2).offerCount, 2);
  assert.equal(streamingSessionCount(FLAT_DEBUG_1), 1);
  assert.equal(streamingSessionCount(FLAT_DEBUG_2), 2);
  assert.match(debugRtcStats(FLAT_DEBUG_2), /connected=1;/);
});

test('stats wrapper shape (older/mock payloads) is still accepted', () => {
  const wrapped1 = { stats: FLAT_DEBUG_1, rtcStats: FLAT_DEBUG_1.rtcStats, session: FLAT_DEBUG_1.session };
  const wrapped2 = { stats: FLAT_DEBUG_2, rtcStats: FLAT_DEBUG_2.rtcStats, session: FLAT_DEBUG_2.session };
  assert.equal(streamingSessionCount(wrapped1), 1);
  assert.equal(streamingSessionCount(wrapped2), 2);
  const assertions = buildViewerAssertions({
    codecs: CODECS,
    round1: ROUND_1,
    round2: ROUND_2,
    audio1: AUDIO_1,
    audio2: AUDIO_2,
    debug1: wrapped1,
    debug2: wrapped2,
  });
  assert.equal(Object.values(assertions).every(Boolean), true);
});

test('round-2 poll predicate sees the second session in the flat payload', () => {
  // This is the predicate viewer-e2e uses while polling for round 2 (previously it read
  // debug2.stats?.streamingSessionIds and therefore never left the loop on the real host).
  assert.equal(streamingSessionCount(FLAT_DEBUG_1) >= 2, false);
  assert.equal(streamingSessionCount(FLAT_DEBUG_2) >= 2, true);
});

test('missing/invalid debug payloads fail assertions without throwing', () => {
  const assertions = buildViewerAssertions({
    codecs: null,
    round1: null,
    round2: null,
    audio1: null,
    audio2: null,
    debug1: undefined,
    debug2: { error: 'Unknown session.' },
  });
  assert.equal(Object.values(assertions).every(Boolean), false);
  assert.equal(assertions.round2OffersAtLeast2, false);
  assert.equal(assertions.consentRequestsOnce, false);
  assert.equal(assertions.rtcConnected, false);
  assert.equal(assertions.round1AudioReceived, false);
  assert.equal(assertions.round2AudioReceived, false);
  assert.deepEqual(debugStats(null), {});
  assert.equal(debugRtcStats(null), '');
  assert.equal(streamingSessionCount(null), 0);
});

test('test-pattern colour check', () => {
  assert.equal(isTestBlue([15, 96, 157]), true);
  assert.equal(isTestBlue([16, 96, 160]), true);
  assert.equal(isTestBlue([200, 200, 200]), false);
  assert.equal(isTestBlue(null), false);
});

test('viewer audio assertions require received packets and bytes in both rounds', () => {
  const assertions = buildViewerAssertions({
    codecs: CODECS,
    round1: ROUND_1,
    round2: ROUND_2,
    // A negotiated audio receiver with no RTP must not satisfy the assertion.
    audio1: { pcs: 1, audioReceivers: 1, inboundAudioReports: 1, packetsReceived: 0, bytesReceived: 0 },
    audio2: AUDIO_2,
    debug1: FLAT_DEBUG_1,
    debug2: FLAT_DEBUG_2,
  });
  assert.equal(assertions.round1AudioReceived, false);
  assert.equal(assertions.round2AudioReceived, true);
});
