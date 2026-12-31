// Local unit tests for the P1 viewer helpers (no emulator/Chrome needed).
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  approvalVisible,
  buildViewerAssertionsP1,
  debugAuthPending,
  debugConnectedSessions,
  debugLiveSessions,
  debugStats,
  debugTrustedDevices,
  deniedMessageShown,
  framesContinued,
  isLandscape,
  isPortrait,
  isSixLetterCode,
  spsProfileLevelId,
  videoReady,
} from './viewer-result-p1.mjs';

const snap = (over = {}) => ({
  video: { width: 576, height: 1280, currentTime: 5, readyState: 4, paused: false },
  frame: { mean: 42, variance: 120 },
  approval: { authFormVisible: false, codeVisible: false, code: '', errorVisible: false, errorText: '' },
  ...over,
});

test('approval overlay requires a visible 6-letter code', () => {
  const base = snap({ approval: { authFormVisible: true, codeVisible: true, code: 'QWERTY', errorVisible: false, errorText: '' } });
  assert.equal(isSixLetterCode('QWERTY'), true);
  assert.equal(isSixLetterCode('qwerty'), false);
  assert.equal(isSixLetterCode('QWERT'), false);
  assert.equal(isSixLetterCode('QWERTY1'), false);
  assert.equal(isSixLetterCode(''), false);
  assert.equal(approvalVisible(base), true);
  assert.equal(approvalVisible(snap({ approval: { ...base.approval, codeVisible: false } })), false);
  assert.equal(approvalVisible(snap({ approval: { ...base.approval, code: 'bad' } })), false);
  assert.equal(approvalVisible(snap({ approval: { ...base.approval, authFormVisible: false } })), false);
  assert.equal(approvalVisible(null), false);
});

test('videoReady rejects black/secure-redacted frames and requires playback', () => {
  assert.equal(videoReady(snap()), true);
  assert.equal(videoReady(snap({ frame: { mean: 0, variance: 0 } })), false);
  assert.equal(videoReady(snap({ frame: { mean: 40, variance: 2 } })), false);
  assert.equal(videoReady(snap({ video: { width: 0, height: 0, currentTime: 5, readyState: 4 } })), false);
  assert.equal(videoReady(snap({ video: { width: 576, height: 1280, currentTime: 0.2, readyState: 4 } })), false);
  assert.equal(videoReady(snap({ video: { width: 576, height: 1280, currentTime: 5, readyState: 1 } })), false);
});

test('orientation and frame advance checks', () => {
  assert.equal(isLandscape(snap({ video: { width: 1280, height: 576 } })), true);
  assert.equal(isLandscape(snap()), false);
  assert.equal(isPortrait(snap()), true);
  assert.equal(isPortrait(snap({ video: { width: 1280, height: 576 } })), false);
  assert.equal(framesContinued(snap({ video: { currentTime: 5 } }), snap({ video: { currentTime: 6 } })), true);
  assert.equal(framesContinued(snap({ video: { currentTime: 5 } }), snap({ video: { currentTime: 5.1 } })), false);
  assert.equal(framesContinued(null, snap()), false);
});

test('denied message comes from the auth error panel', () => {
  assert.equal(deniedMessageShown(snap({ approval: { authFormVisible: true, errorVisible: true, errorText: 'The host denied access.' } })), true);
  assert.equal(deniedMessageShown(snap({ approval: { authFormVisible: true, errorVisible: false, errorText: 'The host denied access.' } })), false);
  assert.equal(deniedMessageShown(snap({ approval: { authFormVisible: true, errorVisible: true, errorText: 'Waiting for host approval…' } })), false);
});

test('debug payload helpers accept flat and wrapped shapes', () => {
  const flat = { authPending: 2, authDevices: 1, session: { sessions: [{ connected: true }, { connected: false }] } };
  assert.equal(debugStats(flat), flat);
  assert.equal(debugAuthPending(flat), 2);
  assert.equal(debugTrustedDevices(flat), 1);
  assert.equal(debugLiveSessions(flat).length, 2);
  assert.equal(debugConnectedSessions(flat), 1);
  const wrapped = { stats: { pendingApprovalCount: 1, trustedDeviceCount: 0 }, session: { sessions: [{ connected: true }] } };
  assert.equal(debugAuthPending(wrapped), 1);
  assert.equal(debugTrustedDevices(wrapped), 0);
  assert.equal(debugConnectedSessions(wrapped), 1);
  assert.equal(debugAuthPending(null), 0);
  assert.equal(debugConnectedSessions({}), 0);
});

test('spsProfileLevelId maps SPS triple to 6-hex profile-level-id', () => {
  assert.equal(spsProfileLevelId({ spsProfileIdc: 77, spsConstraint: 64, spsLevelIdc: 50 }), '4d4032');
  assert.equal(spsProfileLevelId({ spsProfileIdc: 77, spsConstraint: 0, spsLevelIdc: 31 }), '4d001f');
  assert.equal(spsProfileLevelId({ spsProfileIdc: -1, spsConstraint: 64, spsLevelIdc: 50 }), null);
  assert.equal(spsProfileLevelId({}), null);
  assert.equal(spsProfileLevelId(null), null);
});

test('buildViewerAssertionsP1 requires all evidence for a pass', () => {
  const approval = snap({
    approval: { authFormVisible: true, codeVisible: true, code: 'QWERTY', errorVisible: false, errorText: '' },
  });
  const video = snap();
  const deniedSnap = snap({
    approval: { authFormVisible: true, codeVisible: false, code: '', errorVisible: true, errorText: 'The host denied access.' },
  });
  const debug = {
    consentRequests: 1,
    projectionStops: 0,
    captureResizes: 2,
    framesSent: 100,
    keyframesSent: 10,
    captureActive: true,
    answerProfileLevelId: '4d4032',
    sdpProfileLevelId: '4d001f',
    spsProfileIdc: 77,
    spsConstraint: 64,
    spsLevelIdc: 50,
    authPending: 1,
    authDevices: 1,
    session: { sessions: [{ connected: true }, { connected: true }] },
  };
  const phases = {
    allowOnce: { approval, video },
    alwaysTrust: { approval, video },
    persistentReload: { approvalSeen: false, video, debug: { ...debug, authDevices: 1 } },
    multiSession: { page1Video: video, page2Video: video, debug },
    rotationLandscape: { page1Video: snap({ video: { width: 1280, height: 576, currentTime: 5, readyState: 4 } }), page2Video: snap({ video: { width: 1280, height: 576, currentTime: 5, readyState: 4 } }), page1Later: snap({ video: { width: 1280, height: 576, currentTime: 6, readyState: 4 } }) },
    rotationPortrait: { page1Video: snap({ video: { width: 576, height: 1280, currentTime: 7, readyState: 4 } }), page2Video: snap({ video: { width: 576, height: 1280, currentTime: 7, readyState: 4 } }), page1Later: snap({ video: { width: 576, height: 1280, currentTime: 8, readyState: 4 } }), debug },
    revokeApproval: { approval, debug: { ...debug, authDevices: 0, authPending: 0 } },
    denied: { snapshot: deniedSnap, authInfoStatus: 403, authInfoBody: '{"error":"Denied.","denied":true}', debug: { ...debug, authDevices: 0, authPending: 2 } },
  };
  const a = buildViewerAssertionsP1({ codecs: { h264: true }, phases, finalDebug: { ...debug, authPending: 0 } });
  for (const [k, v] of Object.entries(a)) assert.equal(v, true, `expected ${k} true`);
  const bad = buildViewerAssertionsP1({ codecs: { h264: false }, phases, finalDebug: { ...debug, answerProfileLevelId: '4d001f' } });
  assert.equal(bad.h264ReceiverSupported, false);
  assert.equal(bad.h264AnswerProfileAlignedToSps, false);
  assert.equal(bad.allowOnceApprovalShown, true);
  const leaky = buildViewerAssertionsP1({ codecs: { h264: true }, phases: { ...phases, persistentReload: { approvalSeen: false, video, debug: debug } }, finalDebug: debug });
  assert.equal(leaky.persistentReloadTrusted, true);
  const noCode = buildViewerAssertionsP1({ codecs: { h264: true }, phases: { ...phases, allowOnce: { approval: snap(), video } }, finalDebug: debug });
  assert.equal(noCode.allowOnceApprovalShown, false);
});
