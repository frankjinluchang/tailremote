// Local unit tests for the P1 viewer helpers (no emulator/Chrome needed).
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  approvalVisible,
  buildContextCookieParams,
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
  multiSessionFailureDetail,
  spsProfileLevelId,
  TRUSTED_COOKIE_NAME,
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

test('isolated context copies only the trusted session cookie', () => {
  assert.equal(TRUSTED_COOKIE_NAME, 'tr_sess');
  const cookies = [
    { name: 'other', value: 'x', domain: '127.0.0.1', path: '/' },
    { name: 'tr_sess', value: 'abc', domain: '127.0.0.1', path: '/', secure: true, httpOnly: true, sameSite: 'Strict', expires: 1700000000, session: false },
    { name: 'tr_sess', value: '', domain: '127.0.0.1', path: '/' },
  ];
  assert.deepEqual(buildContextCookieParams(cookies, 'https://127.0.0.1:17444/'), [
    { name: 'tr_sess', value: 'abc', url: 'https://127.0.0.1:17444/', path: '/', secure: true, httpOnly: true, sameSite: 'Strict', expires: 1700000000 },
  ]);
  // Session cookie without an expiry: omit expires (Chrome rejects an invalid one).
  assert.deepEqual(buildContextCookieParams([{ name: 'tr_sess', value: 'v', path: '/', sameSite: 'Lax' }], 'https://h/'), [
    { name: 'tr_sess', value: 'v', url: 'https://h/', path: '/', secure: true, httpOnly: false, sameSite: 'Lax' },
  ]);
  assert.deepEqual(buildContextCookieParams(undefined, 'https://h/'), []);
  assert.deepEqual(buildContextCookieParams(cookies, 'not a url'), []);
  assert.deepEqual(buildContextCookieParams([{ name: 'tr_sess', value: 'v' }], 'ftp://h/'), []);
});

test('multi-session failure detail includes offers/live/connected and page state', () => {
  const debug = {
    offerCount: 4,
    authPending: 1,
    authDevices: 1,
    session: {
      sessions: [
        { id: 'a'.repeat(32), connected: false, relaySlot: 0, awaitingKeyframe: true },
        { id: 'b'.repeat(32), connected: true, relaySlot: 1, awaitingKeyframe: false },
      ],
    },
  };
  const page2 = snap({ approval: { authFormVisible: true, codeVisible: true, code: 'QWERTY', errorVisible: false, errorText: '' } });
  const detail = multiSessionFailureDetail({
    offersAtMulti: 3,
    debug,
    page1: snap(),
    page2,
    preMultiDebug: { session: { sessions: [] } },
    lastDebugError: new Error('client network socket disconnected'),
  });
  assert.equal(detail.offersAtMulti, 3);
  assert.equal(detail.offers, 4);
  assert.equal(detail.liveSessions, 2);
  assert.equal(detail.connectedSessions, 1);
  assert.deepEqual(detail.live, [
    { id: 'aaaaaaaa', connected: false, relaySlot: 0, awaitingKeyframe: true },
    { id: 'bbbbbbbb', connected: true, relaySlot: 1, awaitingKeyframe: false },
  ]);
  assert.equal(detail.pending, 1);
  assert.equal(detail.trustedDevices, 1);
  assert.equal(detail.preMultiLive, 0);
  assert.equal(detail.page1Video.width, 576);
  assert.equal(detail.page2Approval.code, 'QWERTY');
  assert.match(detail.lastDebugError, /socket disconnected/);
  const missing = multiSessionFailureDetail({});
  assert.equal(missing.offersAtMulti, null);
  assert.equal(missing.liveSessions, 0);
  assert.equal(missing.connectedSessions, 0);
  assert.equal(missing.lastDebugError, null);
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
