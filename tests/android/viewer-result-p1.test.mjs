// Local unit tests for the P1 viewer helpers (no emulator/Chrome needed).
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  approvalVisible,
  buildContextCookieParams,
  buildViewerAssertionsP1,
  coverageAtLeast,
  coverageWithin,
  debugAuthPending,
  debugConnectedSessions,
  debugInputProbe,
  debugLiveSessions,
  debugRemoteInput,
  debugStats,
  debugTrustedDevices,
  deniedMessageShown,
  frameCoverage,
  framesContinued,
  isLandscape,
  isPortrait,
  isSixLetterCode,
  multiSessionFailureDetail,
  ROTATION_COVERAGE,
  spsProfileLevelId,
  TRUSTED_COOKIE_NAME,
  videoReady,
} from './viewer-result-p1.mjs';

const snap = (over = {}) => ({
  video: { width: 576, height: 1280, currentTime: 5, readyState: 4, paused: false },
  frame: { mean: 42, variance: 120, coverage: 0.3 },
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

test('coverage helpers separate bright, dark host-app, and cropped content', () => {
  const bright = snap({ frame: { mean: 243, variance: 167, coverage: 1 } });
  const darkHost = snap({ frame: { mean: 41, variance: 1386, coverage: 0.298 } });
  const cropped = snap({ frame: { mean: 12.9, variance: 2878, coverage: 0.0547 } });
  const croppedHost = snap({ frame: { mean: 1.54, variance: 60, coverage: 0.0117 } });
  assert.equal(frameCoverage(bright), 1);
  assert.equal(frameCoverage(snap({ frame: { mean: 1, variance: 1 } })), null);
  assert.equal(coverageAtLeast(bright, ROTATION_COVERAGE.settingsMin), true);
  assert.equal(coverageAtLeast(cropped, ROTATION_COVERAGE.settingsMin), false);
  assert.equal(coverageWithin(darkHost, ROTATION_COVERAGE.hostAppMin, ROTATION_COVERAGE.hostAppMax), true);
  assert.equal(coverageWithin(croppedHost, ROTATION_COVERAGE.hostAppMin, ROTATION_COVERAGE.hostAppMax), false);
  // Bright Settings content in the host-app phase proves the foreground switch was missed.
  assert.equal(coverageWithin(bright, ROTATION_COVERAGE.hostAppMin, ROTATION_COVERAGE.hostAppMax), false);
  // The old coarse luma gate still accepts this badly cropped frame.
  assert.equal(videoReady(cropped), true);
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

test('remote input debug helpers read flat and wrapped payloads', () => {
  const flat = {
    remoteInput: { bound: true, allowed: true, available: true, gestureActive: false },
    inputProbe: { ready: true, resumed: true, state: { tapCount: 2 } },
  };
  assert.equal(debugRemoteInput(flat).bound, true);
  assert.equal(debugInputProbe(flat).state.tapCount, 2);
  const wrapped = { stats: { remoteInput: { bound: true }, inputProbe: { ready: true } } };
  assert.equal(debugRemoteInput(wrapped).bound, true);
  assert.equal(debugInputProbe(wrapped).ready, true);
  assert.deepEqual(debugRemoteInput(null), {});
  assert.deepEqual(debugInputProbe(undefined), {});
  assert.deepEqual(debugInputProbe({ inputProbe: 'not-an-object' }), {});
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
    captureResizes: 6,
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
  const settingsSnap = (w, h, t) => snap({
    video: { width: w, height: h, currentTime: t, readyState: 4 },
    frame: { mean: 243, variance: 170, coverage: 1 },
  });
  const hostSnap = (w, h, t) => snap({
    video: { width: w, height: h, currentTime: t, readyState: 4 },
    frame: { mean: 41, variance: 1386, coverage: 0.3 },
  });
  const phases = {
    approve: { approval, video },
    persistentReload: { approvalSeen: false, video, debug: { ...debug, authDevices: 1 } },
    multiSession: { page1Video: video, page2Video: video, debug },
    rotationLandscape: {
      page1Video: settingsSnap(1280, 576, 5),
      page2Video: settingsSnap(1280, 576, 5),
      page1Later: settingsSnap(1280, 576, 6),
      page2Later: settingsSnap(1280, 576, 6),
      debug: { ...debug, captureResizes: 1 },
    },
    rotationPortrait: {
      page1Video: settingsSnap(576, 1280, 7),
      page2Video: settingsSnap(576, 1280, 7),
      page1Later: settingsSnap(576, 1280, 8),
      page2Later: settingsSnap(576, 1280, 8),
      debug: { ...debug, captureResizes: 2 },
    },
    rotationHostAppLandscape: {
      page1Video: hostSnap(1280, 576, 9),
      page2Video: hostSnap(1280, 576, 9),
      page1Later: hostSnap(1280, 576, 10),
      page2Later: hostSnap(1280, 576, 10),
      debug: { ...debug, captureResizes: 3 },
    },
    rotationHostAppPortrait: {
      page1Video: hostSnap(576, 1280, 11),
      page2Video: hostSnap(576, 1280, 11),
      page1Later: hostSnap(576, 1280, 12),
      page2Later: hostSnap(576, 1280, 12),
      debug: { ...debug, captureResizes: 4 },
    },
    rotationRapid: {
      page1Video: settingsSnap(576, 1280, 13),
      page2Video: settingsSnap(576, 1280, 13),
      page1Later: settingsSnap(576, 1280, 14),
      page2Later: settingsSnap(576, 1280, 14),
      debug: { ...debug, captureResizes: 6 },
      baseResizes: 4,
      captureResizes: 6,
    },
    inputControl: {
      probeReady: true,
      remoteInput: { bound: true, allowed: true, available: true, sharing: true },
      checks: {
        tap: true,
        longPress: true,
        shortHold: true,
        postHoldTap: true,
        drag: true,
        scroll: true,
        text: true,
        back: true,
      },
    },
    revokeApproval: { approval, debug: { ...debug, authDevices: 0, authPending: 0 } },
    denied: { snapshot: deniedSnap, authInfoStatus: 403, authInfoBody: '{"error":"Denied.","denied":true}', debug: { ...debug, authDevices: 0, authPending: 2 } },
  };
  const a = buildViewerAssertionsP1({ codecs: { h264: true }, phases, finalDebug: { ...debug, authPending: 0 } });
  for (const [k, v] of Object.entries(a)) assert.equal(v, true, `expected ${k} true`);
  const bad = buildViewerAssertionsP1({ codecs: { h264: false }, phases, finalDebug: { ...debug, answerProfileLevelId: '4d001f' } });
  assert.equal(bad.h264ReceiverSupported, false);
  assert.equal(bad.h264AnswerProfileAlignedToSps, false);
  assert.equal(bad.approveApprovalShown, true);
  const leaky = buildViewerAssertionsP1({ codecs: { h264: true }, phases: { ...phases, persistentReload: { approvalSeen: false, video, debug: debug } }, finalDebug: debug });
  assert.equal(leaky.persistentReloadTrusted, true);
  const noCode = buildViewerAssertionsP1({ codecs: { h264: true }, phases: { ...phases, approve: { approval: snap(), video } }, finalDebug: debug });
  assert.equal(noCode.approveApprovalShown, false);
  const cropped = settingsSnap(1280, 576, 5);
  cropped.frame = { mean: 12.9, variance: 2878, coverage: 0.0547 };
  const crop = buildViewerAssertionsP1({
    codecs: { h264: true },
    phases: {
      ...phases,
      rotationLandscape: {
        ...phases.rotationLandscape,
        page1Video: cropped,
        page2Video: cropped,
      },
    },
    finalDebug: debug,
  });
  assert.equal(crop.rotationLandscapeBothPages, true);
  assert.equal(videoReady(cropped), true);
  assert.equal(crop.rotationSettingsContentCovered, false);
  const wrongForeground = buildViewerAssertionsP1({
    codecs: { h264: true },
    phases: {
      ...phases,
      rotationHostAppLandscape: {
        ...phases.rotationHostAppLandscape,
        page1Video: settingsSnap(1280, 576, 9),
        page2Video: settingsSnap(1280, 576, 9),
      },
    },
    finalDebug: debug,
  });
  assert.equal(wrongForeground.rotationHostAppContentCovered, false);
  const noInput = buildViewerAssertionsP1({ codecs: { h264: true }, phases: { ...phases, inputControl: undefined }, finalDebug: debug });
  assert.equal(noInput.remoteInputAccessibilityBound, false);
  assert.equal(noInput.remoteInputAllowed, false);
  assert.equal(noInput.remoteInputAvailable, false);
  assert.equal(noInput.inputProbeReady, false);
  assert.equal(noInput.inputTap, false);
  assert.equal(noInput.inputLongPress, false);
  assert.equal(noInput.inputShortHold, false);
  assert.equal(noInput.inputPostHoldTap, false);
  assert.equal(noInput.inputDrag, false);
  assert.equal(noInput.inputScroll, false);
  assert.equal(noInput.inputText, false);
  assert.equal(noInput.inputBack, false);
  const noBack = buildViewerAssertionsP1({
    codecs: { h264: true },
    phases: { ...phases, inputControl: { ...phases.inputControl, checks: { ...phases.inputControl.checks, back: false } } },
    finalDebug: debug,
  });
  assert.equal(noBack.inputBack, false);
  assert.equal(noBack.inputTap, true);
});
