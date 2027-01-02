// Pure helpers shared by viewer-e2e-p1.mjs so the P1 /p0/debug payload handling,
// approval-overlay snapshot parsing and the assertion building can be checked locally
// without an emulator/Chrome (see viewer-result-p1.test.mjs).

export function debugStats(debug) {
  if (!debug || typeof debug !== 'object') return {};
  return debug.stats && typeof debug.stats === 'object' ? debug.stats : debug;
}

export function debugAuthPending(debug) {
  const d = debugStats(debug);
  if (typeof d.authPending === 'number') return d.authPending;
  if (typeof d.pendingApprovalCount === 'number') return d.pendingApprovalCount;
  return 0;
}

export function debugTrustedDevices(debug) {
  const d = debugStats(debug);
  if (typeof d.authDevices === 'number') return d.authDevices;
  if (typeof d.trustedDeviceCount === 'number') return d.trustedDeviceCount;
  return 0;
}

export function debugLiveSessions(debug) {
  const sess = debug && debug.session && debug.session.sessions;
  return Array.isArray(sess) ? sess : [];
}

export function debugConnectedSessions(debug) {
  return debugLiveSessions(debug).filter((s) => s && s.connected === true).length;
}

export function debugStreamingIds(debug) {
  const ids = debugStats(debug).streamingSessionIds;
  return Array.isArray(ids) ? ids : [];
}

/** Remote-input controller state from /p0/debug (flat or stats-wrapped payload). */
export function debugRemoteInput(debug) {
  const roots = [debug, debug && debug.stats];
  for (const root of roots) {
    if (root && typeof root === 'object' && root.remoteInput && typeof root.remoteInput === 'object') {
      return root.remoteInput;
    }
  }
  return {};
}

/** Debug-only P1 input-probe snapshot published through /p0/debug. */
export function debugInputProbe(debug) {
  const roots = [debug, debug && debug.stats];
  for (const root of roots) {
    if (root && typeof root === 'object' && root.inputProbe && typeof root.inputProbe === 'object') {
      return root.inputProbe;
    }
  }
  return {};
}

/** Host-global input-control lease/epoch/counters from /p0/debug or /api/status. */
export function debugInputControl(debug) {
  const roots = [debug, debug && debug.stats];
  for (const root of roots) {
    if (root && typeof root === 'object' && root.inputControl && typeof root.inputControl === 'object') {
      return root.inputControl;
    }
  }
  return {};
}

/** DOM control-status snapshot for the viewer's holder state. */
export function controlIsHolder(control) {
  const c = control && typeof control === 'object' ? control : {};
  const a = c.action && typeof c.action === 'object' ? c.action : {};
  return c.hidden === false && c.mode === 'protocol' && c.text === 'You have control' &&
    a.hidden === false && a.action === 'release' && a.text === 'Release';
}

/** DOM control-status snapshot for a watch-only viewer (another session holds control). */
export function controlIsWatcher(control) {
  const c = control && typeof control === 'object' ? control : {};
  const a = c.action && typeof c.action === 'object' ? c.action : {};
  return c.hidden === false && c.mode === 'protocol' &&
    /^Watch-only: .+ is controlling$/.test(String(c.text || '')) &&
    a.hidden === false && a.action === 'take' && a.text === 'Take';
}

/** DOM control-status snapshot when no session holds the lease. */
export function controlIsNone(control) {
  const c = control && typeof control === 'object' ? control : {};
  const a = c.action && typeof c.action === 'object' ? c.action : {};
  return c.hidden === false && c.mode === 'protocol' && c.text === 'No one is controlling' &&
    a.hidden === false && a.action === 'take' && a.text === 'Take';
}

export function isSixLetterCode(code) {
  return typeof code === 'string' && /^[A-Z]{6}$/.test(code);
}

/** Approval overlay is on screen with a display-only 6-letter pairing code. */
export function approvalVisible(snap) {
  const a = snap && snap.approval;
  return !!(a && a.authFormVisible === true && a.codeVisible === true && isSixLetterCode(a.code));
}

/** Video is playing real captured content (not black/secure-redacted and not the P0 blue pattern). */
export function videoReady(snap) {
  const v = snap && snap.video;
  if (!v) return false;
  if (!(v.width > 0 && v.height > 0)) return false;
  if (!(v.readyState >= 2)) return false;
  if (!(v.currentTime > 0.5)) return false;
  const f = snap.frame;
  if (!f) return false;
  return f.mean > 4 && f.variance > 8;
}

/**
 * Rotation content-coverage thresholds, measured from the 64x64 frame sample in
 * viewer-e2e-p1.mjs (luma > 24 of 255). A bright Settings screen covers ~1.0 of the
 * frame; the black/cropped rotation failure covers ~0.05. The dark host app covers
 * ~0.2-0.4, while its cropped failure covers <0.04. The host-app upper bound also
 * proves the Settings screen was actually replaced by the host app.
 */
export const ROTATION_COVERAGE = Object.freeze({
  lumaThreshold: 24,
  settingsMin: 0.8,
  hostAppMin: 0.1,
  hostAppMax: 0.75,
});

/** Fraction of sampled frame pixels brighter than the rotation luma threshold. */
export function frameCoverage(snap) {
  const f = snap && snap.frame;
  if (!f || typeof f.coverage !== 'number' || !Number.isFinite(f.coverage)) return null;
  return f.coverage;
}

export function coverageAtLeast(snap, min) {
  const c = frameCoverage(snap);
  return c !== null && c >= min;
}

export function coverageWithin(snap, min, max) {
  const c = frameCoverage(snap);
  return c !== null && c >= min && c <= max;
}

export function isLandscape(snap) {
  const v = snap && snap.video;
  return !!(v && v.width > 0 && v.height > 0 && v.width > v.height);
}

export function isPortrait(snap) {
  const v = snap && snap.video;
  return !!(v && v.width > 0 && v.height > 0 && v.height > v.width);
}

export function framesContinued(before, after, minSeconds = 0.25) {
  if (!before || !after) return false;
  const a = Number(before.video && before.video.currentTime);
  const b = Number(after.video && after.video.currentTime);
  return Number.isFinite(a) && Number.isFinite(b) && b > a + minSeconds;
}

export function deniedMessageShown(snap) {
  const a = snap && snap.approval;
  if (!a || a.authFormVisible !== true || a.errorVisible !== true) return false;
  return /denied/i.test(a.errorText || '');
}

export const TRUSTED_COOKIE_NAME = 'tr_sess';

/**
 * Build Storage.setCookies CookieParam objects for the isolated browser context that
 * drives the second concurrent client. Only the trusted-session cookie is copied: it is
 * the persistent device grant that the host allows to open multiple sessions. The new
 * context has its own cookie jar, localStorage and BroadcastChannel partition, so the
 * viewer's single-active-tab claim cannot retire the first page.
 */
export function buildContextCookieParams(cookies, url) {
  if (!Array.isArray(cookies)) return [];
  let origin;
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return [];
    origin = parsed.origin;
  } catch {
    return [];
  }
  const out = [];
  for (const c of cookies) {
    if (!c || c.name !== TRUSTED_COOKIE_NAME) continue;
    if (typeof c.value !== 'string' || c.value === '') continue;
    const p = {
      name: c.name,
      value: c.value,
      url: origin + '/',
      path: typeof c.path === 'string' && c.path ? c.path : '/',
      secure: c.secure !== false,
      httpOnly: c.httpOnly === true,
    };
    if (typeof c.sameSite === 'string' && c.sameSite) p.sameSite = c.sameSite;
    if (Number.isFinite(c.expires) && c.expires > 0) p.expires = c.expires;
    out.push(p);
  }
  return out;
}

/**
 * Failure diagnostics for the multi-session phase: host offers/live/connected state,
 * per-session relay slot/connection, pre-multi settle state, and both page snapshots.
 * Shared with the node tests so a future harness regression cannot silently drop the
 * fields that made the first CI failure diagnosable.
 */
export function multiSessionFailureDetail({ offersAtMulti, debug, page1, page2, preMultiDebug, lastDebugError } = {}) {
  const d = debug || {};
  const stats = debugStats(d);
  const live = debugLiveSessions(d);
  const preLive = debugLiveSessions(preMultiDebug);
  return {
    offersAtMulti: offersAtMulti ?? null,
    offers: stats.offerCount ?? null,
    liveSessions: live.length,
    connectedSessions: debugConnectedSessions(d),
    live: live.map((s) => ({
      id: typeof s.id === 'string' ? s.id.slice(0, 8) : s.id,
      connected: s.connected === true,
      relaySlot: s.relaySlot ?? null,
      awaitingKeyframe: s.awaitingKeyframe === true,
    })),
    pending: debugAuthPending(d),
    trustedDevices: debugTrustedDevices(d),
    preMultiLive: preMultiDebug ? preLive.length : null,
    page1Video: page1 && page1.video ? page1.video : null,
    page2Video: page2 && page2.video ? page2.video : null,
    page2Approval: page2 && page2.approval ? page2.approval : null,
    lastDebugError: lastDebugError ? String(lastDebugError.message || lastDebugError) : null,
  };
}

function hex2(v) {
  if (!Number.isInteger(v) || v < 0 || v > 255) return null;
  return v.toString(16).padStart(2, '0');
}

/** Encoder SPS profile_idc/constraint_flags/level_idc as a 6-hex profile-level-id. */
export function spsProfileLevelId(stats) {
  if (!stats || typeof stats !== 'object') return null;
  const p = hex2(stats.spsProfileIdc);
  const c = hex2(stats.spsConstraint);
  const l = hex2(stats.spsLevelIdc);
  return p && c && l ? p + c + l : null;
}

export function buildViewerAssertionsP1({ codecs, phases, finalDebug }) {
  const p = phases || {};
  const final = debugStats(finalDebug);
  const sps = spsProfileLevelId(final);
  const multi = p.multiSession || {};
  const multiDebug = multi.debug || {};
  const rotationDebug = (p.rotationRapid && p.rotationRapid.debug) || (p.rotationPortrait && p.rotationPortrait.debug) || {};
  const revokeDebug = (p.revokeApproval && p.revokeApproval.debug) || {};
  const denied = p.denied || {};
  const settingsCovered = (phase) => phase &&
    coverageAtLeast(phase.page1Video, ROTATION_COVERAGE.settingsMin) &&
    coverageAtLeast(phase.page2Video, ROTATION_COVERAGE.settingsMin) &&
    coverageAtLeast(phase.page1Later, ROTATION_COVERAGE.settingsMin) &&
    coverageAtLeast(phase.page2Later, ROTATION_COVERAGE.settingsMin);
  const hostAppCovered = (phase) => phase &&
    coverageWithin(phase.page1Video, ROTATION_COVERAGE.hostAppMin, ROTATION_COVERAGE.hostAppMax) &&
    coverageWithin(phase.page2Video, ROTATION_COVERAGE.hostAppMin, ROTATION_COVERAGE.hostAppMax) &&
    coverageWithin(phase.page1Later, ROTATION_COVERAGE.hostAppMin, ROTATION_COVERAGE.hostAppMax) &&
    coverageWithin(phase.page2Later, ROTATION_COVERAGE.hostAppMin, ROTATION_COVERAGE.hostAppMax);
  const rapid = p.rotationRapid || {};
  const rapidBase = Number(rapid.baseResizes);
  const rapidResizes = Number(debugStats(rapid.debug).captureResizes);
  return {
    h264ReceiverSupported: codecs && codecs.h264 === true,
    approveApprovalShown: approvalVisible(p.approve && p.approve.approval),
    approveVideoRendered: videoReady(p.approve && p.approve.video),
    persistentReloadNoApproval: p.persistentReload && p.persistentReload.approvalSeen === false && videoReady(p.persistentReload.video),
    persistentReloadTrusted: debugTrustedDevices(p.persistentReload && p.persistentReload.debug) === 1,
    multiSessionTwoVideos: videoReady(multi.page1Video) && videoReady(multi.page2Video),
    multiSessionHostConcurrent: debugLiveSessions(multiDebug).length >= 2 && debugConnectedSessions(multiDebug) >= 2,
    rotationLandscapeBothPages: isLandscape(p.rotationLandscape && p.rotationLandscape.page1Video) &&
      isLandscape(p.rotationLandscape && p.rotationLandscape.page2Video),
    rotationPortraitBothPages: isPortrait(p.rotationPortrait && p.rotationPortrait.page1Video) &&
      isPortrait(p.rotationPortrait && p.rotationPortrait.page2Video),
    rotationSettingsContentCovered:
      settingsCovered(p.rotationLandscape) && settingsCovered(p.rotationPortrait),
    rotationFramesContinued:
      framesContinued(p.rotationLandscape && p.rotationLandscape.page1Video, p.rotationLandscape && p.rotationLandscape.page1Later) &&
      framesContinued(p.rotationLandscape && p.rotationLandscape.page1Video, p.rotationPortrait && p.rotationPortrait.page1Video) &&
      framesContinued(p.rotationPortrait && p.rotationPortrait.page1Video, p.rotationPortrait && p.rotationPortrait.page1Later),
    rotationHostAppBothPages:
      isLandscape(p.rotationHostAppLandscape && p.rotationHostAppLandscape.page1Video) &&
      isLandscape(p.rotationHostAppLandscape && p.rotationHostAppLandscape.page2Video) &&
      isPortrait(p.rotationHostAppPortrait && p.rotationHostAppPortrait.page1Video) &&
      isPortrait(p.rotationHostAppPortrait && p.rotationHostAppPortrait.page2Video),
    rotationHostAppContentCovered:
      hostAppCovered(p.rotationHostAppLandscape) && hostAppCovered(p.rotationHostAppPortrait),
    rotationHostAppFramesContinued:
      framesContinued(p.rotationHostAppLandscape && p.rotationHostAppLandscape.page1Video, p.rotationHostAppLandscape && p.rotationHostAppLandscape.page1Later) &&
      framesContinued(p.rotationHostAppLandscape && p.rotationHostAppLandscape.page1Video, p.rotationHostAppPortrait && p.rotationHostAppPortrait.page1Video) &&
      framesContinued(p.rotationHostAppPortrait && p.rotationHostAppPortrait.page1Video, p.rotationHostAppPortrait && p.rotationHostAppPortrait.page1Later),
    rotationRapidBothPagesPortrait: isPortrait(rapid.page1Video) && isPortrait(rapid.page2Video),
    rotationRapidContentCovered: settingsCovered(rapid),
    rotationRapidFramesContinued:
      framesContinued(p.rotationHostAppPortrait && p.rotationHostAppPortrait.page1Video, rapid.page1Video) &&
      framesContinued(rapid.page1Video, rapid.page1Later),
    rotationRapidResized:
      Number.isFinite(rapidBase) && Number.isFinite(rapidResizes) && rapidResizes >= rapidBase + 2,
    rotationNoExtraConsent: (debugStats(rotationDebug).consentRequests ?? 0) === 1 && (debugStats(rotationDebug).projectionStops ?? 0) === 0,
    rotationResizeHandled: (debugStats(rotationDebug).captureResizes ?? 0) >= 6,
    revokeRequiredApprovalAgain: approvalVisible(p.revokeApproval && p.revokeApproval.approval) &&
      debugTrustedDevices(revokeDebug) === 0,
    deniedMessageShown: deniedMessageShown(denied.snapshot),
    authInfoDenied403: denied.authInfoStatus === 403 && /"denied"\s*:\s*true/.test(String(denied.authInfoBody || '')),
    h264AnswerProfileAlignedToSps: !!sps && final.answerProfileLevelId === sps && sps !== final.sdpProfileLevelId,
    finalH264SpsRecorded: sps !== null,
    finalConsentOnce: (final.consentRequests ?? 0) === 1,
    finalNoProjectionStop: (final.projectionStops ?? 0) === 0,
    finalFramesSent: (final.framesSent ?? 0) > 0,
    finalKeyframesSent: (final.keyframesSent ?? 0) > 0,
    finalCaptureActive: final.captureActive === true,
    ...inputControlAssertions(p.inputControl),
    ...multiControlAssertions(p.multiControl),
  };
}

function multiControlAssertions(multiControl) {
  const mc = multiControl && typeof multiControl === 'object' ? multiControl : {};
  const base = mc.baseline && typeof mc.baseline === 'object' ? mc.baseline : {};
  const take = mc.take && typeof mc.take === 'object' ? mc.take : {};
  const replay = take.replay && typeof take.replay === 'object' ? take.replay : {};
  const tap = mc.newHolderTap && typeof mc.newHolderTap === 'object' ? mc.newHolderTap : {};
  const rel = mc.release && typeof mc.release === 'object' ? mc.release : {};
  const retake = mc.retake && typeof mc.retake === 'object' ? mc.retake : {};
  const disc = mc.disconnect && typeof mc.disconnect === 'object' ? mc.disconnect : {};
  const num = (v) => (typeof v === 'number' && Number.isFinite(v) ? v : NaN);
  return {
    multiControlInitialRoles:
      controlIsHolder(base.page1) && controlIsWatcher(base.page2) &&
      base.controllerLabelMatches === true &&
      !!(base.host && base.host.controller && typeof base.host.controller.label === 'string'),
    multiControlTakeSwapsHolderAndCancelsGesture:
      controlIsHolder(take.page2) && controlIsWatcher(take.page1) &&
      take.gestureActiveBefore === true && take.gestureActiveAfter === false &&
      num(take.epochAfter) === num(take.epochBefore) + 1 &&
      num(take.takeoversAfter) === num(take.takeoversBefore) + 1,
    multiControlWatcherReplayDropped:
      replay.available === true && Array.isArray(replay.frames) && replay.frames.length >= 1 &&
      num(replay.droppedAfter) >= num(replay.droppedBefore) + replay.frames.length &&
      replay.probeTapBefore === replay.probeTapAfter &&
      replay.probeDragBefore === replay.probeDragAfter,
    multiControlNewHolderInput:
      num(tap.afterTapCount) >= num(tap.beforeTapCount) + 1 &&
      !!(tap.host && tap.host.controller) &&
      num(tap.host.epoch) === num(take.epochAfter),
    multiControlReleaseClearsHolder:
      controlIsNone(rel.page1) && controlIsNone(rel.page2) &&
      rel.controller === null &&
      num(rel.epochAfter) === num(rel.epochBefore) + 1 &&
      num(rel.releasesAfter) === num(rel.releasesBefore) + 1,
    multiControlRetakeAcquiresAgain:
      controlIsHolder(retake.page2) && controlIsWatcher(retake.page1) &&
      num(retake.epochAfter) === num(retake.epochBefore) + 1 &&
      num(retake.takeoversAfter) === num(retake.takeoversBefore) + 1,
    multiControlDisconnectClearsNoAutoHandover:
      disc.controller === null &&
      num(disc.epochAfter) === num(disc.epochBefore) + 1 &&
      controlIsNone(disc.page1) &&
      num(disc.liveSessions) >= 1 && num(disc.connectedSessions) >= 1,
  };
}

function inputControlAssertions(inputControl) {
  const ic = inputControl && typeof inputControl === 'object' ? inputControl : {};
  const remote = ic.remoteInput && typeof ic.remoteInput === 'object' ? ic.remoteInput : {};
  const checks = ic.checks && typeof ic.checks === 'object' ? ic.checks : {};
  return {
    remoteInputAccessibilityBound: remote.bound === true,
    remoteInputAllowed: remote.allowed === true,
    remoteInputAvailable: remote.available === true,
    inputProbeReady: ic.probeReady === true,
    inputTap: checks.tap === true,
    inputLongPress: checks.longPress === true,
    inputShortHold: checks.shortHold === true,
    inputPostHoldTap: checks.postHoldTap === true,
    inputDrag: checks.drag === true,
    inputScroll: checks.scroll === true,
    inputText: checks.text === true,
    inputBack: checks.back === true,
  };
}
