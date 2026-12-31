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
  const rotationDebug = (p.rotationPortrait && p.rotationPortrait.debug) || {};
  const revokeDebug = (p.revokeApproval && p.revokeApproval.debug) || {};
  const denied = p.denied || {};
  return {
    h264ReceiverSupported: codecs && codecs.h264 === true,
    allowOnceApprovalShown: approvalVisible(p.allowOnce && p.allowOnce.approval),
    allowOnceVideoRendered: videoReady(p.allowOnce && p.allowOnce.video),
    alwaysTrustApprovalShown: approvalVisible(p.alwaysTrust && p.alwaysTrust.approval),
    alwaysTrustVideoRendered: videoReady(p.alwaysTrust && p.alwaysTrust.video),
    persistentReloadNoApproval: p.persistentReload && p.persistentReload.approvalSeen === false && videoReady(p.persistentReload.video),
    persistentReloadTrusted: debugTrustedDevices(p.persistentReload && p.persistentReload.debug) === 1,
    multiSessionTwoVideos: videoReady(multi.page1Video) && videoReady(multi.page2Video),
    multiSessionHostConcurrent: debugLiveSessions(multiDebug).length >= 2 && debugConnectedSessions(multiDebug) >= 2,
    rotationLandscapeBothPages: isLandscape(p.rotationLandscape && p.rotationLandscape.page1Video) &&
      isLandscape(p.rotationLandscape && p.rotationLandscape.page2Video),
    rotationPortraitBothPages: isPortrait(p.rotationPortrait && p.rotationPortrait.page1Video) &&
      isPortrait(p.rotationPortrait && p.rotationPortrait.page2Video),
    rotationFramesContinued:
      framesContinued(p.rotationLandscape && p.rotationLandscape.page1Video, p.rotationLandscape && p.rotationLandscape.page1Later) &&
      framesContinued(p.rotationLandscape && p.rotationLandscape.page1Video, p.rotationPortrait && p.rotationPortrait.page1Video) &&
      framesContinued(p.rotationPortrait && p.rotationPortrait.page1Video, p.rotationPortrait && p.rotationPortrait.page1Later),
    rotationNoExtraConsent: (debugStats(rotationDebug).consentRequests ?? 0) === 1 && (debugStats(rotationDebug).projectionStops ?? 0) === 0,
    rotationResizeHandled: (debugStats(rotationDebug).captureResizes ?? 0) >= 2,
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
  };
}
