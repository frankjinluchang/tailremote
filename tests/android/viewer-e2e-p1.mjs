#!/usr/bin/env node
// Headless-Chrome end-to-end proof for the Android host P1 product flow.
//
// Drives the real web viewer against the real host approval/trust state machine (no
// auto-approve, no test pattern) over Chrome DevTools Protocol while P1Instrumentation
// operates the phone UI:
//   1. fresh browser: approval overlay with a 6-letter pairing code, host taps Allow once,
//      video renders the phone screen;
//   2. cookies cleared + reload: approval overlay again, host taps Always trust, video;
//   3. reload with the persistent cookie: auto-connect, no approval overlay;
//   4. second tab/page with the same persistent cookie: two concurrent sessions;
//   5. rotation while both sessions stream (runner rotates the emulator): both videos
//      change orientation and keep playing; no re-consent, no reconnect;
//   6. host revokes the trusted browser: reload shows the approval overlay again, host
//      taps Deny, the viewer shows the denied message and /api/auth-info is 403 denied.
//
// Usage: node viewer-e2e-p1.mjs --cdp 9222 --url https://127.0.0.1:17444/ \
//          --out DIR --debug-url https://127.0.0.1:17444/p0/debug
import fs from 'node:fs';
import https from 'node:https';
import path from 'node:path';
import process from 'node:process';
import {
  approvalVisible,
  buildViewerAssertionsP1,
  debugConnectedSessions,
  debugLiveSessions,
  debugStats,
  deniedMessageShown,
  isLandscape,
  isPortrait,
  videoReady,
} from './viewer-result-p1.mjs';

const args = {};
for (let i = 2; i < process.argv.length; i++) {
  const a = process.argv[i];
  if (a.startsWith('--')) {
    const key = a.slice(2);
    const next = process.argv[i + 1];
    if (next !== undefined && !next.startsWith('--')) {
      args[key] = next;
      i++;
    } else {
      args[key] = 'true';
    }
  }
}
const cdpPort = args.cdp ?? '9222';
const viewerUrl = args.url ?? 'https://127.0.0.1:17444/';
const debugUrl = args['debug-url'] ?? 'https://127.0.0.1:17444/p0/debug';
const outDir = args.out ?? 'viewer-out';
fs.mkdirSync(outDir, { recursive: true });
const origin = new URL(viewerUrl).origin;

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const log = (...parts) => console.log(new Date().toISOString(), ...parts);

if (typeof WebSocket === 'undefined') {
  console.error(`Node ${process.version} has no global WebSocket; need Node >= 22`);
  process.exit(2);
}

class Cdp {
  constructor(wsUrl) {
    this.wsUrl = wsUrl;
    this.nextId = 1;
    this.pending = new Map();
    this.ws = null;
  }

  async open() {
    this.ws = new WebSocket(this.wsUrl);
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('CDP websocket open timeout')), 10000);
      this.ws.addEventListener('open', () => {
        clearTimeout(timer);
        resolve();
      });
      this.ws.addEventListener('error', (ev) => {
        clearTimeout(timer);
        reject(new Error('CDP websocket error: ' + (ev?.message || 'unknown')));
      });
    });
    this.ws.addEventListener('message', (ev) => {
      let msg;
      try {
        msg = JSON.parse(typeof ev.data === 'string' ? ev.data : Buffer.from(ev.data).toString('utf8'));
      } catch {
        return;
      }
      if (msg.id && this.pending.has(msg.id)) {
        const entry = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        clearTimeout(entry.timer);
        if (msg.error) entry.reject(new Error(`${msg.error.code} ${msg.error.message}`));
        else entry.resolve(msg.result);
      }
    });
  }

  send(method, params = {}, timeoutMs = 30000) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`CDP timeout: ${method}`));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  close() {
    try {
      this.ws?.close();
    } catch {}
  }
}

async function evalValue(cdp, expression, timeoutMs = 30000) {
  const res = await cdp.send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true }, timeoutMs);
  if (res.exceptionDetails) {
    const desc = res.exceptionDetails.exception?.description || res.exceptionDetails.text || 'eval error';
    throw new Error('evaluate failed: ' + desc);
  }
  return res.result?.value;
}

async function findPageTarget() {
  let lastError = null;
  for (let i = 0; i < 40; i++) {
    try {
      const res = await fetch(`http://127.0.0.1:${cdpPort}/json/list`);
      const list = await res.json();
      const page = list.find((t) => t.type === 'page' && t.webSocketDebuggerUrl) ||
        list.find((t) => t.webSocketDebuggerUrl);
      if (page) return page;
    } catch (e) {
      lastError = e;
    }
    await sleep(500);
  }
  throw new Error('no CDP page target: ' + (lastError?.message || 'none'));
}

function httpsRequest(url, { method = 'GET', headers = {}, timeoutMs = 10000 } = {}) {
  return new Promise((resolve, reject) => {
    const req = https.request(url, { method, headers, rejectUnauthorized: false, timeout: timeoutMs }, (res) => {
      let data = '';
      res.on('data', (chunk) => {
        data += chunk;
      });
      res.on('end', () => resolve({ status: res.statusCode, body: data }));
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', reject);
    req.end();
  });
}

async function fetchHttps(url, opts) {
  const r = await httpsRequest(url, opts);
  let json = null;
  try {
    json = JSON.parse(r.body);
  } catch {}
  return { ...r, json };
}

async function fetchDebugRetry(attempts = 3, timeoutMs = 8000) {
  let lastError = null;
  for (let i = 0; i < attempts; i++) {
    try {
      const r = await fetchHttps(debugUrl, { timeoutMs });
      if (r.status !== 200 || !r.json) throw new Error(`debug status ${r.status}`);
      return r.json;
    } catch (e) {
      lastError = e;
      if (i + 1 < attempts) await sleep(500);
    }
  }
  throw lastError;
}

const SNAP_EXPR = `(() => {
  const v = document.getElementById('screen');
  const q = (id) => document.getElementById(id);
  const vis = (el) => !!(el && el.hidden === false);
  const out = {
    title: document.title || '',
    href: location.href,
    readyState: document.readyState,
    video: v ? {
      width: v.videoWidth || 0,
      height: v.videoHeight || 0,
      currentTime: Number(v.currentTime) || 0,
      paused: !!v.paused,
      readyState: v.readyState,
      readyStateName: ['HAVE_NOTHING','HAVE_METADATA','HAVE_CURRENT_DATA','HAVE_FUTURE_DATA','HAVE_ENOUGH_DATA'][v.readyState] || String(v.readyState)
    } : null,
    frame: null,
    approval: {
      connectionHidden: q('connection') ? q('connection').hidden : null,
      authFormVisible: vis(q('authForm')),
      codeVisible: vis(q('approvalCodeWrap')),
      code: ((q('approvalCode') && q('approvalCode').textContent) || '').trim(),
      statusText: ((q('approvalStatus') && q('approvalStatus').textContent) || '').trim(),
      errorText: ((q('authError') && q('authError').textContent) || '').trim(),
      errorVisible: vis(q('authError')),
      instructionsVisible: vis(q('approvalInstructions'))
    },
    bodyText: (document.body ? document.body.innerText : '').slice(0, 300)
  };
  if (v && v.videoWidth > 0 && v.videoHeight > 0 && v.readyState >= 2) {
    try {
      const c = document.createElement('canvas');
      c.width = 64;
      c.height = 64;
      const ctx = c.getContext('2d');
      ctx.drawImage(v, 0, 0, 64, 64);
      const data = ctx.getImageData(0, 0, 64, 64).data;
      let sum = 0, sum2 = 0, n = 0;
      for (let y = 1; y < 64; y += 2) {
        for (let x = 1; x < 64; x += 2) {
          const i = (y * 64 + x) * 4;
          const lum = 0.299 * data[i] + 0.587 * data[i + 1] + 0.114 * data[i + 2];
          sum += lum;
          sum2 += lum * lum;
          n++;
        }
      }
      const mean = n ? sum / n : 0;
      const variance = n ? Math.max(0, sum2 / n - mean * mean) : 0;
      out.frame = { mean, variance, samples: n };
    } catch (e) {
      out.frameError = String(e);
    }
  }
  return out;
})()`;

async function snapshotOf(cdp) {
  return evalValue(cdp, SNAP_EXPR);
}

async function waitForApproval(cdp, timeoutMs, label) {
  const deadline = Date.now() + timeoutMs;
  let last = null;
  while (Date.now() < deadline) {
    try {
      const s = await snapshotOf(cdp);
      last = s;
      if (approvalVisible(s)) return s;
      if (Date.now() % 5000 < 800) {
        log(`waiting approval (${label}): code=${JSON.stringify(s?.approval?.code)} status=${JSON.stringify(s?.approval?.statusText)} body=${JSON.stringify((s?.bodyText || '').slice(0, 90))}`);
      }
    } catch (e) {
      last = { error: String(e) };
    }
    await sleep(400);
  }
  throw new Error(`approval overlay with pairing code not shown (${label}); last=${JSON.stringify(last)}`);
}

async function waitForVideo(cdp, timeoutMs, { label, forbidApproval = false, onSnapshot } = {}) {
  const deadline = Date.now() + timeoutMs;
  let last = null;
  let approvalSeen = false;
  while (Date.now() < deadline) {
    try {
      const s = await snapshotOf(cdp);
      last = s;
      if (onSnapshot) onSnapshot(s);
      if (approvalVisible(s)) {
        approvalSeen = true;
        if (forbidApproval) {
          // Keep polling: for a phase that must not prompt, any approval overlay is a failure.
        }
      }
      if (videoReady(s)) return { snap: s, approvalSeen };
      if (Date.now() % 5000 < 900) {
        log(`waiting video (${label}): video=${JSON.stringify(s?.video)} frame=${JSON.stringify(s?.frame)} approval=${JSON.stringify(s?.approval?.code)}`);
      }
    } catch (e) {
      last = { error: String(e) };
    }
    await sleep(900);
  }
  throw new Error(`video did not render (${label}); last=${JSON.stringify(last)}`);
}

async function screenshot(cdp, name) {
  const shot = await cdp.send('Page.captureScreenshot', { format: 'png' }, 30000);
  const file = path.join(outDir, name);
  fs.writeFileSync(file, Buffer.from(shot.data, 'base64'));
  log(`screenshot ${file} (${fs.statSync(file).size} bytes)`);
  return file;
}

async function preparePage(cdp) {
  await cdp.send('Page.enable');
  await cdp.send('Runtime.enable');
  try {
    await cdp.send('Security.setIgnoreCertificateErrors', { ignore: true });
  } catch {}
  try {
    await cdp.send('Emulation.setFocusEmulationEnabled', { enabled: true });
  } catch {}
  try {
    await cdp.send('Network.enable');
  } catch {}
}

async function openSecondPage(url) {
  for (const method of ['PUT', 'GET']) {
    try {
      const res = await fetch(`http://127.0.0.1:${cdpPort}/json/new?${encodeURIComponent(url)}`, { method });
      if (res.ok) {
        const t = await res.json();
        if (t && t.webSocketDebuggerUrl) return t;
      }
    } catch {}
  }
  // Fallback: browser-level Target.createTarget over the DevTools websocket.
  const ver = await (await fetch(`http://127.0.0.1:${cdpPort}/json/version`)).json();
  const ws = new WebSocket(ver.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    ws.addEventListener('open', resolve, { once: true });
    ws.addEventListener('error', () => reject(new Error('browser CDP open failed')), { once: true });
  });
  const reply = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Target.createTarget timeout')), 10000);
    ws.addEventListener('message', (ev) => {
      try {
        const m = JSON.parse(typeof ev.data === 'string' ? ev.data : Buffer.from(ev.data).toString('utf8'));
        if (m.id === 1) {
          clearTimeout(timer);
          resolve(m);
        }
      } catch {}
    });
    ws.send(JSON.stringify({ id: 1, method: 'Target.createTarget', params: { url } }));
  });
  ws.close();
  if (!reply.result || !reply.result.targetId) throw new Error('Target.createTarget failed: ' + JSON.stringify(reply));
  for (let i = 0; i < 60; i++) {
    const list = await (await fetch(`http://127.0.0.1:${cdpPort}/json/list`)).json();
    const t = list.find((x) => x.id === reply.result.targetId);
    if (t && t.webSocketDebuggerUrl) return t;
    await sleep(250);
  }
  throw new Error('new page target not found in /json/list');
}

async function closePage(targetId) {
  for (const method of ['GET', 'PUT']) {
    try {
      await fetch(`http://127.0.0.1:${cdpPort}/json/close/${targetId}`, { method });
    } catch {}
  }
  for (let i = 0; i < 40; i++) {
    const list = await (await fetch(`http://127.0.0.1:${cdpPort}/json/list`)).json();
    if (!list.some((x) => x.id === targetId)) return true;
    await sleep(250);
  }
  return false;
}

async function waitBothPages(cdp1, cdp2, timeoutMs, predicate, label) {
  const deadline = Date.now() + timeoutMs;
  let last = null;
  while (Date.now() < deadline) {
    try {
      const a = await snapshotOf(cdp1);
      const b = await snapshotOf(cdp2);
      last = { page1: a, page2: b };
      if (predicate(a) && predicate(b)) return { page1: a, page2: b };
    } catch (e) {
      last = { error: String(e) };
    }
    await sleep(700);
  }
  throw new Error(`both pages did not satisfy ${label}; last=${JSON.stringify(last)}`);
}

const result = {
  ok: false,
  cdpPort,
  url: viewerUrl,
  debugUrl,
  node: process.version,
  startedAt: new Date().toISOString(),
  codecs: null,
  phases: {},
  assertions: {},
  warnings: [],
  errors: [],
};

function writeResult() {
  result.finishedAt = new Date().toISOString();
  const file = path.join(outDir, 'viewer-result.json');
  fs.writeFileSync(file, JSON.stringify(result, null, 2) + '\n');
  return file;
}

let cdp = null;
let page2 = null;
let page2Id = null;
try {
  const target = await findPageTarget();
  log(`CDP page target: ${target.url} (${target.id})`);
  cdp = new Cdp(target.webSocketDebuggerUrl);
  await cdp.open();
  await preparePage(cdp);

  try {
    result.codecs = await evalValue(cdp, `(() => {
      const out = { hasRTCRtpReceiver: typeof RTCRtpReceiver !== 'undefined', h264: false, h264Codecs: [] };
      if (!out.hasRTCRtpReceiver || !RTCRtpReceiver.getCapabilities) return out;
      const caps = RTCRtpReceiver.getCapabilities('video');
      for (const c of (caps && caps.codecs) || []) {
        if (/h264/i.test(c.mimeType || '')) {
          out.h264 = true;
          out.h264Codecs.push((c.mimeType || '') + ' ' + (c.sdpFmtpLine || ''));
        }
      }
      return out;
    })()`);
    log('receiver codecs: ' + JSON.stringify(result.codecs));
  } catch (e) {
    result.errors.push('receiver capabilities: ' + String(e));
  }

  // ---- Phase 1: fresh browser -> pairing code overlay -> host Allow once -> video ----
  log('P1_PHASE allow_once_wait_approval');
  await cdp.send('Page.navigate', { url: viewerUrl });
  await sleep(1200);
  const onceApproval = await waitForApproval(cdp, 120000, 'allowOnce');
  log(`P1_PHASE allow_once_code code=${onceApproval.approval.code}`);
  const onceApprovalShot = await screenshot(cdp, 'viewer-approval-once.png');
  const onceVideoResult = await waitForVideo(cdp, 180000, { label: 'allowOnce' });
  const onceShot = await screenshot(cdp, 'viewer-once.png');
  const onceDebug = await fetchDebugRetry();
  result.phases.allowOnce = {
    approval: onceApproval,
    approvalScreenshot: onceApprovalShot,
    video: onceVideoResult.snap,
    screenshot: onceShot,
    debug: onceDebug,
  };
  log(`P1_PHASE allow_once_done video=${onceVideoResult.snap.video.width}x${onceVideoResult.snap.video.height} trusted=${debugStats(onceDebug).authDevices}`);

  // ---- Phase 2: clear cookies + reload -> pairing code -> host Always trust -> video ----
  log('P1_PHASE always_trust_wait_approval');
  await cdp.send('Network.clearBrowserCookies');
  await cdp.send('Page.reload', { ignoreCache: true });
  await sleep(1200);
  const trustApproval = await waitForApproval(cdp, 120000, 'alwaysTrust');
  log(`P1_PHASE always_trust_code code=${trustApproval.approval.code}`);
  const trustApprovalShot = await screenshot(cdp, 'viewer-approval-always.png');
  const trustVideoResult = await waitForVideo(cdp, 180000, { label: 'alwaysTrust' });
  const trustShot = await screenshot(cdp, 'viewer-always.png');
  const trustDebug = await fetchDebugRetry();
  result.phases.alwaysTrust = {
    approval: trustApproval,
    approvalScreenshot: trustApprovalShot,
    video: trustVideoResult.snap,
    screenshot: trustShot,
    debug: trustDebug,
  };
  log(`P1_PHASE always_trust_done video=${trustVideoResult.snap.video.width}x${trustVideoResult.snap.video.height} trusted=${debugStats(trustDebug).authDevices}`);

  // ---- Phase 3: persistent-cookie reload auto-connects without approval ----
  log('P1_PHASE persistent_reload');
  await cdp.send('Page.reload', { ignoreCache: true });
  await sleep(900);
  let approvalSeenPersistent = false;
  const persistentVideoResult = await waitForVideo(cdp, 180000, {
    label: 'persistentReload',
    forbidApproval: true,
    onSnapshot: (s) => {
      if (approvalVisible(s)) approvalSeenPersistent = true;
    },
  });
  const persistentShot = await screenshot(cdp, 'viewer-persistent.png');
  const persistentDebug = await fetchDebugRetry();
  result.phases.persistentReload = {
    approvalSeen: approvalSeenPersistent,
    video: persistentVideoResult.snap,
    screenshot: persistentShot,
    debug: persistentDebug,
  };
  log(`P1_PHASE persistent_reload_done video=${persistentVideoResult.snap.video.width}x${persistentVideoResult.snap.video.height} approvalSeen=${approvalSeenPersistent}`);

  // ---- Phase 4: second tab/page with the same persistent cookie -> concurrent sessions ----
  log('P1_PHASE multi_session');
  const t2 = await openSecondPage(viewerUrl);
  page2Id = t2.id;
  page2 = new Cdp(t2.webSocketDebuggerUrl);
  await page2.open();
  await preparePage(page2);
  let multiDebug = null;
  let multi1 = null;
  let multi2 = null;
  {
    const deadline = Date.now() + 180000;
    while (Date.now() < deadline) {
      try {
        multi1 = await snapshotOf(cdp);
        multi2 = await snapshotOf(page2);
        if (videoReady(multi1) && videoReady(multi2)) {
          multiDebug = await fetchDebugRetry();
          if (debugLiveSessions(multiDebug).length >= 2 && debugConnectedSessions(multiDebug) >= 2) break;
        }
      } catch (e) {
        result.warnings.push('multi poll: ' + String(e?.message || e));
      }
      await sleep(1000);
    }
  }
  if (!multiDebug) multiDebug = await fetchDebugRetry();
  if (!videoReady(multi1) || !videoReady(multi2)) {
    throw new Error('second page did not render video: ' + JSON.stringify({ multi1: multi1?.video, multi2: multi2?.video }));
  }
  const multiShot = await screenshot(cdp, 'viewer-multisession.png');
  result.phases.multiSession = {
    page1Video: multi1,
    page2Video: multi2,
    screenshot: multiShot,
    debug: multiDebug,
    page2TargetId: page2Id,
  };
  log(`P1_PHASE multi_session_done live=${debugLiveSessions(multiDebug).length} connected=${debugConnectedSessions(multiDebug)} offers=${debugStats(multiDebug).offerCount}`);

  // ---- Phase 5: rotation while streaming (runner rotates when it sees rotation_ready) ----
  log('P1_PHASE rotation_ready');
  const landscape = await waitBothPages(cdp, page2, 120000, (s) => isLandscape(s) && videoReady(s), 'landscape');
  await sleep(1200);
  const landLater1 = await snapshotOf(cdp);
  const landLater2 = await snapshotOf(page2);
  const landShot = await screenshot(cdp, 'viewer-rotation-landscape.png');
  const landDebug = await fetchDebugRetry();
  log(`P1_PHASE landscape_observed page1=${landscape.page1.video.width}x${landscape.page1.video.height} page2=${landscape.page2.video.width}x${landscape.page2.video.height}`);
  const portrait = await waitBothPages(cdp, page2, 120000, (s) => isPortrait(s) && videoReady(s), 'portrait');
  await sleep(1200);
  const portLater1 = await snapshotOf(cdp);
  const portLater2 = await snapshotOf(page2);
  const portShot = await screenshot(cdp, 'viewer-rotation-portrait.png');
  const portDebug = await fetchDebugRetry();
  result.phases.rotationLandscape = {
    page1Video: landscape.page1,
    page2Video: landscape.page2,
    page1Later: landLater1,
    page2Later: landLater2,
    screenshot: landShot,
    debug: landDebug,
  };
  result.phases.rotationPortrait = {
    page1Video: portrait.page1,
    page2Video: portrait.page2,
    page1Later: portLater1,
    page2Later: portLater2,
    screenshot: portShot,
    debug: portDebug,
  };
  log(`P1_PHASE rotation_done resizes=${debugStats(portDebug).captureResizes} offers=${debugStats(portDebug).offerCount} frames=${debugStats(portDebug).framesSent} consent=${debugStats(portDebug).consentRequests}`);

  // ---- Phase 6: close the second page, wait for host revoke, reload -> approval -> Deny ----
  if (page2Id) {
    const closed = await closePage(page2Id);
    log(`P1_PHASE page2_closed closed=${closed}`);
    try {
      page2.close();
    } catch {}
    page2 = null;
    page2Id = null;
  }
  log('P1_PHASE revoke_wait');
  let revokeDebug = null;
  {
    const deadline = Date.now() + 180000;
    while (Date.now() < deadline) {
      try {
        const d = await fetchDebugRetry(2, 5000);
        if (Number(debugStats(d).authDevices ?? 0) === 0 && debugLiveSessions(d).length === 0) {
          revokeDebug = d;
          break;
        }
      } catch (e) {
        result.warnings.push('revoke poll: ' + String(e?.message || e));
      }
      await sleep(800);
    }
  }
  if (!revokeDebug) throw new Error('host revoke was not observed via /p0/debug');
  log(`P1_PHASE revoke_seen trusted=${debugStats(revokeDebug).authDevices} liveSessions=${debugLiveSessions(revokeDebug).length}`);

  log('P1_PHASE revoke_approval_wait');
  await cdp.send('Page.reload', { ignoreCache: true });
  await sleep(1200);
  const revokeApproval = await waitForApproval(cdp, 120000, 'revokeApproval');
  log(`P1_PHASE revoke_code code=${revokeApproval.approval.code}`);
  const revokeApprovalShot = await screenshot(cdp, 'viewer-approval-denied.png');
  const revokeApprovalDebug = await fetchDebugRetry();
  result.phases.revokeApproval = {
    approval: revokeApproval,
    screenshot: revokeApprovalShot,
    debug: revokeApprovalDebug,
  };

  log('P1_PHASE denied_wait');
  let deniedSnap = null;
  {
    const deadline = Date.now() + 120000;
    while (Date.now() < deadline) {
      try {
        const s = await snapshotOf(cdp);
        if (deniedMessageShown(s)) {
          deniedSnap = s;
          break;
        }
      } catch (e) {
        result.warnings.push('denied poll: ' + String(e?.message || e));
      }
      await sleep(600);
    }
  }
  if (!deniedSnap) throw new Error('viewer did not show the denied message; last=' + JSON.stringify(await snapshotOf(cdp)));
  const deniedShot = await screenshot(cdp, 'viewer-denied.png');
  const deniedDebug = await fetchDebugRetry();
  const authInfo = await fetchHttps(`${origin}/api/auth-info`, { timeoutMs: 8000 });
  result.phases.denied = {
    snapshot: deniedSnap,
    screenshot: deniedShot,
    authInfoStatus: authInfo.status,
    authInfoBody: authInfo.body.slice(0, 500),
    debug: deniedDebug,
  };
  log(`P1_PHASE denied_done authInfoStatus=${authInfo.status} body=${authInfo.body.slice(0, 120)}`);

  result.assertions = buildViewerAssertionsP1({
    codecs: result.codecs,
    phases: result.phases,
    finalDebug: deniedDebug,
  });
  result.ok = Object.values(result.assertions).every(Boolean);
  log('assertions: ' + JSON.stringify(result.assertions));
} catch (e) {
  result.errors.push(String(e?.stack || e));
  log('FATAL ' + String(e?.stack || e));
} finally {
  try {
    page2?.close();
  } catch {}
  try {
    cdp?.close();
  } catch {}
  const file = writeResult();
  log(`viewer-result written ${file}`);
  console.log(`P1_VIEWER_RESULT ok=${result.ok}`);
  process.exit(result.ok ? 0 : 1);
}
