#!/usr/bin/env node
// Headless-Chrome end-to-end proof for the Android host P1 product flow.
//
// Drives the real web viewer against the real host approval/trust state machine (no
// auto-approve, no test pattern) over Chrome DevTools Protocol while P1Instrumentation
// operates the phone UI:
//   1. fresh browser: approval overlay with a 6-letter pairing code, host taps Approve,
//      video renders the phone screen and the trusted device is persisted;
//   2. reload with the persistent cookie: auto-connect, no approval overlay;
//   3. second client in an isolated Chrome browser context (separate cookie jar/storage/
//      BroadcastChannel partition, copied trusted device cookie): two concurrent sessions;
//   4. rotation while both sessions stream (runner switches foreground app and rotates
//      the emulator): Settings foreground, host-app foreground, and a rapid double
//      rotation, checking geometry, frame-content coverage, and playback continuity;
//      no re-consent, no reconnect;
//   5. host revokes the trusted browser: reload shows the approval overlay again, host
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
  buildContextCookieParams,
  buildViewerAssertionsP1,
  controlIsHolder,
  controlIsNone,
  controlIsWatcher,
  coverageAtLeast,
  coverageWithin,
  debugConnectedSessions,
  debugInputControl,
  debugInputProbe,
  debugLiveSessions,
  debugRemoteInput,
  debugStats,
  deniedMessageShown,
  frameCoverage,
  isLandscape,
  isPortrait,
  multiSessionFailureDetail,
  ROTATION_COVERAGE,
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

// Test-only injection (never part of web/**): capture the viewer's RTCPeerConnection input
// data channel and binary frames sent on it, so the multi-client P1 proof can replay a
// former holder's real input frames after a Take and verify the host drops them.
const DC_PROBE_SOURCE = `(() => {
  try {
    if (window.__p1dctest) return;
    const OrigPC = window.RTCPeerConnection;
    if (!OrigPC) return;
    const probe = { channels: {}, sent: [], texts: [] };
    window.__p1dctest = probe;
    const origCreate = OrigPC.prototype.createDataChannel;
    if (typeof origCreate !== 'function') return;
    OrigPC.prototype.createDataChannel = function(label, options) {
      const ch = origCreate.call(this, label, options);
      try {
        probe.channels[label] = ch;
        if (label === 'input') {
          const origSend = ch.send.bind(ch);
          ch.send = function(data) {
            try {
              if (typeof data === 'string') {
                probe.texts.push(data);
                if (probe.texts.length > 32) probe.texts.shift();
              } else if (data && data.byteLength !== undefined) {
                const u8 = data instanceof ArrayBuffer
                  ? new Uint8Array(data)
                  : new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
                probe.sent.push(Array.from(u8));
                if (probe.sent.length > 512) probe.sent.shift();
              }
            } catch (_) {}
            return origSend(data);
          };
        }
      } catch (_) {}
      return ch;
    };
  } catch (_) {}
})();`;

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

async function fetchHttps(url, opts = {}, label = '') {
  let r;
  try {
    r = await httpsRequest(url, opts);
  } catch (e) {
    throw new Error(`HTTPS request failed${label ? ' (' + label + ')' : ''} ${url}: ${e?.message || e}`);
  }
  let json = null;
  try {
    json = JSON.parse(r.body);
  } catch {}
  return { ...r, json };
}

async function fetchDebugRetry(attempts = 3, timeoutMs = 8000, label = '') {
  let lastError = null;
  for (let i = 0; i < attempts; i++) {
    try {
      const r = await fetchHttps(debugUrl, { timeoutMs }, label ? 'debug ' + label : 'debug');
      if (r.status !== 200 || !r.json) throw new Error(`debug status ${r.status}`);
      return r.json;
    } catch (e) {
      lastError = new Error(`debug fetch${label ? ' (' + label + ')' : ''} failed: ${e?.message || e}`);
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
    control: (() => {
      const st = q('controlStatus');
      const tx = q('controlStatusText');
      const ac = q('controlAction');
      return {
        hidden: st ? st.hidden : null,
        mode: (st && st.dataset && st.dataset.mode) || '',
        text: tx ? String(tx.textContent || '').trim() : '',
        action: {
          hidden: ac ? ac.hidden : null,
          action: (ac && ac.dataset && ac.dataset.action) || '',
          text: ac ? String(ac.textContent || '').trim() : ''
        }
      };
    })(),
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
      let bright = 0;
      for (let y = 1; y < 64; y += 2) {
        for (let x = 1; x < 64; x += 2) {
          const i = (y * 64 + x) * 4;
          const lum = 0.299 * data[i] + 0.587 * data[i + 1] + 0.114 * data[i + 2];
          sum += lum;
          sum2 += lum * lum;
          if (lum > ${ROTATION_COVERAGE.lumaThreshold}) bright++;
          n++;
        }
      }
      const mean = n ? sum / n : 0;
      const variance = n ? Math.max(0, sum2 / n - mean * mean) : 0;
      out.frame = { mean, variance, samples: n, coverage: n ? bright / n : 0 };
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
    await cdp.send('Page.addScriptToEvaluateOnNewDocument', { source: DC_PROBE_SOURCE }, 15000);
  } catch (e) {
    // The probe is required for the multi-client replay assertion; surface a warning here
    // and let the explicit "capture unavailable" failure explain the missing evidence.
    log('page probe injection failed: ' + String(e));
  }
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

async function openBrowserCdp() {
  let res;
  try {
    res = await fetch(`http://127.0.0.1:${cdpPort}/json/version`);
  } catch (e) {
    throw new Error('Chrome /json/version fetch failed: ' + (e?.message || e));
  }
  if (!res.ok) throw new Error(`Chrome /json/version status ${res.status}`);
  const ver = await res.json();
  if (!ver || !ver.webSocketDebuggerUrl) throw new Error('Chrome has no browser websocket URL');
  const browser = new Cdp(ver.webSocketDebuggerUrl);
  await browser.open();
  return browser;
}

async function waitForTarget(targetId, timeoutMs = 20000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const list = await (await fetch(`http://127.0.0.1:${cdpPort}/json/list`)).json();
      const t = list.find((x) => x.id === targetId && x.webSocketDebuggerUrl);
      if (t) return t;
    } catch {}
    await sleep(250);
  }
  throw new Error(`new page target ${targetId} not found in /json/list`);
}

/**
 * Create the second concurrent client in its own browser context (separate cookie jar,
 * localStorage and BroadcastChannel partition) and copy the trusted device cookie into
 * it. The web viewer deliberately allows only one active tab per storage partition
 * (BroadcastChannel claim); a second tab in the same profile retires the first page and
 * DELETEs its session, so it cannot demonstrate concurrent host sessions. The host allows
 * a persistent grant to hold several concurrent sessions.
 */
async function openIsolatedSecondPage(url, cookieParams) {
  const browser = await openBrowserCdp();
  let contextId = null;
  try {
    const created = await browser.send('Target.createBrowserContext', { disposeOnDetach: false }, 15000);
    contextId = created && created.browserContextId;
    if (!contextId) throw new Error('Target.createBrowserContext returned no browserContextId');
    await browser.send('Storage.setCookies', { cookies: cookieParams, browserContextId: contextId }, 15000);
    const made = await browser.send('Target.createTarget', { url: 'about:blank', browserContextId: contextId }, 15000);
    if (!made || !made.targetId) throw new Error('Target.createTarget returned no targetId');
    const target = await waitForTarget(made.targetId);
    return { browser, contextId, target };
  } catch (e) {
    try {
      if (contextId) await browser.send('Target.disposeBrowserContext', { browserContextId: contextId }, 5000);
    } catch {}
    try {
      browser.close();
    } catch {}
    throw new Error('could not create isolated second browser context: ' + (e?.message || e));
  }
}

async function trustedCookieParamsFrom(cdp, url) {
  const res = await cdp.send('Storage.getCookies', {}, 10000);
  const params = buildContextCookieParams(res && res.cookies, url);
  if (params.length === 0) throw new Error('primary viewer context has no trusted tr_sess cookie to copy');
  return params;
}

async function disposeBrowserContext(browser, contextId) {
  if (!browser || !contextId) return;
  try {
    await browser.send('Target.disposeBrowserContext', { browserContextId: contextId }, 5000);
  } catch (e) {
    result.warnings.push('dispose isolated browser context: ' + String(e?.message || e));
  }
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

/**
 * Poll /p0/debug for the remote input phase. Each poll is bounded so a dead debug
 * endpoint produces a clean viewer-result.json instead of hanging the whole run.
 */
async function waitForInputDebug(label, timeoutMs, predicate, intervalMs = 150) {
  const deadline = Date.now() + timeoutMs;
  let last = null;
  let lastError = null;
  while (Date.now() < deadline) {
    try {
      const d = await fetchDebugRetry(1, 4000, 'input');
      last = d;
      lastError = null;
      const hit = predicate(d);
      if (hit) return { debug: d, hit };
    } catch (e) {
      lastError = e;
    }
    await sleep(intervalMs);
  }
  const probe = last ? debugInputProbe(last) : {};
  const remote = last ? debugRemoteInput(last) : {};
  throw new Error(
    `remote input wait failed (${label}) after ${timeoutMs}ms: ` +
      `probe=${JSON.stringify(probe).slice(0, 1600)} ` +
      `remote=${JSON.stringify(remote).slice(0, 1600)} ` +
      `error=${lastError ? String(lastError.message || lastError) : ''}`,
  );
}

/** Poll the viewer DOM control status until it matches the expected role/action. */
async function waitPageControl(cdp, label, timeoutMs, predicate) {
  const deadline = Date.now() + timeoutMs;
  let last = null;
  let lastError = null;
  while (Date.now() < deadline) {
    try {
      const snap = await snapshotOf(cdp);
      last = snap;
      lastError = null;
      if (predicate(snap && snap.control, snap)) return snap;
    } catch (e) {
      lastError = e;
    }
    await sleep(200);
  }
  throw new Error(
    `control UI wait failed (${label}) after ${timeoutMs}ms: ` +
      `control=${JSON.stringify(last && last.control)} ` +
      `error=${lastError ? String(lastError.message || lastError) : ''}`
  );
}

/** Poll /p0/debug until the host-global input-control state satisfies predicate. */
async function waitForControlDebug(label, timeoutMs, predicate, intervalMs = 200) {
  const deadline = Date.now() + timeoutMs;
  let last = null;
  let lastControl = null;
  let lastError = null;
  while (Date.now() < deadline) {
    try {
      const d = await fetchDebugRetry(1, 4000, 'control');
      const ic = debugInputControl(d);
      last = d;
      lastControl = ic;
      lastError = null;
      const hit = predicate(d, ic);
      if (hit) return { debug: d, control: ic, hit };
    } catch (e) {
      lastError = e;
    }
    await sleep(intervalMs);
  }
  throw new Error(
    `control debug wait failed (${label}) after ${timeoutMs}ms: ` +
      `inputControl=${JSON.stringify(lastControl)} ` +
      `error=${lastError ? String(lastError.message || lastError) : ''}`
  );
}

/** Click the viewer's visible Take/Release control action through its real DOM handler. */
async function clickControlAction(cdp, action) {
  const ok = await evalValue(cdp, `(() => {
    const b = document.getElementById('controlAction');
    if (!b || b.hidden !== false) return false;
    if ((b.dataset && b.dataset.action) !== ${JSON.stringify(action)}) return false;
    b.click();
    return true;
  })()`, 15000);
  if (!ok) throw new Error(`control action ${action} is not available on the page`);
  return ok;
}

/**
 * Read and clear the binary input-channel frames captured by the injected probe. Only
 * frames with a viewer input opcode (0x01..0x09) are returned as replay candidates.
 */
async function readCapturedInputFrames(cdp) {
  return evalValue(cdp, `(() => {
    const p = window.__p1dctest;
    if (!p || !Array.isArray(p.sent)) return { available: false, frames: [] };
    const frames = p.sent.filter((f) => Array.isArray(f) && f.length > 0 && f[0] >= 1 && f[0] <= 9);
    p.sent.length = 0;
    return { available: true, frames };
  })()`, 15000);
}

/** Send previously captured raw input-channel frames through the page's real data channel. */
async function replayCapturedInputFrames(cdp, frames) {
  return evalValue(cdp, `(() => {
    const p = window.__p1dctest;
    const ch = p && p.channels && p.channels.input;
    if (!ch) return { ok: false, reason: 'missing-input-channel' };
    if (ch.readyState !== 'open') return { ok: false, reason: 'input-channel-' + String(ch.readyState || '') };
    const frames = ${JSON.stringify(frames)};
    for (const f of frames) ch.send(new Uint8Array(f));
    return { ok: true, sent: frames.length, readyState: ch.readyState };
  })()`, 15000);
}

async function screenGeometryOf(cdp) {
  const geometry = await evalValue(cdp, `(() => {
    const v = document.getElementById('screen');
    if (!v) return null;
    const r = v.getBoundingClientRect();
    return { left: r.left, top: r.top, width: r.width, height: r.height };
  })()`);
  return geometry && geometry.width > 0 && geometry.height > 0 ? geometry : null;
}

function targetPointFrom(geometry, target) {
  if (!geometry || !target) return null;
  const nx = Number(target.nx);
  const ny = Number(target.ny);
  if (!Number.isFinite(nx) || !Number.isFinite(ny)) return null;
  return {
    x: geometry.left + nx * (geometry.width - 1),
    y: geometry.top + ny * (geometry.height - 1),
  };
}

async function pointerMove(cdp, point, buttons = 0) {
  await cdp.send('Input.dispatchMouseEvent', {
    type: 'mouseMoved',
    x: point.x,
    y: point.y,
    button: buttons ? 'left' : 'none',
    buttons,
  }, 10000);
}

async function pointerButton(cdp, type, point, buttons) {
  await cdp.send('Input.dispatchMouseEvent', {
    type,
    x: point.x,
    y: point.y,
    button: 'left',
    buttons,
    clickCount: 1,
  }, 10000);
}

async function pointerWheel(cdp, point, deltaY) {
  await cdp.send('Input.dispatchMouseEvent', {
    type: 'mouseWheel',
    x: point.x,
    y: point.y,
    deltaX: 0,
    deltaY,
  }, 10000);
}

async function keyStroke(cdp, { key, code, vk, text }) {
  const base = { key, code, windowsVirtualKeyCode: vk, nativeVirtualKeyCode: vk };
  await cdp.send('Input.dispatchKeyEvent', {
    type: 'keyDown',
    ...base,
    ...(text ? { text, unmodifiedText: text } : {}),
  }, 10000);
  await sleep(30);
  await cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', ...base }, 10000);
  await sleep(30);
}

async function waitBothPages(cdp1, cdp2, timeoutMs, predicate, label) {
  const deadline = Date.now() + timeoutMs;
  let last = null;
  let lastLog = 0;
  while (Date.now() < deadline) {
    try {
      const a = await snapshotOf(cdp1);
      const b = await snapshotOf(cdp2);
      last = { page1: a, page2: b };
      if (predicate(a) && predicate(b)) return { page1: a, page2: b };
      if (Date.now() - lastLog >= 5000) {
        lastLog = Date.now();
        const brief = (s) => ({
          video: s && s.video ? `${s.video.width}x${s.video.height}@${Number(s.video.currentTime || 0).toFixed(1)}` : 'none',
          frame: s && s.frame ? `mean=${Number(s.frame.mean).toFixed(1)} var=${Number(s.frame.variance).toFixed(0)} cov=${frameCoverage(s) === null ? 'n/a' : frameCoverage(s).toFixed(3)}` : 'none',
          approval: Boolean(s && s.approval && s.approval.authFormVisible),
        });
        log(`waiting ${label}: page1=${JSON.stringify(brief(a))} page2=${JSON.stringify(brief(b))}`);
      }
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
let browserCdp = null;
let browserContextId = null;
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

  // ---- Phase 1: fresh browser -> pairing code overlay -> host Approve -> video ----
  log('P1_PHASE approve_wait_approval');
  await cdp.send('Page.navigate', { url: viewerUrl });
  await sleep(1200);
  const approveApproval = await waitForApproval(cdp, 120000, 'approve');
  log(`P1_PHASE approve_code code=${approveApproval.approval.code}`);
  const approveApprovalShot = await screenshot(cdp, 'viewer-approval-approve.png');
  const approveVideoResult = await waitForVideo(cdp, 180000, { label: 'approve' });
  const approveShot = await screenshot(cdp, 'viewer-approved.png');
  const approveDebug = await fetchDebugRetry(3, 8000, 'approve');
  result.phases.approve = {
    approval: approveApproval,
    approvalScreenshot: approveApprovalShot,
    video: approveVideoResult.snap,
    screenshot: approveShot,
    debug: approveDebug,
  };
  log(`P1_PHASE approve_done video=${approveVideoResult.snap.video.width}x${approveVideoResult.snap.video.height} trusted=${debugStats(approveDebug).authDevices}`);

  // ---- Phase 2: persistent-cookie reload auto-connects without approval ----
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
  const persistentDebug = await fetchDebugRetry(3, 8000, 'persistentReload');
  result.phases.persistentReload = {
    approvalSeen: approvalSeenPersistent,
    video: persistentVideoResult.snap,
    screenshot: persistentShot,
    debug: persistentDebug,
  };
  log(`P1_PHASE persistent_reload_done video=${persistentVideoResult.snap.video.width}x${persistentVideoResult.snap.video.height} approvalSeen=${approvalSeenPersistent}`);

  // ---- Phase 3: second client in an isolated browser context -> concurrent sessions ----
  log('P1_PHASE multi_wait_slot');
  let preMultiDebug = null;
  {
    // After the persistent reload the previous primary session may linger briefly while its
    // transport is reaped. Open the second client only once the host reports exactly one
    // live primary session, so the new offer has a free session and relay slot instead of
    // deterministically hitting the 2-session/2-slot limit (409).
    const deadline = Date.now() + 45000;
    let lastPreDebug = null;
    let lastPreError = null;
    while (Date.now() < deadline) {
      try {
        const d = await fetchDebugRetry(2, 4000, 'multiPre');
        lastPreDebug = d;
        lastPreError = null;
        if (debugLiveSessions(d).length === 1 && debugConnectedSessions(d) >= 1) {
          preMultiDebug = d;
          break;
        }
      } catch (e) {
        lastPreError = e;
      }
      await sleep(700);
    }
    if (!preMultiDebug) {
      throw new Error('primary viewer session did not settle to one live session before the second client: ' + JSON.stringify({
        offers: debugStats(lastPreDebug).offerCount ?? null,
        live: debugLiveSessions(lastPreDebug).length,
        connected: debugConnectedSessions(lastPreDebug),
        sessions: debugLiveSessions(lastPreDebug).map((s) => ({
          id: typeof s.id === 'string' ? s.id.slice(0, 8) : s.id,
          connected: s.connected === true,
          relaySlot: s.relaySlot ?? null,
        })),
        lastPreError: lastPreError ? String(lastPreError.message || lastPreError) : null,
      }));
    }
  }
  log(`P1_PHASE multi_ready live=${debugLiveSessions(preMultiDebug).length} connected=${debugConnectedSessions(preMultiDebug)} offers=${debugStats(preMultiDebug).offerCount}`);

  log('P1_PHASE multi_session');
  const offersAtMulti = debugStats(preMultiDebug).offerCount ?? 0;
  const trustedCookieParams = await trustedCookieParamsFrom(cdp, viewerUrl);
  const opened2 = await openIsolatedSecondPage(viewerUrl, trustedCookieParams);
  browserCdp = opened2.browser;
  browserContextId = opened2.contextId;
  page2Id = opened2.target.id;
  page2 = new Cdp(opened2.target.webSocketDebuggerUrl);
  await page2.open();
  await preparePage(page2);
  // Verify the isolated context received the trusted cookie before the viewer loads.
  // Network.getCookies with the viewer URL reports what this page's own cookie jar sends.
  const copiedCookies = await page2.send('Network.getCookies', { urls: [viewerUrl] }, 10000);
  const copied = buildContextCookieParams(copiedCookies && copiedCookies.cookies, viewerUrl);
  if (!copied.some((c) => c.value === trustedCookieParams[0].value)) {
    throw new Error('isolated browser context is missing the trusted cookie: ' + JSON.stringify({
      names: ((copiedCookies && copiedCookies.cookies) || []).map((c) => c.name),
    }));
  }
  log(`P1_PHASE multi_context_ready context=${browserContextId} target=${page2Id}`);
  await page2.send('Page.navigate', { url: viewerUrl });

  let multiDebug = null;
  let multi1 = null;
  let multi2 = null;
  let lastDebugError = null;
  let debugUnreachableSince = 0;
  {
    const deadline = Date.now() + 180000;
    while (Date.now() < deadline) {
      try {
        multi1 = await snapshotOf(cdp);
        multi2 = await snapshotOf(page2);
      } catch (e) {
        result.warnings.push('multi snapshot: ' + String(e?.message || e));
      }
      try {
        const d = await fetchDebugRetry(2, 4000, 'multi');
        multiDebug = d;
        lastDebugError = null;
        debugUnreachableSince = 0;
        if (videoReady(multi1) && videoReady(multi2) && debugLiveSessions(d).length >= 2 && debugConnectedSessions(d) >= 2) break;
      } catch (e) {
        lastDebugError = e;
        result.warnings.push('multi debug poll: ' + String(e?.message || e));
        // The instrumentation host lingers 45 s after an aborted flow and then stops; do
        // not sit for the full 180 s on a dead debug endpoint. Remember the error and let
        // the failure diagnostic below / outer handler write viewer-result.json cleanly.
        if (!debugUnreachableSince) debugUnreachableSince = Date.now();
        else if (Date.now() - debugUnreachableSince >= 12000) break;
      }
      await sleep(1000);
    }
  }
  if (!multiDebug && !debugUnreachableSince) {
    try {
      multiDebug = await fetchDebugRetry(2, 4000, 'multiFinal');
    } catch (e) {
      lastDebugError = e;
    }
  }
  const multiConcurrent = videoReady(multi1) && videoReady(multi2) &&
    debugLiveSessions(multiDebug).length >= 2 && debugConnectedSessions(multiDebug) >= 2;
  if (!multiConcurrent) {
    const detail = multiSessionFailureDetail({
      offersAtMulti,
      debug: multiDebug,
      page1: multi1,
      page2: multi2,
      preMultiDebug,
      lastDebugError,
    });
    throw new Error('second isolated-context client did not stream concurrently: ' + JSON.stringify(detail));
  }
  const multiShot = await screenshot(cdp, 'viewer-multisession.png');
  result.phases.multiSession = {
    page1Video: multi1,
    page2Video: multi2,
    screenshot: multiShot,
    debug: multiDebug,
    page2TargetId: page2Id,
    isolatedBrowserContext: browserContextId,
    preMultiDebug,
  };
  log(`P1_PHASE multi_session_done live=${debugLiveSessions(multiDebug).length} connected=${debugConnectedSessions(multiDebug)} offers=${debugStats(multiDebug).offerCount} page2Context=${browserContextId}`);

  // ---- Phase 3a: fork.13 input-control baseline (page1 holder, page2 watch-only) ----
  {
    const p1 = await waitPageControl(cdp, 'page1 baseline holder', 30000, (c) => controlIsHolder(c));
    const p2 = await waitPageControl(page2, 'page2 baseline watcher', 30000, (c) => controlIsWatcher(c));
    const match = String(p2.control.text || '').match(/^Watch-only: (.+) is controlling$/);
    const label = match ? match[1] : '';
    const baseline = await waitForControlDebug(
      'baseline holder',
      30000,
      (d, ic) => !!(ic.controller && ic.controller.label === label) && Number(ic.epoch) >= 1
    );
    result.phases.multiControl = {
      baseline: {
        page1: p1.control,
        page2: p2.control,
        host: baseline.control,
        label,
        controllerLabelMatches: !!(baseline.control.controller && baseline.control.controller.label === label),
        sessions: debugLiveSessions(baseline.debug).map((s) => ({
          id: typeof s.id === 'string' ? s.id.slice(0, 8) : s.id,
          connected: s.connected === true,
        })),
      },
    };
    log(`P1_PHASE multi_control_baseline label=${JSON.stringify(label)} epoch=${baseline.control.epoch} page1=${JSON.stringify(p1.control)} page2=${JSON.stringify(p2.control)}`);
  }

  // ---- Phase 3b: viewer remote control against the debug fixture ----
  // The host opens InputProbeActivity after multi-session is ready and publishes its
  // widget targets/state via /p0/debug. The primary viewer drives real mouse/keyboard
  // events through its normal input path; the host injects them through the bound
  // accessibility service. Only the debug fixture state is read (no product text).
  log('P1_PHASE input_control_wait');
  const inputReady = await waitForInputDebug('input probe ready', 90000, (d) => {
    const probe = debugInputProbe(d);
    const remote = debugRemoteInput(d);
    if (
      probe.ready === true && probe.resumed === true &&
      Number(probe.displayWidth) > 1 && Number(probe.displayHeight) > 1 &&
      remote.bound === true && remote.allowed === true && remote.available === true &&
      remote.sharing === true && remote.gestureActive === false
    ) {
      return { probe, remote };
    }
    return null;
  });
  const inputProbe = inputReady.hit.probe;
  const inputRemote = inputReady.hit.remote;
  const inputDisplay = {
    width: Number(inputProbe.displayWidth),
    height: Number(inputProbe.displayHeight),
  };
  const inputTarget = (name, prefix = '') => {
    const t = inputProbe.targets && inputProbe.targets[name];
    if (!t || typeof t !== 'object') {
      throw new Error(`input probe target missing (${name}): targets=${JSON.stringify(inputProbe.targets)}`);
    }
    const nx = Number(prefix ? t[prefix + 'Nx'] : t.nx);
    const ny = Number(prefix ? t[prefix + 'Ny'] : t.ny);
    if (!Number.isFinite(nx) || !Number.isFinite(ny) || nx < 0 || nx > 1 || ny < 0 || ny > 1) {
      throw new Error(`input probe target invalid (${name}${prefix ? ':' + prefix : ''}): ${JSON.stringify(t)}`);
    }
    return { nx, ny };
  };
  const inputTargets = {
    tap: inputTarget('tap'),
    dragCenter: inputTarget('drag'),
    dragFrom: inputTarget('drag', 'from'),
    dragTo: inputTarget('drag', 'to'),
    scroll: inputTarget('scroll'),
    edit: inputTarget('edit'),
  };
  const inputGeometry = await evalValue(cdp, `(() => {
    const v = document.getElementById('screen');
    if (!v) return null;
    const r = v.getBoundingClientRect();
    const stage = document.getElementById('stage');
    const sr = stage ? stage.getBoundingClientRect() : null;
    return {
      left: r.left, top: r.top, width: r.width, height: r.height,
      video: { width: v.videoWidth || 0, height: v.videoHeight || 0 },
      stage: sr ? { left: sr.left, top: sr.top, width: sr.width, height: sr.height } : null,
      viewport: { width: window.innerWidth, height: window.innerHeight },
      dpr: window.devicePixelRatio || 1
    };
  })()`);
  if (!inputGeometry || !(inputGeometry.width > 20) || !(inputGeometry.height > 20)) {
    throw new Error('input probe video frame is not laid out: ' + JSON.stringify(inputGeometry));
  }
  const inputAspect = inputGeometry.width / inputGeometry.height;
  const displayAspect = inputDisplay.width / inputDisplay.height;
  const inputAspectDelta = Math.abs(inputAspect - displayAspect);
  if (inputAspectDelta > 0.12) {
    throw new Error('viewer video aspect does not match the input target display: ' + JSON.stringify({
      inputGeometry,
      inputDisplay,
      inputAspect,
      displayAspect,
    }));
  }
  if (inputAspectDelta > 0.02) {
    result.warnings.push(`input probe aspect delta ${inputAspectDelta.toFixed(4)} (frame=${inputAspect.toFixed(4)} display=${displayAspect.toFixed(4)})`);
  }
  const inputPoint = (t) => ({
    x: inputGeometry.left + t.nx * (inputGeometry.width - 1),
    y: inputGeometry.top + t.ny * (inputGeometry.height - 1),
  });
  const dragTarget = inputProbe.targets.drag;
  const dragRightNorm = {
    nx: Number(dragTarget && dragTarget.right) / Math.max(1, inputDisplay.width - 1),
    ny: Number(dragTarget && dragTarget.y) / Math.max(1, inputDisplay.height - 1),
  };
  if (
    !Number.isFinite(dragRightNorm.nx) || !Number.isFinite(dragRightNorm.ny) ||
    dragRightNorm.nx < 0 || dragRightNorm.nx > 1 ||
    dragRightNorm.ny < 0 || dragRightNorm.ny > 1
  ) {
    throw new Error('input probe drag-right target invalid: ' + JSON.stringify({ dragTarget, inputDisplay }));
  }
  const inputPoints = {
    tap: inputPoint(inputTargets.tap),
    dragFrom: inputPoint(inputTargets.dragFrom),
    dragTo: inputPoint(inputTargets.dragTo),
    dragRight: inputPoint(dragRightNorm),
    scroll: inputPoint(inputTargets.scroll),
    edit: inputPoint(inputTargets.edit),
  };
  const inputHits = {};
  for (const [name, point] of Object.entries(inputPoints)) {
    inputHits[name] = await evalValue(cdp, `(() => {
      const e = document.elementFromPoint(${Number(point.x)}, ${Number(point.y)});
      return e ? { id: String(e.id || ''), tag: String(e.tagName || ''), cls: String(e.className || '') } : null;
    })()`);
  }
  const coveredPoints = Object.entries(inputHits).filter(([, h]) => !h || h.id !== 'stage');
  if (coveredPoints.length) {
    throw new Error('viewer input points are not on the stage: ' + JSON.stringify({ inputPoints, inputHits, coveredPoints }));
  }
  const inputStateWait = (label, timeoutMs, predicate) => waitForInputDebug(`input ${label}`, timeoutMs, (d) => {
    const probe = debugInputProbe(d);
    if (probe.ready !== true || probe.resumed !== true) return null;
    const state = probe.state || {};
    const remote = debugRemoteInput(d);
    return predicate(state, probe, remote) ? { state, probe, remote } : null;
  });

  log(`P1_PHASE input_control_ready frame=${Math.round(inputGeometry.width)}x${Math.round(inputGeometry.height)} tap=${inputTargets.tap.nx.toFixed(3)},${inputTargets.tap.ny.toFixed(3)} bound=${inputRemote.bound} allowed=${inputRemote.allowed} available=${inputRemote.available} editInitiallyFocused=${(inputProbe.state || {}).editFocused === true}`);

  // The InputProbeActivity OPEN transition can still be settling when the probe reports
  // ready; WindowManager may route the first tap to the outgoing input sink. Give the
  // window one second, then allow a single bounded retry only if the probe is still
  // ready/resumed with no observed tap and the host is ready with no gesture active.
  // The final tap assertion below remains the same 20 s strict wait.
  await sleep(1000);
  let firstTapRetry = false;
  const sendTap = async () => {
    await pointerMove(cdp, inputPoints.tap);
    await pointerButton(cdp, 'mousePressed', inputPoints.tap, 1);
    await sleep(70);
    await pointerButton(cdp, 'mouseReleased', inputPoints.tap, 0);
  };
  const tapPredicate = (state, probe, remote) =>
    state.tapCount >= 1 && remote.gestureActive === false;
  await sendTap();
  try {
    await inputStateWait('tap observation', 2500, (state) => state.tapCount >= 1);
  } catch {
    // The first gesture may have been dropped by the transition. Retry once only under
    // the failure-analysis conditions; otherwise fall through to the existing strict wait.
    let retryDebug = null;
    try {
      retryDebug = await fetchDebugRetry(2, 4000, 'tapRetry');
    } catch {}
    const retryProbe = retryDebug ? debugInputProbe(retryDebug) : {};
    const retryRemote = retryDebug ? debugRemoteInput(retryDebug) : {};
    const retryState = retryProbe.state || {};
    const hostReady = retryRemote.bound === true && retryRemote.allowed === true &&
      retryRemote.available === true && retryRemote.sharing === true;
    if (
      retryDebug !== null && hostReady &&
      retryProbe.ready === true && retryProbe.resumed === true &&
      Number(retryState.tapCount || 0) === 0 && retryRemote.gestureActive === false
    ) {
      firstTapRetry = true;
      log(`P1_PHASE input_control_tap_retry ready=${retryProbe.ready} resumed=${retryProbe.resumed} tapCount=${retryState.tapCount ?? 0} gestureActive=${retryRemote.gestureActive} bound=${retryRemote.bound} allowed=${retryRemote.allowed} available=${retryRemote.available} sharing=${retryRemote.sharing}`);
      await sendTap();
    }
  }
  const tapWait = await inputStateWait('tap', 20000, tapPredicate);
  log(`P1_PHASE input_control_tap tapCount=${tapWait.hit.state.tapCount} gestureActive=${tapWait.hit.remote.gestureActive}`);
  const capturedTap = await readCapturedInputFrames(cdp);
  const capturedTapFrames = Array.isArray(capturedTap.frames) ? capturedTap.frames : [];
  log(`P1_PHASE input_control_capture available=${capturedTap.available} frames=${capturedTapFrames.length} opcodes=${capturedTapFrames.map((f) => f[0]).join(',')}`);

  // Long press: hold past the mapper long-press threshold and the 700 ms stroke.
  await pointerMove(cdp, inputPoints.tap);
  await pointerButton(cdp, 'mousePressed', inputPoints.tap, 1);
  await sleep(1500);
  await pointerButton(cdp, 'mouseReleased', inputPoints.tap, 0);
  const longWait = await inputStateWait('long press', 20000, (state, probe, remote) =>
    state.longPressCount >= 1 && remote.gestureActive === false);
  log(`P1_PHASE input_control_longpress longPressCount=${longWait.hit.state.longPressCount} tapCount=${longWait.hit.state.tapCount}`);

  // Short-hold regression: a release at about 600 ms lands inside the 700 ms long-press
  // stroke. The busy gate must reset the held-button state so the following normal tap
  // still registers instead of being swallowed as a stale second press.
  await pointerMove(cdp, inputPoints.tap);
  await pointerButton(cdp, 'mousePressed', inputPoints.tap, 1);
  await sleep(600);
  await pointerButton(cdp, 'mouseReleased', inputPoints.tap, 0);
  const shortHoldWait = await inputStateWait('short hold', 20000, (state, probe, remote) =>
    state.longPressCount >= 2 && remote.gestureActive === false);
  log(`P1_PHASE input_control_short_hold longPressCount=${shortHoldWait.hit.state.longPressCount} gestureActive=${shortHoldWait.hit.remote.gestureActive}`);
  await pointerMove(cdp, inputPoints.tap);
  await pointerButton(cdp, 'mousePressed', inputPoints.tap, 1);
  await sleep(70);
  await pointerButton(cdp, 'mouseReleased', inputPoints.tap, 0);
  const postHoldTapWait = await inputStateWait('post-hold tap', 20000, (state, probe, remote) =>
    state.tapCount >= 2 && remote.gestureActive === false);
  log(`P1_PHASE input_control_post_hold_tap tapCount=${postHoldTapWait.hit.state.tapCount} gestureActive=${postHoldTapWait.hit.remote.gestureActive}`);

  // Drag the SeekBar from 20% to 80% with a held left button.
  log('P1_PHASE input_control_drag');
  await pointerMove(cdp, inputPoints.dragFrom);
  await pointerButton(cdp, 'mousePressed', inputPoints.dragFrom, 1);
  await sleep(80);
  const dragSteps = 10;
  for (let i = 1; i <= dragSteps; i++) {
    const t = i / dragSteps;
    const p = {
      x: inputPoints.dragFrom.x + (inputPoints.dragTo.x - inputPoints.dragFrom.x) * t,
      y: inputPoints.dragFrom.y + (inputPoints.dragTo.y - inputPoints.dragFrom.y) * t,
    };
    await pointerMove(cdp, p, 1);
    await sleep(90);
  }
  await sleep(350);
  await pointerButton(cdp, 'mouseReleased', inputPoints.dragTo, 0);
  const dragWait = await inputStateWait('drag', 25000, (state, probe, remote) =>
    state.dragFromUser === true && state.dragProgress >= 60 && remote.gestureActive === false);
  log(`P1_PHASE input_control_drag_done progress=${dragWait.hit.state.dragProgress} fromUser=${dragWait.hit.state.dragFromUser} gestureActive=${dragWait.hit.remote.gestureActive}`);

  // Wheel over the ScrollView.
  await pointerMove(cdp, inputPoints.scroll);
  await pointerWheel(cdp, inputPoints.scroll, 320);
  const scrollWait = await inputStateWait('wheel', 20000, (state, probe, remote) =>
    state.scrollY > 0 && remote.gestureActive === false);
  log(`P1_PHASE input_control_scroll scrollY=${scrollWait.hit.state.scrollY}`);

  // Focus the native text field and type h, i, Backspace -> h.
  await pointerMove(cdp, inputPoints.edit);
  await pointerButton(cdp, 'mousePressed', inputPoints.edit, 1);
  await sleep(70);
  await pointerButton(cdp, 'mouseReleased', inputPoints.edit, 0);
  const focusWait = await inputStateWait('edit focus', 20000, (state, probe, remote) =>
    state.editFocused === true && remote.gestureActive === false);
  log(`P1_PHASE input_control_edit_focused editFocused=${focusWait.hit.state.editFocused} text=${JSON.stringify(focusWait.hit.state.text)}`);
  await keyStroke(cdp, { key: 'h', code: 'KeyH', vk: 72, text: 'h' });
  const textHWait = await inputStateWait('text h', 15000, (state) => state.editFocused === true && state.text === 'h');
  await keyStroke(cdp, { key: 'i', code: 'KeyI', vk: 73, text: 'i' });
  const textHIWait = await inputStateWait('text hi', 15000, (state) => state.text === 'hi');
  await keyStroke(cdp, { key: 'Backspace', code: 'Backspace', vk: 8 });
  const textFinalWait = await inputStateWait('text backspace', 15000, (state) => state.text === 'h');
  log(`P1_PHASE input_control_text h=${JSON.stringify(textHWait.hit.state.text)} hi=${JSON.stringify(textHIWait.hit.state.text)} final=${JSON.stringify(textFinalWait.hit.state.text)}`);

  // ---- Phase 3c: multi-client control handover while the probe is still foreground ----
  // Page1 holds the lease. Start a real in-flight drag, then Take from page2: the old
  // holder's drag must cancel, page1 becomes watch-only, and replaying real captured page1
  // input frames after the swap must be dropped without touching the probe. Page2 then
  // proves real input, releases, retakes, and drives the global Back for this phase.
  if (!result.phases.multiControl) throw new Error('multi-control baseline missing before handover');
  log('P1_PHASE multi_control_take_start');
  // Use the right side of the SeekBar: the original drag already proved progress >= 60,
  // and a takeover cancel must not pull the probe's final state back below that threshold.
  await pointerMove(cdp, inputPoints.dragTo);
  await pointerButton(cdp, 'mousePressed', inputPoints.dragTo, 1);
  await sleep(80);
  let lastDragPoint = inputPoints.dragTo;
  for (let i = 1; i <= 3; i++) {
    const t = i / 8;
    lastDragPoint = {
      x: inputPoints.dragTo.x + (inputPoints.dragRight.x - inputPoints.dragTo.x) * t,
      y: inputPoints.dragTo.y + (inputPoints.dragRight.y - inputPoints.dragTo.y) * t,
    };
    await pointerMove(cdp, lastDragPoint, 1);
    await sleep(100);
  }
  const inflightWait = await waitForInputDebug('in-flight drag', 20000, (d) => {
    const remote = debugRemoteInput(d);
    const state = (debugInputProbe(d).state) || {};
    return remote.gestureActive === true ? { remote, state } : null;
  });
  const beforeTakeDebug = await fetchDebugRetry(3, 8000, 'controlBeforeTake');
  const hcBeforeTake = debugInputControl(beforeTakeDebug);
  const probeBeforeTake = debugInputProbe(beforeTakeDebug).state || {};
  log(`P1_PHASE multi_control_inflight gestureActive=${inflightWait.hit.remote.gestureActive} epoch=${hcBeforeTake.epoch} dragProgress=${probeBeforeTake.dragProgress} tapCount=${probeBeforeTake.tapCount}`);
  await clickControlAction(page2, 'take');
  const takeHostWait = await waitForControlDebug('take holder', 30000, (d, ic) => {
    const c = ic.counters || {};
    return Number(ic.epoch) === Number(hcBeforeTake.epoch) + 1 &&
      Number(c.controlTakeovers ?? 0) === Number(hcBeforeTake.counters?.controlTakeovers ?? 0) + 1 &&
      !!ic.controller
      ? { hostControl: ic }
      : null;
  });
  const takeP1 = await waitPageControl(cdp, 'page1 watch after take', 30000, (c) => controlIsWatcher(c));
  const takeP2 = await waitPageControl(page2, 'page2 holder after take', 30000, (c) => controlIsHolder(c));
  const canceledWait = await waitForInputDebug('take cancels gesture', 20000, (d) => {
    const remote = debugRemoteInput(d);
    const state = (debugInputProbe(d).state) || {};
    return remote.gestureActive === false ? { remote, state } : null;
  });
  // Clean the local page1 pointer after the host-canceled drag; the release may itself be a
  // non-holder frame, so measure the replay drop baseline after it settles.
  await pointerButton(cdp, 'mouseReleased', lastDragPoint, 0);
  await sleep(300);
  const preReplayDebug = await fetchDebugRetry(3, 8000, 'controlBeforeReplay');
  const hcBeforeReplay = debugInputControl(preReplayDebug);
  const probeBeforeReplay = debugInputProbe(preReplayDebug).state || {};
  const replayResult = await replayCapturedInputFrames(cdp, capturedTapFrames);
  if (!replayResult || replayResult.ok !== true) {
    throw new Error('could not replay captured page1 input frames: ' + JSON.stringify(replayResult));
  }
  const droppedTarget = Number(hcBeforeReplay.counters?.inputDroppedNotController ?? 0) + capturedTapFrames.length;
  const replayHostWait = await waitForControlDebug('watcher replay dropped', 20000, (d, ic) => {
    const c = ic.counters || {};
    return capturedTapFrames.length >= 1 &&
      Number(c.inputDroppedNotController ?? 0) >= droppedTarget
      ? { hostControl: ic }
      : null;
  });
  const replayAfterDebug = await fetchDebugRetry(3, 8000, 'controlAfterReplay');
  const hcAfterReplay = debugInputControl(replayAfterDebug);
  const probeAfterReplay = debugInputProbe(replayAfterDebug).state || {};
  const hcTake = debugInputControl(takeHostWait.debug);
  result.phases.multiControl.take = {
    page1: takeP1.control,
    page2: takeP2.control,
    host: hcTake,
    gestureActiveBefore: inflightWait.hit.remote.gestureActive,
    gestureActiveAfter: canceledWait.hit.remote.gestureActive,
    epochBefore: Number(hcBeforeTake.epoch),
    epochAfter: Number(hcTake.epoch),
    takeoversBefore: Number(hcBeforeTake.counters?.controlTakeovers ?? 0),
    takeoversAfter: Number(hcTake.counters?.controlTakeovers ?? 0),
    probeBeforeTake,
    probeAfterTake: canceledWait.hit.state,
    probeAfterReplay,
    replay: {
      available: replayResult.ok === true && capturedTapFrames.length >= 1,
      frames: capturedTapFrames,
      droppedBefore: Number(hcBeforeReplay.counters?.inputDroppedNotController ?? 0),
      droppedAfter: Number(hcAfterReplay.counters?.inputDroppedNotController ?? 0),
      probeTapBefore: Number(probeBeforeReplay.tapCount ?? 0),
      probeTapAfter: Number(probeAfterReplay.tapCount ?? 0),
      probeDragBefore: Number(probeBeforeReplay.dragProgress ?? 0),
      probeDragAfter: Number(probeAfterReplay.dragProgress ?? 0),
      channel: replayResult,
    },
  };
  log(`P1_PHASE multi_control_take epoch=${hcTake.epoch} takeovers=${hcTake.counters?.controlTakeovers} dropped=${hcBeforeReplay.counters?.inputDroppedNotController}->${hcAfterReplay.counters?.inputDroppedNotController} frames=${capturedTapFrames.length} tap=${probeBeforeReplay.tapCount}->${probeAfterReplay.tapCount} drag=${probeBeforeReplay.dragProgress}->${probeAfterReplay.dragProgress}`);

  log('P1_PHASE multi_control_new_holder_tap');
  const geometry2 = await screenGeometryOf(page2);
  const tapPoint2 = targetPointFrom(geometry2, inputTargets.tap);
  if (!tapPoint2) throw new Error('page2 tap target geometry missing: ' + JSON.stringify(geometry2));
  const hit2 = await evalValue(page2, `(() => {
    const e = document.elementFromPoint(${Number(tapPoint2.x)}, ${Number(tapPoint2.y)});
    return e ? { id: e.id || '', tag: e.tagName || '' } : null;
  })()`);
  if (!hit2 || hit2.id !== 'stage') {
    throw new Error('page2 tap point does not hit the stage: ' + JSON.stringify({ tapPoint2, hit2, geometry2 }));
  }
  const preTapDebug = await fetchDebugRetry(3, 8000, 'controlBeforeNewHolderTap');
  const preTapProbe = debugInputProbe(preTapDebug).state || {};
  await pointerMove(page2, tapPoint2);
  await pointerButton(page2, 'mousePressed', tapPoint2, 1);
  await sleep(70);
  await pointerButton(page2, 'mouseReleased', tapPoint2, 0);
  const newTapWait = await inputStateWait('new holder tap', 20000, (state, probe, remote) =>
    Number(state.tapCount ?? 0) >= Number(preTapProbe.tapCount ?? 0) + 1 && remote.gestureActive === false);
  const afterNewTapDebug = await fetchDebugRetry(3, 8000, 'controlAfterNewHolderTap');
  const tapControl = debugInputControl(afterNewTapDebug);
  const stillHolderP2 = await waitPageControl(page2, 'page2 still holder', 10000, (c) => controlIsHolder(c));
  result.phases.multiControl.newHolderTap = {
    beforeTapCount: Number(preTapProbe.tapCount ?? 0),
    afterTapCount: Number(newTapWait.hit.state.tapCount ?? 0),
    host: tapControl,
    page2: stillHolderP2.control,
    geometry: geometry2,
    target: inputTargets.tap,
    hit: hit2,
  };
  log(`P1_PHASE multi_control_new_holder_tap_done tap=${preTapProbe.tapCount}->${newTapWait.hit.state.tapCount} epoch=${tapControl.epoch}`);

  const releaseBeforeDebug = await fetchDebugRetry(3, 8000, 'controlBeforeRelease');
  const hcReleaseBefore = debugInputControl(releaseBeforeDebug);
  await sleep(400);
  await clickControlAction(page2, 'release');
  const releaseHostWait = await waitForControlDebug('release no holder', 30000, (d, ic) => {
    const c = ic.counters || {};
    return ic.controller === null &&
      Number(ic.epoch) === Number(hcReleaseBefore.epoch) + 1 &&
      Number(c.controlReleases ?? 0) === Number(hcReleaseBefore.counters?.controlReleases ?? 0) + 1
      ? { hostControl: ic }
      : null;
  });
  const relP1 = await waitPageControl(cdp, 'page1 no controller after release', 20000, (c) => controlIsNone(c));
  const relP2 = await waitPageControl(page2, 'page2 no controller after release', 20000, (c) => controlIsNone(c));
  const hcRelease = debugInputControl(releaseHostWait.debug);
  result.phases.multiControl.release = {
    page1: relP1.control,
    page2: relP2.control,
    host: hcRelease,
    controller: hcRelease.controller === undefined ? null : hcRelease.controller,
    epochBefore: Number(hcReleaseBefore.epoch),
    epochAfter: Number(hcRelease.epoch),
    releasesBefore: Number(hcReleaseBefore.counters?.controlReleases ?? 0),
    releasesAfter: Number(hcRelease.counters?.controlReleases ?? 0),
  };
  log(`P1_PHASE multi_control_release epoch=${hcRelease.epoch} releases=${hcRelease.counters?.controlReleases} controller=${JSON.stringify(hcRelease.controller)}`);

  await sleep(400);
  const retakeBeforeDebug = await fetchDebugRetry(3, 8000, 'controlBeforeRetake');
  const hcRetakeBefore = debugInputControl(retakeBeforeDebug);
  await clickControlAction(page2, 'take');
  const retakeHostWait = await waitForControlDebug('retake holder', 30000, (d, ic) => {
    const c = ic.counters || {};
    return !!ic.controller &&
      Number(ic.epoch) === Number(hcRetakeBefore.epoch) + 1 &&
      Number(c.controlTakeovers ?? 0) === Number(hcRetakeBefore.counters?.controlTakeovers ?? 0) + 1
      ? { hostControl: ic }
      : null;
  });
  const retakeP1 = await waitPageControl(cdp, 'page1 watch after retake', 20000, (c) => controlIsWatcher(c));
  const retakeP2 = await waitPageControl(page2, 'page2 holder after retake', 20000, (c) => controlIsHolder(c));
  const hcRetake = debugInputControl(retakeHostWait.debug);
  result.phases.multiControl.retake = {
    page1: retakeP1.control,
    page2: retakeP2.control,
    host: hcRetake,
    epochBefore: Number(hcRetakeBefore.epoch),
    epochAfter: Number(hcRetake.epoch),
    takeoversBefore: Number(hcRetakeBefore.counters?.controlTakeovers ?? 0),
    takeoversAfter: Number(hcRetake.counters?.controlTakeovers ?? 0),
  };
  log(`P1_PHASE multi_control_retake epoch=${hcRetake.epoch} takeovers=${hcRetake.counters?.controlTakeovers} page2=${JSON.stringify(retakeP2.control)}`);

  // Wait until the instrumentation is ready for the global Back, then capture the
  // probe frame and press Escape from page2, which now holds control; this proves the new
  // holder's real keyboard path reaches the host while page1 remains watch-only.
  const backReadyWait = await waitForInputDebug('back ready', 20000, (d) => {
    const probe = debugInputProbe(d);
    return probe.backReady === true && probe.resumed === true && probe.done === false ? { probe } : null;
  });
  const inputProbeShot = await screenshot(cdp, 'viewer-input-probe.png');
  await keyStroke(page2, { key: 'Escape', code: 'Escape', vk: 27 });
  const backWait = await waitForInputDebug('back', 30000, (d) => {
    const probe = debugInputProbe(d);
    const state = probe.state || {};
    return probe.done === true && probe.resumed === false && state.backPressed === true ? { probe } : null;
  });
  const inputFinalProbe = backWait.hit.probe;
  const inputFinalState = inputFinalProbe.state || {};
  const inputFinalRemote = debugRemoteInput(backWait.debug);
  const inputChecks = {
    tap: tapWait.hit.state.tapCount >= 1,
    longPress: longWait.hit.state.longPressCount >= 1,
    shortHold: shortHoldWait.hit.state.longPressCount >= 2,
    postHoldTap: postHoldTapWait.hit.state.tapCount >= 2,
    drag: dragWait.hit.state.dragFromUser === true && dragWait.hit.state.dragProgress >= 60,
    scroll: scrollWait.hit.state.scrollY > 0,
    editFocused: focusWait.hit.state.editFocused === true,
    text: textFinalWait.hit.state.text === 'h' && inputFinalState.text === 'h',
    backReady: backReadyWait.hit.probe.backReady === true,
    back: inputFinalProbe.done === true && inputFinalState.backPressed === true,
  };
  result.phases.inputControl = {
    probeReady: true,
    editInitiallyFocused: (inputProbe.state || {}).editFocused === true,
    remoteInput: inputRemote,
    initialProbe: inputProbe,
    display: inputDisplay,
    frame: inputGeometry,
    targets: inputProbe.targets,
    hitTests: inputHits,
    checks: inputChecks,
    tapRetry: firstTapRetry,
    states: {
      tap: tapWait.hit.state,
      longPress: longWait.hit.state,
      shortHold: shortHoldWait.hit.state,
      postHoldTap: postHoldTapWait.hit.state,
      drag: dragWait.hit.state,
      scroll: scrollWait.hit.state,
      editFocus: focusWait.hit.state,
      textH: textHWait.hit.state,
      textHI: textHIWait.hit.state,
      textFinal: textFinalWait.hit.state,
      afterBack: inputFinalState,
    },
    finalProbe: inputFinalProbe,
    finalRemoteInput: inputFinalRemote,
    screenshot: inputProbeShot,
    debug: backWait.debug,
  };
  log(`P1_PHASE input_control_done tap=${tapWait.hit.state.tapCount} long=${longWait.hit.state.longPressCount} shortHoldLong=${shortHoldWait.hit.state.longPressCount} postHoldTap=${postHoldTapWait.hit.state.tapCount} drag=${dragWait.hit.state.dragProgress} scrollY=${scrollWait.hit.state.scrollY} text=${JSON.stringify(inputFinalState.text)} backPressed=${inputFinalState.backPressed} backActions=${inputFinalRemote.backActions}`);

  // ---- Phase 4: rotation while both sessions stream ----
  // The runner drives the device through three scenarios, pausing on the markers
  // below: (a) Settings in the foreground (bright content), landscape then portrait;
  // (b) the TailRemote host app in the foreground (dark content), landscape then
  // portrait; (c) a rapid back-to-back double rotation with Settings in the
  // foreground. WindowManager ContentRecorder can keep a transform for the old output
  // surface after a resize (a rotated frame that is mostly black with a narrow strip).
  // Geometry plus coarse luma mean/variance accepts that frame, so every scenario
  // asserts frame content coverage and playback continuity as well.
  log('P1_PHASE rotation_ready');
  const coverageText = (s) => {
    const c = frameCoverage(s);
    return c === null ? 'n/a' : c.toFixed(3);
  };
  const waitRotationFrame = async (label, orientationOk, contentOk) => {
    await waitBothPages(cdp, page2, 120000, orientationOk, `${label} orientation`);
    return waitBothPages(cdp, page2, 30000, contentOk, `${label} content coverage`);
  };
  const settleRotation = async () => {
    await sleep(1200);
    return { page1Later: await snapshotOf(cdp), page2Later: await snapshotOf(page2) };
  };

  // (a) Settings foreground: the bright screen should cover nearly the entire frame.
  const landscape = await waitRotationFrame(
    'settings landscape',
    isLandscape,
    (s) => coverageAtLeast(s, ROTATION_COVERAGE.settingsMin),
  );
  const landLater = await settleRotation();
  const landShot = await screenshot(cdp, 'viewer-rotation-landscape.png');
  const landDebug = await fetchDebugRetry(3, 8000, 'rotationLandscape');
  result.phases.rotationLandscape = {
    page1Video: landscape.page1,
    page2Video: landscape.page2,
    ...landLater,
    screenshot: landShot,
    debug: landDebug,
  };
  log(`P1_PHASE rotation_settings_landscape_done page1=${landscape.page1.video.width}x${landscape.page1.video.height} cov1=${coverageText(landscape.page1)} cov2=${coverageText(landscape.page2)} later1=${coverageText(landLater.page1Later)} later2=${coverageText(landLater.page2Later)}`);

  const portrait = await waitRotationFrame(
    'settings portrait',
    isPortrait,
    (s) => coverageAtLeast(s, ROTATION_COVERAGE.settingsMin),
  );
  const portLater = await settleRotation();
  const portShot = await screenshot(cdp, 'viewer-rotation-portrait.png');
  const portDebug = await fetchDebugRetry(3, 8000, 'rotationPortrait');
  result.phases.rotationPortrait = {
    page1Video: portrait.page1,
    page2Video: portrait.page2,
    ...portLater,
    screenshot: portShot,
    debug: portDebug,
  };
  log(`P1_PHASE rotation_settings_portrait_done page1=${portrait.page1.video.width}x${portrait.page1.video.height} cov1=${coverageText(portrait.page1)} cov2=${coverageText(portrait.page2)} later1=${coverageText(portLater.page1Later)} later2=${coverageText(portLater.page2Later)}`);

  // (b) Host-app foreground: dark UI content still covers a stable non-cropped area.
  const hostLandscape = await waitRotationFrame(
    'host-app landscape',
    isLandscape,
    (s) => coverageWithin(s, ROTATION_COVERAGE.hostAppMin, ROTATION_COVERAGE.hostAppMax),
  );
  const hostLandLater = await settleRotation();
  const hostLandShot = await screenshot(cdp, 'viewer-rotation-hostapp-landscape.png');
  const hostLandDebug = await fetchDebugRetry(3, 8000, 'rotationHostAppLandscape');
  result.phases.rotationHostAppLandscape = {
    page1Video: hostLandscape.page1,
    page2Video: hostLandscape.page2,
    ...hostLandLater,
    screenshot: hostLandShot,
    debug: hostLandDebug,
  };
  log(`P1_PHASE rotation_hostapp_landscape_done page1=${hostLandscape.page1.video.width}x${hostLandscape.page1.video.height} cov1=${coverageText(hostLandscape.page1)} cov2=${coverageText(hostLandscape.page2)} later1=${coverageText(hostLandLater.page1Later)} later2=${coverageText(hostLandLater.page2Later)}`);

  const hostPortrait = await waitRotationFrame(
    'host-app portrait',
    isPortrait,
    (s) => coverageWithin(s, ROTATION_COVERAGE.hostAppMin, ROTATION_COVERAGE.hostAppMax),
  );
  const hostPortLater = await settleRotation();
  const hostPortShot = await screenshot(cdp, 'viewer-rotation-hostapp-portrait.png');
  const hostPortDebug = await fetchDebugRetry(3, 8000, 'rotationHostAppPortrait');
  result.phases.rotationHostAppPortrait = {
    page1Video: hostPortrait.page1,
    page2Video: hostPortrait.page2,
    ...hostPortLater,
    screenshot: hostPortShot,
    debug: hostPortDebug,
  };
  log(`P1_PHASE rotation_hostapp_portrait_done page1=${hostPortrait.page1.video.width}x${hostPortrait.page1.video.height} cov1=${coverageText(hostPortrait.page1)} cov2=${coverageText(hostPortrait.page2)} later1=${coverageText(hostPortLater.page1Later)} later2=${coverageText(hostPortLater.page2Later)}`);

  // (c) Rapid back-to-back double rotation. Wait for both measured resize events
  // and for the bright Settings content to cover both portrait frames again; the
  // baseline comes from the preceding host-app portrait debug snapshot.
  const rapidBaseResizes = Number(debugStats(hostPortDebug).captureResizes);
  if (!Number.isFinite(rapidBaseResizes)) {
    throw new Error('rapid rotation baseline is missing captureResizes: ' + JSON.stringify(debugStats(hostPortDebug)));
  }
  let rapidFirst = null;
  let rapidLast = null;
  {
    const deadline = Date.now() + 90000;
    while (Date.now() < deadline) {
      try {
        const a = await snapshotOf(cdp);
        const b = await snapshotOf(page2);
        const d = await fetchDebugRetry(2, 4000, 'rotationRapid');
        rapidLast = { page1: a, page2: b, debug: d };
        const resizes = Number(debugStats(d).captureResizes ?? 0);
        if (
          isPortrait(a) && isPortrait(b) &&
          coverageAtLeast(a, ROTATION_COVERAGE.settingsMin) &&
          coverageAtLeast(b, ROTATION_COVERAGE.settingsMin) &&
          resizes >= rapidBaseResizes + 2
        ) {
          rapidFirst = { page1: a, page2: b };
          break;
        }
      } catch (e) {
        result.warnings.push('rotation rapid poll: ' + String(e?.message || e));
      }
      await sleep(500);
    }
  }
  if (!rapidFirst) {
    throw new Error('rapid double rotation did not settle to covered portrait content: ' + JSON.stringify({
      baseResizes: rapidBaseResizes,
      captureResizes: debugStats(rapidLast && rapidLast.debug).captureResizes ?? null,
      page1Video: rapidLast && rapidLast.page1 ? rapidLast.page1.video : null,
      page2Video: rapidLast && rapidLast.page2 ? rapidLast.page2.video : null,
      page1Coverage: coverageText(rapidLast && rapidLast.page1),
      page2Coverage: coverageText(rapidLast && rapidLast.page2),
    }));
  }
  const rapidLater = await settleRotation();
  const rapidShot = await screenshot(cdp, 'viewer-rotation-rapid.png');
  const rapidDebugFinal = await fetchDebugRetry(3, 8000, 'rotationRapidFinal');
  result.phases.rotationRapid = {
    page1Video: rapidFirst.page1,
    page2Video: rapidFirst.page2,
    ...rapidLater,
    screenshot: rapidShot,
    debug: rapidDebugFinal,
    baseResizes: rapidBaseResizes,
    captureResizes: Number(debugStats(rapidDebugFinal).captureResizes ?? 0),
  };
  log(`P1_PHASE rotation_rapid_done baseResizes=${rapidBaseResizes} resizes=${debugStats(rapidDebugFinal).captureResizes} cov1=${coverageText(rapidFirst.page1)} cov2=${coverageText(rapidFirst.page2)} later1=${coverageText(rapidLater.page1Later)} later2=${coverageText(rapidLater.page2Later)}`);
  log(`P1_PHASE rotation_done resizes=${debugStats(rapidDebugFinal).captureResizes} offers=${debugStats(rapidDebugFinal).offerCount} frames=${debugStats(rapidDebugFinal).framesSent} consent=${debugStats(rapidDebugFinal).consentRequests}`);

  // ---- Phase 5: close the second page, wait for host revoke, reload -> approval -> Deny ----
  if (page2Id) {
    const preCloseDebug = await fetchDebugRetry(3, 8000, 'controlBeforePage2Close');
    const hcPreClose = debugInputControl(preCloseDebug);
    const closed = await closePage(page2Id);
    log(`P1_PHASE page2_closed closed=${closed}`);
    try {
      page2.close();
    } catch {}
    page2 = null;
    page2Id = null;
    // The closed page was the holder: the lease clears with an epoch step and page1 is still
    // connected and watch-only (no automatic handover). P1Instrumentation waits for this
    // host-side disconnect before it opens the Devices UI to revoke, so the page1 check
    // happens before the device revoke ends the remaining session.
    const disconnectWait = await waitForControlDebug('page2 disconnect no holder', 30000, (d, ic) =>
      ic.controller === null && Number(ic.epoch) === Number(hcPreClose.epoch) + 1
        ? { hostControl: ic }
        : null);
    const discP1 = await waitPageControl(cdp, 'page1 no auto-handover after page2 close', 20000, (c) => controlIsNone(c));
    const discAfterDebug = await fetchDebugRetry(3, 8000, 'controlAfterPage2Close');
    const hcDiscAfter = debugInputControl(discAfterDebug);
    result.phases.multiControl.disconnect = {
      page1: discP1.control,
      host: hcDiscAfter,
      controller: hcDiscAfter.controller === undefined ? null : hcDiscAfter.controller,
      epochBefore: Number(hcPreClose.epoch),
      epochAfter: Number(hcDiscAfter.epoch),
      liveSessions: debugLiveSessions(discAfterDebug).length,
      connectedSessions: debugConnectedSessions(discAfterDebug),
      sessions: debugLiveSessions(discAfterDebug).map((s) => ({
        id: typeof s.id === 'string' ? s.id.slice(0, 8) : s.id,
        connected: s.connected === true,
      })),
    };
    log(`P1_PHASE multi_control_disconnect epoch=${hcPreClose.epoch}->${hcDiscAfter.epoch} controller=${JSON.stringify(hcDiscAfter.controller)} live=${debugLiveSessions(discAfterDebug).length} connected=${debugConnectedSessions(discAfterDebug)} page1=${JSON.stringify(discP1.control)}`);
  }
  if (browserContextId) {
    await disposeBrowserContext(browserCdp, browserContextId);
    browserContextId = null;
  }
  try {
    browserCdp?.close();
  } catch {}
  browserCdp = null;
  log('P1_PHASE revoke_wait');
  let revokeDebug = null;
  {
    const deadline = Date.now() + 180000;
    while (Date.now() < deadline) {
      try {
        const d = await fetchDebugRetry(2, 5000, 'revoke');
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
  const revokeApprovalDebug = await fetchDebugRetry(3, 8000, 'revokeApproval');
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
  const deniedDebug = await fetchDebugRetry(3, 8000, 'denied');
  const authInfo = await fetchHttps(`${origin}/api/auth-info`, { timeoutMs: 8000 }, 'auth-info');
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
    await disposeBrowserContext(browserCdp, browserContextId);
  } catch {}
  browserContextId = null;
  try {
    browserCdp?.close();
  } catch {}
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
