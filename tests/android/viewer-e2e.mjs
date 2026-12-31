#!/usr/bin/env node
// Headless-Chrome end-to-end proof for the Android host P0 spike.
//
// Drives the existing web viewer over Chrome DevTools Protocol:
//   1. loads https://127.0.0.1:<forwarded>/ (approval stub auto-approves),
//   2. waits until the <video> element renders the Android test pattern (pixel check),
//   3. saves a screenshot + the app's /p0/debug stats,
//   4. reloads the page and waits for a second streaming session (reconnect without
//      re-consent), saving a second screenshot and stats.
//
// Usage: node viewer-e2e.mjs --cdp 9222 --url https://127.0.0.1:17444/ \
//          --out DIR --debug-url https://127.0.0.1:17444/p0/debug
import fs from 'node:fs';
import https from 'node:https';
import path from 'node:path';
import process from 'node:process';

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

function fetchJson(url) {
  return new Promise((resolve, reject) => {
    const req = https.get(url, { rejectUnauthorized: false, timeout: 10000 }, (res) => {
      let data = '';
      res.on('data', (chunk) => {
        data += chunk;
      });
      res.on('end', () => {
        try {
          resolve(JSON.parse(data));
        } catch {
          reject(new Error(`bad JSON from ${url}: ${data.slice(0, 200)}`));
        }
      });
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', reject);
  });
}

const SNAP_EXPR = `(() => {
  const v = document.getElementById('screen');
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
    bg: null,
    bgSamples: null,
    bodyText: (document.body ? document.body.innerText : '').slice(0, 300)
  };
  if (v && v.videoWidth > 0 && v.videoHeight > 0 && v.readyState >= 2) {
    try {
      const c = document.createElement('canvas');
      c.width = 64;
      c.height = 64;
      const ctx = c.getContext('2d');
      ctx.drawImage(v, 0, 0, 64, 64);
      const pick = (x, y) => {
        const p = ctx.getImageData(x, y, 1, 1).data;
        return [p[0], p[1], p[2]];
      };
      out.bg = pick(32, 8);
      out.bgSamples = { top: pick(32, 8), topLeft: pick(6, 6), mid: pick(32, 32), bottom: pick(32, 60) };
    } catch (e) {
      out.bgError = String(e);
    }
  }
  return out;
})()`;

// The P0 host paints #1060A0 = rgb(16, 96, 160).
function isTestBlue(rgb) {
  if (!Array.isArray(rgb) || rgb.length < 3) return false;
  return Math.abs(rgb[0] - 16) <= 45 && Math.abs(rgb[1] - 96) <= 45 && Math.abs(rgb[2] - 160) <= 45;
}

async function waitForVideo(cdp, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  let last = null;
  while (Date.now() < deadline) {
    try {
      const snap = await evalValue(cdp, SNAP_EXPR);
      last = snap;
      if (snap && snap.video && snap.video.width > 0 && snap.video.height > 0 &&
          snap.video.currentTime > 0.5 && isTestBlue(snap.bg)) {
        return snap;
      }
      log(`waiting video: ${JSON.stringify({
        title: snap?.title,
        video: snap?.video,
        bg: snap?.bg,
        bodyText: snap?.bodyText?.slice(0, 120),
      })}`);
    } catch (e) {
      last = { error: String(e) };
      log('waiting video: evaluate error ' + String(e));
    }
    await sleep(1500);
  }
  throw new Error('video did not render the Android test pattern in time; last=' + JSON.stringify(last));
}

async function screenshot(cdp, name) {
  const shot = await cdp.send('Page.captureScreenshot', { format: 'png' }, 30000);
  const file = path.join(outDir, name);
  fs.writeFileSync(file, Buffer.from(shot.data, 'base64'));
  log(`screenshot ${file} (${fs.statSync(file).size} bytes)`);
  return file;
}

const result = {
  ok: false,
  cdpPort,
  url: viewerUrl,
  debugUrl,
  node: process.version,
  startedAt: new Date().toISOString(),
  codecs: null,
  rounds: {},
  assertions: {},
  errors: [],
};

function writeResult() {
  result.finishedAt = new Date().toISOString();
  const file = path.join(outDir, 'viewer-result.json');
  fs.writeFileSync(file, JSON.stringify(result, null, 2) + '\n');
  return file;
}

let cdp = null;
try {
  const target = await findPageTarget();
  log(`CDP page target: ${target.url} (${target.id})`);
  cdp = new Cdp(target.webSocketDebuggerUrl);
  await cdp.open();
  await cdp.send('Page.enable');
  await cdp.send('Runtime.enable');
  try {
    await cdp.send('Security.setIgnoreCertificateErrors', { ignore: true });
  } catch (e) {
    result.errors.push('Security.setIgnoreCertificateErrors: ' + e.message);
  }
  try {
    await cdp.send('Emulation.setFocusEmulationEnabled', { enabled: true });
  } catch {}
  try {
    await cdp.send('Network.enable');
  } catch {}

  // H.264 receive capabilities of this Chrome build (on the initial about:blank page).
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

  // Round 1: load viewer, approve, stream.
  await cdp.send('Page.navigate', { url: viewerUrl });
  await sleep(1500);
  const round1 = await waitForVideo(cdp, 150000);
  await sleep(3000);
  const debug1 = await fetchJson(debugUrl);
  const shot1 = await screenshot(cdp, 'viewer-round1.png');
  result.rounds.round1 = { snapshot: round1, debug: debug1, screenshot: shot1 };
  log(`round1 ready: video=${round1.video?.width}x${round1.video?.height} bg=${JSON.stringify(round1.bg)} offers=${debug1.stats?.offerCount} streaming=${debug1.stats?.streamingSessionIds?.length}`);

  // Round 2: reload, expect a fresh session without a new consent request.
  await cdp.send('Page.reload', { ignoreCache: true });
  await sleep(1500);
  const round2 = await waitForVideo(cdp, 150000);
  // Give the host a moment to see the second session's first keyframe.
  let debug2 = await fetchJson(debugUrl);
  for (let i = 0; i < 20 && (debug2.stats?.streamingSessionIds?.length ?? 0) < 2; i++) {
    await sleep(1000);
    debug2 = await fetchJson(debugUrl);
  }
  const shot2 = await screenshot(cdp, 'viewer-round2.png');
  result.rounds.round2 = { snapshot: round2, debug: debug2, screenshot: shot2 };
  log(`round2 ready: video=${round2.video?.width}x${round2.video?.height} bg=${JSON.stringify(round2.bg)} offers=${debug2.stats?.offerCount} streaming=${debug2.stats?.streamingSessionIds?.length}`);

  const d1 = debug1.stats || {};
  const d2 = debug2.stats || {};
  const streaming1 = Array.isArray(d1.streamingSessionIds) ? d1.streamingSessionIds : [];
  const streaming2 = Array.isArray(d2.streamingSessionIds) ? d2.streamingSessionIds : [];
  const rtc2 = debug2.rtcStats || '';
  result.assertions = {
    h264ReceiverSupported: result.codecs?.h264 === true,
    round1VideoRendered: !!(round1.video && round1.video.width > 0 && isTestBlue(round1.bg)),
    round2VideoRendered: !!(round2.video && round2.video.width > 0 && isTestBlue(round2.bg)),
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
  };
  result.ok = Object.values(result.assertions).every(Boolean);
  log('assertions: ' + JSON.stringify(result.assertions));
} catch (e) {
  result.errors.push(String(e?.stack || e));
  log('FATAL ' + String(e?.stack || e));
} finally {
  try {
    cdp?.close();
  } catch {}
  const file = writeResult();
  log(`viewer-result written ${file}`);
  console.log(`P0_VIEWER_RESULT ok=${result.ok}`);
  process.exit(result.ok ? 0 : 1);
}
