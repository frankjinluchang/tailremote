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
import {
  buildViewerAssertions,
  debugStats,
  isTestBlue,
  streamingSessionCount,
} from './viewer-result.mjs';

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

function fetchJson(url, timeoutMs = 10000) {
  return new Promise((resolve, reject) => {
    const req = https.get(url, { rejectUnauthorized: false, timeout: timeoutMs }, (res) => {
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

// A single transient failure (e.g. the app process briefly restarting / a dropped
// connection) must not abort the run; retry the request before giving up.
async function fetchJsonRetry(url, attempts = 2, timeoutMs = 10000) {
  let lastError = null;
  for (let i = 0; i < attempts; i++) {
    try {
      return await fetchJson(url, timeoutMs);
    } catch (e) {
      lastError = e;
      if (i + 1 < attempts) await sleep(400);
    }
  }
  throw lastError;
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

// Installed before any page script so the viewer's RTCPeerConnection objects are
// observable without changing web/. The Proxy preserves the constructor's static
// helpers and prototype while recording each instance created by the page.
const RTC_PROBE_SCRIPT = `(() => {
  if (window.__trP0Pcs) return;
  window.__trP0Pcs = [];
  if (typeof RTCPeerConnection === 'undefined') return;
  const Native = RTCPeerConnection;
  window.RTCPeerConnection = new Proxy(Native, {
    construct(target, args, newTarget) {
      const pc = Reflect.construct(target, args, newTarget);
      window.__trP0Pcs.push(pc);
      return pc;
    },
  });
})();`;

const AUDIO_STATS_EXPR = `(async () => {
  const pcs = Array.isArray(window.__trP0Pcs) ? window.__trP0Pcs : [];
  const out = {
    pcs: pcs.length,
    audioReceivers: 0,
    inboundAudioReports: 0,
    packetsReceived: 0,
    bytesReceived: 0,
    errors: [],
  };
  for (const pc of pcs) {
    if (!pc || pc.connectionState === 'closed') continue;
    try {
      for (const receiver of (pc.getReceivers ? pc.getReceivers() : [])) {
        if (receiver && receiver.track && receiver.track.kind === 'audio') out.audioReceivers++;
      }
      const stats = await pc.getStats();
      stats.forEach((report) => {
        if (report.type === 'inbound-rtp' &&
            (report.kind === 'audio' || report.mediaType === 'audio')) {
          out.inboundAudioReports++;
          out.packetsReceived += Number(report.packetsReceived || 0);
          out.bytesReceived += Number(report.bytesReceived || 0);
        }
      });
    } catch (e) {
      out.errors.push(String(e));
    }
  }
  return out;
})()`;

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

// Poll the viewer's inbound audio RTP stats. Returns the last snapshot even on timeout so
// the result JSON records the failure instead of aborting before the summary.
async function waitForAudio(cdp, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  let last = null;
  while (Date.now() < deadline) {
    try {
      const stats = await evalValue(cdp, AUDIO_STATS_EXPR);
      last = stats;
      if (stats && stats.inboundAudioReports > 0 && stats.packetsReceived > 0 &&
          stats.bytesReceived > 0) {
        return stats;
      }
      log('waiting audio: ' + JSON.stringify(stats));
    } catch (e) {
      last = { error: String(e) };
      log('waiting audio: evaluate error ' + String(e));
    }
    await sleep(1000);
  }
  return last || { error: 'audio stats were never evaluated' };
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
try {
  const target = await findPageTarget();
  log(`CDP page target: ${target.url} (${target.id})`);
  cdp = new Cdp(target.webSocketDebuggerUrl);
  await cdp.open();
  await cdp.send('Page.enable');
  await cdp.send('Runtime.enable');
  try {
    await cdp.send('Page.addScriptToEvaluateOnNewDocument', { source: RTC_PROBE_SCRIPT });
  } catch (e) {
    result.errors.push('RTCPeerConnection probe: ' + e.message);
  }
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
  const debug1 = await fetchJsonRetry(debugUrl);
  const audio1 = await waitForAudio(cdp, 30000);
  const shot1 = await screenshot(cdp, 'viewer-round1.png');
  result.rounds.round1 = { snapshot: round1, audio: audio1, debug: debug1, screenshot: shot1 };
  log(`round1 ready: video=${round1.video?.width}x${round1.video?.height} bg=${JSON.stringify(round1.bg)} offers=${debugStats(debug1).offerCount} streaming=${streamingSessionCount(debug1)} audio=${JSON.stringify(audio1)}`);

  // Round 2: reload, expect a fresh session without a new consent request.
  await cdp.send('Page.reload', { ignoreCache: true });
  await sleep(1500);
  const round2 = await waitForVideo(cdp, 150000);
  // /p0/debug returns P0Stats flat (no `stats` wrapper): poll until the host records the
  // second streaming session. The instrumentation lingers after writing results so this
  // poll + screenshot finish before the app process tears down. Each request retries
  // once; recovered transient errors are surfaced as warnings instead of aborting.
  const pollDeadline = Date.now() + 25000;
  let debug2 = null;
  while (Date.now() < pollDeadline) {
    try {
      debug2 = await fetchJsonRetry(debugUrl, 2, 4000);
      if (streamingSessionCount(debug2) >= 2) break;
    } catch (e) {
      result.warnings.push(`round2 debug poll: ${String(e?.message || e)}`);
    }
    await sleep(1000);
  }
  if (!debug2) debug2 = await fetchJsonRetry(debugUrl, 3, 4000);
  const audio2 = await waitForAudio(cdp, 30000);
  const shot2 = await screenshot(cdp, 'viewer-round2.png');
  result.rounds.round2 = { snapshot: round2, audio: audio2, debug: debug2, screenshot: shot2 };
  log(`round2 ready: video=${round2.video?.width}x${round2.video?.height} bg=${JSON.stringify(round2.bg)} offers=${debugStats(debug2).offerCount} streaming=${streamingSessionCount(debug2)} audio=${JSON.stringify(audio2)}`);

  result.assertions = buildViewerAssertions({
    codecs: result.codecs,
    round1,
    round2,
    audio1,
    audio2,
    debug1,
    debug2,
  });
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
