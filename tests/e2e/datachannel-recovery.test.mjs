import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { readFile, mkdtemp, rm } from 'node:fs/promises';
import { accessSync, constants } from 'node:fs';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../../', import.meta.url));
function findChrome() {
  if (process.env.WEB_E2E_CHROME) return process.env.WEB_E2E_CHROME;
  for (const name of ['google-chrome', 'chromium', 'chromium-browser']) {
    for (const directory of (process.env.PATH || '').split(path.delimiter)) {
      const candidate = path.join(directory, name);
      try { accessSync(candidate, constants.X_OK); return candidate; } catch {}
    }
  }
  const macChrome = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
  try { accessSync(macChrome, constants.X_OK); return macChrome; } catch {}
  throw new Error('Chromium not found; set WEB_E2E_CHROME');
}
const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const CHROME_CLOSE_TIMEOUT_MS = 3000;
const CHROME_EXIT_TIMEOUT_MS = 5000;
const CHROME_KILL_TIMEOUT_MS = 3000;
const CHROME_GROUP_TIMEOUT_MS = 3000;
const PROFILE_REMOVE_ATTEMPTS = 8;
const PROFILE_REMOVE_BASE_DELAY_MS = 100;
const PROFILE_REMOVE_MAX_DELAY_MS = 2000;
const TRANSIENT_REMOVE_CODES = new Set(['ENOTEMPTY', 'EBUSY', 'EPERM', 'EMFILE', 'ENFILE']);

const chromeExited = (proc) => proc.exitCode !== null || proc.signalCode !== null;

function waitForChromeExit(proc, timeoutMs) {
  if (chromeExited(proc)) return Promise.resolve(true);
  return new Promise((resolve) => {
    let settled = false;
    const finish = (value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      proc.off('exit', onExit);
      resolve(value);
    };
    const onExit = () => finish(true);
    const timer = setTimeout(() => finish(false), timeoutMs);
    proc.once('exit', onExit);
  });
}

function signalChromeTree(proc, signal) {
  if (!proc?.pid) return;
  if (process.platform === 'win32') {
    spawnSync('taskkill', ['/pid', String(proc.pid), '/T', '/F'], { stdio: 'ignore' });
    return;
  }
  try {
    // The browser is spawned detached, so its helpers share this process group.
    process.kill(-proc.pid, signal);
  } catch (error) {
    if (error.code !== 'ESRCH') throw error;
  }
}

async function waitForChromeGroupExit(pid, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    try {
      process.kill(-pid, 0);
    } catch (error) {
      if (error.code === 'ESRCH') return true;
      if (error.code !== 'EPERM') throw error;
    }
    if (Date.now() >= deadline) return false;
    await delay(50);
  }
}

async function requestBrowserClose(browserWsUrl, timeoutMs = CHROME_CLOSE_TIMEOUT_MS) {
  if (!browserWsUrl) return false;
  return new Promise((resolve) => {
    let settled = false;
    let socket;
    let timer;
    const finish = (closed) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { socket?.close(); } catch {}
      resolve(closed);
    };
    timer = setTimeout(() => finish(false), timeoutMs);
    try {
      socket = new WebSocket(browserWsUrl);
    } catch {
      finish(false);
      return;
    }
    socket.addEventListener('open', () => {
      try {
        socket.send(JSON.stringify({ id: 1, method: 'Browser.close' }));
      } catch {
        finish(false);
      }
    });
    socket.addEventListener('message', ({ data }) => {
      try {
        const message = JSON.parse(data);
        if (message.id === 1) finish(!message.error);
      } catch {}
    });
    socket.addEventListener('close', () => finish(true));
    socket.addEventListener('error', () => finish(false));
  });
}

async function stopChrome(proc, browserWsUrl) {
  const errors = [];
  if (!proc?.pid) return errors;

  // Ask Chromium to shut down cleanly first so it flushes and closes its profile.
  if (!chromeExited(proc)) await requestBrowserClose(browserWsUrl);
  let exited = await waitForChromeExit(proc, CHROME_EXIT_TIMEOUT_MS);

  // Graceful close failed or timed out: signal the whole process group so
  // helpers still writing into the profile are terminated too.
  if (!exited) {
    try { signalChromeTree(proc, 'SIGTERM'); } catch (error) { errors.push(error); }
    exited = await waitForChromeExit(proc, CHROME_KILL_TIMEOUT_MS);
  }
  if (!exited) {
    try { signalChromeTree(proc, 'SIGKILL'); } catch (error) { errors.push(error); }
    exited = await waitForChromeExit(proc, CHROME_KILL_TIMEOUT_MS);
  }
  if (!exited) {
    errors.push(new Error(`Chromium process ${proc.pid} did not exit after SIGKILL`));
    return errors;
  }
  if (process.platform === 'win32') return errors;

  // The main process can exit before its helpers finish with the profile.
  // Wait for the group to empty, escalating to SIGKILL if needed.
  let groupGone = await waitForChromeGroupExit(proc.pid, CHROME_GROUP_TIMEOUT_MS);
  if (!groupGone) {
    try { signalChromeTree(proc, 'SIGKILL'); } catch (error) { errors.push(error); }
    groupGone = await waitForChromeGroupExit(proc.pid, CHROME_KILL_TIMEOUT_MS);
  }
  if (!groupGone) {
    errors.push(new Error(`Chromium helper processes in group ${proc.pid} did not exit`));
  }
  return errors;
}

async function closeServer(server) {
  if (!server) return;
  server.closeAllConnections();
  await new Promise((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
}

async function removeProfile(profile, {
  remove = rm,
  attempts = PROFILE_REMOVE_ATTEMPTS,
  baseDelayMs = PROFILE_REMOVE_BASE_DELAY_MS,
  maxDelayMs = PROFILE_REMOVE_MAX_DELAY_MS,
} = {}) {
  for (let attempt = 0; ; attempt += 1) {
    try {
      await remove(profile, { recursive: true, force: true });
      return;
    } catch (error) {
      // A late Chromium helper can still be dropping files into the profile.
      // Retry only transient filesystem errors with bounded exponential backoff;
      // anything else (or a persistent error) surfaces from the test.
      if (!TRANSIENT_REMOVE_CODES.has(error.code) || attempt >= attempts - 1) throw error;
      const waitMs = Math.min(baseDelayMs * 2 ** attempt, maxDelayMs);
      await delay(waitMs);
    }
  }
}

function installPeer() {
  const originalFetch = window.fetch.bind(window);
  window.peers = [];
  window.inputPackets = [];
  window.fetch = async (url, init) => {
    if (url !== '/api/offer') return originalFetch(url, init);
    const previous = window.peers.at(-1);
    if (previous) {
      clearInterval(previous.timer);
      previous.pc.close();
      previous.stream.getTracks().forEach((track) => track.stop());
    }
    const pc = new RTCPeerConnection({ iceServers: [] });
    const canvas = document.createElement('canvas');
    canvas.width = 640;
    canvas.height = 360;
    const context = canvas.getContext('2d');
    let frame = 0;
    const timer = setInterval(() => {
      context.fillStyle = `hsl(${frame++ % 360} 70% 50%)`;
      context.fillRect(0, 0, 640, 360);
    }, 33);
    const stream = canvas.captureStream(30);
    const peer = { pc, timer, stream, channels: {} };
    window.peers.push(peer);
    pc.ondatachannel = ({ channel }) => {
      peer.channels[channel.label] = channel;
      channel.binaryType = 'arraybuffer';
      channel.onmessage = ({ data }) => {
        if (data instanceof ArrayBuffer) window.inputPackets.push(Array.from(new Uint8Array(data)));
      };
    };
    await pc.setRemoteDescription({ type: 'offer', sdp: JSON.parse(init.body).sdp });
    pc.addTrack(stream.getVideoTracks()[0], stream);
    await pc.setLocalDescription(await pc.createAnswer());
    if (pc.iceGatheringState !== 'complete') {
      await new Promise((resolve) => {
        pc.addEventListener('icegatheringstatechange', () => {
          if (pc.iceGatheringState === 'complete') resolve();
        });
      });
    }
    return new Response(JSON.stringify({ sessionID: `peer-${window.peers.length}`, sdp: pc.localDescription.sdp }), {
      headers: { 'Content-Type': 'application/json' },
    });
  };
}

async function startServer() {
  const server = http.createServer(async (req, res) => {
    const pathname = new URL(req.url, 'http://localhost').pathname;
    if (pathname.startsWith('/api/')) {
      const body = pathname === '/api/status' ? {
        name: 'DataChannel test', platform: 'macos', screenRecording: true, sameDevice: false,
        virtualDisplays: false, codecs: ['H264'], update: null,
        displays: [{ id: 'display-1', name: 'Display', primary: true, width: 640, height: 360,
          pixelWidth: 640, pixelHeight: 360, refreshRate: 60, isVirtual: false, cursorBaked: false }],
      } : { ok: true };
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify(body));
      return;
    }
    const file = pathname === '/' || pathname.startsWith('/display/') ? 'index.html' : pathname.slice(1);
    try {
      const content = await readFile(path.join(root, 'web', file));
      res.setHeader('Content-Type', ({ '.js': 'text/javascript', '.html': 'text/html', '.css': 'text/css',
        '.svg': 'image/svg+xml' })[path.extname(file)] || 'application/octet-stream');
      res.end(content);
    } catch {
      res.writeHead(404).end();
    }
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return server;
}

async function connectCdp(proc) {
  const address = await new Promise((resolve, reject) => {
    let stderr = '';
    const timer = setTimeout(() => reject(new Error('Chrome startup timeout')), 15000);
    proc.once('error', reject);
    proc.stderr.on('data', (data) => {
      stderr += data;
      const match = stderr.match(/DevTools listening on (ws:\/\/\S+)/);
      if (match) { clearTimeout(timer); resolve(match[1]); }
    });
  });
  const browserPort = new URL(address).port;
  const targets = await (await fetch(`http://127.0.0.1:${browserPort}/json/list`)).json();
  const ws = new WebSocket(targets.find((target) => target.type === 'page').webSocketDebuggerUrl);
  await once(ws, 'open');
  let id = 0;
  const pending = new Map();
  ws.addEventListener('message', ({ data }) => {
    const message = JSON.parse(data);
    const entry = pending.get(message.id);
    if (!entry) return;
    pending.delete(message.id);
    clearTimeout(entry.timer);
    if (message.error) entry.reject(new Error(message.error.message));
    else entry.resolve(message.result);
  });
  const send = (method, params = {}) => new Promise((resolve, reject) => {
    const requestId = ++id;
    const timer = setTimeout(() => { pending.delete(requestId); reject(new Error(`CDP timeout: ${method}`)); }, 15000);
    pending.set(requestId, { resolve, reject, timer });
    ws.send(JSON.stringify({ id: requestId, method, params }));
  });
  const evaluate = async (expression) => {
    const result = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
    if (result.exceptionDetails) throw new Error(JSON.stringify(result.exceptionDetails));
    return result.result.value;
  };
  const wait = async (expression, timeout = 12000) => {
    const end = Date.now() + timeout;
    while (Date.now() < end) {
      const result = await evaluate(expression);
      if (result) return result;
      await delay(25);
    }
    throw new Error(`Timed out: ${expression}`);
  };
  return { ws, browserUrl: address, send, evaluate, wait };
}

const ready = `(() => {
  const peer = window.peers?.at(-1);
  const video = document.getElementById('screen');
  return peer?.pc.connectionState === 'connected' && peer.channels.input?.readyState === 'open' &&
    peer.channels.mouse?.readyState === 'open' && video?.videoWidth > 0 && !video.paused &&
    document.getElementById('connection').hidden;
})()`;

test('real DataChannel loss recovers input while RTP stays connected', { timeout: 45000 }, async (t) => {
  const chrome = findChrome();
  const profile = await mkdtemp(path.join(tmpdir(), 'tailremote-dc-'));
  let server;
  let proc;
  let cdp;
  let primaryError = null;
  const subtest = async (name, fn) => {
    await t.test(name, async (st) => {
      try {
        await fn(st);
      } catch (error) {
        // Remember the first functional failure so a teardown error cannot
        // replace it in the parent test's report.
        primaryError ??= error;
        throw error;
      }
    });
  };
  try {
    server = await startServer();
    proc = spawn(chrome, ['--headless=new', '--disable-gpu', '--no-first-run',
      '--no-default-browser-check', '--autoplay-policy=no-user-gesture-required',
      '--remote-debugging-port=0', `--user-data-dir=${profile}`, 'about:blank'], {
      stdio: ['ignore', 'ignore', 'pipe'],
      // Give Chromium and its helpers their own process group so teardown can
      // wait for or signal the entire browser tree.
      detached: process.platform !== 'win32',
    });
    cdp = await connectCdp(proc);
    await cdp.send('Page.enable');
    await cdp.send('Page.addScriptToEvaluateOnNewDocument', { source: `(${installPeer.toString()})()` });
    await cdp.send('Page.navigate', { url: `http://127.0.0.1:${server.address().port}/` });
    await cdp.wait(ready);

    await subtest('remote input close starts a new session and restores key delivery', async (st) => {
      const before = await cdp.evaluate(`(() => {
        const peer = window.peers.at(-1);
        window.closedPeer = peer;
        const frames = document.getElementById('screen').getVideoPlaybackQuality().totalVideoFrames;
        peer.channels.input.close();
        return { offers: window.peers.length, frames };
      })()`);
      await cdp.wait(`window.closedPeer.channels.input.readyState === 'closed'`);
      assert.equal(await cdp.evaluate(`window.closedPeer.pc.connectionState`), 'connected');
      const frames = await cdp.wait(`(() => {
        const frames = document.getElementById('screen').getVideoPlaybackQuality().totalVideoFrames;
        return window.peers.length === ${before.offers} && frames > ${before.frames} ? frames : false;
      })()`, 2000);
      assert.ok(frames > before.frames);
      await cdp.wait(`window.peers.length === ${before.offers + 1} && (${ready})`, 4000);
      await cdp.evaluate(`document.getElementById('stage').focus(); window.inputPackets.length = 0`);
      await cdp.send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'a', code: 'KeyA', windowsVirtualKeyCode: 65 });
      await cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'a', code: 'KeyA', windowsVirtualKeyCode: 65 });
      await cdp.wait(`window.inputPackets.some(p => p[0] === 5) && window.inputPackets.some(p => p[0] === 6)`);
      await delay(600);
      assert.equal(await cdp.evaluate('window.peers.length'), before.offers + 1);
      st.diagnostic(JSON.stringify({ before, framesAfterClose: frames, offersAfterRecovery: before.offers + 1 }));
    });

    await subtest('keypress resumes paused video and preserves input recovery', async () => {
      const offers = await cdp.evaluate(`(() => {
        const video = document.getElementById('screen');
        video.pause();
        document.getElementById('stage').focus();
        window.videoResumed = false;
        video.addEventListener('playing', () => { window.videoResumed = true; }, { once: true });
        window.closedPeer = window.peers.at(-1);
        window.closedPeer.channels.input.close();
        return window.peers.length;
      })()`);
      await cdp.wait(`window.closedPeer.channels.input.readyState === 'closed' &&
        !document.getElementById('connection').hidden`);
      assert.equal(await cdp.evaluate(`window.closedPeer.pc.connectionState`), 'connected');
      assert.equal(await cdp.evaluate(`document.getElementById('screen').paused`), true);
      await cdp.send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'a', code: 'KeyA', windowsVirtualKeyCode: 65 });
      await cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'a', code: 'KeyA', windowsVirtualKeyCode: 65 });
      await cdp.wait(`window.videoResumed && !document.getElementById('screen').paused &&
        window.peers.length === ${offers}`, 2000);
      await cdp.wait(`window.peers.length === ${offers + 1} && (${ready})`, 4000);
      await cdp.evaluate(`document.getElementById('stage').focus(); window.inputPackets.length = 0`);
      await cdp.send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'b', code: 'KeyB', windowsVirtualKeyCode: 66 });
      await cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'b', code: 'KeyB', windowsVirtualKeyCode: 66 });
      await cdp.wait(`window.inputPackets.some(p => p[0] === 5) && window.inputPackets.some(p => p[0] === 6)`);
    });

    await subtest('intentional reconnect retires old channels without extra offers', async () => {
      const offers = await cdp.evaluate('window.peers.length');
      await cdp.evaluate(`document.getElementById('reconnect').click()`);
      await cdp.wait(`window.peers.length === ${offers + 1} && (${ready})`);
      await delay(800);
      assert.equal(await cdp.evaluate('window.peers.length'), offers + 1);
    });

    await subtest('mouse close keeps reliable input available', async () => {
      const offers = await cdp.evaluate('window.peers.length');
      await cdp.evaluate(`window.peers.at(-1).channels.mouse.close()`);
      await cdp.wait(`window.peers.at(-1).channels.mouse.readyState === 'closed'`);
      await delay(600);
      assert.equal(await cdp.evaluate('window.peers.length'), offers);
      assert.equal(await cdp.evaluate(`window.peers.at(-1).channels.input.readyState`), 'open');
    });

    await subtest('empty-code Right Shift delivers ShiftRight and resets cleanly on DataChannel close', async () => {
      await cdp.evaluate(`(() => {
        const stage = document.getElementById('stage');
        stage.focus();
        window.inputPackets.length = 0;
        const fire = (type, key, code, extra = {}) => stage.dispatchEvent(new KeyboardEvent(type, {
          key, code, bubbles: true, cancelable: true, ...extra,
        }));
        fire('keydown', 'Shift', '', { location: 2, shiftKey: true });
        fire('keydown', 'A', 'KeyA', { shiftKey: true });
        fire('keyup', 'A', 'KeyA', { shiftKey: true });
        fire('keyup', 'Shift', '', { location: 2, shiftKey: false });
      })()`);
      await cdp.wait(`window.inputPackets.filter(p => p[0] === 5 || p[0] === 6).length >= 4`);
      const decoded = await cdp.evaluate(`(() => {
        const dec = new TextDecoder();
        return window.inputPackets
          .filter(p => p[0] === 5 || p[0] === 6)
          .map(p => ({ op: p[0], mods: p[1], code: dec.decode(new Uint8Array(p.slice(4, 4 + p[3]))) }));
      })()`);
      assert.deepEqual(decoded, [
        { op: 5, mods: 1, code: 'ShiftRight' },
        { op: 5, mods: 1, code: 'KeyA' },
        { op: 6, mods: 1, code: 'KeyA' },
        { op: 6, mods: 0, code: 'ShiftRight' },
      ]);

      // Hold empty-code Right Shift, close reliable DataChannel, recover, then verify clean location-0 Shift state.
      const offers = await cdp.evaluate(`(() => {
        const stage = document.getElementById('stage');
        stage.dispatchEvent(new KeyboardEvent('keydown', { key: 'Shift', code: '', location: 2, shiftKey: true, bubbles: true, cancelable: true }));
        window.closedPeer = window.peers.at(-1);
        window.closedPeer.channels.input.close();
        return window.peers.length;
      })()`);
      await cdp.wait(`window.peers.length === ${offers + 1} && (${ready})`, 5000);
      await cdp.evaluate(`(() => {
        const stage = document.getElementById('stage');
        stage.focus();
        window.inputPackets.length = 0;
        stage.dispatchEvent(new KeyboardEvent('keydown', { key: 'Shift', code: '', location: 0, shiftKey: true, bubbles: true, cancelable: true }));
        stage.dispatchEvent(new KeyboardEvent('keyup', { key: 'Shift', code: '', location: 0, shiftKey: false, bubbles: true, cancelable: true }));
      })()`);
      await cdp.wait(`window.inputPackets.filter(p => p[0] === 5 || p[0] === 6).length >= 2`);
      const afterRecovery = await cdp.evaluate(`(() => {
        const dec = new TextDecoder();
        return window.inputPackets
          .filter(p => p[0] === 5 || p[0] === 6)
          .map(p => ({ op: p[0], mods: p[1], code: dec.decode(new Uint8Array(p.slice(4, 4 + p[3]))) }));
      })()`);
      assert.deepEqual(afterRecovery, [
        { op: 5, mods: 1, code: 'ShiftLeft' },
        { op: 6, mods: 0, code: 'ShiftLeft' },
      ]);
    });
  } catch (error) {
    primaryError ??= error;
    throw error;
  } finally {
    const cleanupErrors = [];
    try { cdp?.ws.close(); } catch (error) { cleanupErrors.push(error); }
    try {
      cleanupErrors.push(...(await stopChrome(proc, cdp?.browserUrl)));
    } catch (error) {
      cleanupErrors.push(error);
    }
    try { await closeServer(server); } catch (error) { cleanupErrors.push(error); }
    try { await removeProfile(profile); } catch (error) { cleanupErrors.push(error); }

    if (cleanupErrors.length > 0) {
      const detail = cleanupErrors.map((error) => error?.message || String(error)).join('; ');
      if (primaryError) {
        // The functional failure is the useful result; keep teardown details
        // visible without replacing it.
        t.diagnostic(`Chromium teardown failed after test error: ${detail}`);
      } else {
        throw new AggregateError(cleanupErrors, `Chromium teardown failed: ${detail}`);
      }
    }
  }
});

test('profile removal retries transient errors with a bound and surfaces persistent ones', async () => {
  let calls = 0;
  const transientTwice = async () => {
    calls += 1;
    if (calls < 3) {
      throw Object.assign(new Error('ENOTEMPTY: directory not empty'), { code: 'ENOTEMPTY' });
    }
  };
  await removeProfile('/unused-profile', { remove: transientTwice, attempts: 4, baseDelayMs: 1, maxDelayMs: 2 });
  assert.equal(calls, 3);

  calls = 0;
  const alwaysTransient = async () => {
    calls += 1;
    throw Object.assign(new Error('ENOTEMPTY: directory not empty'), { code: 'ENOTEMPTY' });
  };
  await assert.rejects(
    removeProfile('/unused-profile', { remove: alwaysTransient, attempts: 4, baseDelayMs: 1, maxDelayMs: 2 }),
    /ENOTEMPTY/,
  );
  assert.equal(calls, 4);

  calls = 0;
  const permanent = async () => {
    calls += 1;
    throw Object.assign(new Error('EACCES: permission denied'), { code: 'EACCES' });
  };
  await assert.rejects(
    removeProfile('/unused-profile', { remove: permanent, attempts: 4, baseDelayMs: 1, maxDelayMs: 2 }),
    /EACCES/,
  );
  assert.equal(calls, 1);
});
