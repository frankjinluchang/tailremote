import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const WEB_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../web');

// Minimal fake DOM so the real initConnectionAuth unlock form logic can run in Node.
class FakeElement {
  constructor(tag = 'div', id = '') {
    this.tagName = String(tag).toUpperCase();
    this.id = id;
    this.children = [];
    this.attributes = new Map();
    this.dataset = {};
    this.style = { setProperty() {}, removeProperty() {} };
    const classes = new Set();
    this.classList = {
      add: (...names) => names.forEach((name) => classes.add(name)),
      remove: (...names) => names.forEach((name) => classes.delete(name)),
      toggle: (name, force) => {
        const on = force === undefined ? !classes.has(name) : Boolean(force);
        if (on) classes.add(name);
        else classes.delete(name);
        return on;
      },
      contains: (name) => classes.has(name),
    };
    this.hidden = false;
    this.disabled = false;
    this.value = '';
    this.textContent = '';
    this.title = '';
    this.placeholder = '';
    this.onsubmit = null;
    this.oninput = null;
    this.onclick = null;
  }

  setAttribute(name, value) {
    this.attributes.set(name, String(value));
  }

  getAttribute(name) {
    return this.attributes.has(name) ? this.attributes.get(name) : null;
  }

  removeAttribute(name) {
    this.attributes.delete(name);
  }

  addEventListener() {}
  removeEventListener() {}
  focus() {}
  reset() {
    this.value = '';
  }
  get offsetWidth() {
    return 0;
  }
}

const store = new Map();
globalThis.localStorage = {
  get length() { return store.size; },
  key(index) { return [...store.keys()][index] ?? null; },
  getItem(key) { return store.has(key) ? store.get(key) : null; },
  setItem(key, value) { store.set(key, String(value)); },
  removeItem(key) { store.delete(key); },
};
Object.defineProperty(globalThis, 'navigator', {
  configurable: true,
  value: { languages: ['en-US'], language: 'en-US' },
});
globalThis.MutationObserver = class {
  observe() {}
  disconnect() {}
};
globalThis.window = {
  addEventListener() {},
  removeEventListener() {},
};
globalThis.fetch = async () => {
  throw new Error('unexpected fetch before test setup');
};
globalThis.document = {
  getElementById: () => null,
  querySelectorAll: () => [],
  addEventListener() {},
  removeEventListener() {},
};

const elements = new Map();
const fake = (id, tag = 'div') => {
  const node = new FakeElement(tag, id);
  elements.set(id, node);
  return node;
};
const connection = fake('connection');
const connectionTitle = fake('connectionTitle');
const authForm = fake('authForm', 'form');
const authError = fake('authError');
const unlockForm = fake('unlockForm', 'form');
const unlockInput = fake('unlockInput', 'input');
const unlockSubmit = fake('unlockSubmit', 'button');
const unlockHint = fake('unlockHint');
const unlockError = fake('unlockError');
fake('approvalStatus');
fake('approvalCodeWrap');
fake('approvalCode');
fake('approvalInstructions');
fake('approvalRetry', 'button');
fake('approvalCancel', 'button');

globalThis.document.getElementById = (id) => elements.get(id) ?? null;

const { initConnectionAuth } = await import('../web/panels.js');
const { clearSessionAuth, setSessionAuth } = await import('../web/api.js');

const SESSION = 'session-unlock';
const TOKEN = '0123456789abcdef'.repeat(4);
const SESSION_HEADERS = {
  'X-TailRemote-Session': SESSION,
  'X-TailRemote-Session-Token': TOKEN,
};

const fetchCalls = [];
const connectionCalls = [];
const loadCalls = [];
let host = { canUnlock: true };
let current = null;
let controlState = null;

function showConnection(title, failed = false) {
  connectionCalls.push({ title, failed });
  connection.hidden = false;
  connectionTitle.textContent = title;
  connectionTitle.classList.toggle('failed', failed);
  authForm.hidden = true;
  authError.hidden = true;
  unlockForm.reset();
  unlockForm.hidden = true;
  unlockForm.classList.remove('invalid');
  unlockInput.disabled = false;
  unlockHint.hidden = true;
  unlockHint.textContent = '';
  unlockError.hidden = true;
  return undefined;
}

const auth = initConnectionAuth({
  showConnection,
  getHost: () => host,
  load: async () => {
    loadCalls.push(true);
  },
  getCurrent: () => current,
  getControlState: () => controlState,
});

function respond(status = 200, data = {}) {
  return {
    ok: status >= 200 && status < 300,
    status,
    text: async () => (data === undefined ? '' : JSON.stringify(data)),
  };
}

function setFetch(status, data) {
  globalThis.fetch = async (input, init = {}) => {
    fetchCalls.push({ input: String(input), method: init.method || 'GET', init });
    return respond(status, data);
  };
}

function resetHarness() {
  fetchCalls.length = 0;
  connectionCalls.length = 0;
  loadCalls.length = 0;
  host = { canUnlock: true };
  current = null;
  controlState = null;
  clearSessionAuth();
  showConnection('');
  connectionCalls.length = 0;
  connection.hidden = true;
  unlockForm.hidden = true;
  unlockForm.classList.remove('invalid');
  unlockForm.reset();
  unlockInput.disabled = false;
  unlockSubmit.disabled = false;
  unlockError.hidden = true;
  unlockError.textContent = '';
  unlockHint.hidden = true;
  unlockHint.textContent = '';
}

test('pre-session unlock posts cookie-only (no session headers) and reloads after 200', async () => {
  resetHarness();
  // Even a stale in-memory token must not leak onto the pre-session request.
  setSessionAuth(SESSION, TOKEN);
  setFetch(200, {});
  auth.showLocked();

  assert.equal(connection.hidden, false);
  assert.equal(connectionTitle.textContent, 'Unlock your desktop');
  assert.equal(unlockForm.hidden, false);
  assert.equal(unlockInput.disabled, false);
  assert.equal(unlockSubmit.disabled, false);
  assert.equal(unlockHint.hidden, true);
  assert.equal(current, null);

  unlockInput.value = 'correct horse battery staple';
  await unlockForm.onsubmit({ preventDefault() {} });

  assert.equal(fetchCalls.length, 1);
  const call = fetchCalls[0];
  assert.equal(call.input, '/api/unlock');
  assert.equal(call.method, 'POST');
  assert.equal(call.init.headers['Content-Type'], 'application/json');
  assert.equal(call.init.headers['X-TailRemote-Session'], undefined);
  assert.equal(call.init.headers['X-TailRemote-Session-Token'], undefined);
  assert.equal(call.init.body, JSON.stringify({ password: 'correct horse battery staple' }));
  assert.equal(loadCalls.length, 1, 'a successful pre-session unlock must proceed to the normal load/offer flow');
  assert.deepEqual(connectionCalls.at(-1), { title: 'Connecting to your desktop…', failed: false });
  assert.equal(unlockForm.hidden, true);
});

test('locked host with canUnlock=false shows the locked message and no unlock form', () => {
  resetHarness();
  host = { canUnlock: false };
  auth.showLocked();
  assert.equal(connection.hidden, false);
  assert.equal(connectionTitle.textContent, 'The host is locked. Unlock it on the host, then reconnect.');
  assert.equal(connectionTitle.classList.contains('failed'), true);
  assert.equal(unlockForm.hidden, true);
  assert.equal(connectionCalls.at(-1).failed, true);
});

test('live watch-only unlock is disabled with Take control hint and sends no request', async () => {
  resetHarness();
  current = { id: SESSION };
  controlState = { mode: 'protocol', youControl: false };
  setSessionAuth(SESSION, TOKEN);
  setFetch(200, {});
  auth.showLocked();

  assert.equal(unlockForm.hidden, false);
  assert.equal(unlockInput.disabled, true);
  assert.equal(unlockSubmit.disabled, true);
  assert.equal(unlockHint.hidden, false);
  assert.equal(unlockHint.textContent, 'Take control to unlock');

  unlockInput.value = 'password';
  await unlockForm.onsubmit({ preventDefault() {} });
  assert.equal(fetchCalls.length, 0, 'a watch-only live session must not submit a pre-session cookie-only request');
  assert.equal(loadCalls.length, 0);
});

test('taking control re-enables the live unlock form and sends token+session headers', async () => {
  resetHarness();
  current = { id: SESSION };
  controlState = { mode: 'protocol', youControl: false };
  setSessionAuth(SESSION, TOKEN);
  setFetch(200, {});
  auth.showLocked();
  assert.equal(unlockInput.disabled, true);

  // Same call app.js makes from applyControlState -> syncControlDependentUi.
  controlState = { mode: 'protocol', youControl: true };
  auth.refreshUnlockControl();
  assert.equal(unlockInput.disabled, false);
  assert.equal(unlockSubmit.disabled, false);
  assert.equal(unlockHint.hidden, true);
  assert.equal(unlockHint.textContent, '');

  unlockInput.value = 'password';
  await unlockForm.onsubmit({ preventDefault() {} });

  assert.equal(fetchCalls.length, 1);
  const headers = fetchCalls[0].init.headers;
  assert.equal(headers['X-TailRemote-Session'], SESSION);
  assert.equal(headers['X-TailRemote-Session-Token'], TOKEN);
  assert.equal(loadCalls.length, 1);
});

test('live unlock 403 control-required and viewer-reload-required stay on the form without reload', async () => {
  resetHarness();
  current = { id: SESSION };
  controlState = { mode: 'protocol', youControl: true };
  setSessionAuth(SESSION, TOKEN);

  setFetch(403, { error: 'You do not have control.', code: 'control-required' });
  auth.showLocked();
  unlockInput.value = 'password';
  await unlockForm.onsubmit({ preventDefault() {} });

  assert.equal(fetchCalls.length, 1);
  assert.deepEqual({ ...fetchCalls[0].init.headers }, {
    'Content-Type': 'application/json',
    ...SESSION_HEADERS,
  });
  assert.equal(loadCalls.length, 0, 'a control-required denial must not reload or tear down the session');
  assert.equal(unlockForm.hidden, false);
  assert.equal(unlockError.hidden, false);
  assert.equal(unlockError.textContent, 'You do not have control.');
  assert.equal(unlockForm.classList.contains('invalid'), true);
  assert.equal(unlockInput.disabled, false);
  assert.equal(unlockSubmit.disabled, false);
  assert.equal(loadCalls.length, 0);

  setFetch(403, { error: 'Reload the viewer to use this action.', code: 'viewer-reload-required' });
  unlockInput.value = 'password';
  await unlockForm.onsubmit({ preventDefault() {} });

  assert.equal(fetchCalls.length, 2);
  assert.equal(loadCalls.length, 0);
  assert.equal(unlockForm.hidden, false);
  assert.equal(unlockError.hidden, false);
  assert.equal(unlockError.textContent, 'Reload the viewer to use this action.');
});

test('live unlock wrong password and rate-limit errors render localized messages without auth-form switch', async () => {
  resetHarness();
  current = { id: SESSION };
  controlState = { mode: 'protocol', youControl: true };
  setSessionAuth(SESSION, TOKEN);

  setFetch(401, { error: 'Incorrect password. Try again.', code: 'unlock-incorrect' });
  auth.showLocked();
  unlockInput.value = 'wrong';
  await unlockForm.onsubmit({ preventDefault() {} });

  assert.equal(fetchCalls.length, 1);
  assert.equal(loadCalls.length, 0);
  assert.equal(authForm.hidden, true, 'a wrong PAM password must not switch to the approval auth form');
  assert.equal(unlockForm.hidden, false);
  assert.equal(unlockError.hidden, false);
  assert.equal(unlockError.textContent, 'Incorrect password. Try again.');
  assert.equal(unlockSubmit.disabled, false);

  setFetch(429, { error: 'Too many attempts. Try again in a minute.', code: 'unlock-limited' });
  unlockInput.value = 'again';
  await unlockForm.onsubmit({ preventDefault() {} });

  assert.equal(loadCalls.length, 0);
  assert.equal(unlockForm.hidden, false);
  assert.equal(unlockError.hidden, false);
  assert.equal(unlockError.textContent, 'Too many attempts. Try again in a minute.');
});

test('app/overlay wiring refreshes unlock gating on every control state and passes session lookup', () => {
  const app = fs.readFileSync(path.join(WEB_DIR, 'app.js'), 'utf8');
  const overlay = fs.readFileSync(path.join(WEB_DIR, 'overlay.js'), 'utf8');
  const panels = fs.readFileSync(path.join(WEB_DIR, 'panels.js'), 'utf8');

  assert.match(app, /overlay\?\.refreshUnlockControl\?\.\(\)/);
  assert.match(app, /getControlState:\s*\(\)\s*=>\s*controlState/);
  assert.match(overlay, /getCurrent,\s*\n\s*getControlState,/);
  assert.match(overlay, /refreshUnlockControl/);
  assert.match(panels, /includeSessionAuth:\s*liveSession/);
  assert.match(panels, /const liveUnlockSession = \(\) => Boolean\(getCurrent\?\.\(\)\?\.id\)/);
  assert.match(panels, /t\('control\.takeControlToUnlock'\)/);
});
