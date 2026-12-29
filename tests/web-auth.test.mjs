import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { api } from '../web/api.js';
import {
  APPROVAL_RELOAD_GUARD_KEY,
  clearApprovalReload,
  isApprovalRequired,
  takeApprovalReload,
} from '../web/device-approval.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_DIR = path.resolve(__dirname, '../web');
const readWeb = (name) => fs.readFileSync(path.join(WEB_DIR, name), 'utf8');
const retiredAuthKeys = [
  'conn.authPrompt',
  'conn.authPlaceholder',
  'conn.connect',
  'conn.badToken',
  'conn.authHelp',
  'conn.authInvalid',
  'conn.authThrottled',
];

test('approvalRequired is only recognized on a 401 that carries the host flag', () => {
  assert.equal(isApprovalRequired({ status: 401, approvalRequired: true }), true);
  assert.equal(isApprovalRequired({ status: 401, authRequired: true, approvalRequired: true }), true);
  assert.equal(isApprovalRequired({ status: 401, authRequired: true }), false);
  assert.equal(isApprovalRequired({ status: 401, approvalRequired: false }), false);
  assert.equal(isApprovalRequired({ status: 401, approvalRequired: 'true' }), false);
  assert.equal(isApprovalRequired({ status: 403, approvalRequired: true }), false);
  assert.equal(isApprovalRequired({ status: 200, approvalRequired: true }), false);
  assert.equal(isApprovalRequired(null), false);
  assert.equal(isApprovalRequired(undefined), false);
});

test('approval reload happens once per tab until an authenticated load clears the guard', () => {
  const storage = memoryStorage();
  assert.equal(takeApprovalReload(storage), true);
  assert.equal(storage.getItem(APPROVAL_RELOAD_GUARD_KEY), '1');
  assert.equal(takeApprovalReload(storage), false);
  assert.equal(takeApprovalReload(storage), false);
  clearApprovalReload(storage);
  assert.equal(storage.getItem(APPROVAL_RELOAD_GUARD_KEY), null);
  assert.equal(takeApprovalReload(storage), true);
});

test('approval reload never navigates when a loop guard cannot be persisted', () => {
  assert.equal(takeApprovalReload(null), false);
  assert.equal(takeApprovalReload({
    getItem() { throw new Error('blocked'); },
    setItem() {},
    removeItem() {},
  }), false);
  assert.equal(takeApprovalReload({
    getItem() { return null; },
    setItem() { throw new Error('blocked'); },
    removeItem() {},
  }), false);
  assert.doesNotThrow(() => clearApprovalReload(null));
  assert.doesNotThrow(() => clearApprovalReload({ removeItem() { throw new Error('blocked'); } }));

  const previous = Object.getOwnPropertyDescriptor(globalThis, 'sessionStorage');
  try {
    Object.defineProperty(globalThis, 'sessionStorage', {
      get() { throw new Error('blocked'); },
      configurable: true,
    });
    assert.equal(takeApprovalReload(), false);

    const fallback = memoryStorage();
    Object.defineProperty(globalThis, 'sessionStorage', { value: fallback, configurable: true });
    assert.equal(takeApprovalReload(), true);
    assert.equal(takeApprovalReload(), false);
    clearApprovalReload();
    assert.equal(takeApprovalReload(), true);
  } finally {
    if (previous) Object.defineProperty(globalThis, 'sessionStorage', previous);
    else delete globalThis.sessionStorage;
  }
});

function memoryStorage() {
  const entries = new Map();
  return {
    getItem: (key) => (entries.has(key) ? entries.get(key) : null),
    setItem: (key, value) => entries.set(key, String(value)),
    removeItem: (key) => entries.delete(key),
  };
}

test('api 401 exposes approvalRequired only when the host reports it', async () => {
  const originalFetch = globalThis.fetch;
  const respondWith = (body) => async () => ({
    ok: false,
    status: 401,
    headers: { get: () => null },
    text: async () => JSON.stringify(body),
  });
  try {
    globalThis.fetch = respondWith({
      error: 'Device approval required.',
      authRequired: true,
      approvalRequired: true,
    });
    await assert.rejects(api('/api/approval-probe'), (error) => {
      assert.equal(error.status, 401);
      assert.equal(error.authRequired, true);
      assert.equal(error.approvalRequired, true);
      return true;
    });

    globalThis.fetch = respondWith({ error: 'Authentication required.', authRequired: true });
    await assert.rejects(api('/api/other-probe'), (error) => {
      assert.equal(error.status, 401);
      assert.equal(error.authRequired, true);
      assert.equal(error.approvalRequired, false);
      return true;
    });
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('shared viewer has no token browser-auth form, helper, submission, or storage', () => {
  assert.equal(fs.existsSync(path.join(WEB_DIR, 'auth-token.js')), false);

  const webFiles = fs.readdirSync(WEB_DIR).filter((name) => /\.(?:js|html|css)$/.test(name));
  for (const name of webFiles) {
    assert.doesNotMatch(readWeb(name), /\/api\/auth\b/, `${name} must not call /api/auth`);
  }

  const index = readWeb('index.html');
  assert.doesNotMatch(index, /auth-token\.js|\?token\b|searchParams/i);
  assert.doesNotMatch(index, /id="(?:authForm|authToken|authSubmit|authHelp|authError)"/);
  assert.doesNotMatch(index, /\btoken\b/i);
  assert.match(index, /id="unlockForm"/);
  assert.match(index, /id="unlockInput"/);
  assert.match(index, /id="reconnect"/);
  assert.match(index, /id="securityButton"/);
  assert.match(index, /id="securityDetails"/);
  assert.match(index, /window\.__trStatusFetch = fetch\('\/api\/status'/);

  for (const name of [
    'index.html', 'api.js', 'app.js', 'overlay.js', 'panels.js', 'session.js',
    'device-approval.js', 'tls-info.js', 'i18n.js',
  ]) {
    const text = readWeb(name);
    assert.doesNotMatch(text, /\btokens?\b|\bjetons?\b/i, `${name} must not mention browser auth tokens`);
    assert.doesNotMatch(text, /\/api\/auth\b/, `${name} must not reference /api/auth`);
    assert.doesNotMatch(text, /\b(?:authForm|authToken|authSubmit|authHelp|showAuth)\b/, `${name} must not contain the retired token UI`);
  }
  for (const key of retiredAuthKeys) {
    assert.equal(readWeb('i18n.js').includes(`"${key}"`), false, `English dictionary must not contain ${key}`);
  }
});

test('viewer auth entry points route approval errors without a token fallback', () => {
  const panels = readWeb('panels.js');
  assert.match(panels, /isApprovalRequired\(error\)/);
  assert.match(panels, /takeApprovalReload\(\)/);
  assert.match(panels, /showConnection\(t\(APPROVAL_REQUIRED_MESSAGE_KEY\), true\)/);
  assert.match(panels, /showConnection\(t\('conn\.failed'\), true/);
  assert.doesNotMatch(panels, /\/api\/auth|normalizeAuthToken|isValidAuthToken|showAuth/);
  assert.match(panels, /return \{ showLocked, handleAuthError \}/);

  const overlay = readWeb('overlay.js');
  assert.doesNotMatch(overlay, /showAuth|authForm|authToken|authError|redactToken/);
  assert.match(overlay, /initConnectionAuth\(\{ showConnection, getHost, load \}\)/);
  assert.match(overlay, /return \{[\s\S]*?handleAuthError,/);
  assert.match(overlay, /const currentURL = location\.origin \+ location\.pathname \+ location\.hash/);
  assert.match(overlay, /`url=\$\{currentURL\}`/);
  assert.doesNotMatch(overlay, /`url=\$\{location\.href\}`/);

  const app = readWeb('app.js');
  assert.match(app, /overlay\.handleAuthError\(error\)/);
  assert.doesNotMatch(app, /overlay\.showAuth|showAuth\(/);
  assert.match(app, /clearApprovalReload\(\)/);
  assert.match(app, /initTlsInfo\(\)/);

  const session = readWeb('session.js');
  assert.match(session, /ov\(\)\?\.handleAuthError\(error\)/);
  assert.doesNotMatch(session, /showAuth/);
});
