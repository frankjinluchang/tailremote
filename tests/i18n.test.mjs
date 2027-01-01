import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { I18N_VERSION, SUPPORTED_LOCALES } from '../web/i18n.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_DIR = path.resolve(__dirname, '../web');
const I18N_PACKS_DIR = path.resolve(__dirname, '../web/i18n');
const I18N_JS = path.resolve(__dirname, '../web/i18n.js');
const MACOS_SERVER_SWIFT = path.resolve(__dirname, '../macos/Sources/TailRemote/Server.swift');
const WINDOWS_TAILHTTP = path.resolve(__dirname, '../windows/host/TailHTTP.cpp');
const LINUX_TAILHTTP_RESPONSE = path.resolve(__dirname, '../linux/src/tailhttp/tailhttp_response.c');
const ANDROID_STATIC_ASSETS = path.resolve(
  __dirname,
  '../android/app/src/main/java/dev/tailremote/host/net/StaticAssets.kt',
);

const APPROVAL_KEYS = [
  'conn.approvalTitle',
  'conn.approvalPending',
  'conn.approvalCode',
  'conn.approvalInstructions',
  'conn.approvalApproved',
  'conn.approvalDenied',
  'conn.approvalExpired',
  'conn.approvalLimit',
  'conn.approvalUnsupported',
  'conn.tooManyAttempts',
];

const RETIRED_AUTH_KEYS = [
  'conn.authPrompt',
  'conn.authPlaceholder',
  'conn.connect',
  'conn.badToken',
  'conn.denied',
];

function englishKeys() {
  const source = fs.readFileSync(I18N_JS, 'utf8');
  const match = source.match(/const EN_DICT = \{([\s\S]*?)\n\};/);
  assert.ok(match, 'EN_DICT block must exist in i18n.js');
  const keys = [];
  for (const line of match[1].split('\n')) {
    const entry = line.match(/^\s*"([^"]+)":/);
    if (entry) keys.push(entry[1]);
  }
  return keys;
}

function listWebTextFiles(dir, out = []) {
  for (const name of fs.readdirSync(dir)) {
    const full = path.join(dir, name);
    const stat = fs.statSync(full);
    if (stat.isDirectory()) listWebTextFiles(full, out);
    else if (/\.(?:js|json|html|css)$/i.test(name)) out.push(full);
  }
  return out;
}

test('all 8 host-served locale JSON packs exist and contain valid non-empty string entries', () => {
  const hostServedLocales = SUPPORTED_LOCALES.filter((lang) => lang !== 'en');
  assert.equal(hostServedLocales.length, 8);
  const enKeys = englishKeys();
  assert.ok(enKeys.length > 100, 'EN_DICT should contain the full viewer dictionary');

  const files = fs.readdirSync(I18N_PACKS_DIR).filter((f) => f.endsWith('.json')).sort();
  assert.deepEqual(
    files,
    hostServedLocales.map((lang) => `${lang}.json`).sort(),
  );

  for (const lang of hostServedLocales) {
    const packPath = path.join(I18N_PACKS_DIR, `${lang}.json`);
    const pack = JSON.parse(fs.readFileSync(packPath, 'utf8'));
    assert.ok(pack && typeof pack === 'object' && !Array.isArray(pack), `${lang}.json must be a JSON object`);

    const entries = Object.entries(pack);
    assert.ok(entries.length > 0, `${lang}.json must not be empty`);
    for (const [key, value] of entries) {
      assert.equal(typeof value, 'string', `${lang}.json key ${key} must map to a string`);
      assert.ok(value.trim().length > 0, `${lang}.json key ${key} must be non-empty`);
    }
    assert.deepEqual(Object.keys(pack).sort(), [...enKeys].sort(), `${lang}.json key set must match EN_DICT`);
    assert.ok(typeof pack['stage.aria'] === 'string' && pack['stage.aria'] !== 'stage.aria');

    for (const key of APPROVAL_KEYS) {
      assert.equal(typeof pack[key], 'string', `${lang}.json missing ${key}`);
      assert.ok(pack[key].trim().length > 0, `${lang}.json ${key} must be non-empty`);
      assert.notEqual(pack[key], key, `${lang}.json ${key} must be translated`);
    }
    for (const key of RETIRED_AUTH_KEYS) {
      assert.equal(key in pack, false, `${lang}.json must not contain retired key ${key}`);
    }
    for (const [key, value] of entries) {
      assert.doesNotMatch(
        value,
        /\btoken\b|\bjeton\b|トークン|令牌|權杖|토큰/i,
        `${lang}.json ${key} must not mention browser auth tokens`,
      );
    }
  }
});

test('viewer defaults to same-origin /i18n with no external web resource', () => {
  const source = fs.readFileSync(I18N_JS, 'utf8');
  assert.match(source, /DEFAULT_I18N_BASE\s*=\s*['"]\/i18n['"]/, 'default i18n base must be host-relative');
  assert.match(source, /__TAILREMOTE_I18N_BASE__/, 'the base override hook must stay available');
  assert.doesNotMatch(source, /dl\.tailremote\.com/i, 'the retired i18n CDN must not remain in the loader');
  assert.doesNotMatch(source, /DEFAULT_CDN_BASE/, 'no CDN base constant may remain');

  // No viewer asset may reference the retired external locale CDN.
  for (const file of listWebTextFiles(WEB_DIR)) {
    const text = fs.readFileSync(file, 'utf8');
    assert.doesNotMatch(
      text,
      /dl\.tailremote\.com/i,
      `${path.relative(WEB_DIR, file)} must not reference an external locale CDN`,
    );
  }
});

test('every host can serve the host-shipped locale packs', () => {
  const hostServedLocales = SUPPORTED_LOCALES.filter((lang) => lang !== 'en');

  const swift = fs.readFileSync(MACOS_SERVER_SWIFT, 'utf8');
  const allowlist = swift.match(/i18nLocales\s*:\s*Set<String>\s*=\s*\[([^\]]*)\]/);
  assert.ok(allowlist, 'macOS Server.swift must declare the i18n locale allowlist');
  const swiftLocales = Array.from(allowlist[1].matchAll(/"([^"]+)"/g), (match) => match[1]).sort();
  assert.deepEqual(swiftLocales, [...hostServedLocales].sort(), 'macOS allowlist must match web/i18n packs');
  assert.ok(swift.includes('path.hasPrefix("/i18n/")'), 'macOS must route /i18n/ to the scoped pack handler');
  assert.ok(swift.includes('"i18n/\\(lang).json"'), 'macOS must resolve nested i18n packs under the web root');
  assert.ok(swift.includes('"application/json"'), 'macOS must serve locale packs as JSON');
  assert.ok(swift.includes('resource.file.hasPrefix("i18n/")'), 'macOS must give locale packs a no-cache policy');
  assert.ok(swift.includes('"no-cache"'), 'macOS locale packs must be served with no-cache');

  const windows = fs.readFileSync(WINDOWS_TAILHTTP, 'utf8');
  assert.match(windows, /\{".json",\s*"application\/json"\}/, 'Windows static fallback must map .json to JSON');

  const linux = fs.readFileSync(LINUX_TAILHTTP_RESPONSE, 'utf8');
  assert.ok(
    linux.includes('strcasecmp(dot, ".json") == 0) return "application/json; charset=utf-8"'),
    'Linux static handler must serve .json as JSON',
  );

  const android = fs.readFileSync(ANDROID_STATIC_ASSETS, 'utf8');
  assert.ok(
    android.includes('"json" -> "application/json; charset=utf-8"'),
    'Android static assets must serve .json as JSON',
  );
});

test('non-English packs are fetched from the host and stale CDN caches are dropped', async () => {
  const pack = JSON.parse(fs.readFileSync(path.join(I18N_PACKS_DIR, 'zh-Hans.json'), 'utf8'));
  const legacyKey = `tailremote.i18n.zh-Hans.${I18N_VERSION}`;
  const staleHostKey = 'tailremote.i18n.host.zh-Hans.000000000000';
  const freshKey = `tailremote.i18n.host.zh-Hans.${I18N_VERSION}`;
  const entries = new Map([
    [legacyKey, JSON.stringify({ 'stage.aria': 'STALE CDN PACK' })],
    [staleHostKey, JSON.stringify({ 'stage.aria': 'STALE HOST PACK' })],
  ]);
  const storage = {
    get length() { return entries.size; },
    key(index) { return index >= 0 && index < entries.size ? [...entries.keys()][index] : null; },
    getItem(key) { return entries.has(key) ? entries.get(key) : null; },
    setItem(key, value) { entries.set(String(key), String(value)); },
    removeItem(key) { entries.delete(key); },
  };
  const fetched = [];
  const originalLocalStorage = Object.getOwnPropertyDescriptor(globalThis, 'localStorage');
  const originalNavigator = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  const originalFetch = globalThis.fetch;
  const originalBase = globalThis.__TAILREMOTE_I18N_BASE__;
  try {
    Object.defineProperty(globalThis, 'localStorage', { configurable: true, writable: true, value: storage });
    Object.defineProperty(globalThis, 'navigator', {
      configurable: true,
      value: { languages: ['zh-Hans'], language: 'zh-Hans' },
    });
    globalThis.fetch = async (url) => {
      fetched.push(String(url));
      return { ok: true, json: async () => pack };
    };
    delete globalThis.__TAILREMOTE_I18N_BASE__;

    const mod = await import(`${pathToFileURL(I18N_JS).href}?host-served-cache=${Date.now()}`);
    assert.equal(mod.t('stage.aria'), 'Remote desktop', 'stale cached CDN pack must not be served');
    assert.equal(entries.has(legacyKey), false, 'legacy CDN cache entry must be pruned on load');
    assert.equal(fetched.length, 0, 'module load alone must not fetch before the locale is applied');

    assert.equal(await mod.setLocale('zh-Hans'), true);
    assert.deepEqual(fetched, [`/i18n/zh-Hans.json?v=${I18N_VERSION}`]);
    assert.equal(mod.t('stage.aria'), pack['stage.aria']);
    assert.ok(entries.has(freshKey), 'host-served pack must be cached under the new namespace');
    assert.equal(entries.has(staleHostKey), false, 'stale host-served cache version must be pruned');
    assert.equal(entries.has(legacyKey), false);
    assert.deepEqual(JSON.parse(entries.get(freshKey)), pack);

    // A fresh module instance reads the new cache instead of refetching.
    const beforeCachedLoad = fetched.length;
    const cachedMod = await import(`${pathToFileURL(I18N_JS).href}?host-served-cached=${Date.now()}`);
    assert.equal(cachedMod.t('stage.aria'), pack['stage.aria']);
    assert.equal(fetched.length, beforeCachedLoad, 'a valid host-served cache entry must avoid a refetch');

    // The override hook still supports deployments mounted under a path prefix.
    Object.defineProperty(globalThis, 'navigator', {
      configurable: true,
      value: { languages: ['ja'], language: 'ja' },
    });
    globalThis.__TAILREMOTE_I18N_BASE__ = '/custom/i18n/';
    const overridden = await import(`${pathToFileURL(I18N_JS).href}?host-served-override=${Date.now()}`);
    assert.equal(await overridden.setLocale('ja'), true);
    assert.equal(fetched.at(-1), `/custom/i18n/ja.json?v=${I18N_VERSION}`);
  } finally {
    if (originalLocalStorage) Object.defineProperty(globalThis, 'localStorage', originalLocalStorage);
    else delete globalThis.localStorage;
    if (originalNavigator) Object.defineProperty(globalThis, 'navigator', originalNavigator);
    globalThis.fetch = originalFetch;
    if (originalBase === undefined) delete globalThis.__TAILREMOTE_I18N_BASE__;
    else globalThis.__TAILREMOTE_I18N_BASE__ = originalBase;
  }
});

test('English needs no locale pack fetch', async () => {
  const originalFetch = globalThis.fetch;
  const originalNavigator = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  let fetchCalls = 0;
  try {
    Object.defineProperty(globalThis, 'navigator', {
      configurable: true,
      value: { languages: ['en-US'], language: 'en-US' },
    });
    globalThis.fetch = async () => {
      fetchCalls += 1;
      throw new Error('unexpected locale fetch');
    };
    const mod = await import(`${pathToFileURL(I18N_JS).href}?english=${Date.now()}`);
    assert.equal(await mod.initLanguage(), true);
    assert.equal(mod.getLanguage(), 'en');
    assert.equal(fetchCalls, 0, 'English must use the embedded dictionary without fetching a pack');
    assert.equal(mod.t('stage.aria'), 'Remote desktop');
  } finally {
    globalThis.fetch = originalFetch;
    if (originalNavigator) Object.defineProperty(globalThis, 'navigator', originalNavigator);
  }
});
