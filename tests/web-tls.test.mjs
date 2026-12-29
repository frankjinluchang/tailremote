import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { api, setStatusListener } from '../web/api.js';
import { t } from '../web/i18n.js';
import {
  TLS_I18N_KEYS,
  formatSha256Colons,
  formatShortCode,
  parseCertFragment,
  shortCodeFromFingerprint,
  tlsBadgeModel,
} from '../web/tls-info.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_DIR = path.resolve(__dirname, '../web');
const readWeb = (name) => fs.readFileSync(path.join(WEB_DIR, name), 'utf8');

const FIXTURE_SHA256 = '3f1fd4b34fbcead61565bd9c67fffc84da3476e9d7dcc9b6688ce100cd8e9b41';
const FIXTURE_DISPLAY = '3F:1F:D4:B3:4F:BC:EA:D6:15:65:BD:9C:67:FF:FC:84:DA:34:76:E9:D7:DC:C9:B6:68:8C:E1:00:CD:8E:9B:41';
const FIXTURE_SHORT = '7WFX-9CTF';

test('certificate fragment parser accepts only a single 64-hex cert parameter', () => {
  assert.equal(parseCertFragment(`#cert=${FIXTURE_SHA256}`), FIXTURE_SHA256);
  assert.equal(parseCertFragment(`cert=${FIXTURE_SHA256}`), FIXTURE_SHA256);
  assert.equal(parseCertFragment(`#cert=${FIXTURE_SHA256.toUpperCase()}`), FIXTURE_SHA256);
  assert.equal(parseCertFragment(''), null);
  assert.equal(parseCertFragment(undefined), null);
  assert.equal(parseCertFragment(null), null);
  assert.equal(parseCertFragment(`#cert=${FIXTURE_SHA256.slice(1)}`), null);
  assert.equal(parseCertFragment(`#cert=${FIXTURE_SHA256}0`), null);
  assert.equal(parseCertFragment(`#cert=${FIXTURE_SHA256.replace(/[0-9a-f]/, 'g')}`), null);
  assert.equal(parseCertFragment(`#cert=${FIXTURE_SHA256}&extra=1`), null);
  assert.equal(parseCertFragment(`#token=${FIXTURE_SHA256}`), null);
  assert.equal(parseCertFragment(FIXTURE_SHA256), null);
});

test('fingerprint and short-code formatting matches the design vectors', () => {
  assert.equal(formatSha256Colons(FIXTURE_SHA256), FIXTURE_DISPLAY);
  assert.equal(formatSha256Colons(FIXTURE_SHA256.toUpperCase()), FIXTURE_DISPLAY);
  assert.equal(formatSha256Colons('not-a-fingerprint'), '');
  assert.equal(formatSha256Colons(''), '');
  assert.equal(formatSha256Colons(null), '');

  assert.equal(shortCodeFromFingerprint(FIXTURE_SHA256), FIXTURE_SHORT);
  const vectors = [
    ['e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', 'WERC-8GMR'],
    ['75ab9e768856cb273e61ac7ab2a1e647a8153d6e055330e88a5e226660e35148', 'EPNS-WXM8'],
    ['aaed2233cab90f081b012e9138b55bca352134f420f37eb7b1255d9757e34cf9', 'NBPJ-4CYA'],
  ];
  for (const [digest, expected] of vectors) {
    assert.equal(shortCodeFromFingerprint(digest), expected);
  }
  assert.equal(shortCodeFromFingerprint('bad'), '');

  assert.equal(formatShortCode(FIXTURE_SHORT), FIXTURE_SHORT);
  assert.equal(formatShortCode('7wfx9ctf'), FIXTURE_SHORT);
  assert.equal(formatShortCode('7WFX 9CTF'), FIXTURE_SHORT);
  assert.equal(formatShortCode('7WFX-9CTL'), '');
  assert.equal(formatShortCode(''), '');
});

test('badge model separates self-signed, Serve, loopback, mismatch, and unknown states', () => {
  const matching = tlsBadgeModel({
    transport: 'https-direct',
    selfSigned: true,
    certSha256: FIXTURE_SHA256,
    shortCode: FIXTURE_SHORT,
    notAfter: '2028-01-30T06:22:47Z',
    issuer: 'O=TailRemote, CN=TailRemote vector-host',
  }, FIXTURE_SHA256);
  assert.equal(matching.kind, 'self-signed');
  assert.equal(matching.expected, FIXTURE_SHA256);
  assert.equal(matching.reported, FIXTURE_SHA256);
  assert.equal(matching.mismatch, false);
  assert.equal(matching.warning, true);
  assert.equal('verified' in matching, false);
  assert.equal('trusted' in matching, false);

  const mismatched = tlsBadgeModel({
    transport: 'https-direct',
    selfSigned: true,
    certSha256: 'f'.repeat(64),
  }, FIXTURE_SHA256);
  assert.equal(mismatched.kind, 'self-signed');
  assert.equal(mismatched.expected, FIXTURE_SHA256);
  assert.equal(mismatched.reported, 'f'.repeat(64));
  assert.equal(mismatched.mismatch, true);
  assert.equal(mismatched.warning, true);

  const noFragment = tlsBadgeModel({
    transport: 'https-direct',
    selfSigned: true,
    certSha256: FIXTURE_SHA256.toUpperCase(),
  }, null);
  assert.equal(noFragment.expected, null);
  assert.equal(noFragment.reported, FIXTURE_SHA256);
  assert.equal(noFragment.mismatch, false);
  assert.equal(noFragment.warning, true);

  const rawHashExpected = tlsBadgeModel({
    transport: 'https-direct',
    selfSigned: true,
    sha256: FIXTURE_SHA256,
  }, `#cert=${FIXTURE_SHA256}`);
  assert.equal(rawHashExpected.expected, FIXTURE_SHA256);
  assert.equal(rawHashExpected.reported, FIXTURE_SHA256);
  assert.equal(rawHashExpected.mismatch, false);

  const serve = tlsBadgeModel({ transport: 'https-serve', selfSigned: false }, FIXTURE_SHA256);
  assert.equal(serve.kind, 'serve');
  assert.equal(serve.mismatch, false);
  assert.equal(serve.warning, false);

  const local = tlsBadgeModel({ transport: 'http-loopback', selfSigned: false }, null);
  assert.equal(local.kind, 'local');
  assert.equal(local.mismatch, false);
  assert.equal(local.warning, false);

  const unknown = tlsBadgeModel({}, FIXTURE_SHA256);
  assert.equal(unknown.kind, 'none');
  assert.equal(unknown.expected, FIXTURE_SHA256);
  assert.equal(unknown.mismatch, false);
  assert.equal(unknown.warning, false);
  assert.equal(tlsBadgeModel(null, null).kind, 'none');
  assert.equal(tlsBadgeModel({ transport: 'https-direct', selfSigned: true, certSha256: 'nope' }, null).reported, null);
  assert.equal(tlsBadgeModel({ selfSigned: true, certSha256: FIXTURE_SHA256 }, null).kind, 'self-signed');
});

test('TLS copy never claims verification and names the authoritative checks', () => {
  assert.ok(TLS_I18N_KEYS.length >= 20);
  assert.ok(TLS_I18N_KEYS.every((key) => key.startsWith('tls.')));
  for (const key of TLS_I18N_KEYS) {
    const text = t(key);
    assert.notEqual(text, key, `missing English TLS string ${key}`);
    assert.ok(text.trim().length > 0, `empty English TLS string ${key}`);
    assert.doesNotMatch(text, /\btokens?\b|access token/i, `${key} must not mention retired browser tokens`);
  }
  for (const key of [
    'tls.badgeSelfSigned',
    'tls.badgeServe',
    'tls.badgeLocal',
    'tls.badgeMismatch',
    'tls.badgeExpected',
    'tls.title',
  ]) {
    assert.doesNotMatch(t(key), /verified|trusted|secure/i, `${key} must not claim verification`);
  }
  assert.match(t('tls.compare'), /cannot verify/i);
  assert.match(t('tls.verifyAgainstHost'), /cannot verify/i);
  assert.match(t('tls.mismatch'), /intercepted|changed/i);
  assert.match(t('tls.limitation'), /eavesdropping|man-in-the-middle/i);
  assert.match(t('tls.authoritative'), /authoritative/i);
  assert.match(t('tls.serveNote'), /Tailscale Serve/);
  assert.match(t('tls.serveNote'), /no self-signed host certificate is used/i);
  assert.match(t('tls.localNote'), /loopback/i);
  assert.match(t('tls.selfSignedNote'), /self-signed/i);
});

test('certificate fragment stays client-side and survives viewer URL updates', () => {
  const tlsInfo = readWeb('tls-info.js');
  assert.doesNotMatch(tlsInfo, /\bfetch\s*\(|XMLHttpRequest|sendBeacon|WebSocket/);

  const html = readWeb('index.html');
  assert.match(html, /<link rel="modulepreload" href="\/tls-info\.js" \/>/);
  assert.match(html, /id="securityButton"[^>]*aria-expanded="false"[^>]*aria-controls="securityDetails"/);
  assert.match(html, /id="securityBadgeLabel"/);
  assert.match(html, /id="securityDetails"/);
  assert.doesNotMatch(html, /auth-token\.js|authForm|authToken|authSubmit|authHelp|\?token|searchParams/i);

  const app = readWeb('app.js');
  assert.match(app, /import \{ initTlsInfo \} from '\.\/tls-info\.js'/);
  assert.ok(app.includes('setStatusListener((status) => tlsInfo.update(status?.tls))'));
  assert.match(app, /encodeURIComponent\(next\.id\) \+ location\.hash/);
  assert.match(app, /encodeURIComponent\(display\.id\) \+ location\.search \+ location\.hash/);
  assert.match(app, /encodeURIComponent\(fallback\.id\) \+ location\.hash/);

  assert.match(readWeb('display-mode.js'), /location\.assign\('\/display\/' \+ encodeURIComponent\(next\.id\) \+ location\.hash\)/);
  assert.match(readWeb('panels.js'), /history\.replaceState\(null, '', '\/' \+ location\.hash\)/);
});

test('successful /api/status updates the security observer without carrying the fragment', async () => {
  const previousWindow = Object.getOwnPropertyDescriptor(globalThis, 'window');
  const previousFetch = globalThis.fetch;
  const seen = [];
  setStatusListener((status) => seen.push(status));
  try {
    Object.defineProperty(globalThis, 'window', { value: {}, configurable: true, writable: true });
    let requestedUrl = null;
    globalThis.fetch = async (url) => {
      requestedUrl = url;
      return {
        ok: true,
        status: 200,
        headers: { get: () => null },
        text: async () => JSON.stringify({
          tls: { transport: 'https-direct', selfSigned: true, certSha256: FIXTURE_SHA256 },
        }),
      };
    };
    const status = await api('/api/status');
    assert.equal(requestedUrl, '/api/status');
    assert.equal(String(requestedUrl).includes('#'), false);
    assert.equal(status.tls.transport, 'https-direct');
    assert.equal(seen.length, 1);
    assert.equal(seen[0].tls.certSha256, FIXTURE_SHA256);

    globalThis.window.__trInitialStatus = { tls: { transport: 'https-serve' } };
    let fetchedAgain = false;
    globalThis.fetch = async () => {
      fetchedAgain = true;
      throw new Error('unexpected network request');
    };
    const initial = await api('/api/status');
    assert.equal(initial.tls.transport, 'https-serve');
    assert.equal(fetchedAgain, false);
    assert.equal(seen.length, 2);
    assert.equal(seen[1].tls.transport, 'https-serve');
  } finally {
    setStatusListener(null);
    globalThis.fetch = previousFetch;
    if (previousWindow) Object.defineProperty(globalThis, 'window', previousWindow);
    else delete globalThis.window;
  }
});
