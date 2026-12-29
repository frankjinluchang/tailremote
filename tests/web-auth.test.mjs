import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  AUTH_TOKEN_MAX_LENGTH,
  AUTH_TOKEN_MIN_LENGTH,
  LEGACY_AUTH_TOKEN_LENGTH,
  isValidAuthToken,
  normalizeAuthToken,
  normalizeLegacyAuthToken,
  redactToken,
} from '../web/auth-token.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_DIR = path.resolve(__dirname, '../web');

test('viewer accepts 6-character Crockford codes and 32..64 exact-case URL-safe tokens', () => {
  assert.equal(AUTH_TOKEN_MIN_LENGTH, 32);
  assert.equal(AUTH_TOKEN_MAX_LENGTH, 64);
  assert.equal(LEGACY_AUTH_TOKEN_LENGTH, 6);

  const hex32 = '0123456789abcdef0123456789abcdef';
  assert.equal(isValidAuthToken(hex32), true);
  assert.equal(isValidAuthToken('ABCDEF'), true);
  assert.equal(isValidAuthToken('A0B1C1'), true);
  assert.equal(isValidAuthToken('abcdef'), false);

  const custom = 'AbCdEf0123456789._~-XYZxyz0123456789._~-';
  assert.equal(custom.length, 40);
  assert.equal(isValidAuthToken(custom), true);
  assert.equal(isValidAuthToken(custom.toLowerCase()), true);
  assert.equal(isValidAuthToken('A'.repeat(64)), true);

  assert.equal(isValidAuthToken(hex32.slice(1)), false);
  assert.equal(isValidAuthToken('A'.repeat(64) + 'B'), false);
  assert.equal(isValidAuthToken('A'.repeat(32) + '/'), false);
  assert.equal(isValidAuthToken('A'.repeat(32) + '%'), false);
  assert.equal(isValidAuthToken('A'.repeat(32) + ' '), false);
  assert.equal(isValidAuthToken('ABCDE'), false);
  assert.equal(isValidAuthToken('ABCDEFG'), false);
  assert.equal(isValidAuthToken('ABCDEU'), false);
  assert.equal(isValidAuthToken('ABCDE_'), false);
  assert.equal(isValidAuthToken(null), false);
});

test('legacy six-character codes use old separator, case, and O/I/L normalization', () => {
  assert.equal(normalizeLegacyAuthToken('a-ob-i cl'), 'A0B1C1');
  assert.equal(normalizeAuthToken('a-ob-i cl'), 'A0B1C1');
  assert.equal(normalizeAuthToken('  abc def\n'), 'ABCDEF');
  assert.equal(normalizeAuthToken('ab-cd-ef'), 'ABCDEF');
  assert.equal(isValidAuthToken(normalizeAuthToken('a-ob-i cl')), true);
  assert.equal(isValidAuthToken(normalizeAuthToken('ABCDEU')), false);
});

test('long exact-case tokens preserve case, punctuation, hyphens, and O/I/L', () => {
  const token = 'AbCdEfOoIiLl0123456789._~-XyZoOIiLl';
  assert.equal(token.length, 35);
  assert.equal(normalizeAuthToken(` \t${token}\r\n`), token);
  assert.equal(normalizeAuthToken(token), token);
  assert.equal(isValidAuthToken(token), true);

  const hyphenated = 'ABCDEF' + '-'.repeat(26);
  assert.equal(hyphenated.length, 32);
  assert.equal(normalizeAuthToken(hyphenated), hyphenated);
  assert.equal(isValidAuthToken(normalizeAuthToken(hyphenated)), true);

  const wrapped = token.slice(0, 10) + ' \n' + token.slice(10);
  assert.equal(normalizeAuthToken(wrapped), wrapped.trim());
  assert.equal(isValidAuthToken(normalizeAuthToken(wrapped)), false);
});

test('diagnostic URL redaction removes query and legacy token paths', () => {
  const token = '0123456789abcdef0123456789abcdef';
  assert.equal(redactToken(`http://192.168.1.2:7444/?token=${token}&x=1`),
    'http://192.168.1.2:7444/?token=<redacted>&x=1');
  assert.equal(redactToken(`http://192.168.1.2:7444/t/${token}`),
    'http://192.168.1.2:7444/t/<redacted>');
  assert.equal(redactToken(`HTTP://192.168.1.2:7444/T/${token}?keep=1`),
    'HTTP://192.168.1.2:7444/T/<redacted>?keep=1');
  assert.equal(redactToken(`url=http://host:7444/?TOKEN=${token}`),
    'url=http://host:7444/?token=<redacted>');
  assert.equal(redactToken('https://host.tailnet.ts.net:7443/'), 'https://host.tailnet.ts.net:7443/');
});

test('viewer auth markup is a single token field with explicit submit, legacy help, and no six-cell layout', () => {
  const html = fs.readFileSync(path.join(WEB_DIR, 'index.html'), 'utf8');
  const input = html.match(/<input\b[^>]*\bid="authToken"[^>]*>/)?.[0];
  assert.ok(input, 'authToken input missing');
  assert.match(input, /\bmaxlength="64"/);
  assert.match(input, /\bautocapitalize="none"/);
  assert.match(input, /\bautocomplete="off"/);
  assert.match(input, /\btype="text"/);
  assert.match(input, /\baria-label="Access token"/);
  assert.match(input, /\baria-describedby="connectionTitle authHelp authError"/);
  assert.match(input, /\bplaceholder="Access token"/);
  assert.match(input, /\bdata-i18n-aria="conn.authPlaceholder"/);
  assert.match(input, /\bdata-i18n-placeholder="conn.authPlaceholder"/);

  const form = html.match(/<form\b[^>]*\bid="authForm"[^>]*>/)?.[0];
  assert.ok(form, 'authForm missing');
  assert.match(form, /\bnovalidate\b/);
  assert.match(form, /\baria-labelledby="connectionTitle"/);

  const button = html.match(/<button\b[^>]*\bid="authSubmit"[^>]*>[\s\S]*?<\/button>/)?.[0];
  assert.ok(button, 'authSubmit button missing');
  assert.match(button, /\btype="submit"/);
  assert.match(button, /data-i18n="conn.connect"/);
  assert.match(button, />Connect<\/button>/);

  const help = html.match(/<p\b[^>]*\bid="authHelp"[^>]*>([\s\S]*?)<\/p>/)?.[1]?.trim();
  assert.equal(help, 'Paste a 32–64 character access token, or a 6-character code for older hosts. Long tokens are case-sensitive; codes are not.');

  assert.doesNotMatch(html, /\bid="authDigit[2-6]"/);
  assert.doesNotMatch(html, /\bclass="authCode"/);
});
