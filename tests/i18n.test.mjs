import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { SUPPORTED_LOCALES } from '../web/i18n.js';
import { TLS_I18N_KEYS } from '../web/tls-info.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const I18N_PACKS_DIR = path.resolve(__dirname, '../web/i18n');

test('all 8 external locale JSON packs exist and contain valid non-empty string entries', () => {
  const externalLocales = SUPPORTED_LOCALES.filter((lang) => lang !== 'en');
  assert.equal(externalLocales.length, 8);

  const files = fs.readdirSync(I18N_PACKS_DIR).filter((f) => f.endsWith('.json')).sort();
  assert.deepEqual(
    files,
    externalLocales.map((lang) => `${lang}.json`).sort(),
  );

  for (const lang of externalLocales) {
    const packPath = path.join(I18N_PACKS_DIR, `${lang}.json`);
    const pack = JSON.parse(fs.readFileSync(packPath, 'utf8'));
    assert.ok(pack && typeof pack === 'object' && !Array.isArray(pack), `${lang}.json must be a JSON object`);

    const entries = Object.entries(pack);
    assert.ok(entries.length > 0, `${lang}.json must not be empty`);
    for (const [key, value] of entries) {
      assert.equal(typeof value, 'string', `${lang}.json key ${key} must map to a string`);
      assert.ok(value.trim().length > 0, `${lang}.json key ${key} must be non-empty`);
    }
    assert.ok(typeof pack['stage.aria'] === 'string' && pack['stage.aria'] !== 'stage.aria');
    for (const key of ['conn.approvalRequired']) {
      assert.equal(typeof pack[key], 'string', `${lang}.json missing ${key}`);
      assert.ok(pack[key].trim().length > 0, `${lang}.json ${key} must be non-empty`);
      assert.notEqual(pack[key], key, `${lang}.json ${key} must be translated`);
    }
    for (const key of [
      'conn.authPrompt',
      'conn.authPlaceholder',
      'conn.connect',
      'conn.badToken',
      'conn.authHelp',
      'conn.authInvalid',
      'conn.authThrottled',
    ]) {
      assert.equal(key in pack, false, `${lang}.json must not contain retired key ${key}`);
    }
    for (const [key, value] of entries) {
      assert.doesNotMatch(
        value,
        /\btoken\b|\bjeton\b|トークン|令牌|權杖|토큰/i,
        `${lang}.json ${key} must not mention browser auth tokens`,
      );
    }
    for (const key of TLS_I18N_KEYS) {
      assert.equal(typeof pack[key], 'string', `${lang}.json missing ${key}`);
      assert.ok(pack[key].trim().length > 0, `${lang}.json ${key} must be non-empty`);
      assert.notEqual(pack[key], key, `${lang}.json ${key} must be translated`);
    }
  }
});
