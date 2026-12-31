import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { api } from '../web/api.js';
import { t } from '../web/i18n.js';
import {
  APPROVAL_EXPIRY_GRACE_MS,
  APPROVAL_POLL_INTERVAL_MS,
  APPROVAL_REQUEST_MAX_ATTEMPTS,
  APPROVAL_RESULT_RETRY_MIN_MS,
  approvalExpiryMs,
  approvalRequestOutcome,
  approvalRequestRetryDelayMs,
  approvalResultOutcome,
  approvalResultRetryDelayMs,
  isApprovalRequired,
  parseRetryAfterMs,
} from '../web/approval.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_DIR = path.resolve(__dirname, '../web');
const readWeb = (name) => fs.readFileSync(path.join(WEB_DIR, name), 'utf8');

test('approval helpers keep polling and expiry limits explicit', () => {
  assert.equal(APPROVAL_POLL_INTERVAL_MS, 1200);
  assert.equal(APPROVAL_RESULT_RETRY_MIN_MS, 2400);
  assert.equal(APPROVAL_EXPIRY_GRACE_MS, 2000);
  assert.equal(APPROVAL_REQUEST_MAX_ATTEMPTS, 4);

  assert.equal(parseRetryAfterMs(null, 5000), 5000);
  assert.equal(parseRetryAfterMs('', 5000), 5000);
  assert.equal(parseRetryAfterMs('3', 5000), 3000);
  assert.equal(parseRetryAfterMs(' 4 ', 5000), 4000);
  assert.equal(parseRetryAfterMs('0', 5000), 0);
  assert.equal(parseRetryAfterMs('-2', 5000), 0);
  assert.equal(parseRetryAfterMs('later', 5000), 5000);

  assert.equal(approvalResultRetryDelayMs('1'), 2400);
  assert.equal(approvalResultRetryDelayMs('5'), 5000);
  assert.equal(approvalResultRetryDelayMs(null), 2400);
  assert.equal(approvalRequestRetryDelayMs('3'), 3000);
  assert.equal(approvalRequestRetryDelayMs(null), 5000);

  assert.equal(approvalExpiryMs(600), 602000);
  assert.equal(approvalExpiryMs(1), 3000);
  assert.equal(approvalExpiryMs(0), 602000);
  assert.equal(approvalExpiryMs('nope'), 602000);
});

test('approval outcomes map the host 202/403/409/410/429 contracts', () => {
  assert.equal(approvalRequestOutcome(202), 'pending');
  assert.equal(approvalRequestOutcome(403), 'denied');
  assert.equal(approvalRequestOutcome(429), 'limit');
  assert.equal(approvalRequestOutcome(409), 'limit');
  assert.equal(approvalRequestOutcome(400), 'error');
  assert.equal(approvalRequestOutcome(500), 'error');

  assert.equal(approvalResultOutcome(200), 'approved');
  assert.equal(approvalResultOutcome(202), 'pending');
  assert.equal(approvalResultOutcome(403), 'denied');
  assert.equal(approvalResultOutcome(410), 'expired');
  assert.equal(approvalResultOutcome(429), 'limit');
  assert.equal(approvalResultOutcome(401), 'error');
  assert.equal(approvalResultOutcome(500), 'error');
});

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
      error: 'Authentication required.',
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

test('web approval UI removes the six-char code login and /T/ paths', () => {
  const index = readWeb('index.html');
  const panels = readWeb('panels.js');

  assert.match(index, /id="approvalPanel"/);
  assert.match(index, /id="approvalStatus"/);
  assert.match(index, /id="approvalCode"/);
  assert.match(index, /id="approvalRetry"/);
  assert.match(index, /id="approvalCancel"/);
  assert.doesNotMatch(index, /id="authToken"|id="authDigit|class="authCode"/);
  assert.doesNotMatch(index, /autocomplete="one-time-code"/);

  assert.match(panels, /\/api\/auth-info/);
  assert.match(panels, /\/api\/pair-request/);
  assert.match(panels, /\/api\/pair-result/);
  assert.doesNotMatch(panels, /method:\s*['"]code['"]/);
  assert.doesNotMatch(panels, /['"`]\/api\/auth['"`]/);
  assert.doesNotMatch(panels, /\bauthCells\b|\bfillAuth\b|\bresetCode\b/);
  assert.doesNotMatch(panels, /\/T\/|\/t\//);
});

test('approval i18n keys replace the retired code-login strings', () => {
  assert.equal(t('conn.approvalPending'), 'Waiting for host approval…');
  assert.equal(t('conn.approvalCode'), 'Pairing code');
  assert.equal(t('conn.approvalTitle'), 'Host approval required');
  for (const retired of ['conn.authPrompt', 'conn.authPlaceholder', 'conn.connect', 'conn.badToken', 'conn.denied']) {
    assert.equal(t(retired), retired);
  }
  assert.doesNotMatch(readWeb('style.css'), /\.authCode\b/);
});

test('fork web extras keep the touch-gesture wheel flag and 1x match default', () => {
  const sender = readWeb('input-sender.js');
  const touch = readWeb('input-touch.js');
  const displayMode = readWeb('display-mode.js');

  assert.match(sender, /WHEEL_FLAG_TOUCH_GESTURE\s*=\s*0x04/);
  assert.match(sender, /touchGesture === true \? WHEEL_FLAG_TOUCH_GESTURE : 0/);
  assert.match(sender, /\(pendingWheel\.touchGesture === true\) === \(event\.touchGesture === true\)/);
  assert.match(touch, /touchGesture: true/);
  assert.match(displayMode, /export function viewerMatchTarget\(platform, \{ hiDPI = false, virtual = false \} = \{\}\)/);
  assert.match(displayMode, /const matchScale = \(\) => customScale \?\? '1'/);
});
