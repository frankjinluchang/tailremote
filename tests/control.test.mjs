import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  CONTROL_FALLBACK_LABEL,
  CONTROL_HELLO_FRAME,
  CONTROL_LEGACY_TIMEOUT_MS,
  CONTROL_RELEASE_FRAME,
  CONTROL_TAKE_FRAME,
  controlStatusView,
  createControlController,
  parseControlMessage,
  sanitizeControlLabel,
} from '../web/control.js';
import { t } from '../web/i18n.js';

const WEB_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../web');

function harness() {
  const sent = [];
  const changes = [];
  const denials = [];
  const timers = [];
  let nextTimer = 1;
  const controller = createControlController({
    send: (frame) => {
      sent.push(frame);
      return true;
    },
    onChange: (snapshot) => changes.push(snapshot),
    onDenied: (denial) => denials.push(denial),
    setTimeoutFn: (fn, ms) => {
      const timer = { id: nextTimer++, fn, ms, cleared: false, fired: false };
      timers.push(timer);
      return timer.id;
    },
    clearTimeoutFn: (id) => {
      const timer = timers.find((entry) => entry.id === id);
      if (timer) timer.cleared = true;
    },
  });
  return {
    controller,
    sent,
    changes,
    denials,
    timers,
    fireLegacyTimer() {
      for (const timer of timers) {
        if (!timer.cleared && !timer.fired) {
          timer.fired = true;
          timer.fn();
        }
      }
    },
  };
}

const stateJson = (overrides = {}) => JSON.stringify({
  type: 'input-control-state',
  protocol: 1,
  epoch: 0,
  youControl: false,
  controller: null,
  ...overrides,
});

test('viewer control frames are exact 32-byte ASCII keywords padded with spaces', () => {
  assert.equal(CONTROL_HELLO_FRAME, 'input-control-hello' + ' '.repeat(13));
  assert.equal(CONTROL_TAKE_FRAME, 'input-control-take' + ' '.repeat(14));
  assert.equal(CONTROL_RELEASE_FRAME, 'input-control-release' + ' '.repeat(11));
  for (const frame of [CONTROL_HELLO_FRAME, CONTROL_TAKE_FRAME, CONTROL_RELEASE_FRAME]) {
    assert.equal(frame.length, 32);
    assert.equal(/^[\x20-\x7e]+$/.test(frame), true);
    assert.equal(/[\u0000-\u001f\u007f]/.test(frame), false);
    assert.equal(frame.endsWith(' '), true);
  }
});

test('hello is sent on input open and again on an RTC connected transition', () => {
  const { controller, sent, timers } = harness();
  assert.deepEqual(sent, []);
  controller.onChannelOpen();
  assert.deepEqual(sent, [CONTROL_HELLO_FRAME]);
  assert.equal(timers.length, 1);
  assert.equal(timers[0].ms, CONTROL_LEGACY_TIMEOUT_MS);
  controller.onRtcConnected();
  assert.deepEqual(sent, [CONTROL_HELLO_FRAME, CONTROL_HELLO_FRAME]);
  controller.onRtcConnected();
  assert.equal(sent.length, 3);
});

test('legacy timer starts at input open, expires to legacy, and ignores later control JSON', () => {
  const { controller, changes, timers, fireLegacyTimer, sent } = harness();
  assert.equal(controller.snapshot().mode, 'pending');
  assert.equal(timers.length, 0, 'timer must not start before the input channel opens');
  controller.onChannelOpen();
  fireLegacyTimer();
  assert.equal(controller.snapshot().mode, 'legacy');
  assert.equal(changes.at(-1).mode, 'legacy');
  assert.equal(controller.canInput(), true);
  assert.equal(controller.handleText(stateJson({ epoch: 0, youControl: true })), null);
  assert.equal(controller.snapshot().mode, 'legacy');
  assert.equal(controller.take(), false);
  assert.equal(controller.release(), false);
  assert.equal(sent.length, 1, 'no take/release is sent after legacy mode');
});

test('a valid state before expiry enters protocol mode and cancels the legacy timer', () => {
  const { controller, changes, timers, fireLegacyTimer } = harness();
  controller.onChannelOpen();
  const message = controller.handleText(stateJson({
    epoch: 3,
    youControl: true,
    controller: { label: 'Phone', sinceMs: 1000 },
  }));
  assert.equal(message.type, 'state');
  assert.equal(controller.snapshot().mode, 'protocol');
  assert.equal(controller.snapshot().youControl, true);
  assert.equal(timers[0].cleared, true);
  fireLegacyTimer();
  assert.equal(controller.snapshot().mode, 'protocol', 'a cleared timer cannot flip protocol to legacy');
  assert.equal(changes.at(-1).youControl, true);
});

test('a valid state is accepted even when it arrives without any session token context', () => {
  const { controller } = harness();
  controller.onChannelOpen();
  controller.handleText(stateJson({ epoch: 0, youControl: false, controller: null }));
  assert.equal(controller.snapshot().mode, 'protocol');
  assert.equal(controller.snapshot().youControl, false);
});

test('long host state is accepted and stale epochs are discarded; equal epochs apply idempotently', () => {
  const { controller, changes } = harness();
  controller.onChannelOpen();
  const longLabel = 'A'.repeat(100);
  const longState = stateJson({
    epoch: 7,
    youControl: false,
    controller: { label: longLabel, sinceMs: 10 },
  });
  assert.ok(longState.length > 32, 'test state must exceed the viewer control-frame size');
  controller.handleText(longState);
  const first = controller.snapshot();
  assert.equal(first.mode, 'protocol');
  assert.equal(first.epoch, 7);
  assert.equal(first.controller.label, 'A'.repeat(64), 'overlong label is truncated to 64 scalars');

  const changeCount = changes.length;
  assert.equal(controller.handleText(stateJson({
    epoch: 6,
    youControl: false,
    controller: { label: 'Old', sinceMs: 1 },
  })), null);
  assert.equal(changes.length, changeCount, 'stale state must not notify UI');
  assert.equal(controller.snapshot().epoch, 7);
  assert.equal(controller.snapshot().controller.label, first.controller.label);

  controller.handleText(stateJson({
    epoch: 7,
    youControl: true,
    controller: { label: 'Phone', sinceMs: 20 },
  }));
  assert.equal(controller.snapshot().epoch, 7);
  assert.equal(controller.snapshot().youControl, true);
  assert.equal(controller.snapshot().controller.label, 'Phone');

  const fresh = harness();
  fresh.controller.onChannelOpen();
  fresh.controller.handleText(stateJson({
    epoch: 0,
    youControl: true,
    controller: { label: 'Me', sinceMs: 1 },
  }));
  assert.equal(fresh.controller.snapshot().mode, 'protocol');
  assert.equal(fresh.controller.snapshot().epoch, 0, 'highestSeen resets for a new connection');
});

test('malformed, wrong-version, unknown, and invalid-typed messages are ignored', () => {
  const invalid = [
    'not json',
    '[]',
    '{}',
    JSON.stringify({ type: 'input-control-state', epoch: 0, youControl: false, controller: null }),
    stateJson({ protocol: 2 }),
    stateJson({ epoch: -1 }),
    stateJson({ epoch: 1.5 }),
    stateJson({ epoch: '1' }),
    stateJson({ epoch: Number.MAX_SAFE_INTEGER + 1 }),
    stateJson({ youControl: 'false' }),
    JSON.stringify({ type: 'input-control-state', protocol: 1, epoch: 0, youControl: true }),
    stateJson({ youControl: true, controller: null }),
    stateJson({ controller: { label: 'missing since', sinceMs: 'x' } }),
    stateJson({ controller: { label: 7, sinceMs: 1 } }),
    stateJson({ type: 'input-control-unknown' }),
    JSON.stringify({ type: 'input-control-denied', protocol: 1, action: 'take', epoch: 0 }),
    JSON.stringify({ type: 'input-control-denied', protocol: 1, action: 'sas' }),
    JSON.stringify({ type: 'input-control-denied', action: 'sas', epoch: 0 }),
  ];
  for (const text of invalid) {
    const { controller, changes } = harness();
    controller.onChannelOpen();
    assert.equal(controller.handleText(text), null, `must ignore: ${text}`);
    assert.equal(controller.snapshot().mode, 'pending');
    assert.equal(changes.length, 0);
  }
});

test('take and release send exact control frames only in protocol mode', () => {
  const { controller, sent } = harness();
  controller.onChannelOpen();
  sent.length = 0;
  assert.equal(controller.take(), false);
  assert.equal(controller.release(), false);
  controller.handleText(stateJson({ epoch: 1, youControl: false, controller: null }));
  assert.equal(controller.canInput(), false);
  assert.equal(controller.take(), true);
  assert.deepEqual(sent, [CONTROL_TAKE_FRAME]);
  controller.handleText(stateJson({ epoch: 2, youControl: true, controller: { label: 'Me', sinceMs: 1 } }));
  assert.equal(controller.canInput(), true);
  assert.equal(controller.release(), true);
  assert.deepEqual(sent, [CONTROL_TAKE_FRAME, CONTROL_RELEASE_FRAME]);
  controller.dispose();
  assert.equal(controller.take(), false);
  assert.equal(controller.release(), false);
});

test('denied messages do not change control state and rate-limit stale denials', () => {
  const { controller, denials, changes } = harness();
  controller.onChannelOpen();
  controller.handleText(stateJson({ epoch: 4, youControl: true, controller: { label: 'Me', sinceMs: 1 } }));
  const before = controller.snapshot();
  const changeCount = changes.length;
  assert.equal(controller.handleText(JSON.stringify({
    type: 'input-control-denied', protocol: 1, action: 'sas', epoch: 4,
  })).type, 'denied');
  assert.deepEqual(denials, [{ action: 'sas', epoch: 4 }]);
  assert.deepEqual(controller.snapshot(), before);
  assert.equal(changes.length, changeCount);
  assert.equal(controller.handleText(JSON.stringify({
    type: 'input-control-denied', protocol: 1, action: 'release', epoch: 3,
  })), null);
  assert.equal(denials.length, 1, 'stale denial is ignored');
  assert.equal(controller.handleText(JSON.stringify({
    type: 'input-control-denied', protocol: 1, action: 'release', epoch: 4,
  })).type, 'denied');
  assert.deepEqual(controller.snapshot(), before);
  assert.equal(controller.snapshot().youControl, true);
});

test('label sanitizer rejects forbidden scalars and collapses SPACE/TAB whitespace', () => {
  assert.equal(sanitizeControlLabel('  Alice\t\tSmith  '), 'Alice Smith');
  assert.equal(sanitizeControlLabel('A\tB   C'), 'A B C');
  assert.equal(sanitizeControlLabel(' \t '), CONTROL_FALLBACK_LABEL);
  assert.equal(sanitizeControlLabel(''), CONTROL_FALLBACK_LABEL);
  assert.equal(sanitizeControlLabel(null), CONTROL_FALLBACK_LABEL);
  assert.equal(sanitizeControlLabel(42), CONTROL_FALLBACK_LABEL);

  const forbidden = [
    '\u0000', '\u0001', '\n', '\r', '\u000b', '\u000c', '\u001f',
    '\u007f', '\u0080', '\u0085', '\u009f',
    '\u00ad', '\u061c', '\u200b', '\u200c', '\u200d', '\u200e', '\u200f',
    '\u202a', '\u202b', '\u202c', '\u202d', '\u202e', '\u2066', '\u2067',
    '\u2068', '\u2069', '\u2060', '\ufeff', '\u2028', '\u2029',
  ];
  for (const scalar of forbidden) {
    assert.equal(
      sanitizeControlLabel('Device' + scalar + 'Name'),
      CONTROL_FALLBACK_LABEL,
      `forbidden U+${scalar.codePointAt(0).toString(16).toUpperCase()} must reject the label`,
    );
  }
  assert.equal(sanitizeControlLabel('Device Name'), 'Device Name');
  assert.equal(sanitizeControlLabel(' <img src=x onerror=alert(1)> '), '<img src=x onerror=alert(1)>');
  assert.equal(sanitizeControlLabel('Line\u2028Break'), CONTROL_FALLBACK_LABEL);
  assert.equal(sanitizeControlLabel('bad\uD800pair'), CONTROL_FALLBACK_LABEL);
  assert.equal(sanitizeControlLabel('😀 device'), '😀 device');
});

test('label sanitizer caps Unicode scalars and UTF-8 bytes on scalar boundaries', () => {
  assert.equal(sanitizeControlLabel('a'.repeat(100)), 'a'.repeat(64));
  assert.equal(sanitizeControlLabel('é'.repeat(100)), 'é'.repeat(64));
  assert.equal(sanitizeControlLabel('あ'.repeat(100)), 'あ'.repeat(42), '42 x 3 UTF-8 bytes = 126');
  assert.equal(sanitizeControlLabel('😀'.repeat(100)), '😀'.repeat(32), '32 x 4 UTF-8 bytes = 128');
  assert.equal(sanitizeControlLabel('a'.repeat(63) + ' b'), 'a'.repeat(63), 'trailing SPACE from truncation is trimmed');
  assert.equal(sanitizeControlLabel('a'.repeat(64) + 'b'), 'a'.repeat(64));
  assert.equal(sanitizeControlLabel('😀'.repeat(32) + 'x'), '😀'.repeat(32), 'a scalar that would exceed 128 bytes is dropped whole');
  assert.equal(sanitizeControlLabel('😀'.repeat(31) + 'x'), '😀'.repeat(31) + 'x');
});

test('state controller labels are sanitized by the parser', () => {
  const parsed = parseControlMessage(stateJson({
    epoch: 1,
    youControl: false,
    controller: { label: 'Bad\u202Ename', sinceMs: 5 },
  }));
  assert.equal(parsed.controller.label, CONTROL_FALLBACK_LABEL);
  const xss = parseControlMessage(stateJson({
    epoch: 2,
    youControl: false,
    controller: { label: '<img src=x onerror=alert(1)>', sinceMs: 6 },
  }));
  assert.equal(xss.controller.label, '<img src=x onerror=alert(1)>');
  assert.equal(xss.controller.sinceMs, 6);
});

test('control status view maps pending, control, watch-only, empty-label, and legacy states', () => {
  const tr = (key, vars) => (vars ? `${key}(${vars.label})` : key);
  assert.equal(controlStatusView(null, tr), null);
  assert.equal(controlStatusView({ mode: 'legacy' }, tr), null);
  assert.equal(controlStatusView({ mode: 'pending' }, tr).text, 'control.connecting');
  assert.deepEqual(controlStatusView({ mode: 'protocol', youControl: true }, tr), {
    text: 'control.youControl', action: 'release', actionLabel: 'control.release',
  });
  assert.deepEqual(controlStatusView({
    mode: 'protocol',
    youControl: false,
    controller: { label: 'Alice', sinceMs: 1 },
  }, tr), {
    text: 'control.watchOnly(Alice)', action: 'take', actionLabel: 'control.take',
  });
  assert.equal(controlStatusView({
    mode: 'protocol',
    youControl: false,
    controller: { label: CONTROL_FALLBACK_LABEL, sinceMs: 1 },
  }, tr).text, 'control.watchOnly(control.anotherViewer)');
  assert.equal(controlStatusView({
    mode: 'protocol', youControl: false, controller: null,
  }, tr).text, 'control.noController');
});

test('control labels are interpolated literally, including $-replacement patterns', () => {
  const label = "$& $' $` $$";
  const view = controlStatusView({
    mode: 'protocol',
    youControl: false,
    controller: { label, sinceMs: 1 },
  }, t);
  assert.equal(view.text, `Watch-only: ${label} is controlling`);
});

test('control status renderer uses textContent, never innerHTML', () => {
  const app = fs.readFileSync(path.join(WEB_DIR, 'app.js'), 'utf8');
  const control = fs.readFileSync(path.join(WEB_DIR, 'control.js'), 'utf8');
  assert.match(app, /controlStatusView\(controlState,\s*t\)/);
  assert.match(app, /controlStatusText\.textContent\s*=\s*model\.text/);
  assert.match(app, /controlAction\.textContent\s*=\s*hasAction\s*\?\s*model\.actionLabel\s*:\s*''/);
  assert.doesNotMatch(app, /controlStatus.*innerHTML|controlAction\.innerHTML/);
  assert.doesNotMatch(control, /innerHTML/);
});
