import test from 'node:test';
import assert from 'node:assert/strict';
import { viewerMatchTarget } from '../web/display-mode.js';

function withViewer({ width = 1440, height = 900, dpr = 2 } = {}, fn) {
  const prevWindow = Object.getOwnPropertyDescriptor(globalThis, 'window');
  const prevScreen = Object.getOwnPropertyDescriptor(globalThis, 'screen');
  Object.defineProperty(globalThis, 'window', {
    configurable: true,
    value: { devicePixelRatio: dpr, innerWidth: width, innerHeight: height, navigator: {} },
  });
  Object.defineProperty(globalThis, 'screen', {
    configurable: true,
    value: { width, height, orientation: { type: 'landscapePrimary' } },
  });
  try {
    return fn();
  } finally {
    if (prevWindow) Object.defineProperty(globalThis, 'window', prevWindow);
    else delete globalThis.window;
    if (prevScreen) Object.defineProperty(globalThis, 'screen', prevScreen);
    else delete globalThis.screen;
  }
}

test('viewerMatchTarget defaults Match to 1x regardless of viewer DPR', () => {
  for (const dpr of [1, 1.5, 2, 3]) {
    for (const platform of ['macos', 'linux']) {
      const target = withViewer({ dpr }, () => viewerMatchTarget(platform));
      assert.deepEqual(target, { width: 1440, height: 900, hiDPI: false });
    }
  }
});

test('explicit Retina 2x remains available for manual selection', () => {
  const target = withViewer({ dpr: 1 }, () => viewerMatchTarget('macos', { hiDPI: true }));
  assert.deepEqual(target, { width: 1440, height: 900, hiDPI: true });

  const forced1x = withViewer({ dpr: 2 }, () => viewerMatchTarget('macos', { hiDPI: false }));
  assert.deepEqual(forced1x, { width: 1440, height: 900, hiDPI: false });
});

test('virtual-display auto-match targets default to 1x at high DPR', () => {
  for (const platform of ['macos', 'linux']) {
    const target = withViewer({ dpr: 2 }, () => viewerMatchTarget(platform, { virtual: true }));
    assert.deepEqual(target, { width: 1440, height: 900, hiDPI: false });
  }
  const retina = withViewer({ dpr: 2 }, () => viewerMatchTarget('linux', { hiDPI: true, virtual: true }));
  assert.deepEqual(retina, { width: 1440, height: 900, hiDPI: true });
});
