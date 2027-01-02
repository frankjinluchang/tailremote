import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const WEB_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../web');

// Minimal fake DOM so the real panels.js update UI can be exercised in Node.
class FakeElement {
  constructor(tag = 'div', id = '') {
    this.tagName = String(tag).toUpperCase();
    this.id = id;
    this.children = [];
    this.parent = null;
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
    this.listeners = new Map();
    this.hidden = false;
    this.disabled = false;
    this.open = false;
    this.title = '';
    this.textContent = '';
    this.className = '';
    this.type = 'button';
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

  append(...nodes) {
    for (const node of nodes) {
      if (typeof node === 'string') {
        const text = new FakeElement('#text');
        text.textContent = node;
        this.children.push(text);
      } else if (node) {
        node.parent = this;
        this.children.push(node);
      }
    }
  }

  replaceChildren(...nodes) {
    this.children = [];
    this.append(...nodes);
  }

  addEventListener(type, listener) {
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type).push(listener);
  }

  removeEventListener() {}

  emit(type, event = {}) {
    for (const listener of this.listeners.get(type) ?? []) listener(event);
  }

  show() {
    this.open = true;
  }

  close() {
    if (!this.open) return;
    this.open = false;
    this.emit('close');
  }

  click() {
    if (this.disabled) return undefined;
    return this.onclick?.();
  }

  focus() {}
  matches() { return false; }
  contains() { return false; }
  querySelectorAll() { return []; }
  setPointerCapture() {}
  hasPointerCapture() { return false; }
  releasePointerCapture() {}
  get offsetWidth() { return 0; }
}

const opened = [];
const fetchCalls = [];
const navigations = [];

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
globalThis.ResizeObserver = class {
  observe() {}
  disconnect() {}
};
globalThis.window = {
  innerWidth: 1280,
  addEventListener() {},
  removeEventListener() {},
  location: {
    get href() { return 'http://127.0.0.1/'; },
    set href(value) { navigations.push(String(value)); },
    assign(value) { navigations.push(String(value)); },
    replace(value) { navigations.push(String(value)); },
    reload() { navigations.push('reload'); },
  },
  open(...args) {
    opened.push(args);
    return null;
  },
};
globalThis.fetch = async (input, init = {}) => {
  fetchCalls.push({ input: String(input), method: init.method || 'GET' });
  return {
    ok: true,
    status: 200,
    text: async () => JSON.stringify({
      ok: true,
      update: { current: '2.6.0', available: '2.6.1-fork.3', state: 'available' },
    }),
  };
};

const elements = new Map();
const fake = (id, tag = 'div') => {
  const node = new FakeElement(tag, id);
  elements.set(id, node);
  return node;
};
const panelContent = fake('panelContent');
const updateButton = fake('updateButton', 'button');
fake('viewer');
fake('revealBar');
fake('displayButton', 'button');
fake('qualityButton', 'button');
const panel = fake('panel', 'dialog');
const toolbar = new FakeElement('div', 'toolbar');

globalThis.document = {
  getElementById: (id) => elements.get(id) ?? null,
  createElement: (tag) => new FakeElement(tag),
  createElementNS: (_ns, tag) => new FakeElement(tag),
  addEventListener() {},
  removeEventListener() {},
};

const { installPanels } = await import('../web/panels.js');

const panels = installPanels({
  panel,
  toolbar,
  zoom: {},
  touchViewer: false,
  input: { releaseAll() {} },
  getHost: () => ({}),
  setHost() {},
  getDisplay: () => ({}),
  setDisplay() {},
  getPrefs: () => ({}),
  getSwapCtrlCmd: () => false,
  setSwapCtrlCmd() {},
  getCurrent: () => null,
  save() {},
  streamMode: () => ({}),
  enqueueStreamUpdate() {},
  selectDisplay: async () => {},
  beginSelection: () => 0,
  getSelectionGeneration: () => 0,
  isSelectionCurrent: () => true,
  connect() {},
  hdrChanged: () => false,
  onHdrChange() {},
  load: async () => {},
  refreshBadges() {},
  refreshHud() {},
  onDataSaverDisabled() {},
  subscribeRtcStats: () => () => {},
  copyQuality() {},
  getLatestRtcStats: () => null,
  scheduleHide() {},
  clearHideTimer() {},
  showToast() {},
  restoreStageFocus() {},
});

function resetHarness() {
  panels.closePanel();
  panel.open = false;
  panel.replaceChildren();
  panelContent.replaceChildren();
  updateButton.hidden = true;
  updateButton.title = '';
  updateButton.attributes.clear();
  updateButton.dataset = {};
  updateButton.disabled = false;
  opened.length = 0;
  fetchCalls.length = 0;
  navigations.length = 0;
}

function findButton(root, text) {
  if (!root) return null;
  if (root.tagName === 'BUTTON' && root.textContent === text) return root;
  for (const child of root.children) {
    const found = findButton(child, text);
    if (found) return found;
  }
  return null;
}

function openUpdatePanel(update) {
  panels.refreshUpdate(update);
  assert.equal(updateButton.hidden, false, 'update pill must stay visible while an update is available');
  updateButton.click();
  assert.equal(panel.open, true, 'clicking the update pill must open the update panel');
}

const RELEASE_URL = 'https://github.com/frankjinluchang/tailremote/releases/tag/v2.6.1-fork.3';

test('notify-only update shows View Release and opens releaseUrl without POSTing install', async () => {
  resetHarness();
  openUpdatePanel({
    current: '2.6.0',
    available: '2.6.1-fork.3',
    state: 'available',
    autoInstall: false,
    releaseUrl: RELEASE_URL,
  });

  assert.equal(updateButton.title, 'Update available: v2.6.1-fork.3');
  assert.equal(updateButton.getAttribute('aria-label'), 'Update available');
  assert.equal(updateButton.dataset.hasUpdate, 'true');

  // Host-only update state: rendering the pill/panel must not touch the
  // network or navigate on its own.
  assert.deepEqual(fetchCalls, [], 'rendering an available update must not fetch anything');
  assert.deepEqual(opened, [], 'rendering an available update must not open the release page');
  assert.deepEqual(navigations, [], 'rendering an available update must not navigate');

  const viewRelease = findButton(panelContent, 'View Release');
  assert.ok(viewRelease, 'View Release action must be rendered');
  assert.equal(viewRelease.disabled, false);
  assert.equal(findButton(panelContent, 'Update Host'), null, 'install action must not be reachable');

  await viewRelease.click();

  assert.deepEqual(opened, [[RELEASE_URL, '_blank', 'noopener,noreferrer']]);
  assert.deepEqual(fetchCalls, [], 'notify-only mode must never POST /api/update/install');
  assert.deepEqual(navigations, [], 'View Release must not navigate the viewer itself');
});

test('autoInstall true and legacy updates are also notify-only with View Release', async () => {
  const fallbackUrl = 'https://github.com/frankjinluchang/tailremote/releases/tag/v2.6.1';
  for (const update of [
    { current: '2.6.0', available: '2.6.1', state: 'available' },
    { current: '2.6.0', available: '2.6.1', state: 'available', autoInstall: true },
    { current: '2.6.0', available: '2.6.1', state: 'available', autoInstall: true, releaseUrl: RELEASE_URL },
  ]) {
    resetHarness();
    openUpdatePanel(update);

    assert.equal(updateButton.title, 'Update available: v2.6.1');
    assert.equal(updateButton.getAttribute('aria-label'), 'Update available');
    assert.equal(updateButton.dataset.hasUpdate, 'true');

    const viewRelease = findButton(panelContent, 'View Release');
    assert.ok(viewRelease, 'remote web must always render View Release');
    assert.equal(findButton(panelContent, 'Update Host'), null, 'install action must not be reachable');

    await viewRelease.click();

    assert.deepEqual(opened, [[update.releaseUrl ?? fallbackUrl, '_blank', 'noopener,noreferrer']]);
    assert.deepEqual(fetchCalls, [], 'remote web must never POST /api/update/install');
  }
});

test('update pill states: idle hidden, neutral no-cache error, cached error keeps update accent', () => {
  resetHarness();
  panels.refreshUpdate({ current: '2.6.0', state: 'idle' });
  assert.equal(updateButton.hidden, true, 'idle update pill stays hidden');
  assert.equal(updateButton.dataset.state, 'idle');
  assert.equal(updateButton.dataset.hasUpdate, 'false');

  resetHarness();
  panels.refreshUpdate({ current: '2.6.0', state: 'error', error: 'Update check failed.' });
  assert.equal(updateButton.hidden, false, 'an update check error must be visible');
  assert.equal(updateButton.dataset.state, 'error');
  assert.equal(updateButton.dataset.hasUpdate, 'false');
  assert.equal(updateButton.title, 'Host update failed.');
  assert.equal(updateButton.getAttribute('aria-label'), 'Host update failed.');

  resetHarness();
  panels.refreshUpdate({ current: '2.6.0', available: '2.6.1-fork.3', state: 'error', error: 'Update check failed.' });
  assert.equal(updateButton.hidden, false);
  assert.equal(updateButton.dataset.state, 'error');
  assert.equal(updateButton.dataset.hasUpdate, 'true');
  assert.equal(updateButton.title, 'Update available: v2.6.1-fork.3');
  assert.equal(updateButton.getAttribute('aria-label'), 'Update available');
});

test('update pill has distinct up-arrow and neutral refresh icons with data-has-update styling', () => {
  const index = fs.readFileSync(path.join(WEB_DIR, 'index.html'), 'utf8');
  const css = fs.readFileSync(path.join(WEB_DIR, 'style.css'), 'utf8');
  assert.match(index, /id="updateButton"[\s\S]*class="icon update-idle"[\s\S]*class="icon update-check"[\s\S]*class="icon update-progress"/,
    'update button must keep up-arrow, refresh, and progress icons');
  assert.match(css, /#toolbar #updateButton\[data-has-update='true'\]\s*\{[^}]*color:\s*#86efac/,
    'cached/available updates keep the green up-arrow accent');
  assert.match(css, /#toolbar #updateButton \.update-check\s*\{[^}]*display:\s*block/,
    'neutral refresh icon is shown when no cached update exists');
  assert.doesNotMatch(css, /#toolbar #updateButton\[data-state=['"]error['"]\]/,
    'error state must not apply red styling by default');
});

test('unsafe or non-https releaseUrl is never opened and never falls back to install', () => {
  const unsafeValues = [
    'javascript:alert(1)',
    'http://github.com/frankjinluchang/tailremote/releases/tag/v2.6.1-fork.3',
    '/releases/tag/v2.6.1-fork.3',
    '//github.com/frankjinluchang/tailremote/releases/tag/v2.6.1-fork.3',
    'https://evil.example/frankjinluchang/tailremote/releases/tag/v2.6.1-fork.3',
    'https://user:pass@github.com/frankjinluchang/tailremote/releases/tag/v2.6.1-fork.3',
    'https://github.com/ frankjinluchang/tailremote/releases/tag/v2.6.1-fork.3',
    'not a url',
  ];
  for (const releaseUrl of unsafeValues) {
    resetHarness();
    openUpdatePanel({
      current: '2.6.0',
      available: '2.6.1-fork.3',
      state: 'available',
      autoInstall: false,
      releaseUrl,
    });

    const viewRelease = findButton(panelContent, 'View Release');
    assert.ok(viewRelease, `View Release must render for ${releaseUrl}`);
    assert.equal(viewRelease.disabled, true, `unsafe releaseUrl must disable the action: ${releaseUrl}`);
    assert.equal(viewRelease.onclick, null, `unsafe releaseUrl must not install a handler: ${releaseUrl}`);
    viewRelease.click();

    assert.deepEqual(opened, [], `unsafe releaseUrl must not be opened: ${releaseUrl}`);
    assert.deepEqual(fetchCalls, [], `unsafe releaseUrl must not trigger install: ${releaseUrl}`);
  }
});

test('absent releaseUrl falls back to the fork tag page and rejects a bad version', () => {
  resetHarness();
  openUpdatePanel({
    current: '2.6.0',
    available: '2.6.1-fork.3',
    state: 'available',
    autoInstall: false,
  });
  const fallbackButton = findButton(panelContent, 'View Release');
  assert.ok(fallbackButton);
  assert.equal(fallbackButton.disabled, false);
  fallbackButton.click();
  assert.deepEqual(opened, [[RELEASE_URL, '_blank', 'noopener,noreferrer']]);
  assert.deepEqual(fetchCalls, []);

  resetHarness();
  openUpdatePanel({
    current: '2.6.0',
    available: '../evil',
    state: 'available',
    autoInstall: false,
    releaseUrl: '',
  });
  const rejectedButton = findButton(panelContent, 'View Release');
  assert.ok(rejectedButton);
  assert.equal(rejectedButton.disabled, true);
  rejectedButton.click();
  assert.deepEqual(opened, []);
  assert.deepEqual(fetchCalls, []);
});

test('web viewer assets never reference the external update feed or external resource hints', () => {
  const index = fs.readFileSync(path.join(WEB_DIR, 'index.html'), 'utf8');
  assert.doesNotMatch(index, /https?:\/\//i, 'index.html must not reference an external origin');
  assert.doesNotMatch(index, /rel=["'][^"']*(?:preconnect|dns-prefetch|prefetch)/i,
    'index.html must not preconnect/prefetch external origins');
  for (const match of index.matchAll(/<link\b[^>]*>/gi)) {
    const tag = match[0];
    const href = tag.match(/href=["']([^"']*)["']/i)?.[1] ?? '';
    assert.ok(href.startsWith('/') || href.startsWith('data:'),
      `index.html link must stay host-relative: ${tag}`);
  }

  const webFiles = (dir) => fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) return webFiles(full);
    return /\.(?:js|html|css|json|webmanifest)$/i.test(entry.name) ? [full] : [];
  });
  for (const file of webFiles(WEB_DIR)) {
    const name = path.relative(WEB_DIR, file);
    const text = fs.readFileSync(file, 'utf8');
    for (const marker of ['frankjinluchang.github.io', 'updates.tailremote.com', 'dl.tailremote.com', '/latest.json']) {
      assert.equal(text.includes(marker), false, `${name} must not reference ${marker}`);
    }
    assert.doesNotMatch(text, /url\(\s*['"]?https?:\/\//i, `${name} must not load external styles`);
    assert.doesNotMatch(
      text,
      /\b(?:fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon)\s*\(\s*['"`]https?:\/\//i,
      `${name} must not open an external network target`,
    );
  }
  // The only external URL in the viewer is the release page opened from an
  // explicit View Release click; it is built/validated locally, never fetched.
  const panels = fs.readFileSync(path.join(WEB_DIR, 'panels.js'), 'utf8');
  assert.equal((panels.match(/window\.open\(/g) ?? []).length, 1,
    'panels.js must have exactly one explicit window.open call');
});
