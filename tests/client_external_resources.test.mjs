import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

// Permanent guard for the fork guarantee:
//   "The client should not visit any website other than its host, even to
//    check for updates."
//
// The viewer is served by every in-tree host (Linux, macOS, Windows, Android)
// from the single shared web/ tree. Every HTML/CSS/JS/JSON/SVG/manifest file
// under web/, plus the minified build staged by scripts/minify-web.py, must
// stay host-origin only. This test recursively scans that tree for:
//   * absolute URLs (http/https/ws/wss/stun/turn/turns) outside an explicit
//     allowlist of non-network strings and user-initiated link targets;
//   * protocol-relative URLs in attributes, quoted literals, CSS url() and
//     manifest values;
//   * network APIs (fetch/XHR/WebSocket/EventSource/sendBeacon/Worker/
//     importScripts/serviceWorker/WebTransport/WebAssembly/dynamic import)
//     with a literal URL that is not host-relative;
//   * resource-loading attributes/elements/rel hints and meta refresh;
//   * CSS url()/@import/image-set references that are not data/local;
//   * webmanifest URL fields that are not host-relative;
//   * sourcemaps, WASM, inline HTML injection sinks, external ICE servers;
//   * the fork release-page link: it must only be opened by an explicit click,
//     after local validation, and never fetched/prefetched/installed.
//
// It also checks that every in-tree host packages the same web/** source tree
// and that the i18n/update-ui work lives in that shared tree.

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const WEB_DIR = path.join(REPO_ROOT, 'web');
const MINIFY_SCRIPT = path.join(REPO_ROOT, 'scripts', 'minify-web.py');

const SVG_NAMESPACE = 'http://www.w3.org/2000/svg';
const SKILL_DOCS_URL = 'https://tailremote.com/SKILL.md';
const FORK_RELEASE_TAG_BASE =
  'https://github.com/frankjinluchang/tailremote/releases/tag/';
// esbuild 0.28.2 folds FORK_RELEASE_TAG_BASE + 'v' + version inside
// forkReleaseTagUrl() into this literal prefix when it bundles app.js. It is
// still the same click-only View Release target. Only this exact prefix is
// accepted by the URL-literal scan; any other URL literal (including a full
// versioned URL or any other GitHub URL) stays rejected there.
const FORK_RELEASE_TAG_FOLDED_PREFIX =
  'https://github.com/frankjinluchang/tailremote/releases/tag/v';

// Explicit allowlist: every absolute URL literal allowed in client-served code.
// Values are never loaded by the page; see each entry's note.
const NON_NETWORK_URL_ALLOWLIST = new Map([
  [SVG_NAMESPACE, 'SVG XML namespace (never fetched; also embedded in a data: URI)'],
  [SKILL_DOCS_URL, 'docs URL inside copy-for-AI prompt text and locale packs (textContent only)'],
]);

// Explicit allowlist for links that only open on a user click. None of these
// may be used in a fetch/src/href/srcset/CSS/worker/preload sink.
const USER_INITIATED_LINK_ALLOWLIST = new Map([
  [FORK_RELEASE_TAG_BASE, 'View Release target, built and validated locally in panels.js'],
  [FORK_RELEASE_TAG_FOLDED_PREFIX, 'esbuild-folded "tag/v" prefix from the same click-only release target'],
  [SKILL_DOCS_URL, 'optional docs link in user-facing copy'],
]);

const FORBIDDEN_HOST_MARKERS = [
  'latest.json',
  'frankjinluchang.github.io',
  'updates.tailremote.com',
  'dl.tailremote.com',
  'api.github.com',
  'pages.dev',
  'jsdelivr',
  'unpkg.com',
  'cdnjs',
  'googleapis.com',
  'gstatic.com',
  'googletagmanager',
  'google-analytics',
  'sentry.io',
  'cloudflareinsights',
];

const SKIP_EXTENSIONS = new Set([
  '.png', '.jpg', '.jpeg', '.webp', '.gif', '.ico', '.bmp', '.avif',
  '.woff', '.woff2', '.ttf', '.otf', '.eot',
  '.wasm', '.mp3', '.mp4', '.webm', '.ogg', '.wav', '.zip', '.gz',
]);

const RESOURCE_ATTRIBUTES = new Set([
  'src', 'href', 'xlink:href', 'srcset', 'poster', 'action', 'formaction',
  'data', 'ping', 'background', 'manifest', 'cite', 'longdesc', 'archive',
  'codebase', 'track',
]);

const FORBIDDEN_TAGS = new Set([
  'iframe', 'object', 'embed', 'base', 'applet', 'frame', 'frameset', 'portal',
]);

const FORBIDDEN_LINK_RELS = new Set([
  'preconnect', 'dns-prefetch', 'prefetch', 'prerender',
]);

const FORBIDDEN_CLIENT_TOKENS = [
  ['WebSocket', /\bWebSocket\b/],
  ['EventSource', /\bEventSource\b/],
  ['navigator.sendBeacon', /\bsendBeacon\b/],
  ['importScripts', /\bimportScripts\b/],
  ['serviceWorker', /\bserviceWorker\b/],
  ['WebTransport', /\bWebTransport\b/],
  ['WebAssembly', /\bWebAssembly\b/],
  ['new Worker', /\bnew\s+(?:Shared)?Worker\b/],
  ['dynamic import()', /\bimport\s*\(/],
  ['new Image/new Audio', /\bnew\s+(?:Image|Audio)\b/],
  ['sourceMappingURL', /sourceMappingURL/],
  ['document.write', /\bdocument\.write\b/],
  ['insertAdjacentHTML', /\binsertAdjacentHTML\b/],
  ['outerHTML', /\bouterHTML\b/],
  ['document.createElement(script/link/img/...)', /createElement\s*\(\s*['"](?:script|link|img|iframe|audio|video|source|object|embed|form)['"]/i],
  ['createElementNS(script/image/...)', /createElementNS\s*\(\s*[^,]+,\s*['"](?:script|foreignObject|iframe|image|a|use)['"]/i],
  ['setAttribute(resource attribute)', /setAttribute\s*\(\s*['"](?:src|href|srcset|poster|action|formaction|data)['"]/i],
];

function lineOf(text, index) {
  return text.slice(0, index).split('\n').length;
}

function forEachMatch(text, re, fn) {
  const flags = re.flags.includes('g') ? re.flags : `${re.flags}g`;
  const globalRe = new RegExp(re.source, flags);
  for (const match of text.matchAll(globalRe)) fn(match);
}

function walkFiles(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const abs = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walkFiles(abs));
    else if (entry.isFile()) out.push(abs);
  }
  return out;
}

function relPath(root, abs) {
  return path.relative(root, abs).split(path.sep).join('/');
}

function readClientTextFiles(rootDir) {
  const files = [];
  for (const abs of walkFiles(rootDir)) {
    if (SKIP_EXTENSIONS.has(path.extname(abs).toLowerCase())) continue;
    files.push({
      abs,
      rel: relPath(rootDir, abs),
      text: fs.readFileSync(abs, 'utf8'),
    });
  }
  files.sort((a, b) => a.rel.localeCompare(b.rel));
  return files;
}

function collectExternalUrls(text) {
  const re =
    /(?:https?|wss?):\/\/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+|(?:stun|turns?):[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+/g;
  const out = [];
  for (const match of text.matchAll(re)) {
    const url = match[0].replace(/[.,;:'")\]]+$/, '');
    out.push({ url, index: match.index, raw: match[0] });
  }
  return out;
}

function isHostLocalReference(raw, { allowData = true } = {}) {
  const value = String(raw ?? '').trim();
  if (!value) return true;
  if (value.startsWith('//') || value.startsWith('\\\\')) return false;
  const scheme = value.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):/);
  if (!scheme) return true; // host-relative path or #fragment
  const name = scheme[1].toLowerCase();
  if (allowData && (name === 'data' || name === 'blob')) return true;
  return false;
}

function isAllowedExternalUrl(url) {
  return NON_NETWORK_URL_ALLOWLIST.has(url) || USER_INITIATED_LINK_ALLOWLIST.has(url);
}

function isAllowedUserInitiatedLink(value) {
  const target = String(value ?? '').trim();
  for (const prefix of USER_INITIATED_LINK_ALLOWLIST.keys()) {
    if (target === prefix) return true;
    if (prefix.endsWith('/') && target.startsWith(prefix)) return true;
  }
  return false;
}

function stripScripts(html) {
  return html.replace(/(<script\b[^>]*>)[\s\S]*?(<\/script\s*>)/gi, '$1$2');
}

function stripScriptsAndStyles(html) {
  return stripScripts(html).replace(/(<style\b[^>]*>)[\s\S]*?(<\/style\s*>)/gi, '$1$2');
}

function parseAttributes(attrText) {
  const attrs = new Map();
  for (const match of attrText.matchAll(
    /([:\w-]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?/g,
  )) {
    const name = match[1].toLowerCase();
    if (attrs.has(name)) continue;
    attrs.set(name, match[2] ?? match[3] ?? match[4] ?? '');
  }
  return attrs;
}

function scanResourceAttributes(text, rel) {
  const violations = [];
  const report = (detail, tag) => {
    violations.push(`${rel}: ${detail} (${tag.slice(0, 120)})`);
  };
  const withoutCode = stripScriptsAndStyles(text);
  const tagRe = /<([a-zA-Z][\w:-]*)((?:"[^"]*"|'[^']*'|[^>"'])*)>/g;
  for (const match of withoutCode.matchAll(tagRe)) {
    const tag = match[1].toLowerCase();
    const tagText = match[0];
    const attrs = parseAttributes(match[2]);

    if (FORBIDDEN_TAGS.has(tag)) {
      report(`forbidden embedded-resource element <${tag}>`, tagText);
      continue;
    }

    if (tag === 'meta') {
      const httpEquiv = (attrs.get('http-equiv') ?? '').trim().toLowerCase();
      const name = (attrs.get('name') ?? '').trim().toLowerCase();
      const content = attrs.get('content') ?? '';
      if (httpEquiv === 'refresh') {
        report('meta refresh is forbidden', tagText);
      }
      if (name === 'apple-itunes-app') {
        // iOS Safari turns this into a native Smart App Banner and contacts the
        // App Store to check availability/icon/region before rendering it. That
        // is an automatic browser-mediated external contact, so it is not
        // allowed anywhere in the host-only viewer.
        report('apple-itunes-app (iOS Smart App Banner) metadata is forbidden', tagText);
      } else if (/^\s*\/\//.test(content) || collectExternalUrls(content).length > 0) {
        report('meta content references an external URL', tagText);
      }
      continue;
    }

    if (tag === 'link') {
      const relTokens = (attrs.get('rel') ?? '').toLowerCase().split(/\s+/).filter(Boolean);
      for (const token of relTokens) {
        if (FORBIDDEN_LINK_RELS.has(token)) {
          report(`external resource hint rel=${token} is forbidden`, tagText);
        }
      }
    }

    if (tag === 'script') {
      const type = (attrs.get('type') ?? '').trim().toLowerCase();
      if (type === 'importmap' || type === 'speculationrules') {
        report(`script type=${type} can introduce external module/prefetch URLs`, tagText);
      }
    }

    const isAnchor = tag === 'a' || tag === 'area';
    for (const [name, rawValue] of attrs) {
      if (name === 'style') continue; // scanned by scanCssLike
      if (!RESOURCE_ATTRIBUTES.has(name)) continue;
      const value = rawValue.trim();
      if (!value) continue;

      if (name === 'srcset') {
        for (const candidate of value.split(',')) {
          const firstToken = candidate.trim().split(/\s+/)[0] ?? '';
          if (firstToken && !isHostLocalReference(firstToken, { allowData: true })) {
            report('srcset candidate is not host-relative', tagText);
          }
        }
        continue;
      }

      if (name === 'href' && isAnchor) {
        if (isHostLocalReference(value, { allowData: true })) continue;
        if (isAllowedUserInitiatedLink(value)) continue; // explicit user-initiated links
        report('anchor href points outside the host', tagText);
        continue;
      }

      if (!isHostLocalReference(value, { allowData: true })) {
        report(`${name} references a resource outside the host`, tagText);
      }
    }
  }
  return violations;
}

function scanCssLike(text, rel) {
  const violations = [];
  const cssText = /\.(?:html?|svg)$/i.test(rel) ? stripScripts(text) : text;
  if (/@import\b/i.test(cssText)) {
    violations.push(`${rel}: @import is forbidden in client-served CSS`);
  }
  if (/(?:-webkit-)?image-set\s*\(/i.test(cssText)) {
    violations.push(`${rel}: image-set() is forbidden (can load external images)`);
  }
  const urlRe = /(?<![\w$-])url\s*\(\s*(?:"([^"]*)"|'([^']*)'|([^)]*))\s*\)/gi;
  for (const match of cssText.matchAll(urlRe)) {
    const value = (match[1] ?? match[2] ?? match[3] ?? '').trim();
    if (!value) continue;
    if (value.startsWith('#')) continue; // same-document SVG paint/filter reference
    if (!isHostLocalReference(value, { allowData: true })) {
      violations.push(
        `${rel}:${lineOf(cssText, match.index)}: CSS url(${value.slice(0, 80)}) is not host-relative or data:`,
      );
    }
  }
  return violations;
}

function scanManifest(text, rel) {
  const violations = [];
  let manifest;
  try {
    manifest = JSON.parse(text);
  } catch {
    return [`${rel}: invalid webmanifest JSON`];
  }
  for (const field of ['id', 'start_url', 'scope']) {
    if (typeof manifest[field] !== 'string' || !manifest[field].trim().startsWith('/')) {
      violations.push(`${rel}: webmanifest ${field} must be a host-relative path`);
    }
  }
  if (!Array.isArray(manifest.icons) || manifest.icons.length === 0) {
    violations.push(`${rel}: webmanifest must declare host-relative icons`);
  } else {
    for (const icon of manifest.icons) {
      if (typeof icon?.src !== 'string' || !icon.src.trim().startsWith('/')) {
        violations.push(`${rel}: webmanifest icon src must be host-relative`);
      }
    }
  }
  const visit = (value) => {
    if (typeof value === 'string') {
      const trimmed = value.trim();
      const scheme = trimmed.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):/);
      if (trimmed.startsWith('//')) {
        violations.push(`${rel}: webmanifest string uses a protocol-relative URL: ${trimmed.slice(0, 80)}`);
      } else if (scheme && !['data', 'blob'].includes(scheme[1].toLowerCase())) {
        violations.push(`${rel}: webmanifest string uses an external URL: ${trimmed.slice(0, 80)}`);
      }
    } else if (Array.isArray(value)) {
      value.forEach(visit);
    } else if (value && typeof value === 'object') {
      Object.values(value).forEach(visit);
    }
  };
  visit(manifest);
  return violations;
}

function scanNetworkLiterals(text, rel) {
  const violations = [];
  for (const match of text.matchAll(/\bfetch\s*\(\s*([^,\n)]*)/g)) {
    const arg = match[1].trim();
    if (!arg) continue;
    if (/^['"`]/.test(arg)) {
      const literal = arg.slice(1);
      const cut = literal.search(/[^A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%{}-]/);
      const value = cut === -1 ? literal : literal.slice(0, cut);
      if (value.startsWith('/') || value.startsWith('data:') || value.startsWith('blob:')) continue;
      violations.push(
        `${rel}:${lineOf(text, match.index)}: fetch() literal target is not host-relative: ${arg.slice(0, 80)}`,
      );
    }
  }
  for (const match of text.matchAll(/(?<!window)\.open\s*\(\s*([^,)]*)\s*,\s*([^)]*)/g)) {
    const urlArg = match[2].trim();
    if (/^['"`]/.test(urlArg)) {
      const literal = urlArg.slice(1);
      const cut = literal.search(/[^A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%{}-]/);
      const value = cut === -1 ? literal : literal.slice(0, cut);
      if (value.startsWith('/') || value.startsWith('data:') || value.startsWith('blob:')) continue;
    }
    violations.push(
      `${rel}:${lineOf(text, match.index)}: XMLHttpRequest.open() URL is not a host-relative literal: ${urlArg.slice(0, 80)}`,
    );
  }
  return violations;
}

// Scans a web root (source web/ or a minified staging copy) with the
// content-only rules; source-only structural checks live in their own tests.
function scanClientTree(rootDir) {
  const violations = [];
  const textFiles = readClientTextFiles(rootDir);
  for (const { abs, rel, text } of textFiles) {
    const ext = path.extname(rel).toLowerCase();
    const isCode = ['.js', '.mjs', '.cjs', '.html', '.htm', '.svg'].includes(ext);
    const isHtmlLike = ['.html', '.htm', '.svg'].includes(ext);
    const isCssLike = ['.css', '.html', '.htm', '.svg'].includes(ext);
    const isManifest = ext === '.webmanifest';

    if (['.wasm', '.map'].includes(ext)) {
      violations.push(`${rel}: forbidden client-served file type ${ext}`);
    }

    for (const { url, index } of collectExternalUrls(text)) {
      if (!isAllowedExternalUrl(url)) {
        violations.push(
          `${rel}:${lineOf(text, index)}: external URL is not in the explicit allowlist: ${url}`,
        );
      }
    }

    for (const match of text.matchAll(/\b(?:javascript|vbscript):/gi)) {
      violations.push(`${rel}:${lineOf(text, match.index)}: dangerous URL scheme in client code`);
    }

    for (const match of text.matchAll(/['"`](\/\/[A-Za-z0-9][^'"`\n]*)['"`]/g)) {
      violations.push(
        `${rel}:${lineOf(text, match.index)}: protocol-relative URL literal: ${match[1].slice(0, 80)}`,
      );
    }

    for (const marker of FORBIDDEN_HOST_MARKERS) {
      let from = 0;
      for (;;) {
        const at = text.indexOf(marker, from);
        if (at === -1) break;
        const before = at > 0 ? text[at - 1] : '';
        violations.push(
          `${rel}:${lineOf(text, at)}: forbidden external feed/CDN marker ${JSON.stringify(marker)}`,
        );
        if (before === '') break;
        from = at + marker.length;
      }
    }

    if (isCode) {
      for (const [label, re] of FORBIDDEN_CLIENT_TOKENS) {
        forEachMatch(text, re, (match) => {
          violations.push(
            `${rel}:${lineOf(text, match.index)}: forbidden client API ${label}: ${match[0].slice(0, 80)}`,
          );
        });
      }
      violations.push(...scanNetworkLiterals(text, rel));
    }

    if (isHtmlLike) {
      violations.push(
        ...scanResourceAttributes(text, rel),
      );
    }
    if (isCssLike) {
      violations.push(...scanCssLike(text, rel));
    }
    if (isManifest) {
      violations.push(...scanManifest(text, rel));
    }
  }
  return { violations, textFiles };
}

function assertClean(violations, message) {
  assert.equal(
    violations.length,
    0,
    `${message}:\n${violations.map((line) => `  - ${line}`).join('\n')}`,
  );
}

function findPython() {
  const candidates = [process.env.PYTHON, 'python3', 'python'].filter(Boolean);
  for (const candidate of candidates) {
    const result = spawnSync(
      candidate,
      ['-c', 'import sys; raise SystemExit(0 if sys.version_info[0] == 3 else 1)'],
      { encoding: 'utf8' },
    );
    if (result.status === 0) return candidate;
  }
  return null;
}

test('web/** external URLs are limited to the explicit non-network/user-initiated allowlist', () => {
  const { violations } = scanClientTree(WEB_DIR);
  assertClean(violations, 'client-served web/** references unexpected external resources');
});

test('index.html and SVG resource references are host-relative (no external hints/embeds/refresh)', () => {
  const htmlFiles = readClientTextFiles(WEB_DIR).filter((f) =>
    /\.(?:html?|svg)$/i.test(f.rel),
  );
  assert.ok(htmlFiles.length >= 2, 'expected index.html and icon.svg among client assets');
  const violations = [];
  for (const { rel, text } of htmlFiles) {
    violations.push(...scanResourceAttributes(text, rel));
  }
  assertClean(violations, 'client HTML/SVG has a non-host resource reference');

  // Every modulepreload/stylesheet/icon/script reference in index.html must be
  // host-relative, and there must be no external resource hints at all.
  const index = fs.readFileSync(path.join(WEB_DIR, 'index.html'), 'utf8');
  assert.doesNotMatch(
    index,
    /apple-itunes-app/i,
    'the iOS Smart App Banner meta triggers an automatic Apple app-metadata lookup and is forbidden',
  );
  for (const match of index.matchAll(/<link\b[^>]*>/gi)) {
    const tag = match[0];
    const href = tag.match(/href\s*=\s*["']([^"']*)["']/i)?.[1] ?? '';
    assert.ok(
      href.startsWith('/') && !href.startsWith('//'),
      `index.html <link> must stay host-relative: ${tag}`,
    );
    assert.doesNotMatch(
      tag,
      /rel\s*=\s*["'][^"']*(?:preconnect|dns-prefetch|prefetch|prerender)/i,
      `index.html must not preconnect/prefetch: ${tag}`,
    );
  }
  assert.ok(index.includes('<script type="module" src="/app.js"></script>'));
});

test('CSS loads only data: or host-local resources (no external fonts/imports/image-set)', () => {
  const violations = [];
  for (const { rel, text } of readClientTextFiles(WEB_DIR)) {
    if (!/\.(?:css|html?|svg)$/i.test(rel)) continue;
    violations.push(...scanCssLike(text, rel));
  }
  assertClean(violations, 'client CSS references an external resource');

  const css = fs.readFileSync(path.join(WEB_DIR, 'style.css'), 'utf8');
  assert.doesNotMatch(css, /@font-face/i, 'no web fonts may be loaded from outside the host');
  for (const match of css.matchAll(/url\s*\(\s*["']?([^"')]*)/gi)) {
    const value = match[1].trim();
    assert.ok(
      value.startsWith('data:') || value.startsWith('/') || value.startsWith('#'),
      `style.css url() must be data: or host-local: ${value.slice(0, 80)}`,
    );
  }
});

test('viewer.webmanifest and its icons stay host-relative', () => {
  const manifest = JSON.parse(
    fs.readFileSync(path.join(WEB_DIR, 'viewer.webmanifest'), 'utf8'),
  );
  assert.equal(manifest.id, '/');
  assert.equal(manifest.start_url, '/');
  assert.equal(manifest.scope, '/');
  for (const icon of manifest.icons) {
    assert.match(icon.src, /^\/[A-Za-z0-9._/-]+$/, 'manifest icon must be host-relative');
    assert.ok(
      fs.existsSync(path.join(WEB_DIR, icon.src.slice(1))),
      `manifest icon ${icon.src} must be shipped by web/`,
    );
  }
  assert.deepEqual(scanManifest(JSON.stringify(manifest), 'viewer.webmanifest'), []);
});

test('no network API can target an external origin and no worker/wasm/sourcemap loads exist', () => {
  const violations = [];
  for (const { rel, text } of readClientTextFiles(WEB_DIR)) {
    const ext = path.extname(rel).toLowerCase();
    if (!['.js', '.mjs', '.cjs', '.html', '.htm', '.svg'].includes(ext)) continue;
    for (const [label, re] of FORBIDDEN_CLIENT_TOKENS) {
      forEachMatch(text, re, (match) => {
        violations.push(
          `${rel}:${lineOf(text, match.index)}: forbidden client API ${label}: ${match[0].slice(0, 80)}`,
        );
      });
    }
    violations.push(...scanNetworkLiterals(text, rel));
  }
  assertClean(violations, 'client network/worker/wasm usage violates the host-only guarantee');

  assert.equal(
    fs.existsSync(path.join(WEB_DIR, 'i18n.js')),
    true,
    'the i18n loader must still be part of the shared web tree',
  );
  for (const rel of ['i18n.js', 'app.js', 'panels.js', 'session.js']) {
    const text = fs.readFileSync(path.join(WEB_DIR, rel), 'utf8');
    assert.equal(/(?:\.wasm\b|sourceMappingURL|webpackJsonp|__webpack_require__)/.test(text), false,
      `${rel} must not load wasm or rely on a bundler runtime`);
  }
});

test('only host-relative fetch/XHR/api targets are used (Updates state comes from the host)', () => {
  const files = readClientTextFiles(WEB_DIR).filter((f) =>
    /\.(?:js|mjs|cjs|html|htm)$/i.test(f.rel),
  );
  const fetchAllowedIdentifiers = new Map([
    ['api.js', new Set(['path'])],
    ['panels.js', new Set(['path'])],
    ['session.js', new Set(['path'])],
    ['transfer.js', new Set(['path'])],
    ['i18n.js', new Set(['url'])],
  ]);
  const apiAllowedIdentifiers = new Set(['route', 'path', 'displayBase']);
  const violations = [];
  for (const { rel, text } of files) {
    for (const match of text.matchAll(/\bfetch\s*\(\s*([^,\n)]*)/g)) {
      const arg = match[1].trim();
      if (!arg) continue;
      if (/^['"`]/.test(arg)) {
        const literal = arg.slice(1);
        const cut = literal.search(/[^A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%{}-]/);
        const value = cut === -1 ? literal : literal.slice(0, cut);
        if (value.startsWith('/') || value.startsWith('data:') || value.startsWith('blob:')) continue;
        violations.push(`${rel}:${lineOf(text, match.index)}: fetch() target is not host-relative: ${arg}`);
        continue;
      }
      const allowed = fetchAllowedIdentifiers.get(rel);
      if (allowed && [...allowed].some((name) => arg === name || arg.startsWith(name + ' '))) {
        continue;
      }
      violations.push(
        `${rel}:${lineOf(text, match.index)}: dynamic fetch() target is not an allowlisted host-relative variable: ${arg}`,
      );
    }

    for (const match of text.matchAll(/\bapi\s*\(\s*([^,)\n]*)/g)) {
      const before = text.slice(Math.max(0, match.index - 20), match.index);
      if (/function\s*$/.test(before)) continue; // `export async function api(path, ...)`
      const arg = match[1].trim();
      if (!arg) continue;
      if (arg.startsWith("'/api/") || arg.startsWith('"/api/') || arg.startsWith('`/api/')) continue;
      if ([...apiAllowedIdentifiers].some((name) => arg === name || arg.startsWith(name + '(') || arg.startsWith(name + ' '))) continue;
      violations.push(`${rel}:${lineOf(text, match.index)}: api() target is not an /api/ host path: ${arg}`);
    }
  }
  assertClean(violations, 'a network call targets something other than the host');

  // Variables passed into api()/fetch() must be assigned host-relative paths.
  const displayMode = fs.readFileSync(path.join(WEB_DIR, 'display-mode.js'), 'utf8');
  assert.match(displayMode, /const\s+route\s*=\s*hasVirtual\s*\?\s*'\/api\/displays\/virtual\/mode'\s*:\s*'\/api\/displays'/,
    'display-mode route must stay an /api/ path');
  assert.match(displayMode, /const\s+path\s*=\s*'\/api\/displays\/'\s*\+\s*encodeURIComponent\(id\)\s*\+\s*'\/mode'/,
    'display-mode path must stay an /api/ path');
  assert.match(displayMode, /const\s+displayBase\s*=\s*\(\)\s*=>\s*'\/api\/displays\/'/,
    'display-mode displayBase must stay an /api/ path');

  // The only update state is host-provided; no update feed/check URL exists in
  // client code, and remote web never installs updates.
  const allWebText = readClientTextFiles(WEB_DIR).map((f) => f.text).join('\n');
  for (const marker of ['latest.json', 'frankjinluchang.github.io', 'updates.tailremote.com', 'dl.tailremote.com']) {
    assert.equal(allWebText.includes(marker), false, `client code must not reference ${marker}`);
  }
  assert.equal(allWebText.includes('releaseUrl'), true, 'notify-only release link must remain in panels.js');
  assert.match(allWebText, /'\/api\/status'/, 'update state must be read from the host /api/status');
  assert.equal(allWebText.includes("'/api/update/install'"), false, 'remote web must never target the install endpoint');
});

test('the fork release page opens only from an explicit click after local validation', () => {
  const webJs = readClientTextFiles(WEB_DIR).filter((f) => /\.(?:js|mjs|cjs|html?|htm)$/i.test(f.rel));
  const windowOpens = [];
  for (const { rel, text } of webJs) {
    for (const match of text.matchAll(/window\.open\s*\(/g)) {
      windowOpens.push({ rel, text, index: match.index });
    }
  }
  assert.equal(windowOpens.length, 1, 'exactly one explicit window.open(releaseUrl) is allowed in web/**');
  assert.equal(windowOpens[0].rel, 'panels.js');

  const panels = fs.readFileSync(path.join(WEB_DIR, 'panels.js'), 'utf8');
  assert.match(
    panels,
    /button\.onclick\s*=\s*\(\)\s*=>\s*\{\s*window\.open\(\s*releaseUrl\s*,\s*'_blank'\s*,\s*'noopener,noreferrer'\s*\)\s*;\s*\};/,
    'window.open(releaseUrl) must only run inside the View Release click handler',
  );
  assert.match(panels, /const\s+FORK_RELEASE_TAG_BASE\s*=\s*'https:\/\/github\.com\/frankjinluchang\/tailremote\/releases\/tag\/'/,
    'release URL fallback must point at the fork release pages');
  assert.match(panels, /const\s+RELEASE_URL_HOSTS\s*=\s*new\s+Set\(\s*\[\s*'github\.com'\s*\]\s*\)/,
    'host-supplied releaseUrl must be restricted to github.com');
  assert.match(panels, /url\.protocol\s*!==\s*'https:'/, 'releaseUrl must require https');
  assert.match(panels, /!RELEASE_URL_HOSTS\.has\(url\.hostname\)/, 'releaseUrl hostname must be allowlisted');
  assert.match(panels, /url\.username\s*\|\|\s*url\.password/, 'releaseUrl must reject credentials');

  // releaseUrl must never reach a fetch/prefetch/HEAD/GET/image/link sink; it
  // may only be assigned, null-checked, and passed to the click handler.
  const loadingTokens = /\b(?:fetch|XMLHttpRequest|sendBeacon|prefetch|preconnect|preload|HEAD|GET|POST|Image)\b|\.src\s*=|\.href\s*=|createElement|new\s+Image/;
  for (const match of panels.matchAll(/^.*releaseUrl.*$/gm)) {
    const lineText = match[0];
    assert.equal(
      loadingTokens.test(lineText),
      false,
      `releaseUrl must not be used as an automatic loading target: ${lineText.trim()}`,
    );
  }
  assert.doesNotMatch(panels, /(?:prefetch|preload|preconnect|dns-prefetch)[^\n]*releaseUrl/i,
    'releaseUrl must not be prefetched/preconnected');
  assert.doesNotMatch(panels, /(?:HEAD|GET|POST)[^\n]*releaseUrl|releaseUrl[^\n]*(?:HEAD|GET|POST)/,
    'releaseUrl must not be requested before the user clicks');

  // No client code fetches the fork Pages feed or any update manifest.
  const allText = readClientTextFiles(WEB_DIR).map((f) => f.text).join('\n');
  assert.doesNotMatch(allText, /latest\.json|frankjinluchang\.github\.io|updates\.tailremote\.com|dl\.tailremote\.com/);
});

test('client DOM/ICE sinks never load external resources', () => {
  const files = readClientTextFiles(WEB_DIR).filter((f) => /\.(?:js|mjs|cjs|html?|htm)$/i.test(f.rel));
  const violations = [];
  for (const { rel, text } of files) {
    for (const match of text.matchAll(/innerHTML/g)) {
      const lineStart = text.lastIndexOf('\n', match.index) + 1;
      const lineEnd = text.indexOf('\n', match.index);
      const lineText = text.slice(lineStart, lineEnd === -1 ? undefined : lineEnd);
      if (!/svg\.innerHTML\s*=\s*spec\.svg/.test(lineText)) {
        violations.push(`${rel}:${lineOf(text, match.index)}: innerHTML sink is not allowlisted: ${lineText.trim()}`);
      }
    }
    for (const match of text.matchAll(/\.href\s*=\s*([^;\n]+)/g)) {
      const rhs = match[1].trim();
      if (rhs.startsWith("'/") || rhs.startsWith('"/') || rhs.startsWith('`/')) continue;
      violations.push(`${rel}:${lineOf(text, match.index)}: .href assignment is not host-relative: ${rhs.slice(0, 80)}`);
    }
    for (const match of text.matchAll(/(?<![\w$.])\.src\s*=\s*([^;\n]+)/g)) {
      const rhs = match[1].trim();
      if (rhs.startsWith("'/") || rhs.startsWith('"/') || rhs.startsWith('`/') || rhs.startsWith('data:') || rhs.startsWith('blob:')) continue;
      violations.push(`${rel}:${lineOf(text, match.index)}: .src assignment is not host-relative: ${rhs.slice(0, 80)}`);
    }
    for (const match of text.matchAll(/location\.(?:assign|replace)\s*\(\s*([^,)\n]*)/g)) {
      const arg = match[1].trim();
      if (arg.startsWith("'/") || arg.startsWith('"/') || arg.startsWith('`/')) continue;
      violations.push(`${rel}:${lineOf(text, match.index)}: location navigation is not host-relative: ${arg}`);
    }
  }
  assertClean(violations, 'a DOM sink accepts an external resource');

  // The only innerHTML use injects static inline SVG paths from TOUCH_CURSORS.
  const overlay = fs.readFileSync(path.join(WEB_DIR, 'overlay.js'), 'utf8');
  const cursorTable = overlay.match(/const TOUCH_CURSORS = \{([\s\S]*?)\n\};/);
  assert.ok(cursorTable, 'TOUCH_CURSORS table must exist');
  assert.doesNotMatch(cursorTable[1], /<(?:script|image|use|foreignObject)\b|href=|xlink|src=|url\(|https?:/i,
    'TOUCH_CURSORS innerHTML payload must stay static inline SVG');

  // ICE candidates are host-only: no STUN/TURN servers in any peer connection.
  const iceServers = [...readClientTextFiles(WEB_DIR).filter((f) => /\.(?:js|mjs|cjs|html?|htm)$/i.test(f.rel))
    .flatMap((f) => [...f.text.matchAll(/iceServers\s*:\s*\[([^\]]*)\]/g)].map((m) => ({ rel: f.rel, inner: m[1], index: m.index })))];
  assert.ok(iceServers.length >= 1, 'the viewer must configure RTCPeerConnection with iceServers: []');
  for (const entry of iceServers) {
    assert.equal(entry.inner.trim(), '', `${entry.rel}: iceServers must be empty (no STUN/TURN): ${entry.inner}`);
  }
  const session = fs.readFileSync(path.join(WEB_DIR, 'session.js'), 'utf8');
  assert.match(session, /new\s+RTCPeerConnection\s*\(\s*\{\s*iceServers\s*:\s*\[\s*\]\s*\}\s*\)/,
    'viewer WebRTC config must stay iceServers: []');
  const allText = readClientTextFiles(WEB_DIR).map((f) => f.text).join('\n');
  assert.doesNotMatch(allText, /\b(?:stun|turn|turns):[A-Za-z0-9]/i, 'no STUN/TURN URI may appear in client code');
});

test('host-served locale packs stay host-relative and their values never trigger external loads', () => {
  const i18n = fs.readFileSync(path.join(WEB_DIR, 'i18n.js'), 'utf8');
  assert.match(i18n, /const\s+DEFAULT_I18N_BASE\s*=\s*'\/i18n'/, 'i18n default base must stay host-relative /i18n');
  assert.doesNotMatch(i18n, /DEFAULT_CDN_BASE|dl\.tailremote\.com|https?:\/\/[^'"`\s]*i18n/i,
    'i18n loader must not embed an external base/CDN');
  assert.match(i18n, /__TAILREMOTE_I18N_BASE__/, 'deployment override hook must remain explicit opt-in');
  assert.match(i18n, /fetchPack\(|fetch\(url/, 'i18n packs must be loaded through the host-relative loader');

  const packDir = path.join(WEB_DIR, 'i18n');
  const packFiles = fs.readdirSync(packDir).filter((name) => name.endsWith('.json')).sort();
  assert.deepEqual(packFiles, ['de.json', 'es.json', 'fr.json', 'ja.json', 'ko.json', 'pt.json', 'zh-Hans.json', 'zh-Hant.json']);
  for (const name of packFiles) {
    const rel = `i18n/${name}`;
    const pack = JSON.parse(fs.readFileSync(path.join(packDir, name), 'utf8'));
    for (const [key, value] of Object.entries(pack)) {
      assert.equal(typeof value, 'string', `${rel}:${key} must be a string`);
      for (const { url } of collectExternalUrls(value)) {
        assert.ok(
          NON_NETWORK_URL_ALLOWLIST.has(url),
          `${rel}:${key} may only mention allowlisted non-network docs text, got ${url}`,
        );
      }
      assert.doesNotMatch(
        value,
        /['"`]\/\/|url\s*\(|@import|<\s*(?:img|script|iframe|link|audio|video|source|object|embed)\b/i,
        `${rel}:${key} must not carry markup/CSS that could load an external resource`,
      );
    }
  }
  assert.doesNotMatch(i18n, /panel\.relayFixPrompt[^\n]*\n?[^\n]*url\s*\(/i,
    'i18n helper must not place translations into a URL/CSS sink');
  assert.doesNotMatch(i18n, /innerHTML|outerHTML/, 'i18n must apply textContent/title/aria, never HTML');
});

test('scripts/minify-web.py output keeps i18n packs and introduces no external resource', (t) => {
  const python = findPython();
  if (!python) {
    t.skip('python3 is required to stage the minified web bundle');
    return;
  }
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'tailremote-client-guard-'));
  const staged = path.join(tmp, 'web');
  try {
    fs.cpSync(WEB_DIR, staged, { recursive: true });
    const result = spawnSync(python, [MINIFY_SCRIPT, staged], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      timeout: 120000,
    });
    assert.equal(result.status, 0, `minify-web.py failed: ${result.stderr || result.stdout}`);

    const { violations } = scanClientTree(staged);
    assertClean(violations, 'minified web output violates the host-only guarantee');

    // Host-served locale packs survive minification unchanged, and the loader
    // in the staged bundle still targets the host /i18n path.
    const sourcePacks = fs.readdirSync(path.join(WEB_DIR, 'i18n')).filter((n) => n.endsWith('.json')).sort();
    const stagedPacks = fs.readdirSync(path.join(staged, 'i18n')).filter((n) => n.endsWith('.json')).sort();
    assert.deepEqual(stagedPacks, sourcePacks, 'staged bundle must keep every host-served locale pack');
    for (const name of sourcePacks) {
      const source = JSON.parse(fs.readFileSync(path.join(WEB_DIR, 'i18n', name), 'utf8'));
      const minified = JSON.parse(fs.readFileSync(path.join(staged, 'i18n', name), 'utf8'));
      assert.deepEqual(minified, source, `staged locale pack differs from source: i18n/${name}`);
    }

    const stagedText = readClientTextFiles(staged).map((f) => f.text).join('\n');
    assert.match(stagedText, /['"]\/i18n['"]/, 'staged/i18n.js (or bundled app) must keep the host-relative /i18n base');
    assert.match(stagedText, /__TAILREMOTE_I18N_BASE__/, 'staged loader must keep the opt-in override hook');
    assert.doesNotMatch(stagedText, /dl\.tailremote\.com|latest\.json|frankjinluchang\.github\.io|updates\.tailremote\.com/);
    assert.equal((stagedText.match(/window\.open\(/g) ?? []).length, 1, 'staged output must keep exactly one click-only window.open');
    assert.match(stagedText, /new RTCPeerConnection\(\{[^}]*iceServers:\[\][^}]*\}\)/, 'staged WebRTC config must keep iceServers:[]');
    assert.doesNotMatch(stagedText, /\b(?:stun|turn|turns):[A-Za-z0-9]/i);
    assert.equal((stagedText.match(/sourceMappingURL/g) ?? []).length, 0);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('Linux, macOS, Windows, and Android all package/serve the same web/** tree', () => {
  const read = (rel) => fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8');

  // Android: gradle adds the repo-root web/ directory verbatim as APK assets
  // (no per-platform copy, no minification). StaticAssets serves it unchanged.
  const gradle = read('android/app/build.gradle.kts');
  assert.match(gradle, /assets\.srcDir\(\s*rootProject\.file\("\.\.\/web"\)\s*\)/,
    'Android must package the shared web/ tree as assets');
  assert.equal(gradle.includes('minify-web.py'), false, 'Android ships web/ verbatim (unminified), same source tree');
  assert.equal(fs.existsSync(path.join(REPO_ROOT, 'android/app/src/main/assets')), false,
    'Android must not keep a divergent client copy under src/main/assets');
  const androidAssets = read('android/app/src/main/java/dev/tailremote/host/net/StaticAssets.kt');
  assert.match(androidAssets, /Serves the existing upstream `web\/` viewer unchanged/, 'Android serves the shared web viewer');
  assert.match(androidAssets, /"json" -> "application\/json; charset=utf-8"/, 'Android serves host locale packs as JSON');

  // macOS: build.sh rsyncs ../web into the app bundle; release builds minify it
  // in place (the same tree, not a copy). The app serves from Resources/Web.
  const macBuild = read('macos/build.sh');
  assert.ok(macBuild.includes('rsync -a --delete ../web/ "$app/Contents/Resources/Web/"'),
    'macOS must sync the shared web/ tree into Resources/Web');
  assert.ok(macBuild.includes('python3 ../scripts/minify-web.py "$app/Contents/Resources/Web"'),
    'macOS release must minify the synced web tree');
  assert.match(macBuild, /if \[\[ "\$configuration" == "release" \]\]; then[\s\S]*?minify-web\.py/,
    'macOS only minifies release builds; debug builds keep the same source verbatim');
  assert.ok(read('macos/Sources/TailRemote/App.swift').includes('appendingPathComponent("Web")'),
    'macOS host serves the bundled shared web assets');

  // Windows: CMake syncs ../web next to the exe; release.ps1 minifies only the
  // release bundle copy; the host mounts that Web directory.
  const winCmake = read('windows/CMakeLists.txt');
  assert.ok(winCmake.includes('"${CMAKE_CURRENT_SOURCE_DIR}/../web" "$<TARGET_FILE_DIR:TailRemote>/Web"'),
    'Windows must copy the shared web/ tree to the output Web directory');
  const winRelease = read('windows/release.ps1');
  assert.ok(winRelease.includes("Copy-Item -LiteralPath (Join-Path $out 'Web') -Destination (Join-Path $bundle 'Web') -Recurse -Force"),
    'Windows release must stage the same Web tree');
  assert.ok(winRelease.includes("& $pythonExe @pythonArgs $minifyScript (Join-Path $bundle 'Web')"),
    'Windows release must minify the staged Web tree');
  assert.ok(read('windows/host/HostRoutes.cpp').includes('srv.mount(web)'),
    'Windows host must serve the shared web root');

  // Linux deb + Arch packages: copy web/ into /usr/share/tailremote/web and
  // minify that copy at package time; the binary resolves that directory.
  const deb = read('linux/packaging/deb/build-deb.sh');
  assert.ok(deb.includes('cp -a "${SOURCE_DIR}/web/." "${STAGE_DIR}/usr/share/tailremote/web/"'),
    'Linux deb must package the shared web/ tree');
  assert.ok(deb.includes('python3 "${SOURCE_DIR}/scripts/minify-web.py" "${STAGE_DIR}/usr/share/tailremote/web"'),
    'Linux deb must minify the packaged web tree');
  const arch = read('linux/packaging/arch/PKGBUILD');
  assert.ok(arch.includes('cp -a "${root}/web/." "${pkgdir}/usr/share/tailremote/web/"'),
    'Linux Arch must package the shared web/ tree');
  assert.ok(arch.includes('python3 "${root}/scripts/minify-web.py" "${pkgdir}/usr/share/tailremote/web"'),
    'Linux Arch must minify the packaged web tree');
  const linuxMain = read('linux/src/main.c');
  assert.ok(linuxMain.includes('/usr/share/tailremote/web'), 'Linux host must resolve the packaged web directory');
  assert.ok(read('linux/src/host/tr_host_status.c').includes('"<script>window.__trInitialStatus="'),
    'Linux host injects host status (including update state) only into the shared index.html');

  // Host-injected initial status (the only per-host client-facing value) is
  // inlined by the three native hosts; Android serves index.html verbatim and
  // the browser fetches /api/status. All four still serve the same web files.
  assert.ok(read('macos/Sources/TailRemote/Server.swift').includes('"<script>window.__trInitialStatus="'),
    'macOS host inlines only host status into the shared index.html');
  assert.ok(read('windows/host/HostRoutes.cpp').includes('"<script>window.__trInitialStatus="'),
    'Windows host inlines only host status into the shared index.html');

  // No host-side build references a per-platform client source directory.
  for (const rel of [
    'android/app/src/main/assets/index.html',
    'macos/Sources/TailRemote/Web/index.html',
    'windows/Web/index.html',
    'linux/web/index.html',
    'web-dist/index.html',
  ]) {
    assert.equal(fs.existsSync(path.join(REPO_ROOT, rel)), false, `divergent per-platform client copy must not exist: ${rel}`);
  }
});

test('i18n self-host and update-notify UI live in shared web/ code for every host', () => {
  const i18n = fs.readFileSync(path.join(WEB_DIR, 'i18n.js'), 'utf8');
  assert.match(i18n, /const\s+DEFAULT_I18N_BASE\s*=\s*'\/i18n'/);
  assert.match(i18n, /const\s+STORAGE_PREFIX\s*=\s*'tailremote\.i18n\.host\.'/,
    'host-served pack cache namespace must live in shared i18n.js');

  const panels = fs.readFileSync(path.join(WEB_DIR, 'panels.js'), 'utf8');
  for (const marker of ['update.availableTitle', 'update.viewRelease', 'window.open']) {
    assert.ok(panels.includes(marker), `shared panels.js must own update UI marker ${marker}`);
  }

  // Every new update.* key in the English dictionary must be present in every
  // host-served pack (the shared web/i18n/*.json files all hosts ship).
  const enBlock = i18n.match(/const EN_DICT = \{([\s\S]*?)\n\};/);
  assert.ok(enBlock, 'EN_DICT must exist');
  const enKeys = [...enBlock[1].matchAll(/^\s*"([^"]+)":/gm)].map((m) => m[1]);
  const updateKeys = enKeys.filter((key) => key.startsWith('update.'));
  assert.ok(updateKeys.length >= 10, 'update UI keys must be in the shared English dictionary');
  for (const name of fs.readdirSync(path.join(WEB_DIR, 'i18n')).filter((n) => n.endsWith('.json')).sort()) {
    const pack = JSON.parse(fs.readFileSync(path.join(WEB_DIR, 'i18n', name), 'utf8'));
    for (const key of updateKeys) {
      assert.equal(typeof pack[key], 'string', `i18n/${name} missing shared update key ${key}`);
      assert.ok(pack[key].trim().length > 0, `i18n/${name} update key ${key} must be non-empty`);
    }
  }
});
