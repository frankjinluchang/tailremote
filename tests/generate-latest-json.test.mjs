import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  cpSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compareForkVersions, parseForkVersion } from '../scripts/generate-latest-json.mjs';

const TEST_DIR = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(TEST_DIR, '..');
const SCRIPT = join(REPO_ROOT, 'scripts', 'generate-latest-json.mjs');
const FIXTURE_DIR = join(TEST_DIR, 'fixtures', 'fork-update-feed');
const ASSETS_DIR = join(FIXTURE_DIR, 'assets');
const EXPECTED_MANIFEST = join(FIXTURE_DIR, 'expected-latest-v2.6.1-fork.3.json');

const VERSION = '2.6.1-fork.3';
const TAG = `v${VERSION}`;
const REPO = 'frankjinluchang/tailremote';
const RELEASE_URL = `https://github.com/${REPO}/releases/tag/${TAG}`;
const ASSET_PREFIX = `https://github.com/${REPO}/releases/download/${TAG}/`;
const PUB_DATE = '2027-01-02';
const DEFAULT_NOTES =
  `TailRemote fork release v${VERSION} (unsigned). See the release page and verify the SHA-256 checksums before installing.`;
const PLATFORM_KEYS = [
  'macos-arm64',
  'macos-x86_64',
  'windows-x64-setup',
  'windows-x64',
  'linux-arch-x86_64',
  'linux-deb-amd64',
  'linux-deb-arm64',
];

function makeTempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'tailremote-feed-test-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function runScript(args) {
  return spawnSync(process.execPath, [SCRIPT, ...args], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  });
}

function readManifest(path) {
  return JSON.parse(readFileSync(path, 'utf8'));
}

function sha256Of(path) {
  return createHash('sha256').update(readFileSync(path)).digest('hex');
}

test('generates the seven-platform notify-only manifest from staged assets', (t) => {
  const dir = makeTempDir(t);
  const output = join(dir, 'nested', 'update-feed', 'latest.json');
  const proc = runScript([
    '--version',
    VERSION,
    '--repo',
    REPO,
    '--artifacts-dir',
    ASSETS_DIR,
    '--output',
    output,
    '--pub-date',
    PUB_DATE,
  ]);

  assert.equal(proc.status, 0, proc.stderr);
  assert.match(proc.stdout, /Generated .* 7 platforms/);
  assert.ok(readFileSync(output, 'utf8').endsWith('\n'));

  const manifest = readManifest(output);
  assert.deepEqual(manifest, readManifest(EXPECTED_MANIFEST));
  assert.deepEqual(Object.keys(manifest), [
    'version',
    'pubDate',
    'releaseUrl',
    'notes',
    'autoInstall',
    'platforms',
  ]);
  assert.equal(manifest.version, VERSION);
  assert.equal(manifest.pubDate, PUB_DATE);
  assert.equal(manifest.releaseUrl, RELEASE_URL);
  assert.equal(manifest.notes, DEFAULT_NOTES);
  assert.equal(manifest.autoInstall, false);
  assert.equal('notesI18n' in manifest, false);
  assert.equal('drivers' in manifest, false);
  assert.equal('size' in manifest, false);
  assert.deepEqual(Object.keys(manifest.platforms), PLATFORM_KEYS);

  const serialized = JSON.stringify(manifest);
  assert.doesNotMatch(serialized, /dl\.tailremote\.com/);
  assert.doesNotMatch(serialized, /LewisOrton\/tailremote/);
  assert.doesNotMatch(serialized, /\.dmg/);
  assert.doesNotMatch(serialized, /"size"/);
  assert.doesNotMatch(serialized, /"url"/);

  for (const [key, entry] of Object.entries(manifest.platforms)) {
    assert.equal(entry.version, VERSION, key);
    assert.equal(Array.isArray(entry.urls), true, key);
    assert.equal(entry.urls.length, 1, key);
    assert.ok(entry.urls[0].startsWith(ASSET_PREFIX), key);
    assert.match(entry.sha256, /^[0-9a-f]{64}$/, key);
    assert.equal('size' in entry, false, key);
    assert.equal('url' in entry, false, key);
    assert.equal(entry.sha256, sha256Of(join(ASSETS_DIR, entry.urls[0].slice(ASSET_PREFIX.length))), key);
  }

  const arm = manifest.platforms['macos-arm64'];
  assert.ok(arm.xzArm64Url.startsWith(ASSET_PREFIX));
  assert.match(arm.xzArm64Sha256, /^[0-9a-f]{64}$/);
  assert.equal(
    arm.xzArm64Sha256,
    sha256Of(join(ASSETS_DIR, arm.xzArm64Url.slice(ASSET_PREFIX.length))),
  );

  const x86 = manifest.platforms['macos-x86_64'];
  assert.ok(x86.xzUrl.startsWith(ASSET_PREFIX));
  assert.match(x86.xzSha256, /^[0-9a-f]{64}$/);
  assert.equal(
    x86.xzSha256,
    sha256Of(join(ASSETS_DIR, x86.xzUrl.slice(ASSET_PREFIX.length))),
  );
});

test('supports explicit workflow options, notesI18n, and notes files', (t) => {
  const dir = makeTempDir(t);
  const output = join(dir, 'explicit.json');
  const notesI18nFile = join(dir, 'notes-i18n.json');
  writeFileSync(notesI18nFile, JSON.stringify({ en: 'Explicit notes', 'zh-CN': '显式说明' }));

  const proc = runScript([
    '--version',
    VERSION,
    '--tag',
    TAG,
    '--repo',
    REPO,
    '--artifacts-dir',
    ASSETS_DIR,
    '--output',
    output,
    '--release-url',
    RELEASE_URL,
    '--auto-install',
    'false',
    '--pub-date',
    '2027-01-03',
    '--notes',
    'Explicit notes',
    '--notes-i18n-file',
    notesI18nFile,
  ]);
  assert.equal(proc.status, 0, proc.stderr);
  const manifest = readManifest(output);
  assert.equal(manifest.notes, 'Explicit notes');
  assert.deepEqual(manifest.notesI18n, { en: 'Explicit notes', 'zh-CN': '显式说明' });
  assert.deepEqual(Object.keys(manifest), [
    'version',
    'pubDate',
    'releaseUrl',
    'notes',
    'notesI18n',
    'autoInstall',
    'platforms',
  ]);
  assert.equal(manifest.pubDate, '2027-01-03');
  assert.equal(manifest.autoInstall, false);

  const notesFile = join(dir, 'notes.txt');
  writeFileSync(notesFile, '  Notes from file\n\n');
  const fileOutput = join(dir, 'notes-file.json');
  const fileProc = runScript([
    '--version',
    VERSION,
    '--repo',
    REPO,
    '--artifacts-dir',
    ASSETS_DIR,
    '--output',
    fileOutput,
    '--pub-date',
    PUB_DATE,
    '--notes-file',
    notesFile,
  ]);
  assert.equal(fileProc.status, 0, fileProc.stderr);
  assert.equal(readManifest(fileOutput).notes, 'Notes from file');
});

test('ignores non-manifest assets such as DMGs, APKs, and checksum files', (t) => {
  const dir = makeTempDir(t);
  const assets = join(dir, 'assets');
  cpSync(ASSETS_DIR, assets, { recursive: true });
  writeFileSync(join(assets, `TailRemote-${VERSION}-arm64.dmg`), 'fixture dmg');
  writeFileSync(join(assets, 'SHA256SUMS.txt'), 'not a manifest input\n');

  const output = join(dir, 'latest.json');
  const proc = runScript([
    '--version',
    VERSION,
    '--repo',
    REPO,
    '--artifacts-dir',
    assets,
    '--output',
    output,
    '--pub-date',
    PUB_DATE,
  ]);
  assert.equal(proc.status, 0, proc.stderr);
  const manifest = readManifest(output);
  assert.deepEqual(manifest, readManifest(EXPECTED_MANIFEST));
  assert.doesNotMatch(JSON.stringify(manifest), /\.dmg|\.apk|SHA256SUMS/);
});

test('fails closed on missing assets and unsafe or mismatched inputs', (t) => {
  const dir = makeTempDir(t);
  const output = join(dir, 'out.json');
  const missingZipDir = join(dir, 'missing-zip');
  cpSync(ASSETS_DIR, missingZipDir, { recursive: true });
  rmSync(join(missingZipDir, `TailRemote-${VERSION}-x86_64.zip`));

  const missingArmXzDir = join(dir, 'missing-arm-xz');
  cpSync(ASSETS_DIR, missingArmXzDir, { recursive: true });
  rmSync(join(missingArmXzDir, `TailRemote-${VERSION}-arm64.tar.xz`));

  const missingArchDir = join(dir, 'missing-arch');
  cpSync(ASSETS_DIR, missingArchDir, { recursive: true });
  rmSync(join(missingArchDir, 'tailremote-2.6.1_fork.3-1-x86_64.pkg.tar.zst'));

  const duplicateArchDir = join(dir, 'duplicate-arch');
  cpSync(ASSETS_DIR, duplicateArchDir, { recursive: true });
  writeFileSync(join(duplicateArchDir, 'tailremote-2.6.1_fork.3-2-x86_64.pkg.tar.zst'), 'second');

  const badI18n = join(dir, 'bad-i18n.json');
  writeFileSync(badI18n, '{');

  const base = (artifacts = ASSETS_DIR, extra = []) => [
    '--version',
    VERSION,
    '--tag',
    TAG,
    '--repo',
    REPO,
    '--artifacts-dir',
    artifacts,
    '--output',
    output,
    ...extra,
  ];

  const cases = [
    {
      name: 'missing version',
      args: ['--repo', REPO, '--artifacts-dir', ASSETS_DIR, '--output', output],
      message: '--version is required',
    },
    {
      name: 'missing repo',
      args: ['--version', VERSION, '--artifacts-dir', ASSETS_DIR, '--output', output],
      message: '--repo requires a value',
    },
    {
      name: 'missing artifacts directory option',
      args: ['--version', VERSION, '--repo', REPO, '--output', output],
      message: '--artifacts-dir requires a value',
    },
    {
      name: 'non-fork version',
      args: ['--version', '2.6.1', '--repo', REPO, '--artifacts-dir', ASSETS_DIR, '--output', output],
      message: 'Invalid fork version',
    },
    {
      name: 'tag mismatch',
      args: [
        '--version',
        VERSION,
        '--tag',
        'v2.6.1-fork.2',
        '--repo',
        REPO,
        '--artifacts-dir',
        ASSETS_DIR,
        '--output',
        output,
      ],
      message: '--tag must match --version',
    },
    {
      name: 'upstream repo',
      args: [
        '--version',
        VERSION,
        '--repo',
        'LewisOrton/tailremote',
        '--artifacts-dir',
        ASSETS_DIR,
        '--output',
        output,
      ],
      message: 'Refusing to generate a fork update feed for upstream repository',
    },
    {
      name: 'old upstream default repo',
      args: [
        '--version',
        VERSION,
        '--repo',
        'tailremote/tailremote',
        '--artifacts-dir',
        ASSETS_DIR,
        '--output',
        output,
      ],
      message: 'Refusing to generate a fork update feed for upstream repository',
    },
    {
      name: 'case-variant upstream repo',
      args: [
        '--version',
        VERSION,
        '--repo',
        'lewisorton/tailremote',
        '--artifacts-dir',
        ASSETS_DIR,
        '--output',
        output,
      ],
      message: 'Refusing to generate a fork update feed for upstream repository',
    },
    {
      name: 'release URL mismatch',
      args: base(ASSETS_DIR, [
        '--release-url',
        'https://github.com/LewisOrton/tailremote/releases/tag/v2.6.1-fork.3',
      ]),
      message: '--release-url must equal',
    },
    {
      name: 'auto install true',
      args: base(ASSETS_DIR, ['--auto-install', 'true']),
      message: '--auto-install must be false',
    },
    {
      name: 'invalid pub date',
      args: base(ASSETS_DIR, ['--pub-date', '2027-02-30']),
      message: 'not a valid calendar date',
    },
    {
      name: 'malformed pub date',
      args: base(ASSETS_DIR, ['--pub-date', '20270101']),
      message: '--pub-date must be YYYY-MM-DD',
    },
    {
      name: 'removed R2 option',
      args: base(ASSETS_DIR, ['--r2-base', 'https://dl.tailremote.com/releases']),
      message: 'Unknown option: --r2-base',
    },
    {
      name: 'missing notes file',
      args: base(ASSETS_DIR, ['--notes-file', join(dir, 'missing-notes.txt')]),
      message: 'Notes file not found',
    },
    {
      name: 'invalid notesI18n JSON',
      args: base(ASSETS_DIR, ['--notes-i18n-file', badI18n]),
      message: 'Invalid JSON in notesI18n file',
    },
    {
      name: 'missing macOS x86_64 zip',
      args: base(missingZipDir),
      message: `Missing required release asset: TailRemote-${VERSION}-x86_64.zip`,
    },
    {
      name: 'missing macOS arm64 tar.xz',
      args: base(missingArmXzDir),
      message: `Missing required release asset: TailRemote-${VERSION}-arm64.tar.xz`,
    },
    {
      name: 'missing Arch package',
      args: base(missingArchDir),
      message: 'Missing required release asset matching tailremote-2.6.1_fork.3-*-x86_64.pkg.tar.zst',
    },
    {
      name: 'duplicate Arch packages',
      args: base(duplicateArchDir),
      message: 'Expected exactly one release asset matching tailremote-2.6.1_fork.3-*-x86_64.pkg.tar.zst',
    },
    {
      name: 'missing artifacts directory',
      args: base(join(dir, 'does-not-exist')),
      message: 'Release artifacts directory not found',
    },
  ];

  for (const item of cases) {
    rmSync(output, { force: true });
    const proc = runScript(item.args);
    assert.equal(proc.status, 1, `${item.name}: expected failure\nstdout=${proc.stdout}\nstderr=${proc.stderr}`);
    assert.ok(
      proc.stderr.includes(item.message),
      `${item.name}: expected stderr to include ${JSON.stringify(item.message)}, got ${JSON.stringify(proc.stderr)}`,
    );
    assert.equal(existsSync(output), false, `${item.name}: output must not be written on failure`);
  }
});

test('fork version ordering compares numeric base then numeric fork counter', () => {
  assert.equal(compareForkVersions('2.6.1-fork.10', '2.6.1-fork.9'), 1);
  assert.equal(compareForkVersions('2.6.1-fork.9', '2.6.1-fork.10'), -1);
  assert.equal(compareForkVersions('2.6.1-fork.10', '2.6.1-fork.10'), 0);
  assert.equal(compareForkVersions('2.6.2-fork.1', '2.6.1-fork.99'), 1);
  assert.equal(compareForkVersions('2.6.1-fork.99', '2.6.2-fork.1'), -1);
  assert.equal(parseForkVersion('2.6.1-fork.10').fork, 10);
  assert.equal(parseForkVersion('2.6.1'), null);
  assert.equal(parseForkVersion('v2.6.1-fork.2'), null);
});

test('guard allows equal or newer versions and skips when the existing feed is newer', (t) => {
  const dir = makeTempDir(t);
  const existing = join(dir, 'latest.json');
  const cases = [
    {
      name: 'numeric fork counter',
      existing: '2.6.1-fork.10',
      next: '2.6.1-fork.9',
      status: 3,
      message: 'is newer than',
    },
    {
      name: 'newer fork counter',
      existing: '2.6.1-fork.9',
      next: '2.6.1-fork.10',
      status: 0,
      message: 'feed update allowed',
    },
    {
      name: 'equal version',
      existing: '2.6.1-fork.10',
      next: '2.6.1-fork.10',
      status: 0,
      message: 'feed update allowed',
    },
    {
      name: 'newer base version',
      existing: '2.6.2-fork.1',
      next: '2.6.1-fork.99',
      status: 3,
      message: 'is newer than',
    },
    {
      name: 'newer base and fork counter',
      existing: '2.6.1-fork.99',
      next: '2.6.2-fork.1',
      status: 0,
      message: 'feed update allowed',
    },
    {
      name: 'v-prefixed new version',
      existing: '2.6.1-fork.10',
      next: 'v2.6.1-fork.11',
      status: 0,
      message: 'feed update allowed',
    },
  ];

  for (const item of cases) {
    writeFileSync(existing, `${JSON.stringify({ version: item.existing, platforms: {} })}\n`);
    const proc = runScript(['--check-existing-feed', existing, '--version', item.next]);
    assert.equal(
      proc.status,
      item.status,
      `${item.name}: stdout=${proc.stdout} stderr=${proc.stderr}`,
    );
    assert.ok(
      proc.stdout.includes(item.message),
      `${item.name}: expected ${JSON.stringify(item.message)} in ${JSON.stringify(proc.stdout)}`,
    );
  }
});

test('guard fails closed on missing, malformed, or non-fork existing feeds', (t) => {
  const dir = makeTempDir(t);
  const missing = join(dir, 'missing.json');
  let proc = runScript(['--check-existing-feed', missing, '--version', VERSION]);
  assert.equal(proc.status, 1);
  assert.match(proc.stderr, /Existing feed not found/);

  const cases = [
    { name: 'malformed JSON', content: '{', message: 'not valid JSON' },
    { name: 'empty file', content: '', message: 'not valid JSON' },
    { name: 'non-object JSON', content: '[]', message: 'not a JSON object' },
    { name: 'missing version', content: '{"platforms":{}}', message: 'missing or invalid fork version' },
    { name: 'plain upstream version', content: '{"version":"2.6.1"}', message: 'missing or invalid fork version' },
    { name: 'v-prefixed version', content: '{"version":"v2.6.1-fork.10"}', message: 'missing or invalid fork version' },
    { name: 'numeric version', content: '{"version":2}', message: 'missing or invalid fork version' },
  ];

  const existing = join(dir, 'existing.json');
  for (const item of cases) {
    writeFileSync(existing, item.content);
    proc = runScript(['--check-existing-feed', existing, '--version', VERSION]);
    assert.equal(proc.status, 1, `${item.name}: stdout=${proc.stdout} stderr=${proc.stderr}`);
    assert.ok(
      proc.stderr.includes(item.message),
      `${item.name}: expected stderr to include ${JSON.stringify(item.message)}, got ${JSON.stringify(proc.stderr)}`,
    );
  }
});
