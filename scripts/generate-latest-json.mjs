#!/usr/bin/env node
import { createHash } from 'node:crypto';
import {
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { dirname, join } from 'node:path';
import { pathToFileURL } from 'node:url';

const FORK_VERSION_RE = /^([0-9]+)\.([0-9]+)\.([0-9]+)-fork\.([0-9]+)$/;
const REPO_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
const PUB_DATE_RE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/;
const EXIT_GUARD_SKIP = 3;
const PLATFORM_KEYS = [
  'macos-arm64',
  'macos-x86_64',
  'windows-x64-setup',
  'windows-x64',
  'linux-arch-x86_64',
  'linux-deb-amd64',
  'linux-deb-arm64',
];
const UPSTREAM_REPOS = new Set(['lewisorton/tailremote', 'tailremote/tailremote']);
const ALLOWED_OPTIONS = new Set([
  'artifacts-dir',
  'auto-install',
  'check-existing-feed',
  'help',
  'notes',
  'notes-file',
  'notes-i18n-file',
  'output',
  'pub-date',
  'release-url',
  'repo',
  'tag',
  'version',
]);

const USAGE = `Usage:
  generate-latest-json.mjs --version <major>.<minor>.<patch>-fork.<N> --repo <fork-owner/repo> \\
    --artifacts-dir <dir> --output <path> [--tag <v...>] [--release-url <url>] \\
    [--auto-install false] [--pub-date YYYY-MM-DD] [--notes <text> | --notes-file <file>] \\
    [--notes-i18n-file <file>]

  generate-latest-json.mjs --version <major>.<minor>.<patch>-fork.<N> \\
    --check-existing-feed <latest.json>

Guard mode exit codes: 0 = publish allowed, 3 = existing feed is newer (skip publish), 1 = error.`;

export function parseForkVersion(version) {
  if (typeof version !== 'string') return null;
  const match = FORK_VERSION_RE.exec(version);
  if (!match) return null;
  return {
    version,
    base: [Number(match[1]), Number(match[2]), Number(match[3])],
    fork: Number(match[4]),
  };
}

export function compareForkVersions(left, right) {
  const a = typeof left === 'string' ? parseForkVersion(left) : left;
  const b = typeof right === 'string' ? parseForkVersion(right) : right;
  if (!a || !b) {
    throw new Error(`Cannot compare non-fork versions: ${left} vs ${right}`);
  }
  for (let i = 0; i < 3; i++) {
    if (a.base[i] !== b.base[i]) return a.base[i] < b.base[i] ? -1 : 1;
  }
  if (a.fork !== b.fork) return a.fork < b.fork ? -1 : 1;
  return 0;
}

export function parseArgs(argv = process.argv) {
  const args = {};
  for (let i = 2; i < argv.length; i++) {
    const token = argv[i];
    if (!token.startsWith('--')) {
      throw new Error(`Unexpected argument: ${token}`);
    }
    let name = token.slice(2);
    if (!name) throw new Error('Empty option name');
    let value;
    const eq = name.indexOf('=');
    if (eq !== -1) {
      value = name.slice(eq + 1);
      name = name.slice(0, eq);
      if (!name) throw new Error('Empty option name');
      if (value === '') throw new Error(`Option --${name} requires a value`);
    }
    if (!ALLOWED_OPTIONS.has(name)) throw new Error(`Unknown option: --${name}`);
    if (value === undefined) {
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith('--')) {
        value = next;
        i++;
      } else {
        value = true;
      }
    }
    args[name] = value;
  }
  return args;
}

function normalizeVersion(value) {
  if (typeof value !== 'string' || !value) {
    throw new Error('--version is required');
  }
  const version = value.replace(/^v/, '');
  if (!parseForkVersion(version)) {
    throw new Error(
      `Invalid fork version: ${value}. Expected <major>.<minor>.<patch>-fork.<N>.`,
    );
  }
  return version;
}

function requireStringArg(args, name) {
  const value = args[name];
  if (typeof value !== 'string' || !value) {
    throw new Error(`--${name} requires a value`);
  }
  return value;
}

function sha256File(filePath) {
  const hash = createHash('sha256');
  hash.update(readFileSync(filePath));
  const digest = hash.digest('hex');
  if (!SHA256_RE.test(digest)) {
    throw new Error(`Unexpected SHA-256 digest for ${filePath}: ${digest}`);
  }
  return digest;
}

function validateHttpsGithubUrl(value, label) {
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error(`${label} is not a valid URL: ${value}`);
  }
  if (parsed.protocol !== 'https:') {
    throw new Error(`${label} must use HTTPS: ${value}`);
  }
  if (parsed.hostname !== 'github.com') {
    throw new Error(`${label} must point at github.com: ${value}`);
  }
  return parsed;
}

function resolveNotes(args, version) {
  if (args.notes !== undefined) {
    if (typeof args.notes !== 'string' || !args.notes.trim()) {
      throw new Error('--notes must be a non-empty string');
    }
    return args.notes.trim();
  }
  if (args['notes-file'] !== undefined) {
    const notesFile = requireStringArg(args, 'notes-file');
    if (!existsSync(notesFile)) {
      throw new Error(`Notes file not found: ${notesFile}`);
    }
    const notes = readFileSync(notesFile, 'utf8').trim();
    if (!notes) throw new Error(`Notes file is empty: ${notesFile}`);
    return notes;
  }
  return `TailRemote fork release v${version} (unsigned). See the release page and verify the SHA-256 checksums before installing.`;
}

function resolveNotesI18n(args) {
  if (args['notes-i18n-file'] === undefined) return undefined;
  const notesFile = requireStringArg(args, 'notes-i18n-file');
  if (!existsSync(notesFile)) {
    throw new Error(`notesI18n file not found: ${notesFile}`);
  }
  let parsed;
  try {
    parsed = JSON.parse(readFileSync(notesFile, 'utf8'));
  } catch (error) {
    throw new Error(`Invalid JSON in notesI18n file ${notesFile}: ${error.message}`);
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`notesI18n file must contain a JSON object: ${notesFile}`);
  }
  return parsed;
}

function resolvePubDate(args) {
  if (args['pub-date'] === undefined) {
    return new Date().toISOString().slice(0, 10);
  }
  const value = requireStringArg(args, 'pub-date');
  if (!PUB_DATE_RE.test(value)) {
    throw new Error(`--pub-date must be YYYY-MM-DD: ${value}`);
  }
  const parsed = new Date(`${value}T00:00:00Z`);
  if (Number.isNaN(parsed.getTime()) || parsed.toISOString().slice(0, 10) !== value) {
    throw new Error(`--pub-date is not a valid calendar date: ${value}`);
  }
  return value;
}

function resolveAutoInstall(args) {
  if (args['auto-install'] === undefined) return false;
  if (args['auto-install'] !== 'false') {
    throw new Error(
      '--auto-install must be false: automatic installation is disabled for the unsigned fork feed',
    );
  }
  return false;
}

function resolveArchAsset(artifactsDir, version) {
  const pkgver = version.replace(/-/g, '_');
  const escaped = pkgver.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const pattern = new RegExp(`^tailremote-${escaped}-.+-x86_64\\.pkg\\.tar\\.zst$`);
  const matches = readdirSync(artifactsDir).filter((name) => pattern.test(name));
  const expected = `tailremote-${pkgver}-*-x86_64.pkg.tar.zst`;
  if (matches.length === 0) {
    throw new Error(`Missing required release asset matching ${expected}`);
  }
  if (matches.length !== 1) {
    throw new Error(
      `Expected exactly one release asset matching ${expected}, found: ${matches.sort().join(', ')}`,
    );
  }
  return matches[0];
}

function requireRegularAsset(artifactsDir, name) {
  const fullPath = join(artifactsDir, name);
  if (!existsSync(fullPath)) {
    throw new Error(`Missing required release asset: ${name}`);
  }
  if (!statSync(fullPath).isFile()) {
    throw new Error(`Required release asset is not a regular file: ${name}`);
  }
  return fullPath;
}

function validateManifest(manifest, { repo, tag, version }) {
  const expectedReleaseUrl = `https://github.com/${repo}/releases/tag/${tag}`;
  if (manifest.version !== version) {
    throw new Error(`Manifest version ${manifest.version} does not match ${version}`);
  }
  if (!PUB_DATE_RE.test(manifest.pubDate)) {
    throw new Error(`Manifest pubDate is invalid: ${manifest.pubDate}`);
  }
  if (manifest.releaseUrl !== expectedReleaseUrl) {
    throw new Error(`Manifest releaseUrl must be ${expectedReleaseUrl}`);
  }
  validateHttpsGithubUrl(manifest.releaseUrl, 'releaseUrl');
  if (typeof manifest.notes !== 'string' || !manifest.notes.trim()) {
    throw new Error('Manifest notes must be non-empty');
  }
  if (manifest.autoInstall !== false) {
    throw new Error('Manifest autoInstall must be false for the unsigned fork feed');
  }
  if (
    manifest.platforms === null ||
    typeof manifest.platforms !== 'object' ||
    Array.isArray(manifest.platforms)
  ) {
    throw new Error('Manifest platforms must be an object');
  }
  const actualKeys = Object.keys(manifest.platforms);
  if (
    actualKeys.length !== PLATFORM_KEYS.length ||
    PLATFORM_KEYS.some((key, index) => actualKeys[index] !== key)
  ) {
    throw new Error(`Manifest platforms must be exactly: ${PLATFORM_KEYS.join(', ')}`);
  }

  const assetPrefix = `https://github.com/${repo}/releases/download/${tag}/`;
  for (const key of PLATFORM_KEYS) {
    const entry = manifest.platforms[key];
    if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) {
      throw new Error(`Platform ${key} must be an object`);
    }
    if (entry.version !== version) {
      throw new Error(`Platform ${key} version ${entry.version} does not match ${version}`);
    }
    if (!Array.isArray(entry.urls) || entry.urls.length === 0) {
      throw new Error(`Platform ${key} must provide a non-empty urls array`);
    }
    for (const url of entry.urls) {
      if (typeof url !== 'string') throw new Error(`Platform ${key} has a non-string URL`);
      validateHttpsGithubUrl(url, `Platform ${key} URL`);
      if (!url.startsWith(assetPrefix)) {
        throw new Error(`Platform ${key} URL must point at fork release assets: ${url}`);
      }
      const assetName = url.slice(assetPrefix.length);
      if (!assetName || assetName.includes('/') || /[?#]/.test(assetName)) {
        throw new Error(`Platform ${key} URL has an invalid asset name: ${url}`);
      }
    }
    if (!SHA256_RE.test(entry.sha256)) {
      throw new Error(`Platform ${key} sha256 must be lowercase 64-hex`);
    }
    if (key === 'macos-arm64') {
      for (const field of ['xzArm64Url', 'xzArm64Sha256']) {
        if (entry[field] === undefined) {
          throw new Error(`Platform ${key} is missing ${field}`);
        }
      }
      validateHttpsGithubUrl(entry.xzArm64Url, `Platform ${key} xzArm64Url`);
      if (!entry.xzArm64Url.startsWith(assetPrefix)) {
        throw new Error(`Platform ${key} xzArm64Url must point at fork release assets`);
      }
      if (!SHA256_RE.test(entry.xzArm64Sha256)) {
        throw new Error(`Platform ${key} xzArm64Sha256 must be lowercase 64-hex`);
      }
    }
    if (key === 'macos-x86_64') {
      for (const field of ['xzUrl', 'xzSha256']) {
        if (entry[field] === undefined) {
          throw new Error(`Platform ${key} is missing ${field}`);
        }
      }
      validateHttpsGithubUrl(entry.xzUrl, `Platform ${key} xzUrl`);
      if (!entry.xzUrl.startsWith(assetPrefix)) {
        throw new Error(`Platform ${key} xzUrl must point at fork release assets`);
      }
      if (!SHA256_RE.test(entry.xzSha256)) {
        throw new Error(`Platform ${key} xzSha256 must be lowercase 64-hex`);
      }
    }
  }
  if ('drivers' in manifest) {
    throw new Error('Manifest must not include a drivers section');
  }
}

export function generateFeed(args) {
  const version = normalizeVersion(args.version);
  const expectedTag = `v${version}`;
  const tag = args.tag === undefined ? expectedTag : requireStringArg(args, 'tag');
  if (tag !== expectedTag) {
    throw new Error(`--tag must match --version: expected ${expectedTag}, got ${tag}`);
  }

  const repo = requireStringArg(args, 'repo');
  if (!REPO_RE.test(repo)) {
    throw new Error(`--repo must be in owner/repo form: ${repo}`);
  }
  if (UPSTREAM_REPOS.has(repo.toLowerCase())) {
    throw new Error(`Refusing to generate a fork update feed for upstream repository: ${repo}`);
  }

  const expectedReleaseUrl = `https://github.com/${repo}/releases/tag/${tag}`;
  let releaseUrl = expectedReleaseUrl;
  if (args['release-url'] !== undefined) {
    releaseUrl = requireStringArg(args, 'release-url');
    if (releaseUrl !== expectedReleaseUrl) {
      throw new Error(`--release-url must equal ${expectedReleaseUrl}`);
    }
  }
  validateHttpsGithubUrl(releaseUrl, 'releaseUrl');

  const artifactsDir = requireStringArg(args, 'artifacts-dir');
  if (!existsSync(artifactsDir) || !statSync(artifactsDir).isDirectory()) {
    throw new Error(`Release artifacts directory not found: ${artifactsDir}`);
  }
  if (args.output !== undefined && (typeof args.output !== 'string' || !args.output)) {
    throw new Error('--output requires a path');
  }
  const outputPath = args.output === undefined ? 'latest.json' : args.output;

  const notes = resolveNotes(args, version);
  const notesI18n = resolveNotesI18n(args);
  const pubDate = resolvePubDate(args);
  const autoInstall = resolveAutoInstall(args);

  const armZip = `TailRemote-${version}-arm64.zip`;
  const armXz = `TailRemote-${version}-arm64.tar.xz`;
  const x86Zip = `TailRemote-${version}-x86_64.zip`;
  const x86Xz = `TailRemote-${version}-x86_64.tar.xz`;
  const winSetup = `TailRemote-${version}-windows-x64-setup.exe`;
  const winZip = `TailRemote-${version}-windows-x64.zip`;
  const archName = resolveArchAsset(artifactsDir, version);
  const debAmd64 = `tailremote_${version}_amd64.deb`;
  const debArm64 = `tailremote_${version}_arm64.deb`;

  const fileNames = [
    armZip,
    armXz,
    x86Zip,
    x86Xz,
    winSetup,
    winZip,
    archName,
    debAmd64,
    debArm64,
  ];
  const assetPrefix = `https://github.com/${repo}/releases/download/${tag}/`;
  const metadata = new Map();
  for (const name of fileNames) {
    const fullPath = requireRegularAsset(artifactsDir, name);
    const url = `${assetPrefix}${name}`;
    validateHttpsGithubUrl(url, `URL for ${name}`);
    metadata.set(name, {
      url,
      sha256: sha256File(fullPath),
    });
  }

  const platforms = {
    'macos-arm64': {
      version,
      urls: [metadata.get(armZip).url],
      sha256: metadata.get(armZip).sha256,
      xzArm64Url: metadata.get(armXz).url,
      xzArm64Sha256: metadata.get(armXz).sha256,
    },
    'macos-x86_64': {
      version,
      urls: [metadata.get(x86Zip).url],
      sha256: metadata.get(x86Zip).sha256,
      xzUrl: metadata.get(x86Xz).url,
      xzSha256: metadata.get(x86Xz).sha256,
    },
    'windows-x64-setup': {
      version,
      urls: [metadata.get(winSetup).url],
      sha256: metadata.get(winSetup).sha256,
    },
    'windows-x64': {
      version,
      urls: [metadata.get(winZip).url],
      sha256: metadata.get(winZip).sha256,
    },
    'linux-arch-x86_64': {
      version,
      urls: [metadata.get(archName).url],
      sha256: metadata.get(archName).sha256,
    },
    'linux-deb-amd64': {
      version,
      urls: [metadata.get(debAmd64).url],
      sha256: metadata.get(debAmd64).sha256,
    },
    'linux-deb-arm64': {
      version,
      urls: [metadata.get(debArm64).url],
      sha256: metadata.get(debArm64).sha256,
    },
  };

  const manifest = {
    version,
    pubDate,
    releaseUrl,
    notes,
    ...(notesI18n !== undefined ? { notesI18n } : {}),
    autoInstall,
    platforms,
  };
  validateManifest(manifest, { repo, tag, version });

  mkdirSync(dirname(outputPath), { recursive: true });
  writeFileSync(outputPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
  console.log(
    `Generated ${outputPath} for v${version} with ${PLATFORM_KEYS.length} platforms`,
  );
  return 0;
}

export function checkExistingFeed(args) {
  const version = normalizeVersion(args.version);
  const existingPath = requireStringArg(args, 'check-existing-feed');
  if (!existsSync(existingPath)) {
    throw new Error(`Existing feed not found: ${existingPath}`);
  }
  let feed;
  try {
    feed = JSON.parse(readFileSync(existingPath, 'utf8'));
  } catch (error) {
    throw new Error(`Existing feed is not valid JSON (${existingPath}): ${error.message}`);
  }
  if (feed === null || typeof feed !== 'object' || Array.isArray(feed)) {
    throw new Error(`Existing feed is not a JSON object: ${existingPath}`);
  }
  if (typeof feed.version !== 'string' || !parseForkVersion(feed.version)) {
    throw new Error(
      `Existing feed has a missing or invalid fork version: ${String(feed.version)}`,
    );
  }
  const comparison = compareForkVersions(feed.version, version);
  if (comparison > 0) {
    console.log(
      `Existing fork feed version ${feed.version} is newer than ${version}; skipping gh-pages update.`,
    );
    return EXIT_GUARD_SKIP;
  }
  console.log(
    `Existing fork feed version ${feed.version} is not newer than ${version}; feed update allowed.`,
  );
  return 0;
}

export function main(argv = process.argv) {
  try {
    const args = parseArgs(argv);
    if (args.help) {
      console.log(USAGE);
      return 0;
    }
    if (args['check-existing-feed'] !== undefined) {
      return checkExistingFeed(args);
    }
    return generateFeed(args);
  } catch (error) {
    console.error(`Error: ${error.message}`);
    return 1;
  }
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  process.exitCode = main(process.argv);
}
