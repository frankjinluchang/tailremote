import { localizeError, localizeUnexpectedResponse, t } from './i18n.js';

const CLIENT_ID_KEY = 'tailremote.clientId';
const CLIENT_ID_RE = /^[a-zA-Z0-9_-]{8,64}$/;
let cachedClientId = '';

// Per-session credential for token-bound host actions and /api/sessions/{id}
// routes. It stays in memory for the lifetime of the active session and is
// never written to storage, cookies, URLs, or logs.
let sessionAuth = null;
const GATED_HOST_ROUTES = [
  { path: /^\/api\/unlock$/, methods: new Set(['POST']) },
  { path: /^\/api\/wake$/, methods: new Set(['POST']) },
  { path: /^\/api\/clipboard$/, methods: new Set(['POST']) },
  { path: /^\/api\/files\/upload$/, methods: new Set(['POST']) },
  { path: /^\/api\/drop-target$/, methods: new Set(['GET', 'POST']) },
  { path: /^\/api\/displays$/, methods: new Set(['POST']) },
  { path: /^\/api\/displays\/[^/]+$/, methods: new Set(['POST', 'DELETE']) },
  { path: /^\/api\/displays\/[^/]+\/mode$/, methods: new Set(['POST']) },
];

export function setSessionAuth(sessionId, sessionToken) {
  if (typeof sessionId !== 'string' || !sessionId || typeof sessionToken !== 'string' || !sessionToken) {
    sessionAuth = null;
    return;
  }
  sessionAuth = { sessionId, sessionToken };
}

export function clearSessionAuth(sessionId) {
  if (!sessionId || sessionAuth?.sessionId === sessionId) sessionAuth = null;
}

export function sessionAuthHeaderValues(sessionId, sessionToken) {
  if (typeof sessionId !== 'string' || !sessionId || typeof sessionToken !== 'string' || !sessionToken) return {};
  return {
    'X-TailRemote-Session': sessionId,
    'X-TailRemote-Session-Token': sessionToken,
  };
}

function pathOnly(path) {
  const text = String(path);
  const end = text.search(/[?#]/);
  return end === -1 ? text : text.slice(0, end);
}

export function sessionAuthHeaders(path, method = 'GET') {
  if (!sessionAuth) return {};
  const pathname = pathOnly(path);
  const verb = String(method).toUpperCase();
  const sessionMatch = /^\/api\/sessions\/([^/]+)(?:\/|$)/.exec(pathname);
  if (sessionMatch) {
    let id;
    try {
      id = decodeURIComponent(sessionMatch[1]);
    } catch {
      return {};
    }
    if (id !== sessionAuth.sessionId) return {};
  } else if (!GATED_HOST_ROUTES.some((route) => route.path.test(pathname) && route.methods.has(verb))) {
    return {};
  }
  return sessionAuthHeaderValues(sessionAuth.sessionId, sessionAuth.sessionToken);
}

function resolveStorage(kind) {
  if (kind === 'localStorage') return localStorage;
  if (kind === 'sessionStorage') return sessionStorage;
  return null;
}

export function readStorage(kind, key) {
  try {
    return resolveStorage(kind)?.getItem(key) ?? null;
  } catch {
    return null;
  }
}

export function writeStorage(kind, key, value) {
  try {
    resolveStorage(kind)?.setItem(key, value);
  } catch {}
}

export function removeStorage(kind, key) {
  try {
    resolveStorage(kind)?.removeItem(key);
  } catch {}
}

function generateClientId() {
  const c = globalThis.crypto;
  if (c?.randomUUID) return c.randomUUID();
  if (c?.getRandomValues) {
    const bytes = new Uint8Array(16);
    c.getRandomValues(bytes);
    return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  }
  return `${Date.now().toString(16)}-${Math.random().toString(16).slice(2, 14)}`;
}

export function getClientId(storage) {
  let store = null;
  try {
    store = storage ?? (typeof localStorage !== 'undefined' ? localStorage : null);
  } catch {}
  if (store) {
    try {
      const existing = store.getItem(CLIENT_ID_KEY)?.trim() || '';
      if (CLIENT_ID_RE.test(existing)) {
        if (!storage) cachedClientId = existing;
        return existing;
      }
    } catch {}
  }
  if (!storage && cachedClientId) return cachedClientId;
  const id = generateClientId();
  if (!storage) cachedClientId = id;
  if (store) {
    try {
      store.setItem(CLIENT_ID_KEY, id);
    } catch {}
  }
  return id;
}

export async function api(path, method = 'GET', body, { signal, includeSessionAuth = true } = {}) {
  if (method === 'GET' && path === '/api/status' && body === undefined && window.__trInitialStatus) {
    const initial = window.__trInitialStatus;
    window.__trInitialStatus = null;
    return initial;
  }
  let response;
  let text;
  try {
    if (method === 'GET' && path === '/api/status' && body === undefined && window.__trStatusFetch) {
      const prefetched = window.__trStatusFetch;
      window.__trStatusFetch = null;
      response = await prefetched;
    } else {
      const headers = includeSessionAuth ? sessionAuthHeaders(path, method) : {};
      if (body !== undefined) headers['Content-Type'] = 'application/json';
      response = await fetch(path, {
        method,
        cache: 'no-store',
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        signal,
      });
    }
    text = await response.text();
  } catch (err) {
    if (err instanceof TypeError) {
      const error = new Error(t('conn.lost'));
      error.detail = err.message || String(err);
      error.cause = err;
      throw error;
    }
    throw err;
  }
  let data;
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    const error = new Error(localizeUnexpectedResponse(response.status));
    error.status = response.status;
    error.detail = `Unexpected response (HTTP ${response.status})`;
    throw error;
  }
  if (!response.ok) {
    const rawError = typeof data.error === 'string' ? data.error.trim() : '';
    const error = new Error(localizeError(rawError, data.code, response.status));
    error.status = response.status;
    error.code = data.code;
    error.authRequired = Boolean(data.authRequired);
    error.approvalRequired = Boolean(data.approvalRequired);
    error.detail = rawError || `HTTP ${response.status}`;
    throw error;
  }
  return data;
}
