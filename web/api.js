import { localizeError, localizeUnexpectedResponse, t } from './i18n.js';

const CLIENT_ID_KEY = 'tailremote.clientId';
const CLIENT_ID_RE = /^[a-zA-Z0-9_-]{8,64}$/;
let cachedClientId = '';
let statusListener = null;

export function setStatusListener(listener) {
  statusListener = typeof listener === 'function' ? listener : null;
}

function notifyStatus(path, method, body, data) {
  if (method !== 'GET' || path !== '/api/status' || body !== undefined) return;
  try {
    statusListener?.(data);
  } catch {}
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

export async function api(path, method = 'GET', body, { signal } = {}) {
  if (method === 'GET' && path === '/api/status' && body === undefined && window.__trInitialStatus) {
    const initial = window.__trInitialStatus;
    window.__trInitialStatus = null;
    notifyStatus(path, method, body, initial);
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
      response = await fetch(path, {
        method,
        cache: 'no-store',
        headers: body === undefined ? {} : { 'Content-Type': 'application/json' },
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
    const retryAfter = Number.parseInt(response.headers.get('retry-after') || '', 10);
    if (Number.isFinite(retryAfter) && retryAfter > 0) error.retryAfter = retryAfter;
    throw error;
  }
  notifyStatus(path, method, body, data);
  return data;
}
