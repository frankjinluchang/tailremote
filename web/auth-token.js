export const AUTH_TOKEN_MIN_LENGTH = 32;
export const AUTH_TOKEN_MAX_LENGTH = 64;
export const LEGACY_AUTH_TOKEN_LENGTH = 6;

const AUTH_TOKEN_RE = /^[A-Za-z0-9._~-]+$/;
const LEGACY_AUTH_TOKEN_RE = /^[0-9A-HJKMNP-TV-Z]{6}$/;

export function normalizeAuthToken(value) {
  const raw = String(value ?? '');
  const exact = raw.trim();
  if (exact.length >= AUTH_TOKEN_MIN_LENGTH && exact.length <= AUTH_TOKEN_MAX_LENGTH &&
      AUTH_TOKEN_RE.test(exact)) {
    return exact;
  }
  const legacy = normalizeLegacyAuthToken(raw);
  if (legacy.length === LEGACY_AUTH_TOKEN_LENGTH) return legacy;
  return exact;
}

export function normalizeLegacyAuthToken(value) {
  return String(value ?? '')
    .replace(/[\s-]/g, '')
    .toUpperCase()
    .replace(/O/g, '0')
    .replace(/[IL]/g, '1');
}

export function isValidAuthToken(value) {
  if (typeof value !== 'string') return false;
  if (value.length === LEGACY_AUTH_TOKEN_LENGTH) return LEGACY_AUTH_TOKEN_RE.test(value);
  return value.length >= AUTH_TOKEN_MIN_LENGTH &&
    value.length <= AUTH_TOKEN_MAX_LENGTH &&
    AUTH_TOKEN_RE.test(value);
}

export function redactToken(value) {
  return String(value ?? '')
    .replace(/\btoken=[^\s&#'"`,;)\]]+/gi, 'token=<redacted>')
    .replace(/(\/[tT]\/)[^\s/?#&'"`,;)\]]+/g, '$1<redacted>');
}
