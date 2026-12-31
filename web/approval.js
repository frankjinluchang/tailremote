// Helpers for the browser approval flow. The browser never submits a pairing
// code: the host approval page shows the display-only code, polls pair-result
// until the host decides, and the host cookie authenticates the session.

export const APPROVAL_POLL_INTERVAL_MS = 1200;
export const APPROVAL_RESULT_RETRY_MIN_MS = 2400;
export const APPROVAL_REQUEST_RETRY_MS = 5000;
export const APPROVAL_REQUEST_MAX_ATTEMPTS = 4;
export const APPROVAL_EXPIRY_GRACE_MS = 2000;
export const APPROVAL_DEFAULT_EXPIRES_IN_S = 600;

export function parseRetryAfterMs(value, fallbackMs) {
  if (value === null || value === undefined) return fallbackMs;
  const raw = String(value).trim();
  if (!raw) return fallbackMs;
  const seconds = Number(raw);
  if (Number.isFinite(seconds)) return Math.max(0, seconds * 1000);
  const at = Date.parse(raw);
  if (Number.isFinite(at)) return Math.max(0, at - Date.now());
  return fallbackMs;
}

export function approvalRequestRetryDelayMs(retryAfter) {
  return parseRetryAfterMs(retryAfter, APPROVAL_REQUEST_RETRY_MS);
}

export function approvalResultRetryDelayMs(retryAfter) {
  return Math.max(APPROVAL_RESULT_RETRY_MIN_MS, parseRetryAfterMs(retryAfter, 0));
}

export function approvalExpiryMs(expiresIn) {
  const seconds = Number(expiresIn);
  const ttl = Number.isFinite(seconds) && seconds > 0 ? seconds : APPROVAL_DEFAULT_EXPIRES_IN_S;
  return ttl * 1000 + APPROVAL_EXPIRY_GRACE_MS;
}

export function approvalRequestOutcome(status) {
  if (status === 202) return 'pending';
  if (status === 403) return 'denied';
  if (status === 429 || status === 409) return 'limit';
  return 'error';
}

export function approvalResultOutcome(status) {
  if (status === 200) return 'approved';
  if (status === 202) return 'pending';
  if (status === 403) return 'denied';
  if (status === 410) return 'expired';
  if (status === 429) return 'limit';
  return 'error';
}

export function isApprovalRequired(error) {
  return Number(error?.status) === 401 && error?.approvalRequired === true;
}
