// Device-approval routing for the shared web viewer.
//
// Browser authentication is approval-only, so host API 401 responses carry
// approvalRequired:true and unapproved browser navigations receive the host
// waiting page. The viewer never falls back to a credential form. Instead it
// reloads the host page so the server can serve (or refresh) the waiting page.
// A sessionStorage guard allows at most one such reload until a request
// succeeds, so a host that keeps serving the SPA while approval is pending
// cannot trap the tab in a reload loop.

export const APPROVAL_RELOAD_GUARD_KEY = 'tailremote.approvalReload';
export const APPROVAL_REQUIRED_MESSAGE_KEY = 'conn.approvalRequired';

export function isApprovalRequired(error) {
  return Number(error?.status) === 401 && error?.approvalRequired === true;
}

function sessionStorageOrNull() {
  try {
    return globalThis.sessionStorage ?? null;
  } catch {
    return null;
  }
}

export function takeApprovalReload(storage = sessionStorageOrNull()) {
  if (!storage) return false;
  try {
    if (storage.getItem(APPROVAL_RELOAD_GUARD_KEY) === '1') return false;
    storage.setItem(APPROVAL_RELOAD_GUARD_KEY, '1');
  } catch {
    return false;
  }
  return true;
}

export function clearApprovalReload(storage = sessionStorageOrNull()) {
  try {
    storage?.removeItem(APPROVAL_RELOAD_GUARD_KEY);
  } catch {}
}
