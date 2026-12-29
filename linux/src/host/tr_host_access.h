#pragma once

#ifndef TAILREMOTE_DEVICE_APPROVAL
#define TAILREMOTE_DEVICE_APPROVAL 0
#endif

#include "tailhttp/tailhttp.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct tr_host;

/* Device approval gate (host-internal).
 *
 * Tailscale Serve browser traffic needs an approved device cookie (tr_device)
 * to reach the host. A first browser visit immediately receives a durable
 * tr_device token and an in-memory pending request; the token is inactive
 * until an administrator approves it, showing a waiting page on navigation and
 * 401 authRequired on API calls. Pending records store only the token hash and
 * are looked up exclusively by that hash (there is no IP+UA fallback and no
 * separate pairing secret). The browser polls the narrow claim endpoint using
 * the same pre-issued token. Approval activates the same token hash in
 * access.json; deny/expiry invalidates it and clears the cookie. Each pending
 * request carries a random six-letter visual pairing code shown on the waiting
 * page and in the Hub pending list; it is display-only and never accepted as
 * authentication. Administrators approve/deny/revoke through local-key-only
 * /api/access routes. Direct Network and local-key Hub/CLI traffic bypass this
 * gate. */

#define TR_HOST_ACCESS_PENDING_TTL_SEC          600
#define TR_HOST_ACCESS_DEVICE_COOKIE_MAX_AGE    31536000
#define TR_HOST_ACCESS_MAX_PENDING              16
#define TR_HOST_ACCESS_MAX_PENDING_PER_IP       4
#define TR_HOST_ACCESS_MAX_DEVICES              64
#define TR_HOST_ACCESS_PENDING_RATE_MAX         10
#define TR_HOST_ACCESS_PENDING_RATE_WINDOW_SEC  60
#define TR_HOST_ACCESS_RATE_TRACK               64
#define TR_HOST_ACCESS_ID_MAX                   64
#define TR_HOST_ACCESS_PAIRING_CODE_LEN         6

#define TR_HOST_ACCESS_DEVICE_COOKIE            "tr_device"
#define TR_HOST_ACCESS_CLAIM_PATH               "/api/access/claim"
#define TR_HOST_ACCESS_ADMIN_PREFIX             "/api/access"

bool tr_host_access_init(struct tr_host *host);
void tr_host_access_destroy(struct tr_host *host);
bool tr_host_access_enabled(const struct tr_host *host);
bool tr_host_access_gate_applies(const struct tr_host *host, bool is_direct_req, bool local);

/* Detect a request that arrived through this node's own Tailscale Serve URL.
 * The caller (last X-Forwarded-For, or the socket peer when no XFF applies) is
 * compared with the current node Tailscale IPv4/IPv6 addresses from both the
 * status snapshot and live interface enumeration. Returns false when the
 * self-IP set cannot be established, is empty/truncated, or the caller address
 * is unavailable, so callers must fail closed. */
bool tr_host_access_self_source(struct tr_host *host, const tailhttp_req_t *req, bool *self_out);

/* True when the request carries a valid approved device cookie. Updates
 * lastSeen. stale_cookie_out is set when a device cookie was present but did
 * not authenticate as an approved device (a pre-issued pending token is not
 * approved; handle_gate recognizes it and keeps the cookie). */
bool tr_host_access_device_for_request(struct tr_host *host, const tailhttp_req_t *req,
                                       char *device_id, size_t device_id_cap,
                                       bool *stale_cookie_out);
bool tr_host_access_device_valid(struct tr_host *host, const char *device_id);

bool tr_host_access_is_claim_path(const tailhttp_req_t *req);
bool tr_host_access_is_admin_path(const char *path);

/* Gate action for a non-local, non-Direct request that has no valid cookie. */
void tr_host_access_handle_gate(struct tr_host *host, tailhttp_conn_t *conn,
                                const tailhttp_req_t *req, bool stale_device_cookie);
void tr_host_access_handle_admin(struct tr_host *host, tailhttp_conn_t *conn,
                                 const tailhttp_req_t *req);
void tr_host_access_handle_claim(struct tr_host *host, tailhttp_conn_t *conn,
                                 const tailhttp_req_t *req);

bool tr_host_access_sha256_hex(const void *data, size_t len, char out[65]);

#ifdef TAILREMOTE_ACCESS_TEST_HOOKS
void tr_host_access_test_expire_all_pending(struct tr_host *host);
void tr_host_access_test_set_live_self_ips(bool enumeration_ok, const char *const *ips,
                                           size_t count);
void tr_host_access_test_clear_live_self_ips(void);
#endif

#ifdef __cplusplus
}
#endif
