#pragma once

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
 * Tailscale Serve and Direct Network (LAN / VPN listener) browser traffic
 * needs an approved device cookie (tr_device) to reach the host. A first
 * browser visit immediately receives a durable tr_device token and an
 * in-memory pending request; the token is inactive until an administrator
 * approves it, showing a waiting page on navigation and 401 authRequired on
 * API calls. Pending records store only the token hash and are looked up
 * exclusively by that hash (there is no IP+UA fallback and no separate pairing
 * secret). The browser polls the narrow claim endpoint using the same
 * pre-issued token. Approval activates the same token hash in access.json;
 * deny/expiry invalidates it and clears the cookie. Each pending request
 * carries a random six-letter visual pairing code shown on the waiting page
 * and in the Hub pending list; it is display-only and never accepted as
 * authentication. Administrators approve/deny/revoke and create unattended
 * devices through local-key-only /api/access routes. Local-key Hub/CLI
 * traffic bypasses this gate. The registry is active in normal Tailscale
 * Serve, the add-on Direct Network listener, and headless --direct mode.
 *
 * Direct Network requests never trust X-Forwarded-For or Tailscale-User-*
 * headers for identity or source checks: their caller identity is the socket
 * peer address, and the Serve self-source check does not apply. Direct
 * listeners are HTTPS, so every tr_device cookie is Secure. */

/* Same-host Tailscale Serve enrollment (owner-only bootstrap).
 *
 * A browser running on the host can reach this node's own Serve URL, so
 * unapproved self-source requests are rejected. To let the owner's browser
 * enroll safely, the Hub first creates a single-use, 120-second enrollment
 * record through the local-key-only admin API. The owner's browser then opens
 * the secret-free loopback page http://127.0.0.1:<port>/enroll, where the
 * same-UID loopback socket (verified by the HTTP layer) arms the record with
 * a browser-generated 256-bit verifier's SHA-256 challenge. Finally the page
 * submits the public enrollment id and verifier to the trusted-Serve,
 * self-source-only /api/enroll/exchange endpoint, which verifies the challenge
 * and issues a normal approved tr_device cookie. The verifier is never placed
 * in a URL, logged, or stored; only its challenge is held in memory. No
 * pending request or pairing code is ever created for self-source enrollment,
 * the claim endpoint remains blocked self-source, and admin stays local-key
 * only. Enrollment identity labels are host-generated and never copied from
 * Tailscale-User-* headers. */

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

#define TR_HOST_ACCESS_ENROLL_TTL_SEC           120
#define TR_HOST_ACCESS_ENROLL_ID_BYTES          16
#define TR_HOST_ACCESS_ENROLL_ID_HEX_LEN        32
#define TR_HOST_ACCESS_ENROLL_VERIFIER_HEX_LEN  64
#define TR_HOST_ACCESS_ENROLL_CHALLENGE_HEX_LEN 64
#define TR_HOST_ACCESS_ENROLL_PAGE_PATH         "/enroll"
#define TR_HOST_ACCESS_ENROLL_ARM_PATH          "/api/enroll/arm"
#define TR_HOST_ACCESS_ENROLL_EXCHANGE_PATH     "/api/enroll/exchange"
#define TR_HOST_ACCESS_SELF_ENROLL_START_PATH   "/api/access/self-enroll/start"
#define TR_HOST_ACCESS_SELF_ENROLL_CANCEL_PATH  "/api/access/self-enroll/cancel"
#define TR_HOST_ACCESS_ENROLL_BOOTSTRAP_HEADER  "X-TailRemote-Bootstrap"

bool tr_host_access_init(struct tr_host *host);
void tr_host_access_destroy(struct tr_host *host);
bool tr_host_access_enabled(const struct tr_host *host);
bool tr_host_access_gate_applies(const struct tr_host *host, bool is_direct_req, bool local);

/* Detect a request that arrived through this node's own Tailscale Serve URL.
 * The caller (last X-Forwarded-For, or the socket peer when no XFF applies) is
 * compared with the current node Tailscale IPv4/IPv6 addresses from both the
 * status snapshot and live interface enumeration. Returns false when the
 * self-IP set cannot be established, is empty/truncated, or the caller address
 * is unavailable, so callers must fail closed. Direct Network requests are not
 * Serve traffic, so they always report self=false without consulting the set. */
bool tr_host_access_self_source(struct tr_host *host, const tailhttp_req_t *req,
                                bool is_direct_req, bool *self_out);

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

/* Same-host Serve enrollment routes. The loopback page and arm endpoint are
 * served only to a same-UID loopback request (the HTTP layer verifies the
 * socket UID, Host, and absence of X-Forwarded-For). The exchange endpoint is
 * served only to trusted-Serve, self-source requests. */
bool tr_host_access_is_local_enroll_path(const tailhttp_req_t *req);
bool tr_host_access_is_self_enroll_exchange_path(const tailhttp_req_t *req);
void tr_host_access_handle_local_enroll(struct tr_host *host, tailhttp_conn_t *conn,
                                        const tailhttp_req_t *req, uint16_t bound_port);
void tr_host_access_handle_self_enroll_exchange(struct tr_host *host, tailhttp_conn_t *conn,
                                                const tailhttp_req_t *req, bool is_direct_req,
                                                uint16_t bound_port);

/* Gate action for a non-local request that has no valid cookie. */
void tr_host_access_handle_gate(struct tr_host *host, tailhttp_conn_t *conn,
                                const tailhttp_req_t *req, bool is_direct_req,
                                bool stale_device_cookie);
void tr_host_access_handle_admin(struct tr_host *host, tailhttp_conn_t *conn,
                                 const tailhttp_req_t *req);
void tr_host_access_handle_claim(struct tr_host *host, tailhttp_conn_t *conn,
                                 const tailhttp_req_t *req, bool is_direct_req);

bool tr_host_access_sha256_hex(const void *data, size_t len, char out[65]);

#ifdef TAILREMOTE_ACCESS_TEST_HOOKS
void tr_host_access_test_expire_all_pending(struct tr_host *host);
void tr_host_access_test_expire_all_enrollments(struct tr_host *host);
void tr_host_access_test_set_live_self_ips(bool enumeration_ok, const char *const *ips,
                                           size_t count);
void tr_host_access_test_clear_live_self_ips(void);
#endif

#ifdef __cplusplus
}
#endif
