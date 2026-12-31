#pragma once

#include "host/tr_host.h"
#include "tailhttp/tailhttp.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

struct tr_session;

enum { TR_PROMPT_DENY = 10, TR_PROMPT_ONCE, TR_PROMPT_TRUST };

typedef enum {
    TR_AUTH_TRANSPORT_SERVE = 0,
    TR_AUTH_TRANSPORT_DIRECT = 1,
} tr_auth_transport_t;

#define TR_AUTH_MAX_DEVICES          64
#define TR_AUTH_MAX_PENDING          16
#define TR_AUTH_MAX_PENDING_PER_IP   4
#define TR_AUTH_PENDING_TTL_MS       600000
#define TR_AUTH_PAIR_RATE_MAX        10
#define TR_AUTH_PAIR_RATE_WINDOW_MS  60000
#define TR_AUTH_FAIL_MAX             5
#define TR_AUTH_MAX_GRANTS           64
#define TR_AUTH_COOKIE_MAX_AGE       31536000
#define TR_AUTH_MAX_DENIED           64
#define TR_AUTH_MAX_RATE             64

typedef enum {
    TR_AUTH_DECISION_PENDING = 0,
    TR_AUTH_DECISION_ONCE,
    TR_AUTH_DECISION_PERSISTENT,
    TR_AUTH_DECISION_DENY,
} tr_auth_decision_t;

typedef struct {
    char id[65];
    char name[129];
    char platform[33];
    char digest[65];      /* SHA-256(native credential) hex, or empty */
    char cookie[65];      /* SHA-256(browser session cookie) hex, or empty */
    char transport[16];   /* "serve" | "direct" | "unattended" */
    char ip[64];
    char login[129];
    int64_t created_at;
    int64_t last_seen;
    bool unattended;
    bool secure;
    bool legacy_cookie;
} tr_auth_device_t;

typedef struct {
    bool active;
    char id[65];          /* 64-hex handle returned to the browser */
    char code[7];         /* 6 uppercase letters, display-only */
    char name[129];
    char platform[33];
    tr_auth_transport_t transport;
    char ip[64];
    char login[129];
    bool secure;
    int64_t created_at;
    int64_t expires_at;
    tr_auth_decision_t decision;
    char cookie[65];      /* raw cookie retained for delivery, wiped on use */
    char secret[65];      /* raw native credential retained, wiped on use */
    char device_id[65];
    bool delivered;
    pid_t prompt_pid;
} tr_auth_pending_t;

typedef struct {
    bool active;
    tr_auth_transport_t transport;
    char ip[64];
} tr_auth_denied_t;

typedef struct {
    bool active;
    tr_auth_transport_t transport;
    char ip[64];
    int count;
    uint64_t window_ms;
} tr_auth_rate_t;

int tr_prompt_dialog(int argc, char **argv);
bool tr_prompt_available(void);
pid_t tr_prompt_open(const char *name, const char *ip, const char *code, bool allow_trust);

bool tr_direct_tls_init(tr_host_t *host);
void tr_direct_destroy(tr_host_t *host);
void tr_direct_reset_locked(tr_host_t *host);

bool tr_auth_authorize(tr_host_t *host, tailhttp_conn_t *conn, tailhttp_req_t *req,
                       tr_auth_transport_t transport, bool local_status, uint64_t *gen);
bool tr_auth_poll_locked(tr_host_t *host);
void tr_auth_reap_locked(tr_host_t *host);
bool tr_auth_valid_locked(tr_host_t *host, const char *id, tr_auth_transport_t transport,
                          const char *ip);
bool tr_auth_can_offer_locked(tr_host_t *host, const char *id);
void tr_auth_bind_locked(tr_host_t *host, const char *id, const char *sid);
void tr_auth_end_locked(tr_host_t *host, const char *id, const char *sid);
void tr_auth_reset_transport_locked(tr_host_t *host, tr_auth_transport_t transport);

/* Local admin helper used by tr_host_http.c. Handles /api/access* and the
 * legacy /api/direct/credentials aliases (local caller only). */
void tr_host_handle_access_admin(tr_host_t *host, tailhttp_conn_t *conn,
                                 const tailhttp_req_t *req);
int tr_auth_revoke_device_locked(tr_host_t *host, const char *id,
                                 struct tr_session **to_close, int max_close);
bool tr_auth_counts_locked(tr_host_t *host, size_t *pending_out, size_t *devices_out);

/* Compatibility wrappers retained for host/session code. */
bool tr_direct_valid_locked(tr_host_t *host, const char *id, const char *ip);
bool tr_direct_can_offer_locked(tr_host_t *host, const char *id);
void tr_direct_bind_locked(tr_host_t *host, const char *id, const char *sid);
void tr_direct_end_locked(tr_host_t *host, const char *id, const char *sid);

/* Credentials / device store (v2 JSON files trusted-<id>, 0600). */
bool tr_credential_store_device(const tr_auth_device_t *dev);
size_t tr_credential_load_all(tr_auth_device_t *out, size_t cap);
bool tr_credential_find_cookie(const char *cookie_digest, tr_auth_device_t *out);
bool tr_credential_auth(const char *id, const char *secret, tr_auth_device_t *out);
bool tr_credential_remove(const char *id, tr_auth_device_t *removed);
size_t tr_credential_count(void);
bool tr_credential_exists(const char *id);
bool tr_credential_verify(const char *id, const char *secret);
bool tr_credential_store(const char *id, const char *secret, const char *name);
int tr_direct_credentials(const char *revoke);
bool tr_host_generate_random_hex(char *out, size_t bytes);
bool tr_auth_sha256_hex(const char *secret, char out[65]);
int64_t tr_auth_now_sec(void);
