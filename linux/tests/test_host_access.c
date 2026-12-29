#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "host/tr_host_internal.h"
#include "host/tr_host_access.h"
#include "tailhttp/tailhttp.h"
#include "tr_json.h"
#include "tr_settings.h"

#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            exit(1);                                                             \
        }                                                                        \
    } while (0)

static const char kLocalKey[] =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
static const char kTsAuthority[] = "test.tailnet.ts.net";

/* ------------------------------------------------------------------------- */
/* Stubs for host modules not linked into this test                         */
/* ------------------------------------------------------------------------- */

static bool g_trusted_proxy = true;
static bool g_same_user = true;
static int g_teardown_count = 0;
static tr_session_t *g_teardown_sessions[TR_MAX_SESSIONS];
static char g_offer_device_id[TR_HOST_ACCESS_ID_MAX + 1];
static bool g_offer_seen = false;

uint64_t tr_host_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL);
}

bool tr_tailscale_is_trusted_loopback_proxy(const char *peer_ip, uint16_t peer_port,
                                            uint16_t server_port) {
    (void)peer_ip;
    (void)peer_port;
    (void)server_port;
    return g_trusted_proxy;
}

bool tr_loopback_peer_same_user(const char *peer_ip, uint16_t peer_port,
                                uint16_t server_port) {
    (void)peer_ip;
    (void)peer_port;
    (void)server_port;
    return g_same_user;
}

void tr_host_refresh_idle_inhibit_locked(tr_host_t *host) { (void)host; }
bool tr_host_update_idle_state_locked(tr_host_t *host) { (void)host; return false; }
void tr_host_sync_sleep_inhibit(tr_host_t *host) { (void)host; }
void tr_host_wake_reaper(tr_host_t *host) { (void)host; }
void tr_host_sync_direct_mdns(tr_host_t *host) { (void)host; }

bool tr_host_detach_session_locked(tr_host_t *host, tr_session_t *s) {
    for (int i = 0; i < TR_MAX_SESSIONS; ++i) {
        if (host->sessions[i] == s) {
            host->sessions[i] = NULL;
            atomic_store(&s->tearing_down, true);
            atomic_store(&s->connected, false);
            return true;
        }
    }
    return false;
}

void tr_host_teardown_session_resources(tr_session_t *s) {
    CHECK(g_teardown_count < TR_MAX_SESSIONS);
    g_teardown_sessions[g_teardown_count++] = s;
}

int tr_host_generate_direct_token(char *out, size_t cap) {
    if (!out || cap < 33) return -1;
    snprintf(out, cap, "0123456789abcdef0123456789abcdef");
    return 0;
}

bool tr_host_direct_token_matches(const char *candidate, const char *expected) {
    return candidate && expected && strcmp(candidate, expected) == 0;
}

void tr_host_handle_unlock(tr_host_t *host, tailhttp_conn_t *conn,
                           const tailhttp_req_t *req) {
    (void)host; (void)req;
    tailhttp_send_json(conn, 200, "{}", 2, NULL);
}

void tr_host_handle_device(tr_host_t *host, tailhttp_conn_t *conn,
                           const tailhttp_req_t *req, bool is_direct_req) {
    (void)host; (void)req; (void)is_direct_req;
    static const char body[] = "{\"handler\":\"device\",\"viewing\":false}";
    tailhttp_send_json(conn, 200, body, sizeof(body) - 1, NULL);
}

void tr_host_handle_status(tr_host_t *host, tailhttp_conn_t *conn,
                           const tailhttp_req_t *req, bool is_direct_req) {
    (void)host; (void)req; (void)is_direct_req;
    tailhttp_send_json(conn, 200, "{}", 2, NULL);
}

void tr_host_handle_peers(tr_host_t *host, tailhttp_conn_t *conn, const tailhttp_req_t *req) {
    (void)host; (void)req;
    tailhttp_send_json(conn, 200, "{}", 2, NULL);
}

void tr_host_handle_update_install(tr_host_t *host, tailhttp_conn_t *conn) {
    (void)host;
    tailhttp_send_json(conn, 200, "{}", 2, NULL);
}

void tr_host_handle_wake(tr_host_t *host, tailhttp_conn_t *conn,
                         const tailhttp_req_t *req, bool is_direct_req, bool local) {
    (void)host; (void)req; (void)is_direct_req; (void)local;
    tailhttp_send_json(conn, 200, "{}", 2, NULL);
}

void tr_host_handle_control_state(tr_host_t *host, tailhttp_conn_t *conn,
                                  const tailhttp_req_t *req, bool is_direct_req) {
    (void)host; (void)req; (void)is_direct_req;
    tailhttp_send_json(conn, 200, "{\"viewing\":false}", 17, NULL);
}

void tr_host_handle_offer(tr_host_t *host, tailhttp_conn_t *conn, const tailhttp_req_t *req,
                          bool is_direct_req, uint64_t offer_direct_gen,
                          const char *device_id) {
    (void)host; (void)req; (void)is_direct_req; (void)offer_direct_gen;
    g_offer_seen = true;
    snprintf(g_offer_device_id, sizeof(g_offer_device_id), "%s", device_id ? device_id : "");
    tailhttp_send_json(conn, 200, "{\"sessionID\":\"sid\"}", 20, NULL);
}

void tr_host_handle_session_routes(tr_host_t *host, tailhttp_conn_t *conn,
                                   const tailhttp_req_t *req, bool is_direct_req) {
    (void)host; (void)req; (void)is_direct_req;
    tailhttp_send_json(conn, 200, "{}", 2, NULL);
}

void tr_host_handle_displays(tr_host_t *host, tailhttp_conn_t *conn,
                             const tailhttp_req_t *req) {
    (void)host; (void)req;
    tailhttp_send_json(conn, 200, "{}", 2, NULL);
}

void tr_host_handle_drop_target(tr_host_t *host, tailhttp_conn_t *conn,
                                const tailhttp_req_t *req) {
    (void)host; (void)req;
    tailhttp_send_json(conn, 200, "{}", 2, NULL);
}

void tr_host_handle_clipboard(tr_host_t *host, tailhttp_conn_t *conn,
                              const tailhttp_req_t *req) {
    (void)host; (void)req;
    tailhttp_send_json(conn, 200, "{}", 2, NULL);
}

void tr_host_handle_upload(tr_host_t *host, tailhttp_conn_t *conn,
                           const tailhttp_req_t *req) {
    (void)host; (void)req;
    tailhttp_send_json(conn, 200, "{}", 2, NULL);
}

void tr_host_handle_index_html(tr_host_t *host, tailhttp_conn_t *conn,
                               const tailhttp_req_t *req, bool is_direct_req,
                               bool inline_status, const char *extra_headers) {
    (void)host; (void)req; (void)is_direct_req; (void)inline_status;
    static const char html[] = "<html><body>tailremote-index</body></html>";
    tailhttp_send_bytes(conn, 200, "text/html; charset=utf-8", html, sizeof(html) - 1,
                        extra_headers);
}

void tr_transfer_download(tr_transfer_t *t, tailhttp_conn_t *conn,
                          const tailhttp_req_t *req) {
    (void)t; (void)req;
    tailhttp_send_json(conn, 200, "{}", 2, NULL);
}

void tr_transfer_clipboard_begin(tr_transfer_t *t) { (void)t; }
void tr_transfer_clipboard_suppress(tr_transfer_t *t) { (void)t; }

/* ------------------------------------------------------------------------- */
/* HTTP test harness                                                         */
/* ------------------------------------------------------------------------- */

typedef struct {
    tr_host_t *host;
    tr_ts_peer_t peers[2];
    char root[PATH_MAX];
} test_env_t;

typedef struct {
    int status;
    char headers[8192];
    char body[262144];
    size_t body_len;
} http_resp_t;

static size_t g_req_bytes;

static void http_roundtrip(uint16_t port, const char *req, http_resp_t *resp) {
    memset(resp, 0, sizeof(*resp));
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    CHECK(inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) == 1);
    CHECK(connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    size_t len = strlen(req);
    size_t sent = 0;
    while (sent < len) {
        ssize_t w = send(fd, req + sent, len - sent, 0);
        if (w < 0) {
            if (errno == EINTR) continue;
            CHECK(false);
        }
        sent += (size_t)w;
    }
    static char raw[300000];
    size_t n = 0;
    while (n < sizeof(raw) - 1) {
        ssize_t r = recv(fd, raw + n, sizeof(raw) - 1 - n, 0);
        if (r == 0) break;
        if (r < 0) {
            if (errno == EINTR) continue;
            break;
        }
        n += (size_t)r;
    }
    close(fd);
    raw[n] = '\0';
    g_req_bytes = n;
    const char *hdr_end = strstr(raw, "\r\n\r\n");
    CHECK(hdr_end != NULL);
    const char *sp = strchr(raw, ' ');
    CHECK(sp != NULL);
    resp->status = atoi(sp + 1);
    size_t hdr_len = (size_t)(hdr_end - raw);
    size_t copy = hdr_len < sizeof(resp->headers) - 1 ? hdr_len : sizeof(resp->headers) - 1;
    memcpy(resp->headers, raw, copy);
    resp->headers[copy] = '\0';
    const char *body = hdr_end + 4;
    size_t body_len = n - (size_t)(body - raw);
    if (body_len >= sizeof(resp->body)) body_len = sizeof(resp->body) - 1;
    memcpy(resp->body, body, body_len);
    resp->body[body_len] = '\0';
    resp->body_len = body_len;
}

static void remote_request(char *out, size_t cap, const char *method, const char *path,
                           const char *xff, const char *ua, const char *login,
                           const char *name, const char *cookie, bool accept_html,
                           const char *body) {
    char accept_hdr[64] = "";
    if (accept_html) snprintf(accept_hdr, sizeof(accept_hdr), "Accept: text/html\r\n");
    char login_hdr[192] = "";
    if (login && login[0]) {
        snprintf(login_hdr, sizeof(login_hdr), "Tailscale-User-Login: %s\r\n", login);
    }
    char name_hdr[192] = "";
    if (name && name[0]) {
        snprintf(name_hdr, sizeof(name_hdr), "Tailscale-User-Name: %s\r\n", name);
    }
    char cookie_hdr[320] = "";
    if (cookie && cookie[0]) snprintf(cookie_hdr, sizeof(cookie_hdr), "Cookie: %s\r\n", cookie);
    char origin_hdr[96] = "";
    bool state_change = strcmp(method, "POST") == 0 || strcmp(method, "PUT") == 0 ||
                        strcmp(method, "DELETE") == 0 || strcmp(method, "PATCH") == 0;
    if (state_change) {
        snprintf(origin_hdr, sizeof(origin_hdr), "Origin: https://%s\r\n", kTsAuthority);
    }
    size_t blen = body ? strlen(body) : 0;
    int n = snprintf(out, cap,
                     "%s %s HTTP/1.1\r\n"
                     "Host: %s\r\n"
                     "X-Forwarded-For: %s\r\n"
                     "User-Agent: %s\r\n"
                     "%s%s%s%s%s"
                     "Connection: close\r\n"
                     "Content-Length: %zu\r\n"
                     "\r\n"
                     "%s",
                     method, path, kTsAuthority, xff, ua,
                     accept_hdr, login_hdr, name_hdr, cookie_hdr, origin_hdr,
                     blen, body ? body : "");
    CHECK(n > 0 && (size_t)n < cap);
}

static void local_request(char *out, size_t cap, uint16_t port, const char *method,
                          const char *path, const char *cookie, const char *body) {
    char cookie_hdr[320] = "";
    if (cookie && cookie[0]) snprintf(cookie_hdr, sizeof(cookie_hdr), "Cookie: %s\r\n", cookie);
    bool state_change = strcmp(method, "POST") == 0 || strcmp(method, "PUT") == 0 ||
                        strcmp(method, "DELETE") == 0 || strcmp(method, "PATCH") == 0;
    char origin_hdr[128] = "";
    if (state_change) {
        snprintf(origin_hdr, sizeof(origin_hdr), "Origin: http://127.0.0.1:%u\r\n",
                 (unsigned)port);
    }
    size_t blen = body ? strlen(body) : 0;
    int n = snprintf(out, cap,
                     "%s %s HTTP/1.1\r\n"
                     "Host: 127.0.0.1:%u\r\n"
                     "X-TailRemote-Local: %s\r\n"
                     "%s%s"
                     "Connection: close\r\n"
                     "Content-Length: %zu\r\n"
                     "\r\n"
                     "%s",
                     method, path, (unsigned)port, kLocalKey, origin_hdr, cookie_hdr,
                     blen, body ? body : "");
    CHECK(n > 0 && (size_t)n < cap);
}

static void do_remote(const test_env_t *e, const char *method, const char *path,
                      const char *xff, const char *ua, const char *login,
                      const char *name, const char *cookie, bool accept_html,
                      const char *body, http_resp_t *resp) {
    char req[8192];
    remote_request(req, sizeof(req), method, path, xff, ua, login, name, cookie,
                   accept_html, body);
    http_roundtrip(tailhttp_port(e->host->http), req, resp);
}

#if TAILREMOTE_DEVICE_APPROVAL
/* Remote POST with caller-controlled Origin / Sec-Fetch-Site header lines so
 * tests can exercise absent, empty, mismatched, and fallback cases. Pass NULL
 * for absent, or a complete "Header-Name: value\r\n" line. */
static void do_remote_post_headers(const test_env_t *e, const char *path, const char *xff,
                                   const char *cookie_pair, const char *origin_hdr,
                                   const char *sfs_hdr, const char *body,
                                   http_resp_t *resp) {
    char req[8192];
    char cookie_hdr[384] = "";
    if (cookie_pair && cookie_pair[0]) {
        snprintf(cookie_hdr, sizeof(cookie_hdr), "Cookie: %s\r\n", cookie_pair);
    }
    size_t blen = body ? strlen(body) : 0;
    int n = snprintf(req, sizeof(req),
                     "POST %s HTTP/1.1\r\n"
                     "Host: %s\r\n"
                     "X-Forwarded-For: %s\r\n"
                     "User-Agent: OriginTest/1.0\r\n"
                     "Tailscale-User-Login: alice@example.com\r\n"
                     "Tailscale-User-Name: Alice\r\n"
                     "%s%s%s"
                     "Connection: close\r\n"
                     "Content-Length: %zu\r\n"
                     "\r\n%s",
                     path, kTsAuthority, xff, cookie_hdr,
                     origin_hdr ? origin_hdr : "", sfs_hdr ? sfs_hdr : "",
                     blen, body ? body : "");
    CHECK(n > 0 && (size_t)n < sizeof(req));
    http_roundtrip(tailhttp_port(e->host->http), req, resp);
}
#endif

static void do_local(const test_env_t *e, const char *method, const char *path,
                     const char *cookie, const char *body, http_resp_t *resp) {
    char req[4096];
    local_request(req, sizeof(req), tailhttp_port(e->host->http), method, path, cookie, body);
    http_roundtrip(tailhttp_port(e->host->http), req, resp);
}

static void do_loopback_no_key(const test_env_t *e, const char *method, const char *path,
                               const char *body, http_resp_t *resp) {
    char req[4096];
    uint16_t port = tailhttp_port(e->host->http);
    bool state_change = strcmp(method, "POST") == 0 || strcmp(method, "PUT") == 0 ||
                        strcmp(method, "DELETE") == 0 || strcmp(method, "PATCH") == 0;
    char origin_hdr[128] = "";
    if (state_change) {
        snprintf(origin_hdr, sizeof(origin_hdr), "Origin: http://127.0.0.1:%u\r\n",
                 (unsigned)port);
    }
    size_t blen = body ? strlen(body) : 0;
    int n = snprintf(req, sizeof(req),
                     "%s %s HTTP/1.1\r\n"
                     "Host: 127.0.0.1:%u\r\n"
                     "%s"
                     "Connection: close\r\n"
                     "Content-Length: %zu\r\n"
                     "\r\n"
                     "%s",
                     method, path, (unsigned)port, origin_hdr, blen, body ? body : "");
    CHECK(n > 0 && (size_t)n < sizeof(req));
    http_roundtrip(port, req, resp);
}

static void env_start_with_mode(test_env_t *e, bool direct_mode) {
    memset(e, 0, sizeof(*e));
    tr_host_access_test_clear_live_self_ips();
    char tmpl[] = "/tmp/tr-host-access-XXXXXX";
    char *root = mkdtemp(tmpl);
    CHECK(root != NULL);
    snprintf(e->root, sizeof(e->root), "%s", root);
    CHECK(setenv("XDG_CONFIG_HOME", e->root, 1) == 0);
    unsetenv("TAILREMOTE_ACCESS_PATH");
    unsetenv("TAILREMOTE_SETTINGS_PATH");

    tr_host_t *h = (tr_host_t *)calloc(1, sizeof(*h));
    CHECK(h != NULL);
    h->cfg.port = 0;
    h->cfg.https_port = 7443;
    h->cfg.direct_mode = direct_mode;
    h->cfg.headless = false;
    snprintf(h->hostname, sizeof(h->hostname), "test-host");
    snprintf(h->local_key, sizeof(h->local_key), "%s", kLocalKey);
    snprintf(h->direct_token, sizeof(h->direct_token), "0123456789abcdef0123456789abcdef");
    CHECK(pthread_mutex_init(&h->mu, NULL) == 0);
    CHECK(pthread_mutex_init(&h->direct_ctrl_mu, NULL) == 0);
    CHECK(pthread_mutex_init(&h->vdisp_mu, NULL) == 0);
    CHECK(pthread_mutex_init(&h->sleep_inhibit_mu, NULL) == 0);
    CHECK(pthread_mutex_init(&h->reaper_mu, NULL) == 0);
    snprintf(h->ts.url, sizeof(h->ts.url), "https://%s", kTsAuthority);
    h->ts.running = true;
    snprintf(h->ts.ipv4, sizeof(h->ts.ipv4), "100.64.0.1");
    snprintf(h->ts.ipv6, sizeof(h->ts.ipv6), "fd7a:115c:a1e0::1");
    static const char *const kDefaultSelfIps[] = {"100.64.0.1", "fd7a:115c:a1e0::1"};
    tr_host_access_test_set_live_self_ips(true, kDefaultSelfIps,
                                           sizeof(kDefaultSelfIps) / sizeof(kDefaultSelfIps[0]));
    memset(e->peers, 0, sizeof(e->peers));
    snprintf(e->peers[0].ipv4, sizeof(e->peers[0].ipv4), "100.64.0.5");
    snprintf(e->peers[0].dns, sizeof(e->peers[0].dns), "browser.tailnet.ts.net");
    h->ts.peers = e->peers;
    h->ts.peer_count = 1;
    CHECK(tr_host_access_init(h));
    CHECK(tr_host_start_http(h) == 0);
    e->host = h;
}

static void env_start(test_env_t *e) {
    env_start_with_mode(e, false);
}

static void env_stop(test_env_t *e) {
    tr_host_t *h = e->host;
    char access_path[PATH_MAX] = {0};
    bool have_path = tr_settings_access_path(access_path, sizeof(access_path));
    if (h->http) {
        tailhttp_destroy(h->http);
        h->http = NULL;
    }
    tr_host_access_test_clear_live_self_ips();
    tr_host_access_destroy(h);
    pthread_mutex_destroy(&h->reaper_mu);
    pthread_mutex_destroy(&h->sleep_inhibit_mu);
    pthread_mutex_destroy(&h->vdisp_mu);
    pthread_mutex_destroy(&h->direct_ctrl_mu);
    pthread_mutex_destroy(&h->mu);
    free(h);
    e->host = NULL;
    if (have_path) {
        (void)unlink(access_path);
        char lock_path[PATH_MAX];
        snprintf(lock_path, sizeof(lock_path), "%s.lock", access_path);
        (void)unlink(lock_path);
    }
    char cfg_dir[PATH_MAX];
    snprintf(cfg_dir, sizeof(cfg_dir), "%s/tailremote", e->root);
    (void)rmdir(cfg_dir);
    (void)rmdir(e->root);
}

/* ------------------------------------------------------------------------- */
/* JSON / cookie helpers                                                     */
/* ------------------------------------------------------------------------- */

static tr_jv_t *parse_json(const http_resp_t *r) {
    tr_jv_t *root = tr_json_parse(r->body, r->body_len);
    CHECK(tr_jv_is_obj(root));
    return root;
}

static void admin_get(const test_env_t *e, http_resp_t *r) {
    do_local(e, "GET", "/api/access", NULL, NULL, r);
    CHECK(r->status == 200);
}

static void admin_post(const test_env_t *e, const char *path, http_resp_t *r) {
    do_local(e, "POST", path, NULL, NULL, r);
}

static void check_no_store(const http_resp_t *r) {
    CHECK(strstr(r->headers, "Cache-Control: no-store") != NULL);
}

#if TAILREMOTE_DEVICE_APPROVAL

static void extract_cookie(const http_resp_t *r, const char *name, char *out, size_t cap) {
    out[0] = '\0';
    char needle[96];
    snprintf(needle, sizeof(needle), "Set-Cookie: %s=", name);
    const char *p = strstr(r->headers, needle);
    if (!p) return;
    p += strlen(needle);
    const char *end = p;
    while (*end && *end != ';' && *end != '\r' && *end != '\n') end++;
    size_t n = (size_t)(end - p);
    if (n >= cap) n = cap - 1;
    memcpy(out, p, n);
    out[n] = '\0';
}

static bool is_hex_len(const char *s, size_t len) {
    if (!s || strlen(s) != len) return false;
    for (size_t i = 0; i < len; ++i) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

static bool is_pairing_code(const char *s) {
    if (!s || strlen(s) != TR_HOST_ACCESS_PAIRING_CODE_LEN) return false;
    for (size_t i = 0; i < TR_HOST_ACCESS_PAIRING_CODE_LEN; ++i) {
        char c = s[i];
        if (c < 'A' || c > 'Z' || c == 'I' || c == 'O') return false;
    }
    return true;
}

static void extract_wait_pairing_code(const http_resp_t *r, char *out, size_t cap) {
    out[0] = '\0';
    const char *prefix = "Pairing code: ";
    const char *p = strstr(r->body, prefix);
    if (!p) return;
    p += strlen(prefix);
    while (*p == '<') {
        const char *close = strchr(p, '>');
        if (!close) return;
        p = close + 1;
    }
    size_t n = 0;
    while (n + 1 < cap && p[n] >= 'A' && p[n] <= 'Z') {
        out[n] = p[n];
        n++;
    }
    out[n] = '\0';
}

static void check_device_cookie_cleared(const http_resp_t *r) {
    char needle[192];
    snprintf(needle, sizeof(needle),
             "Set-Cookie: %s=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0",
             TR_HOST_ACCESS_DEVICE_COOKIE);
    CHECK(strstr(r->headers, needle) != NULL);
}

static void first_pairing(const test_env_t *e, const char *xff, const char *ua,
                          const char *login, const char *name, char *token,
                          size_t token_cap, char *code, size_t code_cap,
                          http_resp_t *r) {
    do_remote(e, "GET", "/", xff, ua, login, name, NULL, true, NULL, r);
    CHECK(r->status == 200);
    check_no_store(r);
    extract_cookie(r, TR_HOST_ACCESS_DEVICE_COOKIE, token, token_cap);
    CHECK(is_hex_len(token, 64));
    extract_wait_pairing_code(r, code, code_cap);
    CHECK(is_pairing_code(code));
    char expect[320];
    snprintf(expect, sizeof(expect),
             "Set-Cookie: %s=%s; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=%d",
             TR_HOST_ACCESS_DEVICE_COOKIE, token, TR_HOST_ACCESS_DEVICE_COOKIE_MAX_AGE);
    CHECK(strstr(r->headers, expect) != NULL);
    CHECK(strstr(r->headers, "Domain=") == NULL);
    CHECK(strstr(r->body, token) == NULL);
}

static size_t read_file(const char *path, char *buf, size_t cap) {
    FILE *fp = fopen(path, "rb");
    CHECK(fp != NULL);
    size_t n = fread(buf, 1, cap - 1, fp);
    fclose(fp);
    buf[n] = '\0';
    return n;
}

static bool access_json_fresh(const test_env_t *e, http_resp_t *r, tr_jv_t **out) {
    admin_get(e, r);
    check_no_store(r);
    *out = parse_json(r);
    CHECK(tr_jv_bool(tr_jv_get(*out, "enabled"), false));
    CHECK(tr_jv_is_arr(tr_jv_get(*out, "pending")));
    CHECK(tr_jv_is_arr(tr_jv_get(*out, "devices")));
    return true;
}

static void check_no_secret_fields(const http_resp_t *r) {
    CHECK(strstr(r->body, "tokenHash") == NULL);
    CHECK(strstr(r->body, "\"token\"") == NULL);
    CHECK(strstr(r->body, "\"secret\"") == NULL);
}

static void set_status_self_ips(const test_env_t *e, const char *v4, const char *v6) {
    tr_host_t *h = e->host;
    pthread_mutex_lock(&h->mu);
    snprintf(h->ts.ipv4, sizeof(h->ts.ipv4), "%s", v4 ? v4 : "");
    snprintf(h->ts.ipv6, sizeof(h->ts.ipv6), "%s", v6 ? v6 : "");
    pthread_mutex_unlock(&h->mu);
}

#endif /* TAILREMOTE_DEVICE_APPROVAL */

/* ------------------------------------------------------------------------- */
/* Tests                                                                     */
/* ------------------------------------------------------------------------- */

static void check_sha256_vectors(void) {
    char hex[65];
    CHECK(tr_host_access_sha256_hex("abc", 3, hex));
    CHECK(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);
    CHECK(tr_host_access_sha256_hex("", 0, hex));
    CHECK(strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0);
}

static void test_local_transport_requires_same_uid_and_key(void) {
    test_env_t e;
    env_start(&e);
    http_resp_t r;

    /* A loopback request is not local unless both the peer socket UID and the
     * local key match. */
    uint16_t port = tailhttp_port(e.host->http);
    tailhttp_req_t req;
    memset(&req, 0, sizeof(req));
    snprintf(req.peer_ip, sizeof(req.peer_ip), "127.0.0.1");
    req.peer_port = 40000;
    snprintf(req.method, sizeof(req.method), "GET");
    snprintf(req.path, sizeof(req.path), "/api/status");
    char host_name[] = "Host";
    char key_name[] = TR_LOCAL_KEY_HEADER;
    char host_hdr[64];
    char key_val[TR_LOCAL_KEY_HEX_LEN + 1];
    snprintf(host_hdr, sizeof(host_hdr), "127.0.0.1:%u", (unsigned)port);
    snprintf(key_val, sizeof(key_val), "%s", kLocalKey);
    req.headers[0].name = host_name;
    req.headers[0].value = host_hdr;
    req.headers[1].name = key_name;
    req.headers[1].value = key_val;
    req.header_count = 2;
    g_same_user = true;
    CHECK(tr_host_is_local_request(e.host, &req, false));
    g_same_user = false;
    CHECK(!tr_host_is_local_request(e.host, &req, false));
    g_same_user = true;

    /* Raw loopback without the local key must not be treated as local on any
     * management or data route. */
    struct {
        const char *method;
        const char *path;
        const char *body;
    } endpoints[] = {
        { "GET",  "/api/access", NULL },
        { "POST", "/api/access/pending/0123456789abcdef0123456789abcdef/approve", NULL },
        { "POST", "/api/embedded-cursor", "{\"enabled\":true}" },
        { "POST", "/api/scroll-direction", "{\"direction\":\"natural\"}" },
        { "POST", "/api/direct", "{\"enabled\":false}" },
        { "GET",  "/api/status", NULL },
        { "POST", "/api/offer", "{}" },
        { "GET",  "/api/sessions/test-session", NULL },
        { "GET",  "/app.js", NULL },
        { "GET",  "/", NULL },
    };
    g_offer_seen = false;
    for (size_t i = 0; i < sizeof(endpoints) / sizeof(endpoints[0]); ++i) {
        do_loopback_no_key(&e, endpoints[i].method, endpoints[i].path,
                           endpoints[i].body, &r);
        CHECK(r.status == 403);
    }
    CHECK(!g_offer_seen);

    /* A loopback peer owned by another UID is rejected even with a valid key. */
    g_same_user = false;
    do_local(&e, "GET", "/api/status", NULL, NULL, &r);
    CHECK(r.status == 403);
    do_local(&e, "GET", "/api/access", NULL, NULL, &r);
    CHECK(r.status == 403);
    do_local(&e, "POST", "/api/embedded-cursor", NULL, "{\"enabled\":true}", &r);
    CHECK(r.status == 403);
    g_same_user = true;
    do_local(&e, "GET", "/api/status", NULL, NULL, &r);
    CHECK(r.status == 200);

    /* Trusted Tailscale Serve proxy sockets must remain root-owned; a
     * non-root loopback client posing with XFF must not reach remote routes. */
    g_trusted_proxy = false;
    do_remote(&e, "GET", TR_HOST_ACCESS_CLAIM_PATH, "100.64.0.5", "Agent/1.0",
              NULL, NULL, NULL, false, NULL, &r);
    CHECK(r.status == 403);
    g_trusted_proxy = true;
    do_remote(&e, "GET", TR_HOST_ACCESS_CLAIM_PATH, "100.64.0.5", "Agent/1.0",
              NULL, NULL, NULL, false, NULL, &r);
    CHECK(r.status == 404);

    env_stop(&e);
}

#if TAILREMOTE_DEVICE_APPROVAL

static void test_preissued_pairing_flow(void) {
    test_env_t e;
    env_start(&e);
    tr_host_t *host = e.host;
    http_resp_t r;
    tr_jv_t *root = NULL;
    char path[192];

    CHECK(tr_host_access_gate_applies(host, false, false));
    CHECK(!tr_host_access_gate_applies(host, true, false));
    CHECK(!tr_host_access_gate_applies(host, false, true));

    /* Local-key API access is never gated. */
    do_local(&e, "GET", "/api/device", NULL, NULL, &r);
    CHECK(r.status == 200);
    CHECK(strstr(r.body, "\"handler\":\"device\"") != NULL);

    /* First visit sets the durable tr_device cookie, creates a pending request
     * and renders the pairing code on the waiting page. */
    char code_a[TR_HOST_ACCESS_PAIRING_CODE_LEN + 1] = {0};
    char token_a[129] = {0};
    first_pairing(&e, "100.64.0.5", "BrowserAgent/1.0", "alice@example.com", "Alice",
                  token_a, sizeof(token_a), code_a, sizeof(code_a), &r);
    CHECK(strstr(r.body, "/api/access/claim") != NULL);
    CHECK(strstr(r.body, "tailremote-index") == NULL);
    CHECK(strstr(r.body, "Pairing code:") != NULL);
    CHECK(strstr(r.body, "tr_pending") == NULL);
    CHECK(strstr(r.headers, "Set-Cookie: tr_pending=") == NULL);
    char cookie_a[256];
    snprintf(cookie_a, sizeof(cookie_a), "%s=%s",
             TR_HOST_ACCESS_DEVICE_COOKIE, token_a);

    /* Pre-approval token is inactive: API, offer and session routes return 401
     * authRequired and keep the pre-issued cookie. */
    do_remote(&e, "GET", "/api/device", "100.64.0.5", "BrowserAgent/1.0",
              "alice@example.com", "Alice", cookie_a, false, NULL, &r);
    CHECK(r.status == 401);
    check_no_store(&r);
    CHECK(strstr(r.body, "\"authRequired\":true") != NULL);
    CHECK(strstr(r.body, code_a) == NULL);
    check_no_secret_fields(&r);
    CHECK(strstr(r.headers, "Set-Cookie: tr_device=") == NULL);

    g_offer_seen = false;
    do_remote(&e, "POST", "/api/offer", "100.64.0.5", "BrowserAgent/1.0",
              "alice@example.com", "Alice", cookie_a, false,
              "{\"sdp\":\"x\",\"displayId\":\"D1\",\"clientId\":\"c1\"}", &r);
    CHECK(r.status == 401);
    check_no_store(&r);
    CHECK(!g_offer_seen);

    do_remote(&e, "GET", "/api/sessions/abc", "100.64.0.5", "BrowserAgent/1.0",
              "alice@example.com", "Alice", cookie_a, false, NULL, &r);
    CHECK(r.status == 401);
    check_no_store(&r);

    /* Remote admin routes stay local-key-only even with the pre-issued token. */
    do_remote(&e, "GET", "/api/access", "100.64.0.5", "BrowserAgent/1.0",
              "alice@example.com", "Alice", cookie_a, false, NULL, &r);
    CHECK(r.status == 403);
    check_no_store(&r);
    CHECK(strstr(r.body, "Local access required") != NULL);
    CHECK(strstr(r.body, code_a) == NULL);

    /* Claim identifies the pending state by the tr_device token hash. */
    do_remote(&e, "GET", TR_HOST_ACCESS_CLAIM_PATH, "100.64.0.5", "BrowserAgent/1.0",
              "alice@example.com", "Alice", cookie_a, false, NULL, &r);
    CHECK(r.status == 200);
    check_no_store(&r);
    tr_jv_t *claim = parse_json(&r);
    CHECK(strcmp(tr_jv_str(tr_jv_get(claim, "state"), ""), "pending") == 0);
    CHECK(tr_jv_i64(tr_jv_get(claim, "expiresAt"), 0) > 0);
    CHECK(strcmp(tr_jv_str(tr_jv_get(claim, "code"), ""), code_a) == 0);
    CHECK(is_pairing_code(tr_jv_str(tr_jv_get(claim, "code"), "")));
    CHECK(tr_jv_get(claim, "token") == NULL);
    CHECK(tr_jv_get(claim, "tokenHash") == NULL);
    CHECK(strstr(r.body, token_a) == NULL);
    check_no_secret_fields(&r);
    CHECK(strstr(r.headers, "Set-Cookie:") == NULL);
    tr_json_free(claim);

    /* Admin GET exposes the pairing code on pending requests, with no secret. */
    CHECK(access_json_fresh(&e, &r, &root));
    CHECK(tr_jv_len(tr_jv_get(root, "pending")) == 1);
    CHECK(tr_jv_len(tr_jv_get(root, "devices")) == 0);
    const tr_jv_t *pend = tr_jv_at(tr_jv_get(root, "pending"), 0);
    const tr_jv_t *devices = tr_jv_get(root, "devices");
    const char *pending_id_a = tr_jv_str(tr_jv_get(pend, "id"), "");
    CHECK(is_hex_len(pending_id_a, 32));
    CHECK(strcmp(tr_jv_str(tr_jv_get(pend, "code"), ""), code_a) == 0);
    CHECK(strcmp(tr_jv_str(tr_jv_get(pend, "login"), ""), "alice@example.com") == 0);
    CHECK(strcmp(tr_jv_str(tr_jv_get(pend, "name"), ""), "Alice") == 0);
    CHECK(strcmp(tr_jv_str(tr_jv_get(pend, "peer"), ""), "browser.tailnet.ts.net") == 0);
    CHECK(strcmp(tr_jv_str(tr_jv_get(pend, "ip"), ""), "100.64.0.5") == 0);
    CHECK(strcmp(tr_jv_str(tr_jv_get(pend, "userAgent"), ""), "BrowserAgent/1.0") == 0);
    int64_t pending_created = tr_jv_i64(tr_jv_get(pend, "createdAt"), 0);
    int64_t pending_expires = tr_jv_i64(tr_jv_get(pend, "expiresAt"), 0);
    CHECK(pending_created > 0);
    CHECK(pending_expires - pending_created == TR_HOST_ACCESS_PENDING_TTL_SEC);
    CHECK(tr_jv_get(pend, "token") == NULL);
    CHECK(tr_jv_get(pend, "tokenHash") == NULL);
    CHECK(tr_jv_get(pend, "secret") == NULL);
    check_no_secret_fields(&r);
    CHECK(strstr(r.body, token_a) == NULL);
    char pending_id_a_copy[TR_HOST_ACCESS_ID_MAX + 1];
    snprintf(pending_id_a_copy, sizeof(pending_id_a_copy), "%s", pending_id_a);
    tr_json_free(root);

    /* Reload with the same token reuses its pending/code and does not reset
     * the durable cookie. */
    do_remote(&e, "GET", "/", "100.64.0.5", "BrowserAgent/1.0",
              "alice@example.com", "Alice", cookie_a, true, NULL, &r);
    CHECK(r.status == 200);
    check_no_store(&r);
    char code_a_reload[TR_HOST_ACCESS_PAIRING_CODE_LEN + 1];
    extract_wait_pairing_code(&r, code_a_reload, sizeof(code_a_reload));
    CHECK(is_pairing_code(code_a_reload));
    CHECK(strcmp(code_a_reload, code_a) == 0);
    CHECK(strstr(r.headers, "Set-Cookie: tr_device=") == NULL);
    CHECK(strstr(r.body, token_a) == NULL);
    root = NULL;
    CHECK(access_json_fresh(&e, &r, &root));
    CHECK(tr_jv_len(tr_jv_get(root, "pending")) == 1);
    pend = tr_jv_at(tr_jv_get(root, "pending"), 0);
    CHECK(strcmp(tr_jv_str(tr_jv_get(pend, "id"), ""), pending_id_a_copy) == 0);
    CHECK(strcmp(tr_jv_str(tr_jv_get(pend, "code"), ""), code_a) == 0);
    tr_json_free(root);

    /* A distinct browser with the same IP and User-Agent gets a separate
     * durable cookie, pending request and pairing code. */
    char token_b[129] = {0};
    char code_b[TR_HOST_ACCESS_PAIRING_CODE_LEN + 1] = {0};
    first_pairing(&e, "100.64.0.5", "BrowserAgent/1.0", "alice@example.com", "Alice",
                  token_b, sizeof(token_b), code_b, sizeof(code_b), &r);
    CHECK(strcmp(token_b, token_a) != 0);
    CHECK(strcmp(code_b, code_a) != 0);
    CHECK(strstr(r.body, code_a) == NULL);
    char cookie_b[256];
    snprintf(cookie_b, sizeof(cookie_b), "%s=%s",
             TR_HOST_ACCESS_DEVICE_COOKIE, token_b);
    CHECK(access_json_fresh(&e, &r, &root));
    CHECK(tr_jv_len(tr_jv_get(root, "pending")) == 2);
    CHECK(tr_jv_len(tr_jv_get(root, "devices")) == 0);
    tr_json_free(root);

    /* Each browser sees only its own code. */
    do_remote(&e, "GET", TR_HOST_ACCESS_CLAIM_PATH, "100.64.0.5", "BrowserAgent/1.0",
              "alice@example.com", "Alice", cookie_a, false, NULL, &r);
    CHECK(r.status == 200);
    check_no_store(&r);
    claim = parse_json(&r);
    CHECK(strcmp(tr_jv_str(tr_jv_get(claim, "code"), ""), code_a) == 0);
    CHECK(strstr(r.body, code_b) == NULL);
    tr_json_free(claim);
    do_remote(&e, "GET", "/", "100.64.0.5", "BrowserAgent/1.0",
              "alice@example.com", "Alice", cookie_a, true, NULL, &r);
    CHECK(r.status == 200);
    check_no_store(&r);
    extract_wait_pairing_code(&r, code_a_reload, sizeof(code_a_reload));
    CHECK(strcmp(code_a_reload, code_a) == 0);
    CHECK(strstr(r.body, code_b) == NULL);
    CHECK(strstr(r.body, token_b) == NULL);

    do_remote(&e, "GET", TR_HOST_ACCESS_CLAIM_PATH, "100.64.0.5", "BrowserAgent/1.0",
              "alice@example.com", "Alice", cookie_b, false, NULL, &r);
    CHECK(r.status == 200);
    check_no_store(&r);
    claim = parse_json(&r);
    CHECK(strcmp(tr_jv_str(tr_jv_get(claim, "state"), ""), "pending") == 0);
    CHECK(strcmp(tr_jv_str(tr_jv_get(claim, "code"), ""), code_b) == 0);
    CHECK(strstr(r.body, code_a) == NULL);
    tr_json_free(claim);

    /* The pairing code is visual only: it is not a device cookie, pending
     * cookie, or admin identifier. */
    char code_cookie[128];
    snprintf(code_cookie, sizeof(code_cookie), "%s=%s",
             TR_HOST_ACCESS_DEVICE_COOKIE, code_b);
    do_remote(&e, "GET", "/api/device", "100.64.0.5", "BrowserAgent/1.0",
              "alice@example.com", "Alice", code_cookie, false, NULL, &r);
    CHECK(r.status == 401);
    check_no_store(&r);
    CHECK(strstr(r.body, "\"handler\":\"device\"") == NULL);
    CHECK(strstr(r.body, "\"authRequired\":true") != NULL);
    check_device_cookie_cleared(&r);

    char code_pending_cookie[128];
    snprintf(code_pending_cookie, sizeof(code_pending_cookie), "tr_pending=%s", code_b);
    do_remote(&e, "GET", TR_HOST_ACCESS_CLAIM_PATH, "100.64.0.5", "BrowserAgent/1.0",
              "alice@example.com", "Alice", code_pending_cookie, false, NULL, &r);
    CHECK(r.status == 404);
    check_no_store(&r);
    claim = parse_json(&r);
    CHECK(strcmp(tr_jv_str(tr_jv_get(claim, "state"), ""), "missing") == 0);
    CHECK(tr_jv_get(claim, "code") == NULL);
    CHECK(strstr(r.body, code_b) == NULL);
    tr_json_free(claim);

    snprintf(path, sizeof(path), "/api/access/pending/%s/approve", code_b);
    admin_post(&e, path, &r);
    CHECK(r.status == 404);
    check_no_store(&r);
    snprintf(path, sizeof(path), "/api/access/devices/%s/revoke", code_b);
    admin_post(&e, path, &r);
    CHECK(r.status == 404);
    check_no_store(&r);

    /* Approve A: the same token hash is activated in access.json, the pending
     * request disappears and the device appears immediately. */
    snprintf(path, sizeof(path), "/api/access/pending/%s/approve", pending_id_a_copy);
    admin_post(&e, path, &r);
    CHECK(r.status == 200);
    check_no_store(&r);
    CHECK(strstr(r.headers, "Set-Cookie:") == NULL);
    tr_jv_t *ok = parse_json(&r);
    CHECK(tr_jv_bool(tr_jv_get(ok, "ok"), false));
    tr_json_free(ok);

    snprintf(path, sizeof(path), "/api/access/pending/%s/approve", pending_id_a_copy);
    admin_post(&e, path, &r);
    CHECK(r.status == 404);
    check_no_store(&r);

    CHECK(access_json_fresh(&e, &r, &root));
    const tr_jv_t *pending = tr_jv_get(root, "pending");
    devices = tr_jv_get(root, "devices");
    CHECK(tr_jv_len(pending) == 1);
    CHECK(tr_jv_len(devices) == 1);
    const tr_jv_t *remaining = tr_jv_at(pending, 0);
    CHECK(strcmp(tr_jv_str(tr_jv_get(remaining, "code"), ""), code_b) == 0);
    const tr_jv_t *d = tr_jv_at(devices, 0);
    const char *device_id = tr_jv_str(tr_jv_get(d, "id"), "");
    CHECK(is_hex_len(device_id, 32));
    char device_id_copy[TR_HOST_ACCESS_ID_MAX + 1];
    snprintf(device_id_copy, sizeof(device_id_copy), "%s", device_id);
    CHECK(strcmp(tr_jv_str(tr_jv_get(d, "login"), ""), "alice@example.com") == 0);
    CHECK(strcmp(tr_jv_str(tr_jv_get(d, "name"), ""), "Alice") == 0);
    CHECK(strcmp(tr_jv_str(tr_jv_get(d, "peer"), ""), "browser.tailnet.ts.net") == 0);
    CHECK(strcmp(tr_jv_str(tr_jv_get(d, "ip"), ""), "100.64.0.5") == 0);
    CHECK(strcmp(tr_jv_str(tr_jv_get(d, "userAgent"), ""), "BrowserAgent/1.0") == 0);
    CHECK(tr_jv_i64(tr_jv_get(d, "createdAt"), 0) > 0);
    CHECK(tr_jv_i64(tr_jv_get(d, "lastSeen"), 0) > 0);
    CHECK(tr_jv_i64(tr_jv_get(d, "activeSessions"), -1) == 0);
    CHECK(tr_jv_get(d, "token") == NULL);
    CHECK(tr_jv_get(d, "tokenHash") == NULL);
    CHECK(tr_jv_get(d, "code") == NULL);
    check_no_secret_fields(&r);
    CHECK(strstr(r.body, token_a) == NULL);
    tr_json_free(root);
    CHECK(tr_host_access_device_valid(host, device_id_copy));

    /* Claim reports approved for the pre-issued token without Set-Cookie or
     * any new token delivery. */
    do_remote(&e, "GET", TR_HOST_ACCESS_CLAIM_PATH, "100.64.0.5", "BrowserAgent/1.0",
              "alice@example.com", "Alice", cookie_a, false, NULL, &r);
    CHECK(r.status == 200);
    check_no_store(&r);
    claim = parse_json(&r);
    CHECK(strcmp(tr_jv_str(tr_jv_get(claim, "state"), ""), "approved") == 0);
    CHECK(tr_jv_get(claim, "code") == NULL);
    CHECK(tr_jv_get(claim, "token") == NULL);
    CHECK(tr_jv_get(claim, "tokenHash") == NULL);
    CHECK(strstr(r.headers, "Set-Cookie:") == NULL);
    CHECK(strstr(r.body, token_a) == NULL);
    CHECK(strstr(r.body, code_a) == NULL);
    check_no_secret_fields(&r);
    tr_json_free(claim);

    /* The same token now authorizes API, offer and session access. */
    do_remote(&e, "GET", "/api/device", "100.64.0.5", "BrowserAgent/1.0",
              "alice@example.com", "Alice", cookie_a, false, NULL, &r);
    CHECK(r.status == 200);
    CHECK(strstr(r.body, "\"handler\":\"device\"") != NULL);
    CHECK(strstr(r.headers, "Set-Cookie: tr_device=") == NULL);
    g_offer_seen = false;
    g_offer_device_id[0] = '\0';
    do_remote(&e, "POST", "/api/offer", "100.64.0.5", "BrowserAgent/1.0",
              "alice@example.com", "Alice", cookie_a, false,
              "{\"sdp\":\"x\",\"displayId\":\"D1\",\"clientId\":\"c1\"}", &r);
    CHECK(r.status == 200);
    CHECK(g_offer_seen);
    CHECK(strcmp(g_offer_device_id, device_id_copy) == 0);
    do_remote(&e, "GET", "/api/sessions/abc", "100.64.0.5", "BrowserAgent/1.0",
              "alice@example.com", "Alice", cookie_a, false, NULL, &r);
    CHECK(r.status == 200);

    /* Reopening the browser after approval with the same token works. */
    do_remote(&e, "GET", "/api/device", "100.64.0.5", "ReopenedBrowser/2.0",
              "alice@example.com", "Alice", cookie_a, false, NULL, &r);
    CHECK(r.status == 200);
    CHECK(strstr(r.body, "\"handler\":\"device\"") != NULL);

    /* B is still only a pending request and remains inactive. */
    do_remote(&e, "GET", "/api/device", "100.64.0.5", "BrowserAgent/1.0",
              "alice@example.com", "Alice", cookie_b, false, NULL, &r);
    CHECK(r.status == 401);
    check_no_store(&r);
    CHECK(strstr(r.body, "\"authRequired\":true") != NULL);
    do_remote(&e, "GET", TR_HOST_ACCESS_CLAIM_PATH, "100.64.0.5", "BrowserAgent/1.0",
              "alice@example.com", "Alice", cookie_b, false, NULL, &r);
    CHECK(r.status == 200);
    claim = parse_json(&r);
    CHECK(strcmp(tr_jv_str(tr_jv_get(claim, "state"), ""), "pending") == 0);
    CHECK(strcmp(tr_jv_str(tr_jv_get(claim, "code"), ""), code_b) == 0);
    tr_json_free(claim);
    CHECK(pending_created > 0);

    env_stop(&e);
}

static void test_deny_expiry_and_recovery(void) {
    test_env_t e;
    env_start(&e);
    http_resp_t r;
    tr_jv_t *root = NULL;
    char path[192];

    char code_deny[TR_HOST_ACCESS_PAIRING_CODE_LEN + 1] = {0};
    char token_deny[129] = {0};
    first_pairing(&e, "100.64.0.7", "DenyAgent/1.0", "bob@example.com", "Bob",
                  token_deny, sizeof(token_deny), code_deny, sizeof(code_deny), &r);
    CHECK(strstr(r.body, "/api/access/claim") != NULL);
    char cookie_deny[256];
    snprintf(cookie_deny, sizeof(cookie_deny), "%s=%s",
             TR_HOST_ACCESS_DEVICE_COOKIE, token_deny);
    CHECK(access_json_fresh(&e, &r, &root));
    CHECK(tr_jv_len(tr_jv_get(root, "pending")) == 1);
    const tr_jv_t *p = tr_jv_at(tr_jv_get(root, "pending"), 0);
    CHECK(strcmp(tr_jv_str(tr_jv_get(p, "code"), ""), code_deny) == 0);
    char deny_id[TR_HOST_ACCESS_ID_MAX + 1];
    snprintf(deny_id, sizeof(deny_id), "%s", tr_jv_str(tr_jv_get(p, "id"), ""));
    CHECK(is_hex_len(deny_id, 32));
    tr_json_free(root);

    /* Deny keeps a tombstone for the browser poll, never adds a device, and
     * rejects a second decision with 409. */
    snprintf(path, sizeof(path), "/api/access/pending/%s/deny", deny_id);
    admin_post(&e, path, &r);
    CHECK(r.status == 200);
    check_no_store(&r);
    tr_jv_t *ok = parse_json(&r);
    CHECK(tr_jv_bool(tr_jv_get(ok, "ok"), false));
    tr_json_free(ok);

    snprintf(path, sizeof(path), "/api/access/pending/%s/approve", deny_id);
    admin_post(&e, path, &r);
    CHECK(r.status == 409);
    check_no_store(&r);

    CHECK(access_json_fresh(&e, &r, &root));
    CHECK(tr_jv_len(tr_jv_get(root, "pending")) == 0);
    CHECK(tr_jv_len(tr_jv_get(root, "devices")) == 0);
    tr_json_free(root);

    /* Claim returns denied, clears the durable cookie, and never exposes the
     * code or any token. */
    do_remote(&e, "GET", TR_HOST_ACCESS_CLAIM_PATH, "100.64.0.7", "DenyAgent/1.0",
              "bob@example.com", "Bob", cookie_deny, false, NULL, &r);
    CHECK(r.status == 200);
    check_no_store(&r);
    tr_jv_t *claim = parse_json(&r);
    CHECK(strcmp(tr_jv_str(tr_jv_get(claim, "state"), ""), "denied") == 0);
    CHECK(tr_jv_get(claim, "code") == NULL);
    CHECK(strstr(r.body, code_deny) == NULL);
    CHECK(strstr(r.body, token_deny) == NULL);
    check_no_secret_fields(&r);
    tr_json_free(claim);
    check_device_cookie_cleared(&r);

    /* The tombstone is consumed by the poll; further polls are missing. */
    do_remote(&e, "GET", TR_HOST_ACCESS_CLAIM_PATH, "100.64.0.7", "DenyAgent/1.0",
              "bob@example.com", "Bob", cookie_deny, false, NULL, &r);
    CHECK(r.status == 404);
    check_no_store(&r);
    claim = parse_json(&r);
    CHECK(strcmp(tr_jv_str(tr_jv_get(claim, "state"), ""), "missing") == 0);
    CHECK(tr_jv_get(claim, "code") == NULL);
    tr_json_free(claim);
    check_device_cookie_cleared(&r);

    /* A denied token cannot authorize API access and gets cleared. */
    do_remote(&e, "GET", "/api/device", "100.64.0.7", "DenyAgent/1.0",
              "bob@example.com", "Bob", cookie_deny, false, NULL, &r);
    CHECK(r.status == 401);
    check_no_store(&r);
    CHECK(strstr(r.body, "\"authRequired\":true") != NULL);
    CHECK(strstr(r.body, "\"handler\":\"device\"") == NULL);
    check_device_cookie_cleared(&r);

    /* Navigation with the stale/denied token starts a fresh pairing and shows
     * only the new code. */
    do_remote(&e, "GET", "/", "100.64.0.7", "DenyAgent/1.0",
              "bob@example.com", "Bob", cookie_deny, true, NULL, &r);
    CHECK(r.status == 200);
    check_no_store(&r);
    char token_exp[129] = {0};
    extract_cookie(&r, TR_HOST_ACCESS_DEVICE_COOKIE, token_exp, sizeof(token_exp));
    CHECK(is_hex_len(token_exp, 64));
    CHECK(strcmp(token_exp, token_deny) != 0);
    char code_exp[TR_HOST_ACCESS_PAIRING_CODE_LEN + 1] = {0};
    extract_wait_pairing_code(&r, code_exp, sizeof(code_exp));
    CHECK(is_pairing_code(code_exp));
    CHECK(strcmp(code_exp, code_deny) != 0);
    CHECK(strstr(r.body, code_deny) == NULL);
    CHECK(strstr(r.body, token_exp) == NULL);
    char cookie_exp[256];
    snprintf(cookie_exp, sizeof(cookie_exp), "%s=%s",
             TR_HOST_ACCESS_DEVICE_COOKIE, token_exp);

    CHECK(access_json_fresh(&e, &r, &root));
    CHECK(tr_jv_len(tr_jv_get(root, "pending")) == 1);
    p = tr_jv_at(tr_jv_get(root, "pending"), 0);
    CHECK(strcmp(tr_jv_str(tr_jv_get(p, "code"), ""), code_exp) == 0);
    char expire_id[TR_HOST_ACCESS_ID_MAX + 1];
    snprintf(expire_id, sizeof(expire_id), "%s", tr_jv_str(tr_jv_get(p, "id"), ""));
    CHECK(is_hex_len(expire_id, 32));
    tr_json_free(root);

    /* Expiry invalidates the pending request; admin actions return 409 and
     * claim reports expired while clearing the cookie. */
    tr_host_access_test_expire_all_pending(e.host);
    snprintf(path, sizeof(path), "/api/access/pending/%s/approve", expire_id);
    admin_post(&e, path, &r);
    CHECK(r.status == 409);
    check_no_store(&r);
    CHECK(strstr(r.body, "expired") != NULL);

    do_remote(&e, "GET", TR_HOST_ACCESS_CLAIM_PATH, "100.64.0.7", "DenyAgent/1.0",
              "bob@example.com", "Bob", cookie_exp, false, NULL, &r);
    CHECK(r.status == 404);
    check_no_store(&r);
    claim = parse_json(&r);
    CHECK(strcmp(tr_jv_str(tr_jv_get(claim, "state"), ""), "expired") == 0);
    CHECK(tr_jv_get(claim, "code") == NULL);
    CHECK(strstr(r.body, code_exp) == NULL);
    check_no_secret_fields(&r);
    tr_json_free(claim);
    check_device_cookie_cleared(&r);

    do_remote(&e, "GET", TR_HOST_ACCESS_CLAIM_PATH, "100.64.0.7", "DenyAgent/1.0",
              "bob@example.com", "Bob", cookie_exp, false, NULL, &r);
    CHECK(r.status == 404);
    claim = parse_json(&r);
    CHECK(strcmp(tr_jv_str(tr_jv_get(claim, "state"), ""), "missing") == 0);
    tr_json_free(claim);
    check_device_cookie_cleared(&r);

    CHECK(access_json_fresh(&e, &r, &root));
    CHECK(tr_jv_len(tr_jv_get(root, "pending")) == 0);
    CHECK(tr_jv_len(tr_jv_get(root, "devices")) == 0);
    tr_json_free(root);

    /* Navigation with the expired token also starts a fresh pairing. */
    do_remote(&e, "GET", "/", "100.64.0.7", "DenyAgent/1.0",
              "bob@example.com", "Bob", cookie_exp, true, NULL, &r);
    CHECK(r.status == 200);
    check_no_store(&r);
    char token_exp2[129] = {0};
    extract_cookie(&r, TR_HOST_ACCESS_DEVICE_COOKIE, token_exp2, sizeof(token_exp2));
    CHECK(is_hex_len(token_exp2, 64));
    CHECK(strcmp(token_exp2, token_exp) != 0);
    char code_exp2[TR_HOST_ACCESS_PAIRING_CODE_LEN + 1] = {0};
    extract_wait_pairing_code(&r, code_exp2, sizeof(code_exp2));
    CHECK(is_pairing_code(code_exp2));
    CHECK(strcmp(code_exp2, code_exp) != 0);
    CHECK(strstr(r.body, code_exp) == NULL);

    /* Unknown token: claim reports missing, clears the cookie and yields no
     * state code. */
    do_remote(&e, "GET", TR_HOST_ACCESS_CLAIM_PATH, "100.64.0.5", "BrowserAgent/1.0",
              NULL, NULL, "tr_device=deadbeef", false, NULL, &r);
    CHECK(r.status == 404);
    check_no_store(&r);
    claim = parse_json(&r);
    CHECK(strcmp(tr_jv_str(tr_jv_get(claim, "state"), ""), "missing") == 0);
    CHECK(tr_jv_get(claim, "code") == NULL);
    CHECK(strstr(r.body, "code") == NULL);
    check_no_secret_fields(&r);
    tr_json_free(claim);
    check_device_cookie_cleared(&r);

    /* Claim with no cookie at all is missing and sets no cookie. */
    do_remote(&e, "GET", TR_HOST_ACCESS_CLAIM_PATH, "100.64.0.5", "BrowserAgent/1.0",
              NULL, NULL, NULL, false, NULL, &r);
    CHECK(r.status == 404);
    check_no_store(&r);
    claim = parse_json(&r);
    CHECK(strcmp(tr_jv_str(tr_jv_get(claim, "state"), ""), "missing") == 0);
    CHECK(tr_jv_get(claim, "code") == NULL);
    CHECK(strstr(r.headers, "Set-Cookie:") == NULL);
    tr_json_free(claim);

    env_stop(&e);
}

static void test_pending_caps_and_creation_rate(void) {
    /* Per-IP active-pending cap. */
    {
        test_env_t e;
        env_start(&e);
        http_resp_t r;
        char tokens[TR_HOST_ACCESS_MAX_PENDING_PER_IP][129];
        char codes[TR_HOST_ACCESS_MAX_PENDING_PER_IP][TR_HOST_ACCESS_PAIRING_CODE_LEN + 1];
        memset(tokens, 0, sizeof(tokens));
        memset(codes, 0, sizeof(codes));
        for (int i = 0; i < TR_HOST_ACCESS_MAX_PENDING_PER_IP; ++i) {
            char ua[64];
            snprintf(ua, sizeof(ua), "CapAgent/%d", i);
            first_pairing(&e, "100.64.4.1", ua, NULL, NULL,
                          tokens[i], sizeof(tokens[i]), codes[i], sizeof(codes[i]), &r);
            for (int j = 0; j < i; ++j) {
                CHECK(strcmp(tokens[i], tokens[j]) != 0);
                CHECK(strcmp(codes[i], codes[j]) != 0);
            }
        }
        /* No-cookie creation beyond the per-IP active-pending cap is limited. */
        do_remote(&e, "GET", "/", "100.64.4.1", "CapAgent/over", NULL, NULL,
                  NULL, true, NULL, &r);
        CHECK(r.status == 429);
        CHECK(strstr(r.body, "Too many approval requests") != NULL);
        CHECK(strstr(r.headers, "Retry-After: 60") != NULL);
        CHECK(strstr(r.headers, "Set-Cookie: tr_device=") == NULL);
        tr_jv_t *root = NULL;
        CHECK(access_json_fresh(&e, &r, &root));
        CHECK(tr_jv_len(tr_jv_get(root, "pending")) == TR_HOST_ACCESS_MAX_PENDING_PER_IP);
        tr_json_free(root);

        /* Reloading with one of the existing tokens reuses its pending/code even
         * while the IP is at the cap. */
        char cookie_first[256];
        snprintf(cookie_first, sizeof(cookie_first), "%s=%s",
                 TR_HOST_ACCESS_DEVICE_COOKIE, tokens[0]);
        do_remote(&e, "GET", "/", "100.64.4.1", "CapAgent/0", NULL, NULL,
                  cookie_first, true, NULL, &r);
        CHECK(r.status == 200);
        check_no_store(&r);
        char reused_code[TR_HOST_ACCESS_PAIRING_CODE_LEN + 1];
        extract_wait_pairing_code(&r, reused_code, sizeof(reused_code));
        CHECK(strcmp(reused_code, codes[0]) == 0);
        CHECK(strstr(r.headers, "Set-Cookie: tr_device=") == NULL);
        do_remote(&e, "GET", TR_HOST_ACCESS_CLAIM_PATH, "100.64.4.1", "CapAgent/0",
                  NULL, NULL, cookie_first, false, NULL, &r);
        CHECK(r.status == 200);
        check_no_store(&r);
        tr_jv_t *claim = parse_json(&r);
        CHECK(strcmp(tr_jv_str(tr_jv_get(claim, "state"), ""), "pending") == 0);
        CHECK(strcmp(tr_jv_str(tr_jv_get(claim, "code"), ""), codes[0]) == 0);
        tr_json_free(claim);
        CHECK(access_json_fresh(&e, &r, &root));
        CHECK(tr_jv_len(tr_jv_get(root, "pending")) == TR_HOST_ACCESS_MAX_PENDING_PER_IP);
        tr_json_free(root);
        env_stop(&e);
    }

    /* Global pending cap (16), one request per distinct IP. */
    {
        test_env_t e;
        env_start(&e);
        http_resp_t r;
        char codes[TR_HOST_ACCESS_MAX_PENDING][TR_HOST_ACCESS_PAIRING_CODE_LEN + 1];
        memset(codes, 0, sizeof(codes));
        for (int i = 0; i < TR_HOST_ACCESS_MAX_PENDING; ++i) {
            char xff[64];
            char token[129];
            snprintf(xff, sizeof(xff), "100.64.5.%d", i + 1);
            first_pairing(&e, xff, "FillAgent/1.0", NULL, NULL,
                          token, sizeof(token), codes[i], sizeof(codes[i]), &r);
            for (int j = 0; j < i; ++j) {
                CHECK(strcmp(codes[i], codes[j]) != 0);
            }
        }
        do_remote(&e, "GET", "/", "100.64.5.99", "FillAgent/1.0", NULL, NULL,
                  NULL, true, NULL, &r);
        CHECK(r.status == 429);
        CHECK(strstr(r.body, "Too many approval requests") != NULL);
        tr_jv_t *root = NULL;
        CHECK(access_json_fresh(&e, &r, &root));
        CHECK(tr_jv_len(tr_jv_get(root, "pending")) == TR_HOST_ACCESS_MAX_PENDING);
        tr_json_free(root);
        env_stop(&e);
    }

    /* Per-IP creation rate limit across expiring pending slots. */
    {
        test_env_t e;
        env_start(&e);
        http_resp_t r;
        int created = 0;
        while (created < TR_HOST_ACCESS_PENDING_RATE_MAX) {
            int batch = TR_HOST_ACCESS_PENDING_RATE_MAX - created;
            if (batch > TR_HOST_ACCESS_MAX_PENDING_PER_IP) {
                batch = TR_HOST_ACCESS_MAX_PENDING_PER_IP;
            }
            for (int i = 0; i < batch; ++i) {
                char ua[64];
                char token[129];
                char code[TR_HOST_ACCESS_PAIRING_CODE_LEN + 1];
                snprintf(ua, sizeof(ua), "RateAgent/%d", created + i);
                first_pairing(&e, "100.64.6.1", ua, NULL, NULL,
                              token, sizeof(token), code, sizeof(code), &r);
            }
            created += batch;
            /* Expire pending requests so the per-IP active-pending slots are
             * free; only the per-IP creation rate budget remains consumed. */
            tr_host_access_test_expire_all_pending(e.host);
        }
        do_remote(&e, "GET", "/", "100.64.6.1", "RateAgent/over", NULL, NULL,
                  NULL, true, NULL, &r);
        CHECK(r.status == 429);
        CHECK(strstr(r.body, "Too many approval requests") != NULL);
        CHECK(strstr(r.headers, "Retry-After: 60") != NULL);
        tr_jv_t *root = NULL;
        CHECK(access_json_fresh(&e, &r, &root));
        CHECK(tr_jv_len(tr_jv_get(root, "pending")) == 0);
        tr_json_free(root);
        env_stop(&e);
    }
}

static void test_self_serve_source_rejected(void) {
    test_env_t e;
    env_start(&e);
    http_resp_t r;
    tr_jv_t *root = NULL;
    const char *self4 = "100.64.0.1";
    const char *self6 = "fd7a:115c:a1e0::1";
    const char *self6_expanded = "fd7a:115c:a1e0:0:0:0:0:1";
    const char *self6_both[2] = {self6, self6_expanded};
    const char *remote = "100.64.0.5";
    char path[192];

    CHECK(access_json_fresh(&e, &r, &root));
    CHECK(tr_jv_len(tr_jv_get(root, "pending")) == 0);
    CHECK(tr_jv_len(tr_jv_get(root, "devices")) == 0);
    tr_json_free(root);
    root = NULL;

    /* Self IPv4 navigation and API calls are rejected before the gate, with
     * no pre-issued cookie, waiting page, pairing code or API identity. */
    do_remote(&e, "GET", "/", self4, "SelfBrowser/1.0", "alice@example.com", "Alice",
              NULL, true, NULL, &r);
    CHECK(r.status == 403);
    check_no_store(&r);
    CHECK(strstr(r.headers, "Set-Cookie:") == NULL);
    CHECK(strstr(r.body, "Self Tailscale Serve requests are not allowed.") != NULL);
    CHECK(strstr(r.body, "Pairing code") == NULL);
    CHECK(strstr(r.body, "tr_device") == NULL);
    CHECK(strstr(r.body, "\"state\"") == NULL);

    do_remote(&e, "GET", "/api/device", self4, "SelfBrowser/1.0", "alice@example.com",
              "Alice", NULL, false, NULL, &r);
    CHECK(r.status == 403);
    check_no_store(&r);
    CHECK(strstr(r.headers, "Set-Cookie:") == NULL);
    CHECK(strstr(r.body, "Self Tailscale Serve requests are not allowed.") != NULL);
    CHECK(strstr(r.body, "\"handler\":\"device\"") == NULL);
    CHECK(strstr(r.body, "authRequired") == NULL);

    g_offer_seen = false;
    do_remote(&e, "POST", "/api/offer", self4, "SelfBrowser/1.0", "alice@example.com",
              "Alice", NULL, false, "{\"sdp\":\"x\",\"displayId\":\"D1\"}", &r);
    CHECK(r.status == 403);
    CHECK(!g_offer_seen);
    CHECK(strstr(r.headers, "Set-Cookie:") == NULL);

    do_remote(&e, "GET", TR_HOST_ACCESS_CLAIM_PATH, self4, "SelfBrowser/1.0",
              "alice@example.com", "Alice", NULL, false, NULL, &r);
    CHECK(r.status == 403);
    check_no_store(&r);
    CHECK(strstr(r.headers, "Set-Cookie:") == NULL);
    CHECK(strstr(r.body, "\"state\"") == NULL);
    CHECK(strstr(r.body, "\"code\"") == NULL);
    CHECK(strstr(r.body, "Self Tailscale Serve requests are not allowed.") != NULL);

    /* IPv6 self addresses are compared in binary, so compressed and expanded
     * spellings are both rejected. */
    for (size_t i = 0; i < sizeof(self6_both) / sizeof(self6_both[0]); ++i) {
        do_remote(&e, "GET", "/", self6_both[i], "SelfBrowser/1.0", "alice@example.com",
                  "Alice", NULL, true, NULL, &r);
        CHECK(r.status == 403);
        check_no_store(&r);
        CHECK(strstr(r.headers, "Set-Cookie:") == NULL);
        CHECK(strstr(r.body, "Self Tailscale Serve requests are not allowed.") != NULL);
        CHECK(strstr(r.body, "Pairing code") == NULL);

        do_remote(&e, "GET", "/api/device", self6_both[i], "SelfBrowser/1.0",
                  "alice@example.com", "Alice", NULL, false, NULL, &r);
        CHECK(r.status == 403);
        CHECK(strstr(r.headers, "Set-Cookie:") == NULL);
        CHECK(strstr(r.body, "\"handler\":\"device\"") == NULL);

        do_remote(&e, "GET", TR_HOST_ACCESS_CLAIM_PATH, self6_both[i], "SelfBrowser/1.0",
                  "alice@example.com", "Alice", NULL, false, NULL, &r);
        CHECK(r.status == 403);
        CHECK(strstr(r.headers, "Set-Cookie:") == NULL);
        CHECK(strstr(r.body, "\"state\"") == NULL);
        CHECK(strstr(r.body, "\"code\"") == NULL);
    }

    CHECK(access_json_fresh(&e, &r, &root));
    CHECK(tr_jv_len(tr_jv_get(root, "pending")) == 0);
    CHECK(tr_jv_len(tr_jv_get(root, "devices")) == 0);
    tr_json_free(root);
    root = NULL;

    /* Another tailnet address is still allowed to enter the gate and create
     * the pre-issued device token/pending request. */
    char token_a[129] = {0};
    char code_a[TR_HOST_ACCESS_PAIRING_CODE_LEN + 1] = {0};
    first_pairing(&e, remote, "BrowserAgent/1.0", "alice@example.com", "Alice",
                  token_a, sizeof(token_a), code_a, sizeof(code_a), &r);
    char cookie_a[320];
    snprintf(cookie_a, sizeof(cookie_a), "%s=%s", TR_HOST_ACCESS_DEVICE_COOKIE, token_a);
    char pending_id_a[TR_HOST_ACCESS_ID_MAX + 1] = {0};
    {
        tr_jv_t *admin = NULL;
        CHECK(access_json_fresh(&e, &r, &admin));
        CHECK(tr_jv_len(tr_jv_get(admin, "pending")) == 1);
        CHECK(tr_jv_len(tr_jv_get(admin, "devices")) == 0);
        const tr_jv_t *p = tr_jv_at(tr_jv_get(admin, "pending"), 0);
        CHECK(strcmp(tr_jv_str(tr_jv_get(p, "code"), ""), code_a) == 0);
        snprintf(pending_id_a, sizeof(pending_id_a), "%s", tr_jv_str(tr_jv_get(p, "id"), ""));
        tr_json_free(admin);
    }
    CHECK(is_hex_len(pending_id_a, 32));

    /* A second tailnet browser creates a second pending request. */
    char token_b[129] = {0};
    char code_b[TR_HOST_ACCESS_PAIRING_CODE_LEN + 1] = {0};
    first_pairing(&e, remote, "SecondBrowser/2.0", "alice@example.com", "Alice",
                  token_b, sizeof(token_b), code_b, sizeof(code_b), &r);
    CHECK(strcmp(token_a, token_b) != 0);
    CHECK(strcmp(code_a, code_b) != 0);
    char cookie_b[320];
    snprintf(cookie_b, sizeof(cookie_b), "%s=%s", TR_HOST_ACCESS_DEVICE_COOKIE, token_b);

    /* Self-source cannot use a pre-issued pending cookie to reach identity
     * handlers, claim its pairing code, or mint another pending request. */
    do_remote(&e, "GET", "/", self4, "BrowserAgent/1.0", "alice@example.com", "Alice",
              cookie_a, true, NULL, &r);
    CHECK(r.status == 403);
    check_no_store(&r);
    CHECK(strstr(r.headers, "Set-Cookie:") == NULL);
    CHECK(strstr(r.body, "Pairing code") == NULL);
    CHECK(strstr(r.body, code_a) == NULL);
    CHECK(strstr(r.body, token_a) == NULL);

    do_remote(&e, "GET", "/api/device", self4, "BrowserAgent/1.0", "alice@example.com",
              "Alice", cookie_a, false, NULL, &r);
    CHECK(r.status == 403);
    CHECK(strstr(r.headers, "Set-Cookie:") == NULL);
    CHECK(strstr(r.body, "\"handler\":\"device\"") == NULL);

    do_remote(&e, "GET", TR_HOST_ACCESS_CLAIM_PATH, self4, "BrowserAgent/1.0",
              "alice@example.com", "Alice", cookie_a, false, NULL, &r);
    CHECK(r.status == 403);
    check_no_store(&r);
    CHECK(strstr(r.headers, "Set-Cookie:") == NULL);
    CHECK(strstr(r.body, "\"state\"") == NULL);
    CHECK(strstr(r.body, code_a) == NULL);
    CHECK(strstr(r.body, token_a) == NULL);

    g_offer_seen = false;
    do_remote(&e, "POST", "/api/offer", self4, "BrowserAgent/1.0", "alice@example.com",
              "Alice", cookie_a, false, "{\"sdp\":\"x\",\"displayId\":\"D1\"}", &r);
    CHECK(r.status == 403);
    CHECK(!g_offer_seen);
    CHECK(strstr(r.headers, "Set-Cookie:") == NULL);

    {
        tr_jv_t *admin = NULL;
        CHECK(access_json_fresh(&e, &r, &admin));
        CHECK(tr_jv_len(tr_jv_get(admin, "pending")) == 2);
        CHECK(tr_jv_len(tr_jv_get(admin, "devices")) == 0);
        tr_json_free(admin);
    }

    /* Remote claim remains fully functional and no self attempt consumed or
     * changed the pending state. */
    do_remote(&e, "GET", TR_HOST_ACCESS_CLAIM_PATH, remote, "BrowserAgent/1.0",
              "alice@example.com", "Alice", cookie_a, false, NULL, &r);
    CHECK(r.status == 200);
    tr_jv_t *claim = parse_json(&r);
    CHECK(strcmp(tr_jv_str(tr_jv_get(claim, "state"), ""), "pending") == 0);
    CHECK(strcmp(tr_jv_str(tr_jv_get(claim, "code"), ""), code_a) == 0);
    tr_json_free(claim);

    /* Approve A. Policy: an already-approved device may continue to use the
     * host from the node itself, but it still cannot enter the claim endpoint
     * or create new pending requests. */
    snprintf(path, sizeof(path), "/api/access/pending/%s/approve", pending_id_a);
    admin_post(&e, path, &r);
    CHECK(r.status == 200);
    char device_id[TR_HOST_ACCESS_ID_MAX + 1] = {0};
    {
        tr_jv_t *admin = NULL;
        CHECK(access_json_fresh(&e, &r, &admin));
        CHECK(tr_jv_len(tr_jv_get(admin, "pending")) == 1);
        CHECK(tr_jv_len(tr_jv_get(admin, "devices")) == 1);
        const tr_jv_t *p = tr_jv_at(tr_jv_get(admin, "pending"), 0);
        CHECK(strcmp(tr_jv_str(tr_jv_get(p, "code"), ""), code_b) == 0);
        const tr_jv_t *d = tr_jv_at(tr_jv_get(admin, "devices"), 0);
        snprintf(device_id, sizeof(device_id), "%s", tr_jv_str(tr_jv_get(d, "id"), ""));
        tr_json_free(admin);
    }
    CHECK(is_hex_len(device_id, 32));
    CHECK(tr_host_access_device_valid(e.host, device_id));

    do_remote(&e, "GET", "/api/device", self4, "BrowserAgent/1.0", "alice@example.com",
              "Alice", cookie_a, false, NULL, &r);
    CHECK(r.status == 200);
    CHECK(strstr(r.body, "\"handler\":\"device\"") != NULL);
    CHECK(strstr(r.headers, "Set-Cookie:") == NULL);

    do_remote(&e, "GET", "/", self4, "BrowserAgent/1.0", "alice@example.com", "Alice",
              cookie_a, true, NULL, &r);
    CHECK(r.status == 200);
    CHECK(strstr(r.body, "tailremote-index") != NULL);
    CHECK(strstr(r.body, "Pairing code") == NULL);
    CHECK(strstr(r.headers, "Set-Cookie:") == NULL);

    g_offer_seen = false;
    snprintf(g_offer_device_id, sizeof(g_offer_device_id), "stale");
    do_remote(&e, "POST", "/api/offer", self4, "BrowserAgent/1.0", "alice@example.com",
              "Alice", cookie_a, false, "{\"sdp\":\"x\",\"displayId\":\"D1\"}", &r);
    CHECK(r.status == 200);
    CHECK(g_offer_seen);
    CHECK(strcmp(g_offer_device_id, device_id) == 0);

    /* Even an approved cookie cannot read claim state from the node itself. */
    do_remote(&e, "GET", TR_HOST_ACCESS_CLAIM_PATH, self4, "BrowserAgent/1.0",
              "alice@example.com", "Alice", cookie_a, false, NULL, &r);
    CHECK(r.status == 403);
    check_no_store(&r);
    CHECK(strstr(r.headers, "Set-Cookie:") == NULL);
    CHECK(strstr(r.body, "\"state\"") == NULL);
    CHECK(strstr(r.body, "\"code\"") == NULL);
    CHECK(strstr(r.body, code_a) == NULL);
    CHECK(strstr(r.body, code_b) == NULL);
    CHECK(strstr(r.body, token_a) == NULL);
    CHECK(strstr(r.body, token_b) == NULL);
    CHECK(strstr(r.body, "Self Tailscale Serve requests are not allowed.") != NULL);

    /* Admin routes remain local-key only even for an approved self device. */
    do_remote(&e, "GET", "/api/access", self4, "BrowserAgent/1.0", "alice@example.com",
              "Alice", cookie_a, false, NULL, &r);
    CHECK(r.status == 403);
    CHECK(strstr(r.body, "Local access required") != NULL);
    CHECK(strstr(r.body, code_a) == NULL);
    CHECK(strstr(r.body, code_b) == NULL);

    /* A pending cookie remains blocked from self-source with no cookie churn. */
    do_remote(&e, "GET", "/api/device", self4, "SecondBrowser/2.0", "alice@example.com",
              "Alice", cookie_b, false, NULL, &r);
    CHECK(r.status == 403);
    CHECK(strstr(r.headers, "Set-Cookie:") == NULL);
    CHECK(strstr(r.body, "\"handler\":\"device\"") == NULL);
    do_remote(&e, "GET", "/", self4, "SecondBrowser/2.0", "alice@example.com", "Alice",
              cookie_b, true, NULL, &r);
    CHECK(r.status == 403);
    CHECK(strstr(r.headers, "Set-Cookie:") == NULL);
    CHECK(strstr(r.body, "Pairing code") == NULL);
    CHECK(strstr(r.body, code_b) == NULL);

    {
        tr_jv_t *admin = NULL;
        CHECK(access_json_fresh(&e, &r, &admin));
        CHECK(tr_jv_len(tr_jv_get(admin, "pending")) == 1);
        CHECK(tr_jv_len(tr_jv_get(admin, "devices")) == 1);
        const tr_jv_t *p = tr_jv_at(tr_jv_get(admin, "pending"), 0);
        CHECK(strcmp(tr_jv_str(tr_jv_get(p, "code"), ""), code_b) == 0);
        const tr_jv_t *d = tr_jv_at(tr_jv_get(admin, "devices"), 0);
        CHECK(strcmp(tr_jv_str(tr_jv_get(d, "id"), ""), device_id) == 0);
        tr_json_free(admin);
    }

    /* Remote browsers are unaffected by the self-source rejection. */
    do_remote(&e, "GET", TR_HOST_ACCESS_CLAIM_PATH, remote, "SecondBrowser/2.0",
              "alice@example.com", "Alice", cookie_b, false, NULL, &r);
    CHECK(r.status == 200);
    claim = parse_json(&r);
    CHECK(strcmp(tr_jv_str(tr_jv_get(claim, "state"), ""), "pending") == 0);
    CHECK(strcmp(tr_jv_str(tr_jv_get(claim, "code"), ""), code_b) == 0);
    tr_json_free(claim);
    do_remote(&e, "GET", "/api/device", remote, "BrowserAgent/1.0", "alice@example.com",
              "Alice", cookie_a, false, NULL, &r);
    CHECK(r.status == 200);
    CHECK(strstr(r.body, "\"handler\":\"device\"") != NULL);

    env_stop(&e);
}

static void test_self_source_live_interfaces_and_fail_closed(void) {
    test_env_t e;
    env_start(&e);
    http_resp_t r;
    tr_jv_t *root = NULL;
    const char *remote = "100.64.0.5";

    /* An unavailable caller address is not "not self": fail closed. */
    tailhttp_req_t empty_req;
    memset(&empty_req, 0, sizeof(empty_req));
    bool self = true;
    CHECK(!tr_host_access_self_source(e.host, &empty_req, &self));
    CHECK(!self);
    self = true;
    CHECK(!tr_host_access_self_source(e.host, NULL, &self));
    CHECK(!self);
    CHECK(!tr_host_access_self_source(NULL, &empty_req, &self));

    /* Status snapshot empty: live interface enumeration filtered to the
     * Tailscale ranges supplies the self-IP set. Non-tailnet interface
     * addresses are ignored. */
    set_status_self_ips(&e, "", "");
    const char *live_ips[] = {"100.64.0.44", "fd7a:115c:a1e0::44", "192.0.2.10"};
    tr_host_access_test_set_live_self_ips(true, live_ips,
                                           sizeof(live_ips) / sizeof(live_ips[0]));

    do_remote(&e, "GET", "/", "100.64.0.44", "LiveBrowser/1.0", "alice@example.com",
              "Alice", NULL, true, NULL, &r);
    CHECK(r.status == 403);
    CHECK(strstr(r.headers, "Set-Cookie:") == NULL);
    CHECK(strstr(r.body, "Self Tailscale Serve requests are not allowed.") != NULL);
    CHECK(strstr(r.body, "Pairing code") == NULL);

    do_remote(&e, "GET", "/api/device", "fd7a:115c:a1e0::44", "LiveBrowser/1.0",
              "alice@example.com", "Alice", NULL, false, NULL, &r);
    CHECK(r.status == 403);
    CHECK(strstr(r.body, "\"handler\":\"device\"") == NULL);

    /* Another tailnet address reaches the normal gate (401 for an API call
     * without an approved device cookie). */
    do_remote(&e, "GET", "/api/device", remote, "LiveBrowser/1.0", "alice@example.com",
              "Alice", NULL, false, NULL, &r);
    CHECK(r.status == 401);
    check_no_store(&r);
    CHECK(strstr(r.body, "\"authRequired\":true") != NULL);

    /* A stale status snapshot and the live addresses both count; neither can
     * be used by the node itself. */
    set_status_self_ips(&e, "100.64.0.9", "fd7a:115c:a1e0::9");
    do_remote(&e, "GET", "/api/device", "100.64.0.9", "LiveBrowser/1.0",
              "alice@example.com", "Alice", NULL, false, NULL, &r);
    CHECK(r.status == 403);
    CHECK(strstr(r.body, "Self Tailscale Serve requests are not allowed.") != NULL);
    do_remote(&e, "GET", "/api/device", "100.64.0.44", "LiveBrowser/1.0",
              "alice@example.com", "Alice", NULL, false, NULL, &r);
    CHECK(r.status == 403);
    do_remote(&e, "GET", "/api/device", "fd7a:115c:a1e0::44", "LiveBrowser/1.0",
              "alice@example.com", "Alice", NULL, false, NULL, &r);
    CHECK(r.status == 403);
    do_remote(&e, "GET", "/api/device", remote, "LiveBrowser/1.0", "alice@example.com",
              "Alice", NULL, false, NULL, &r);
    CHECK(r.status == 401);

    /* Enumeration succeeding with only non-tailnet addresses, plus an empty
     * status snapshot, cannot establish a self-IP set: fail closed. */
    set_status_self_ips(&e, "", "");
    const char *non_tailnet[] = {"192.0.2.10", "2001:db8::1"};
    tr_host_access_test_set_live_self_ips(true, non_tailnet,
                                           sizeof(non_tailnet) / sizeof(non_tailnet[0]));
    do_remote(&e, "GET", "/", remote, "LiveBrowser/1.0", "alice@example.com", "Alice",
              NULL, true, NULL, &r);
    CHECK(r.status == 403);
    check_no_store(&r);
    CHECK(strstr(r.headers, "Set-Cookie:") == NULL);
    CHECK(strstr(r.body, "Unable to verify Tailscale Serve source.") != NULL);
    CHECK(strstr(r.body, "Pairing code") == NULL);

    /* If live enumeration fails, fail closed even when the status snapshot has
     * a plausible self address. */
    set_status_self_ips(&e, "100.64.0.1", "fd7a:115c:a1e0::1");
    tr_host_access_test_set_live_self_ips(false, NULL, 0);
    do_remote(&e, "GET", "/api/device", remote, "LiveBrowser/1.0", "alice@example.com",
              "Alice", NULL, false, NULL, &r);
    CHECK(r.status == 403);
    CHECK(strstr(r.body, "Unable to verify Tailscale Serve source.") != NULL);
    do_remote(&e, "GET", "/api/device", "100.64.0.1", "LiveBrowser/1.0",
              "alice@example.com", "Alice", NULL, false, NULL, &r);
    CHECK(r.status == 403);
    CHECK(strstr(r.body, "Unable to verify Tailscale Serve source.") != NULL);

    /* Empty live list and empty status snapshot also fail closed. */
    set_status_self_ips(&e, "", "");
    tr_host_access_test_set_live_self_ips(true, NULL, 0);
    do_remote(&e, "GET", "/api/device", remote, "LiveBrowser/1.0", "alice@example.com",
              "Alice", NULL, false, NULL, &r);
    CHECK(r.status == 403);
    CHECK(strstr(r.body, "Unable to verify Tailscale Serve source.") != NULL);

    CHECK(access_json_fresh(&e, &r, &root));
    CHECK(tr_jv_len(tr_jv_get(root, "pending")) == 0);
    CHECK(tr_jv_len(tr_jv_get(root, "devices")) == 0);
    tr_json_free(root);
    root = NULL;

    /* More distinct node addresses than the fixed self-IP set can hold must
     * fail closed instead of dropping addresses and silently allowing them. */
    enum { kOverflowSelfIpCount = 40 };
    const char *overflow_ips[kOverflowSelfIpCount];
    char overflow_storage[kOverflowSelfIpCount][32];
    for (size_t i = 0; i < kOverflowSelfIpCount; ++i) {
        snprintf(overflow_storage[i], sizeof(overflow_storage[i]), "100.64.1.%zu", i + 1);
        overflow_ips[i] = overflow_storage[i];
    }
    set_status_self_ips(&e, "", "");
    tr_host_access_test_set_live_self_ips(true, overflow_ips, kOverflowSelfIpCount);
    do_remote(&e, "GET", "/api/device", remote, "LiveBrowser/1.0", "alice@example.com",
              "Alice", NULL, false, NULL, &r);
    CHECK(r.status == 403);
    CHECK(strstr(r.body, "Unable to verify Tailscale Serve source.") != NULL);

    env_stop(&e);
}

static void test_self_source_direct_mode_unaffected(void) {
    test_env_t e;
    env_start_with_mode(&e, true);
    http_resp_t r;
    const char *self4 = "100.64.0.1";
    const char *remote = "100.64.0.5";

    CHECK(e.host->access == NULL);
    CHECK(!tr_host_access_gate_applies(e.host, true, false));

    /* Make self-IP establishment fail; Direct Mode must never consult it. */
    set_status_self_ips(&e, "", "");
    tr_host_access_test_set_live_self_ips(false, NULL, 0);

    char auth_cookie[320];
    snprintf(auth_cookie, sizeof(auth_cookie), "tr_auth=%s", e.host->direct_token);

    /* Direct API still requires Direct auth, not self-Serve rejection. */
    do_remote(&e, "GET", "/api/device", self4, "DirectBrowser/1.0", NULL, NULL,
              NULL, false, NULL, &r);
    CHECK(r.status == 401);
    CHECK(strstr(r.body, "Authentication required.") != NULL);
    CHECK(strstr(r.body, "Unable to verify Tailscale Serve source.") == NULL);
    CHECK(strstr(r.body, "Self Tailscale Serve requests are not allowed.") == NULL);

    do_remote(&e, "GET", "/api/device", self4, "DirectBrowser/1.0", NULL, NULL,
              auth_cookie, false, NULL, &r);
    CHECK(r.status == 200);
    CHECK(strstr(r.body, "\"handler\":\"device\"") != NULL);
    CHECK(strstr(r.headers, "Set-Cookie:") == NULL);

    do_remote(&e, "GET", "/api/device", remote, "DirectBrowser/1.0", NULL, NULL,
              auth_cookie, false, NULL, &r);
    CHECK(r.status == 200);

    /* Direct claim keeps its existing 404 behavior when approval is disabled. */
    do_remote(&e, "GET", TR_HOST_ACCESS_CLAIM_PATH, self4, "DirectBrowser/1.0",
              NULL, NULL, auth_cookie, false, NULL, &r);
    CHECK(r.status == 404);
    CHECK(strstr(r.body, "Not found") != NULL);
    CHECK(strstr(r.headers, "Set-Cookie:") == NULL);

    env_stop(&e);
}

static void test_cookie_origin_required(void) {
    test_env_t e;
    env_start(&e);
    http_resp_t r;
    tr_jv_t *root = NULL;
    const char *remote = "100.64.0.5";
    const char *offer_body = "{\"sdp\":\"x\",\"displayId\":\"D1\"}";

    char token[129] = {0};
    char code[TR_HOST_ACCESS_PAIRING_CODE_LEN + 1] = {0};
    first_pairing(&e, remote, "OriginBrowser/1.0", "alice@example.com", "Alice",
                  token, sizeof(token), code, sizeof(code), &r);
    char pending_id[TR_HOST_ACCESS_ID_MAX + 1] = {0};
    CHECK(access_json_fresh(&e, &r, &root));
    CHECK(tr_jv_len(tr_jv_get(root, "pending")) == 1);
    const tr_jv_t *p = tr_jv_at(tr_jv_get(root, "pending"), 0);
    snprintf(pending_id, sizeof(pending_id), "%s", tr_jv_str(tr_jv_get(p, "id"), ""));
    CHECK(is_hex_len(pending_id, 32));
    tr_json_free(root);
    root = NULL;

    char action[192];
    snprintf(action, sizeof(action), "/api/access/pending/%s/approve", pending_id);
    admin_post(&e, action, &r);
    CHECK(r.status == 200);

    char device_id[TR_HOST_ACCESS_ID_MAX + 1] = {0};
    CHECK(access_json_fresh(&e, &r, &root));
    CHECK(tr_jv_len(tr_jv_get(root, "devices")) == 1);
    const tr_jv_t *d = tr_jv_at(tr_jv_get(root, "devices"), 0);
    snprintf(device_id, sizeof(device_id), "%s", tr_jv_str(tr_jv_get(d, "id"), ""));
    CHECK(is_hex_len(device_id, 32));
    tr_json_free(root);
    root = NULL;

    char cookie_pair[320];
    snprintf(cookie_pair, sizeof(cookie_pair), "%s=%s",
             TR_HOST_ACCESS_DEVICE_COOKIE, token);
    char origin_ok[128];
    snprintf(origin_ok, sizeof(origin_ok), "Origin: https://%s\r\n", kTsAuthority);

    /* Approved-device browser GET navigation is not affected. */
    do_remote(&e, "GET", "/", remote, "OriginBrowser/1.0", "alice@example.com", "Alice",
              cookie_pair, true, NULL, &r);
    CHECK(r.status == 200);
    CHECK(strstr(r.body, "tailremote-index") != NULL);
    CHECK(strstr(r.body, "Pairing code") == NULL);

    /* Approved device state change with a valid Origin still succeeds. */
    g_offer_seen = false;
    snprintf(g_offer_device_id, sizeof(g_offer_device_id), "stale");
    do_remote_post_headers(&e, "/api/offer", remote, cookie_pair, origin_ok, NULL,
                           offer_body, &r);
    CHECK(r.status == 200);
    CHECK(g_offer_seen);
    CHECK(strcmp(g_offer_device_id, device_id) == 0);
    CHECK(strstr(r.headers, "Set-Cookie:") == NULL);

    /* Missing or empty Origin without Sec-Fetch-Site: same-origin is rejected
     * before the handler, with no side effect. */
    g_offer_seen = false;
    do_remote_post_headers(&e, "/api/offer", remote, cookie_pair, NULL, NULL,
                           offer_body, &r);
    CHECK(r.status == 403);
    CHECK(strstr(r.body, "Open this action from TailRemote.") != NULL);
    CHECK(!g_offer_seen);
    CHECK(strstr(r.headers, "Set-Cookie:") == NULL);

    g_offer_seen = false;
    do_remote_post_headers(&e, "/api/offer", remote, cookie_pair, "Origin: \r\n", NULL,
                           offer_body, &r);
    CHECK(r.status == 403);
    CHECK(!g_offer_seen);
    CHECK(strstr(r.headers, "Set-Cookie:") == NULL);

    g_offer_seen = false;
    do_remote_post_headers(&e, "/api/offer", remote, cookie_pair,
                           "Origin: https://evil.example\r\n", NULL, offer_body, &r);
    CHECK(r.status == 403);
    CHECK(!g_offer_seen);

    g_offer_seen = false;
    do_remote_post_headers(&e, "/api/offer", remote, cookie_pair, NULL,
                           "Sec-Fetch-Site: cross-site\r\n", offer_body, &r);
    CHECK(r.status == 403);
    CHECK(!g_offer_seen);

    g_offer_seen = false;
    do_remote_post_headers(&e, "/api/offer", remote, cookie_pair, NULL,
                           "Sec-Fetch-Site: none\r\n", offer_body, &r);
    CHECK(r.status == 403);
    CHECK(!g_offer_seen);

    /* Sec-Fetch-Site: same-origin replaces a missing Origin; a valid Origin
     * still wins over a conflicting Sec-Fetch-Site. A mismatched Origin is
     * rejected even with Sec-Fetch-Site: same-origin. */
    g_offer_seen = false;
    snprintf(g_offer_device_id, sizeof(g_offer_device_id), "stale");
    do_remote_post_headers(&e, "/api/offer", remote, cookie_pair, NULL,
                           "Sec-Fetch-Site: same-origin\r\n", offer_body, &r);
    CHECK(r.status == 200);
    CHECK(g_offer_seen);
    CHECK(strcmp(g_offer_device_id, device_id) == 0);

    g_offer_seen = false;
    do_remote_post_headers(&e, "/api/offer", remote, cookie_pair, origin_ok,
                           "Sec-Fetch-Site: cross-site\r\n", offer_body, &r);
    CHECK(r.status == 200);
    CHECK(g_offer_seen);

    g_offer_seen = false;
    do_remote_post_headers(&e, "/api/offer", remote, cookie_pair,
                           "Origin: https://evil.example\r\n",
                           "Sec-Fetch-Site: same-origin\r\n", offer_body, &r);
    CHECK(r.status == 403);
    CHECK(!g_offer_seen);

    /* A pending (unapproved) cookie is not cookie-authenticated and keeps the
     * normal device gate response; it still cannot reach the handler. */
    char token_b[129] = {0};
    char code_b[TR_HOST_ACCESS_PAIRING_CODE_LEN + 1] = {0};
    first_pairing(&e, "100.64.0.6", "PendingBrowser/2.0", "alice@example.com", "Alice",
                  token_b, sizeof(token_b), code_b, sizeof(code_b), &r);
    char cookie_pair_b[320];
    snprintf(cookie_pair_b, sizeof(cookie_pair_b), "%s=%s",
             TR_HOST_ACCESS_DEVICE_COOKIE, token_b);
    g_offer_seen = false;
    do_remote_post_headers(&e, "/api/offer", "100.64.0.6", cookie_pair_b, NULL, NULL,
                           offer_body, &r);
    CHECK(r.status == 401);
    CHECK(strstr(r.body, "Open this action from TailRemote.") == NULL);
    CHECK(!g_offer_seen);
    CHECK(strstr(r.headers, "Set-Cookie:") == NULL);

    env_stop(&e);
}

static void test_persistence_load_and_permissions(void) {
    test_env_t e;
    env_start(&e);
    http_resp_t r;
    tr_jv_t *root = NULL;

    char path[PATH_MAX];
    CHECK(tr_settings_access_path(path, sizeof(path)));
    char expected[PATH_MAX];
    snprintf(expected, sizeof(expected), "%s/tailremote/access.json", e.root);
    CHECK(strcmp(path, expected) == 0);
    CHECK(setenv("TAILREMOTE_ACCESS_PATH", "/tmp/ignored-access.json", 1) == 0);
    char overridden[PATH_MAX];
    CHECK(tr_settings_access_path(overridden, sizeof(overridden)));
    CHECK(strcmp(overridden, "/tmp/ignored-access.json") == 0);
    unsetenv("TAILREMOTE_ACCESS_PATH");

    /* Pair and approve once; approval must persist the pre-issued token hash. */
    char token[129] = {0};
    char code[TR_HOST_ACCESS_PAIRING_CODE_LEN + 1] = {0};
    first_pairing(&e, "100.64.0.20", "PersistAgent/1.0", "bob@example.com", "Bob",
                  token, sizeof(token), code, sizeof(code), &r);
    char cookie[256];
    snprintf(cookie, sizeof(cookie), "%s=%s", TR_HOST_ACCESS_DEVICE_COOKIE, token);
    CHECK(access_json_fresh(&e, &r, &root));
    CHECK(tr_jv_len(tr_jv_get(root, "pending")) == 1);
    const tr_jv_t *p = tr_jv_at(tr_jv_get(root, "pending"), 0);
    CHECK(strcmp(tr_jv_str(tr_jv_get(p, "code"), ""), code) == 0);
    char pending_id[TR_HOST_ACCESS_ID_MAX + 1];
    snprintf(pending_id, sizeof(pending_id), "%s", tr_jv_str(tr_jv_get(p, "id"), ""));
    CHECK(is_hex_len(pending_id, 32));
    tr_json_free(root);

    char action[192];
    snprintf(action, sizeof(action), "/api/access/pending/%s/approve", pending_id);
    admin_post(&e, action, &r);
    CHECK(r.status == 200);
    check_no_store(&r);

    /* No approved-but-unclaimed orphan: the pending entry is gone immediately. */
    CHECK(access_json_fresh(&e, &r, &root));
    CHECK(tr_jv_len(tr_jv_get(root, "pending")) == 0);
    CHECK(tr_jv_len(tr_jv_get(root, "devices")) == 1);
    const tr_jv_t *d = tr_jv_at(tr_jv_get(root, "devices"), 0);
    const char *device_id = tr_jv_str(tr_jv_get(d, "id"), "");
    CHECK(is_hex_len(device_id, 32));
    char device_id_copy[TR_HOST_ACCESS_ID_MAX + 1];
    snprintf(device_id_copy, sizeof(device_id_copy), "%s", device_id);
    CHECK(strcmp(tr_jv_str(tr_jv_get(d, "login"), ""), "bob@example.com") == 0);
    CHECK(strcmp(tr_jv_str(tr_jv_get(d, "name"), ""), "Bob") == 0);
    CHECK(tr_jv_get(d, "token") == NULL);
    CHECK(tr_jv_get(d, "tokenHash") == NULL);
    tr_json_free(root);

    /* Registry file: atomic 0600, only a SHA-256 token hash, no code/pending. */
    char cfg_dir[PATH_MAX];
    snprintf(cfg_dir, sizeof(cfg_dir), "%s/tailremote", e.root);
    struct stat st;
    CHECK(lstat(path, &st) == 0);
    CHECK(S_ISREG(st.st_mode));
    CHECK(st.st_uid == geteuid());
    CHECK((st.st_mode & 0777) == 0600);
    CHECK(lstat(cfg_dir, &st) == 0);
    CHECK((st.st_mode & 0777) == 0700);
    char lock_path[PATH_MAX];
    snprintf(lock_path, sizeof(lock_path), "%s.lock", path);
    CHECK(lstat(lock_path, &st) == 0);
    CHECK((st.st_mode & 0777) == 0600);

    char raw[65536];
    size_t raw_len = read_file(path, raw, sizeof(raw));
    CHECK(raw_len > 0);
    CHECK(strstr(raw, token) == NULL);
    CHECK(strstr(raw, code) == NULL);
    CHECK(strstr(raw, pending_id) == NULL);
    CHECK(strstr(raw, "tokenHash") != NULL);
    tr_jv_t *disk = tr_json_parse(raw, raw_len);
    CHECK(tr_jv_is_obj(disk));
    CHECK(tr_jv_len(tr_jv_get(disk, "devices")) == 1);
    const tr_jv_t *dd = tr_jv_at(tr_jv_get(disk, "devices"), 0);
    CHECK(strcmp(tr_jv_str(tr_jv_get(dd, "id"), ""), device_id_copy) == 0);
    CHECK(is_hex_len(tr_jv_str(tr_jv_get(dd, "tokenHash"), ""), 64));
    CHECK(tr_jv_get(dd, "token") == NULL);
    CHECK(tr_jv_get(dd, "secret") == NULL);
    CHECK(tr_jv_get(dd, "code") == NULL);
    char stored_hash[65];
    snprintf(stored_hash, sizeof(stored_hash), "%s", tr_jv_str(tr_jv_get(dd, "tokenHash"), ""));
    char computed_hash[65];
    CHECK(tr_host_access_sha256_hex(token, strlen(token), computed_hash));
    CHECK(strcmp(computed_hash, stored_hash) == 0);
    tr_json_free(disk);

    /* Restart after approval reloads the registry and accepts the same token. */
    tr_host_access_destroy(e.host);
    CHECK(tr_host_access_init(e.host));
    do_remote(&e, "GET", "/api/device", "100.64.0.20", "PersistAgent/1.0",
              "bob@example.com", "Bob", cookie, false, NULL, &r);
    CHECK(r.status == 200);
    CHECK(strstr(r.body, "\"handler\":\"device\"") != NULL);
    CHECK(tr_host_access_device_valid(e.host, device_id_copy));
    root = NULL;
    CHECK(access_json_fresh(&e, &r, &root));
    CHECK(tr_jv_len(tr_jv_get(root, "pending")) == 0);
    CHECK(tr_jv_len(tr_jv_get(root, "devices")) == 1);
    tr_json_free(root);

    /* lastSeen advances on authenticated use. */
    int64_t before_seen = 0;
    root = NULL;
    CHECK(access_json_fresh(&e, &r, &root));
    before_seen = tr_jv_i64(tr_jv_get(tr_jv_at(tr_jv_get(root, "devices"), 0), "lastSeen"), 0);
    tr_json_free(root);
    sleep(1);
    do_remote(&e, "GET", "/api/device", "100.64.0.20", "PersistAgent/1.0",
              "bob@example.com", "Bob", cookie, false, NULL, &r);
    CHECK(r.status == 200);
    root = NULL;
    CHECK(access_json_fresh(&e, &r, &root));
    int64_t after_seen =
        tr_jv_i64(tr_jv_get(tr_jv_at(tr_jv_get(root, "devices"), 0), "lastSeen"), 0);
    CHECK(after_seen > before_seen);
    tr_json_free(root);

    /* Group/world-readable registry is rejected (fail closed, re-approval
     * needed). */
    tr_host_access_destroy(e.host);
    CHECK(chmod(path, 0644) == 0);
    CHECK(tr_host_access_init(e.host));
    CHECK(access_json_fresh(&e, &r, &root));
    CHECK(tr_jv_len(tr_jv_get(root, "devices")) == 0);
    tr_json_free(root);
    do_remote(&e, "GET", "/api/device", "100.64.0.20", "PersistAgent/1.0",
              "bob@example.com", "Bob", cookie, false, NULL, &r);
    CHECK(r.status == 401);
    check_no_store(&r);
    CHECK(strstr(r.body, "\"authRequired\":true") != NULL);
    CHECK(chmod(path, 0600) == 0);

    /* Parent verification also applies to access loads: the now-valid default
     * registry reloads, but the same 0600 owner file behind a symlinked parent
     * does not, and an unsafe relative override fails closed instead of
     * falling back to the default path. */
    tr_host_access_destroy(e.host);
    CHECK(tr_host_access_init(e.host));
    root = NULL;
    CHECK(access_json_fresh(&e, &r, &root));
    CHECK(tr_jv_len(tr_jv_get(root, "devices")) == 1);
    tr_json_free(root);

    char link_parent[PATH_MAX];
    snprintf(link_parent, sizeof(link_parent), "%s/access-parent-link", e.root);
    CHECK(symlink(cfg_dir, link_parent) == 0);
    char linked_path[PATH_MAX];
    snprintf(linked_path, sizeof(linked_path), "%s/access.json", link_parent);
    CHECK(setenv("TAILREMOTE_ACCESS_PATH", linked_path, 1) == 0);
    tr_host_access_destroy(e.host);
    CHECK(tr_host_access_init(e.host));
    root = NULL;
    CHECK(access_json_fresh(&e, &r, &root));
    CHECK(tr_jv_len(tr_jv_get(root, "devices")) == 0);
    tr_json_free(root);
    CHECK(!tr_host_access_device_valid(e.host, device_id_copy));
    do_remote(&e, "GET", "/api/device", "100.64.0.20", "PersistAgent/1.0",
              "bob@example.com", "Bob", cookie, false, NULL, &r);
    CHECK(r.status == 401);
    check_no_store(&r);
    CHECK(unlink(link_parent) == 0);

    CHECK(setenv("TAILREMOTE_ACCESS_PATH", "relative/access.json", 1) == 0);
    char invalid_access[PATH_MAX];
    CHECK(!tr_settings_access_path(invalid_access, sizeof(invalid_access)));
    tr_host_access_destroy(e.host);
    CHECK(tr_host_access_init(e.host));
    root = NULL;
    CHECK(access_json_fresh(&e, &r, &root));
    CHECK(tr_jv_len(tr_jv_get(root, "devices")) == 0);
    tr_json_free(root);
    unsetenv("TAILREMOTE_ACCESS_PATH");

    env_stop(&e);
}

#else /* !TAILREMOTE_DEVICE_APPROVAL */

static void test_compiled_off(void) {
    test_env_t e;
    env_start(&e);
    http_resp_t r;

    CHECK(!tr_host_access_gate_applies(e.host, false, false));
    CHECK(!tr_host_access_gate_applies(e.host, true, false));
    CHECK(!tr_host_access_gate_applies(e.host, false, true));

    /* No gate: remote API and navigation reach the normal handlers without cookies. */
    do_remote(&e, "GET", "/api/device", "100.64.0.5", "BrowserAgent/1.0", NULL, NULL, NULL,
              false, NULL, &r);
    CHECK(r.status == 200);
    CHECK(strstr(r.body, "\"handler\":\"device\"") != NULL);
    do_remote(&e, "GET", "/", "100.64.0.5", "BrowserAgent/1.0", NULL, NULL, NULL, true, NULL, &r);
    CHECK(r.status == 200);
    CHECK(strstr(r.body, "tailremote-index") != NULL);
    CHECK(strstr(r.body, "/api/access/claim") == NULL);

    /* Offer receives an empty device id when the gate is compiled out. */
    g_offer_seen = false;
    snprintf(g_offer_device_id, sizeof(g_offer_device_id), "stale");
    do_remote(&e, "POST", "/api/offer", "100.64.0.5", "BrowserAgent/1.0", NULL, NULL, NULL,
              false, "{\"sdp\":\"x\",\"displayId\":\"D1\"}", &r);
    CHECK(r.status == 200);
    CHECK(g_offer_seen);
    CHECK(g_offer_device_id[0] == '\0');

    /* GET /api/access still works locally and reports enabled:false. */
    tr_jv_t *root = NULL;
    admin_get(&e, &r);
    check_no_store(&r);
    root = parse_json(&r);
    CHECK(tr_jv_bool(tr_jv_get(root, "enabled"), true) == false);
    CHECK(tr_jv_len(tr_jv_get(root, "pending")) == 0);
    CHECK(tr_jv_len(tr_jv_get(root, "devices")) == 0);
    tr_json_free(root);

    /* Admin routes stay local-only even when compiled off. */
    do_remote(&e, "GET", "/api/access", "100.64.0.5", "BrowserAgent/1.0", NULL, NULL, NULL,
              false, NULL, &r);
    CHECK(r.status == 403);
    check_no_store(&r);
    CHECK(strstr(r.body, "Local access required") != NULL);

    /* State-changing admin routes report disabled, and claim does not exist. */
    char path[160];
    snprintf(path, sizeof(path), "/api/access/pending/%032d/approve", 0);
    admin_post(&e, path, &r);
    CHECK(r.status == 409);
    check_no_store(&r);
    CHECK(strstr(r.body, "disabled") != NULL);
    snprintf(path, sizeof(path), "/api/access/devices/%032d/revoke", 0);
    admin_post(&e, path, &r);
    CHECK(r.status == 409);
    check_no_store(&r);
    do_remote(&e, "GET", TR_HOST_ACCESS_CLAIM_PATH, "100.64.0.5", "BrowserAgent/1.0",
              NULL, NULL, NULL, false, NULL, &r);
    CHECK(r.status == 404);
    check_no_store(&r);

    env_stop(&e);
}

#endif

int main(void) {
    check_sha256_vectors();
#if TAILREMOTE_DEVICE_APPROVAL
    test_local_transport_requires_same_uid_and_key();
    test_preissued_pairing_flow();
    test_deny_expiry_and_recovery();
    test_pending_caps_and_creation_rate();
    test_self_serve_source_rejected();
    test_self_source_live_interfaces_and_fail_closed();
    test_self_source_direct_mode_unaffected();
    test_cookie_origin_required();
    test_persistence_load_and_permissions();
    printf("test_host_access: PASS\n");
#else
    test_local_transport_requires_same_uid_and_key();
    test_compiled_off();
    printf("test_host_access_off: PASS\n");
#endif
    return 0;
}
