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
    if (!out || cap < 7) return -1;
    snprintf(out, cap, "ABCDEF");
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

static void do_local(const test_env_t *e, const char *method, const char *path,
                     const char *cookie, const char *body, http_resp_t *resp) {
    char req[4096];
    local_request(req, sizeof(req), tailhttp_port(e->host->http), method, path, cookie, body);
    http_roundtrip(tailhttp_port(e->host->http), req, resp);
}

static void env_start(test_env_t *e) {
    memset(e, 0, sizeof(*e));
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
    h->cfg.direct_mode = false;
    h->cfg.headless = false;
    snprintf(h->hostname, sizeof(h->hostname), "test-host");
    snprintf(h->local_key, sizeof(h->local_key), "%s", kLocalKey);
    snprintf(h->direct_token, sizeof(h->direct_token), "ABCDEF");
    CHECK(pthread_mutex_init(&h->mu, NULL) == 0);
    CHECK(pthread_mutex_init(&h->direct_ctrl_mu, NULL) == 0);
    CHECK(pthread_mutex_init(&h->vdisp_mu, NULL) == 0);
    CHECK(pthread_mutex_init(&h->sleep_inhibit_mu, NULL) == 0);
    CHECK(pthread_mutex_init(&h->reaper_mu, NULL) == 0);
    snprintf(h->ts.url, sizeof(h->ts.url), "https://%s", kTsAuthority);
    h->ts.running = true;
    memset(e->peers, 0, sizeof(e->peers));
    snprintf(e->peers[0].ipv4, sizeof(e->peers[0].ipv4), "100.64.0.5");
    snprintf(e->peers[0].dns, sizeof(e->peers[0].dns), "browser.tailnet.ts.net");
    h->ts.peers = e->peers;
    h->ts.peer_count = 1;
    CHECK(tr_host_access_init(h));
    CHECK(tr_host_start_http(h) == 0);
    e->host = h;
}

static void env_stop(test_env_t *e) {
    tr_host_t *h = e->host;
    char access_path[PATH_MAX] = {0};
    bool have_path = tr_settings_access_path(access_path, sizeof(access_path));
    if (h->http) {
        tailhttp_destroy(h->http);
        h->http = NULL;
    }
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

#if TAILREMOTE_DEVICE_APPROVAL

/* Regression for the pending-approval hijack: a second browser/process that
 * shares the tailnet IP and User-Agent must never obtain another caller's
 * pending secret, and thus can never claim that caller's approved device
 * token. Pending requests are reused only when the matching tr_pending
 * cookie (secret + caller IP) is presented. */
static void test_pending_cookie_binding_regression(void) {
    test_env_t e;
    env_start(&e);
    http_resp_t r;
    tr_jv_t *root = NULL;
    char path[160];

    /* Original browser stores pending secret A. */
    do_remote(&e, "GET", "/", "100.64.0.5", "SharedUA/1.0",
              "alice@example.com", "Alice", NULL, true, NULL, &r);
    CHECK(r.status == 200);
    check_no_store(&r);
    char secret_a[129];
    extract_cookie(&r, TR_HOST_ACCESS_PENDING_COOKIE, secret_a, sizeof(secret_a));
    CHECK(is_hex_len(secret_a, 64));
    CHECK(access_json_fresh(&e, &r, &root));
    CHECK(tr_jv_len(tr_jv_get(root, "pending")) == 1);
    const tr_jv_t *p = tr_jv_at(tr_jv_get(root, "pending"), 0);
    char id_a[TR_HOST_ACCESS_ID_MAX + 1];
    snprintf(id_a, sizeof(id_a), "%s", tr_jv_str(tr_jv_get(p, "id"), ""));
    tr_json_free(root);

    /* Second caller with the same IP+UA but no pending cookie before
     * approval gets a distinct new pending request, never secret A. */
    do_remote(&e, "GET", "/", "100.64.0.5", "SharedUA/1.0",
              "alice@example.com", "Alice", NULL, true, NULL, &r);
    CHECK(r.status == 200);
    check_no_store(&r);
    char secret_b[129];
    extract_cookie(&r, TR_HOST_ACCESS_PENDING_COOKIE, secret_b, sizeof(secret_b));
    CHECK(is_hex_len(secret_b, 64));
    CHECK(strcmp(secret_b, secret_a) != 0);
    CHECK(strstr(r.headers, secret_a) == NULL);
    CHECK(strstr(r.body, secret_a) == NULL);
    CHECK(access_json_fresh(&e, &r, &root));
    CHECK(tr_jv_len(tr_jv_get(root, "pending")) == 2);
    tr_json_free(root);

    /* A bogus/stale pending cookie also creates a new pending request. */
    do_remote(&e, "GET", "/", "100.64.0.5", "SharedUA/1.0",
              "alice@example.com", "Alice", "tr_pending=deadbeef", true, NULL, &r);
    CHECK(r.status == 200);
    char secret_c[129];
    extract_cookie(&r, TR_HOST_ACCESS_PENDING_COOKIE, secret_c, sizeof(secret_c));
    CHECK(is_hex_len(secret_c, 64));
    CHECK(strcmp(secret_c, secret_a) != 0);
    CHECK(strcmp(secret_c, secret_b) != 0);
    CHECK(access_json_fresh(&e, &r, &root));
    CHECK(tr_jv_len(tr_jv_get(root, "pending")) == 3);
    tr_json_free(root);

    /* Approve the original request. */
    snprintf(path, sizeof(path), "/api/access/pending/%s/approve", id_a);
    admin_post(&e, path, &r);
    CHECK(r.status == 200);
    check_no_store(&r);
    tr_jv_t *ok = parse_json(&r);
    CHECK(tr_jv_bool(tr_jv_get(ok, "ok"), false));
    tr_json_free(ok);
    CHECK(access_json_fresh(&e, &r, &root));
    CHECK(tr_jv_len(tr_jv_get(root, "pending")) == 2);
    CHECK(tr_jv_len(tr_jv_get(root, "devices")) == 1);
    tr_json_free(root);

    /* A no-cookie claim from the same IP+UA cannot claim the approved device
     * token. */
    do_remote(&e, "GET", TR_HOST_ACCESS_CLAIM_PATH, "100.64.0.5", "SharedUA/1.0",
              "alice@example.com", "Alice", NULL, false, NULL, &r);
    CHECK(r.status == 404);
    check_no_store(&r);
    tr_jv_t *claim = parse_json(&r);
    CHECK(strcmp(tr_jv_str(tr_jv_get(claim, "state"), ""), "missing") == 0);
    tr_json_free(claim);
    CHECK(strstr(r.headers, "Set-Cookie: tr_device=") == NULL);

    /* Same IP+UA no-cookie caller after approval still gets a fresh pending
     * request (secret D), not the already-approved request's secret A. */
    do_remote(&e, "GET", "/", "100.64.0.5", "SharedUA/1.0",
              "alice@example.com", "Alice", NULL, true, NULL, &r);
    CHECK(r.status == 200);
    check_no_store(&r);
    char secret_d[129];
    extract_cookie(&r, TR_HOST_ACCESS_PENDING_COOKIE, secret_d, sizeof(secret_d));
    CHECK(is_hex_len(secret_d, 64));
    CHECK(strcmp(secret_d, secret_a) != 0);
    CHECK(strcmp(secret_d, secret_b) != 0);
    CHECK(strcmp(secret_d, secret_c) != 0);
    CHECK(strstr(r.headers, secret_a) == NULL);
    CHECK(strstr(r.body, secret_a) == NULL);

    /* That caller can only poll its own pending request and never obtains a
     * device cookie. */
    char cookie_d[320];
    snprintf(cookie_d, sizeof(cookie_d), "%s=%s",
             TR_HOST_ACCESS_PENDING_COOKIE, secret_d);
    do_remote(&e, "GET", TR_HOST_ACCESS_CLAIM_PATH, "100.64.0.5", "SharedUA/1.0",
              "alice@example.com", "Alice", cookie_d, false, NULL, &r);
    CHECK(r.status == 200);
    check_no_store(&r);
    claim = parse_json(&r);
    CHECK(strcmp(tr_jv_str(tr_jv_get(claim, "state"), ""), "pending") == 0);
    tr_json_free(claim);
    CHECK(strstr(r.headers, "Set-Cookie: tr_device=") == NULL);

    /* The original pending-cookie holder succeeds exactly once. */
    char cookie_a[320];
    snprintf(cookie_a, sizeof(cookie_a), "%s=%s",
             TR_HOST_ACCESS_PENDING_COOKIE, secret_a);
    do_remote(&e, "GET", TR_HOST_ACCESS_CLAIM_PATH, "100.64.0.5", "SharedUA/1.0",
              "alice@example.com", "Alice", cookie_a, false, NULL, &r);
    CHECK(r.status == 200);
    check_no_store(&r);
    claim = parse_json(&r);
    CHECK(strcmp(tr_jv_str(tr_jv_get(claim, "state"), ""), "approved") == 0);
    tr_json_free(claim);
    char devtok[129];
    extract_cookie(&r, TR_HOST_ACCESS_DEVICE_COOKIE, devtok, sizeof(devtok));
    CHECK(is_hex_len(devtok, 64));

    /* The attacker's own pending request still cannot claim that token. */
    do_remote(&e, "GET", TR_HOST_ACCESS_CLAIM_PATH, "100.64.0.5", "SharedUA/1.0",
              "alice@example.com", "Alice", cookie_d, false, NULL, &r);
    CHECK(r.status == 200);
    claim = parse_json(&r);
    CHECK(strcmp(tr_jv_str(tr_jv_get(claim, "state"), ""), "pending") == 0);
    tr_json_free(claim);
    CHECK(strstr(r.headers, "Set-Cookie: tr_device=") == NULL);

    env_stop(&e);
}

static void test_basic_approval_flow(void) {
    test_env_t e;
    env_start(&e);
    tr_host_t *host = e.host;
    http_resp_t r;

    CHECK(tr_host_access_gate_applies(host, false, false));
    CHECK(!tr_host_access_gate_applies(host, true, false));
    CHECK(!tr_host_access_gate_applies(host, false, true));

    /* Local-key API access is never gated. */
    do_local(&e, "GET", "/api/device", NULL, NULL, &r);
    CHECK(r.status == 200);
    CHECK(strstr(r.body, "\"handler\":\"device\"") != NULL);

    /* Remote navigation creates a pending request and sets the pending cookie. */
    do_remote(&e, "GET", "/", "100.64.0.5", "BrowserAgent/1.0",
              "alice@example.com", "Alice", NULL, true, NULL, &r);
    CHECK(r.status == 200);
    check_no_store(&r);
    CHECK(strstr(r.body, "/api/access/claim") != NULL);
    CHECK(strstr(r.body, "tailremote-index") == NULL);
    CHECK(strstr(r.headers, "Domain=") == NULL);
    char pending_secret[129];
    extract_cookie(&r, TR_HOST_ACCESS_PENDING_COOKIE, pending_secret, sizeof(pending_secret));
    CHECK(is_hex_len(pending_secret, 64));
    char expect_cookie[256];
    snprintf(expect_cookie, sizeof(expect_cookie),
             "Set-Cookie: %s=%s; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=%d",
             TR_HOST_ACCESS_PENDING_COOKIE, pending_secret,
             TR_HOST_ACCESS_PENDING_COOKIE_MAX_AGE);
    CHECK(strstr(r.headers, expect_cookie) != NULL);

    /* Poll before approval reports pending. */
    char cookie_hdr[320];
    snprintf(cookie_hdr, sizeof(cookie_hdr), "%s=%s",
             TR_HOST_ACCESS_PENDING_COOKIE, pending_secret);
    do_remote(&e, "GET", TR_HOST_ACCESS_CLAIM_PATH, "100.64.0.5", "BrowserAgent/1.0",
              "alice@example.com", "Alice", cookie_hdr, false, NULL, &r);
    CHECK(r.status == 200);
    check_no_store(&r);
    tr_jv_t *claim = parse_json(&r);
    CHECK(strcmp(tr_jv_str(tr_jv_get(claim, "state"), ""), "pending") == 0);
    CHECK(tr_jv_i64(tr_jv_get(claim, "expiresAt"), 0) > 0);
    tr_json_free(claim);

    /* Admin view lists the pending request with identity labels. */
    tr_jv_t *root = NULL;
    CHECK(access_json_fresh(&e, &r, &root));
    const tr_jv_t *pending = tr_jv_get(root, "pending");
    const tr_jv_t *devices = tr_jv_get(root, "devices");
    CHECK(tr_jv_len(pending) == 1);
    CHECK(tr_jv_len(devices) == 0);
    const tr_jv_t *p = tr_jv_at(pending, 0);
    const char *pending_id = tr_jv_str(tr_jv_get(p, "id"), "");
    CHECK(is_hex_len(pending_id, 32));
    CHECK(strcmp(tr_jv_str(tr_jv_get(p, "login"), ""), "alice@example.com") == 0);
    CHECK(strcmp(tr_jv_str(tr_jv_get(p, "name"), ""), "Alice") == 0);
    CHECK(strcmp(tr_jv_str(tr_jv_get(p, "peer"), ""), "browser.tailnet.ts.net") == 0);
    CHECK(strcmp(tr_jv_str(tr_jv_get(p, "ip"), ""), "100.64.0.5") == 0);
    CHECK(strcmp(tr_jv_str(tr_jv_get(p, "userAgent"), ""), "BrowserAgent/1.0") == 0);
    int64_t created = tr_jv_i64(tr_jv_get(p, "createdAt"), 0);
    int64_t expires = tr_jv_i64(tr_jv_get(p, "expiresAt"), 0);
    CHECK(created > 0);
    CHECK(expires - created == TR_HOST_ACCESS_PENDING_TTL_SEC);
    CHECK(tr_jv_get(p, "token") == NULL);
    CHECK(tr_jv_get(p, "tokenHash") == NULL);
    CHECK(tr_jv_get(p, "secret") == NULL);
    check_no_secret_fields(&r);
    char pending_id_copy[TR_HOST_ACCESS_ID_MAX + 1];
    snprintf(pending_id_copy, sizeof(pending_id_copy), "%s", pending_id);
    tr_json_free(root);

    /* Remote API without a device cookie is rejected with authRequired. */
    do_remote(&e, "GET", "/api/device", "100.64.0.5", "BrowserAgent/1.0",
              "alice@example.com", "Alice", NULL, false, NULL, &r);
    CHECK(r.status == 401);
    check_no_store(&r);
    CHECK(strstr(r.body, "\"authRequired\":true") != NULL);

    /* Reload with the same pending cookie reuses the pending request. */
    do_remote(&e, "GET", "/", "100.64.0.5", "BrowserAgent/1.0",
              "alice@example.com", "Alice", cookie_hdr, true, NULL, &r);
    CHECK(r.status == 200);
    check_no_store(&r);
    char pending_secret2[129];
    extract_cookie(&r, TR_HOST_ACCESS_PENDING_COOKIE, pending_secret2, sizeof(pending_secret2));
    CHECK(strcmp(pending_secret2, pending_secret) == 0);
    CHECK(access_json_fresh(&e, &r, &root));
    CHECK(tr_jv_len(tr_jv_get(root, "pending")) == 1);
    CHECK(strcmp(tr_jv_str(tr_jv_get(tr_jv_at(tr_jv_get(root, "pending"), 0), "id"), ""),
                 pending_id_copy) == 0);
    tr_json_free(root);

    /* Admin routes reject remote callers even with trusted tailnet identity. */
    do_remote(&e, "GET", "/api/access", "100.64.0.5", "BrowserAgent/1.0",
              "alice@example.com", "Alice", NULL, false, NULL, &r);
    CHECK(r.status == 403);
    CHECK(strstr(r.body, "Local access required") != NULL);

    /* Unknown/expired admin actions return 404/409 without side effects. */
    char path[160];
    snprintf(path, sizeof(path), "/api/access/pending/%032d/approve", 0);
    admin_post(&e, path, &r);
    CHECK(r.status == 404);
    snprintf(path, sizeof(path), "/api/access/pending/%032d/deny", 0);
    admin_post(&e, path, &r);
    CHECK(r.status == 404);
    snprintf(path, sizeof(path), "/api/access/devices/%032d/revoke", 0);
    admin_post(&e, path, &r);
    CHECK(r.status == 404);

    /* Approve. */
    snprintf(path, sizeof(path), "/api/access/pending/%s/approve", pending_id_copy);
    admin_post(&e, path, &r);
    CHECK(r.status == 200);
    check_no_store(&r);
    tr_jv_t *ok = parse_json(&r);
    CHECK(tr_jv_bool(tr_jv_get(ok, "ok"), false));
    tr_json_free(ok);

    CHECK(access_json_fresh(&e, &r, &root));
    pending = tr_jv_get(root, "pending");
    devices = tr_jv_get(root, "devices");
    CHECK(tr_jv_len(pending) == 0);
    CHECK(tr_jv_len(devices) == 1);
    const tr_jv_t *d = tr_jv_at(devices, 0);
    const char *device_id = tr_jv_str(tr_jv_get(d, "id"), "");
    CHECK(is_hex_len(device_id, 32));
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
    check_no_secret_fields(&r);
    char device_id_copy[TR_HOST_ACCESS_ID_MAX + 1];
    snprintf(device_id_copy, sizeof(device_id_copy), "%s", device_id);
    tr_json_free(root);

    /* Registry file: atomic 0600 with only a SHA-256 token hash. */
    char access_path[PATH_MAX];
    CHECK(tr_settings_access_path(access_path, sizeof(access_path)));
    char cfg_dir[PATH_MAX];
    snprintf(cfg_dir, sizeof(cfg_dir), "%s/tailremote", e.root);
    struct stat st;
    CHECK(lstat(access_path, &st) == 0);
    CHECK(S_ISREG(st.st_mode));
    CHECK(st.st_uid == geteuid());
    CHECK((st.st_mode & 0777) == 0600);
    CHECK(lstat(cfg_dir, &st) == 0);
    CHECK((st.st_mode & 0777) == 0700);
    char lock_path[PATH_MAX];
    snprintf(lock_path, sizeof(lock_path), "%s.lock", access_path);
    CHECK(lstat(lock_path, &st) == 0);
    CHECK((st.st_mode & 0777) == 0600);
    char raw[65536];
    size_t raw_len = read_file(access_path, raw, sizeof(raw));
    CHECK(raw_len > 0);
    CHECK(strstr(raw, pending_secret) == NULL);
    CHECK(strstr(raw, pending_id_copy) == NULL);
    tr_jv_t *disk = tr_json_parse(raw, raw_len);
    CHECK(tr_jv_is_obj(disk));
    CHECK(tr_jv_len(tr_jv_get(disk, "devices")) == 1);
    const tr_jv_t *dd = tr_jv_at(tr_jv_get(disk, "devices"), 0);
    CHECK(strcmp(tr_jv_str(tr_jv_get(dd, "id"), ""), device_id_copy) == 0);
    CHECK(is_hex_len(tr_jv_str(tr_jv_get(dd, "tokenHash"), ""), 64));
    CHECK(tr_jv_get(dd, "token") == NULL);
    CHECK(tr_jv_get(dd, "secret") == NULL);
    char stored_hash[65];
    snprintf(stored_hash, sizeof(stored_hash), "%s", tr_jv_str(tr_jv_get(dd, "tokenHash"), ""));
    tr_json_free(disk);

    /* Claim delivers the device cookie exactly once. */
    do_remote(&e, "GET", TR_HOST_ACCESS_CLAIM_PATH, "100.64.0.5", "BrowserAgent/1.0",
              "alice@example.com", "Alice", cookie_hdr, false, NULL, &r);
    CHECK(r.status == 200);
    check_no_store(&r);
    claim = parse_json(&r);
    CHECK(strcmp(tr_jv_str(tr_jv_get(claim, "state"), ""), "approved") == 0);
    tr_json_free(claim);
    char device_token[129];
    extract_cookie(&r, TR_HOST_ACCESS_DEVICE_COOKIE, device_token, sizeof(device_token));
    CHECK(is_hex_len(device_token, 64));
    CHECK(strcmp(device_token, pending_secret) != 0);
    snprintf(expect_cookie, sizeof(expect_cookie),
             "Set-Cookie: %s=%s; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=%d",
             TR_HOST_ACCESS_DEVICE_COOKIE, device_token,
             TR_HOST_ACCESS_DEVICE_COOKIE_MAX_AGE);
    CHECK(strstr(r.headers, expect_cookie) != NULL);
    CHECK(strstr(r.headers, "Domain=") == NULL);
    char clear_cookie[192];
    snprintf(clear_cookie, sizeof(clear_cookie),
             "Set-Cookie: %s=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0",
             TR_HOST_ACCESS_PENDING_COOKIE);
    CHECK(strstr(r.headers, clear_cookie) != NULL);

    /* Only the hash is on disk; the plaintext token never appears. */
    raw_len = read_file(access_path, raw, sizeof(raw));
    CHECK(strstr(raw, device_token) == NULL);
    CHECK(strstr(raw, "tokenHash") != NULL);
    char computed_hash[65];
    CHECK(tr_host_access_sha256_hex(device_token, strlen(device_token), computed_hash));
    CHECK(strcmp(computed_hash, stored_hash) == 0);

    /* A claimed pending cookie cannot deliver again. */
    do_remote(&e, "GET", TR_HOST_ACCESS_CLAIM_PATH, "100.64.0.5", "BrowserAgent/1.0",
              "alice@example.com", "Alice", cookie_hdr, false, NULL, &r);
    CHECK(r.status == 404);
    check_no_store(&r);
    claim = parse_json(&r);
    CHECK(strcmp(tr_jv_str(tr_jv_get(claim, "state"), ""), "missing") == 0);
    tr_json_free(claim);
    CHECK(strstr(r.headers, "Set-Cookie: tr_device=") == NULL);

    /* Device cookie authenticates API and offer, with association passed in. */
    char device_cookie[320];
    snprintf(device_cookie, sizeof(device_cookie), "%s=%s",
             TR_HOST_ACCESS_DEVICE_COOKIE, device_token);
    do_remote(&e, "GET", "/api/device", "100.64.0.5", "BrowserAgent/1.0",
              "alice@example.com", "Alice", device_cookie, false, NULL, &r);
    CHECK(r.status == 200);
    CHECK(strstr(r.body, "\"handler\":\"device\"") != NULL);
    g_offer_seen = false;
    g_offer_device_id[0] = '\0';
    do_remote(&e, "POST", "/api/offer", "100.64.0.5", "BrowserAgent/1.0",
              "alice@example.com", "Alice", device_cookie, false,
              "{\"sdp\":\"x\",\"displayId\":\"D1\",\"clientId\":\"c1\"}", &r);
    CHECK(r.status == 200);
    CHECK(g_offer_seen);
    CHECK(strcmp(g_offer_device_id, device_id_copy) == 0);

    /* Remote admin remains forbidden even with a valid device cookie. */
    do_remote(&e, "GET", "/api/access", "100.64.0.5", "BrowserAgent/1.0",
              "alice@example.com", "Alice", device_cookie, false, NULL, &r);
    CHECK(r.status == 403);
    CHECK(strstr(r.body, "Local access required") != NULL);

    /* A bad device cookie is rejected and cleared. */
    do_remote(&e, "GET", "/api/device", "100.64.0.5", "BrowserAgent/1.0", NULL, NULL,
              "tr_device=deadbeef", false, NULL, &r);
    CHECK(r.status == 401);
    check_no_store(&r);
    CHECK(strstr(r.body, "\"authRequired\":true") != NULL);
    char clear_device[192];
    snprintf(clear_device, sizeof(clear_device),
             "Set-Cookie: %s=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0",
             TR_HOST_ACCESS_DEVICE_COOKIE);
    CHECK(strstr(r.headers, clear_device) != NULL);

    /* Registry reloads across an access-module restart. */
    tr_host_access_destroy(host);
    CHECK(tr_host_access_init(host));
    do_remote(&e, "GET", "/api/device", "100.64.0.5", "BrowserAgent/1.0",
              "alice@example.com", "Alice", device_cookie, false, NULL, &r);
    CHECK(r.status == 200);
    CHECK(access_json_fresh(&e, &r, &root));
    CHECK(tr_jv_len(tr_jv_get(root, "devices")) == 1);
    CHECK(strcmp(tr_jv_str(tr_jv_get(tr_jv_at(tr_jv_get(root, "devices"), 0), "id"), ""),
                 device_id_copy) == 0);
    tr_json_free(root);
    CHECK(tr_host_access_device_valid(host, device_id_copy));

    /* lastSeen advances on authenticated requests. */
    int64_t before_seen = 0;
    CHECK(access_json_fresh(&e, &r, &root));
    before_seen = tr_jv_i64(tr_jv_get(tr_jv_at(tr_jv_get(root, "devices"), 0), "lastSeen"), 0);
    tr_json_free(root);
    sleep(1);
    do_remote(&e, "GET", "/api/device", "100.64.0.5", "BrowserAgent/1.0", NULL, NULL,
              device_cookie, false, NULL, &r);
    CHECK(r.status == 200);
    CHECK(access_json_fresh(&e, &r, &root));
    int64_t after_seen =
        tr_jv_i64(tr_jv_get(tr_jv_at(tr_jv_get(root, "devices"), 0), "lastSeen"), 0);
    CHECK(after_seen > before_seen);
    tr_json_free(root);

    /* Sessions carry the approved device id; revoke closes only matching ones. */
    tr_session_t *sA = (tr_session_t *)calloc(1, sizeof(*sA));
    tr_session_t *sB = (tr_session_t *)calloc(1, sizeof(*sB));
    tr_session_t *sC = (tr_session_t *)calloc(1, sizeof(*sC));
    CHECK(sA && sB && sC);
    snprintf(sA->device_id, sizeof(sA->device_id), "%s", device_id_copy);
    snprintf(sB->device_id, sizeof(sB->device_id), "other-device-id");
    snprintf(sC->device_id, sizeof(sC->device_id), "%s", device_id_copy);
    sA->in_use = sB->in_use = sC->in_use = true;
    host->sessions[0] = sA;
    host->sessions[1] = sB;
    host->sessions[2] = sC;
    CHECK(access_json_fresh(&e, &r, &root));
    CHECK(tr_jv_i64(tr_jv_get(tr_jv_at(tr_jv_get(root, "devices"), 0), "activeSessions"), -1) == 2);
    tr_json_free(root);
    g_teardown_count = 0;
    memset(g_teardown_sessions, 0, sizeof(g_teardown_sessions));
    snprintf(path, sizeof(path), "/api/access/devices/%s/revoke", device_id_copy);
    admin_post(&e, path, &r);
    CHECK(r.status == 200);
    check_no_store(&r);
    tr_jv_t *rev = parse_json(&r);
    CHECK(tr_jv_bool(tr_jv_get(rev, "ok"), false));
    CHECK(tr_jv_i64(tr_jv_get(rev, "sessionsClosed"), -1) == 2);
    tr_json_free(rev);
    CHECK(host->sessions[0] == NULL);
    CHECK(host->sessions[1] == sB);
    CHECK(host->sessions[2] == NULL);
    CHECK(g_teardown_count == 2);
    CHECK(g_teardown_sessions[0] == sA);
    CHECK(g_teardown_sessions[1] == sC);
    free(sA);
    free(sB);
    free(sC);
    host->sessions[1] = NULL;
    CHECK(!tr_host_access_device_valid(host, device_id_copy));

    CHECK(access_json_fresh(&e, &r, &root));
    CHECK(tr_jv_len(tr_jv_get(root, "devices")) == 0);
    tr_json_free(root);
    raw_len = read_file(access_path, raw, sizeof(raw));
    CHECK(strstr(raw, device_token) == NULL);
    CHECK(strstr(raw, stored_hash) == NULL);
    tr_jv_t *disk_empty = tr_json_parse(raw, raw_len);
    CHECK(tr_jv_is_obj(disk_empty));
    CHECK(tr_jv_len(tr_jv_get(disk_empty, "devices")) == 0);
    tr_json_free(disk_empty);

    /* The revoked device cookie is cleared and rejected. */
    do_remote(&e, "GET", "/api/device", "100.64.0.5", "BrowserAgent/1.0", NULL, NULL,
              device_cookie, false, NULL, &r);
    CHECK(r.status == 401);
    check_no_store(&r);
    CHECK(strstr(r.body, "\"authRequired\":true") != NULL);
    CHECK(strstr(r.headers, clear_device) != NULL);

    /* Approve/deny/revoke on unknown IDs after revocation. */
    snprintf(path, sizeof(path), "/api/access/pending/%s/approve", pending_id_copy);
    admin_post(&e, path, &r);
    CHECK(r.status == 404);
    snprintf(path, sizeof(path), "/api/access/devices/%s/revoke", device_id_copy);
    admin_post(&e, path, &r);
    CHECK(r.status == 404);

    env_stop(&e);
}

static void test_deny_expired_and_fallbacks(void) {
    test_env_t e;
    env_start(&e);
    tr_host_t *host = e.host;
    http_resp_t r;

    /* Tagged device: no identity headers, fallback peer/ip/UA. */
    do_remote(&e, "GET", "/", "100.64.0.7", "TaggedAgent/2.0", NULL, NULL, NULL, true, NULL, &r);
    CHECK(r.status == 200);
    char secret[129];
    extract_cookie(&r, TR_HOST_ACCESS_PENDING_COOKIE, secret, sizeof(secret));
    CHECK(is_hex_len(secret, 64));
    tr_jv_t *root = NULL;
    CHECK(access_json_fresh(&e, &r, &root));
    const tr_jv_t *p = tr_jv_at(tr_jv_get(root, "pending"), 0);
    CHECK(strcmp(tr_jv_str(tr_jv_get(p, "login"), "x"), "") == 0);
    CHECK(strcmp(tr_jv_str(tr_jv_get(p, "name"), "x"), "") == 0);
    CHECK(strcmp(tr_jv_str(tr_jv_get(p, "peer"), ""), "100.64.0.7") == 0);
    CHECK(strcmp(tr_jv_str(tr_jv_get(p, "ip"), ""), "100.64.0.7") == 0);
    CHECK(strcmp(tr_jv_str(tr_jv_get(p, "userAgent"), ""), "TaggedAgent/2.0") == 0);
    char id2[TR_HOST_ACCESS_ID_MAX + 1];
    snprintf(id2, sizeof(id2), "%s", tr_jv_str(tr_jv_get(p, "id"), ""));
    tr_json_free(root);

    /* Deny. */
    char path[160];
    snprintf(path, sizeof(path), "/api/access/pending/%s/deny", id2);
    admin_post(&e, path, &r);
    CHECK(r.status == 200);
    tr_jv_t *ok = parse_json(&r);
    CHECK(tr_jv_bool(tr_jv_get(ok, "ok"), false));
    tr_json_free(ok);
    CHECK(access_json_fresh(&e, &r, &root));
    CHECK(tr_jv_len(tr_jv_get(root, "pending")) == 0);
    CHECK(tr_jv_len(tr_jv_get(root, "devices")) == 0);
    tr_json_free(root);

    char cookie_hdr[320];
    snprintf(cookie_hdr, sizeof(cookie_hdr), "%s=%s", TR_HOST_ACCESS_PENDING_COOKIE, secret);
    do_remote(&e, "GET", TR_HOST_ACCESS_CLAIM_PATH, "100.64.0.7", "TaggedAgent/2.0",
              NULL, NULL, cookie_hdr, false, NULL, &r);
    CHECK(r.status == 200);
    tr_jv_t *claim = parse_json(&r);
    CHECK(strcmp(tr_jv_str(tr_jv_get(claim, "state"), ""), "denied") == 0);
    tr_json_free(claim);
    CHECK(strstr(r.headers, "Set-Cookie: tr_pending=;") != NULL);
    CHECK(strstr(r.headers, "Set-Cookie: tr_device=") == NULL);
    do_remote(&e, "GET", TR_HOST_ACCESS_CLAIM_PATH, "100.64.0.7", "TaggedAgent/2.0",
              NULL, NULL, cookie_hdr, false, NULL, &r);
    CHECK(r.status == 404);
    claim = parse_json(&r);
    CHECK(strcmp(tr_jv_str(tr_jv_get(claim, "state"), ""), "missing") == 0);
    tr_json_free(claim);

    /* Expired pending: approve/deny report 409, claim reports expired. */
    do_remote(&e, "GET", "/", "100.64.0.8", "ExpireAgent/1.0", NULL, NULL, NULL, true, NULL, &r);
    CHECK(r.status == 200);
    char secret2[129];
    extract_cookie(&r, TR_HOST_ACCESS_PENDING_COOKIE, secret2, sizeof(secret2));
    CHECK(access_json_fresh(&e, &r, &root));
    p = tr_jv_at(tr_jv_get(root, "pending"), 0);
    char id3[TR_HOST_ACCESS_ID_MAX + 1];
    snprintf(id3, sizeof(id3), "%s", tr_jv_str(tr_jv_get(p, "id"), ""));
    tr_json_free(root);
    tr_host_access_test_expire_all_pending(host);
    snprintf(path, sizeof(path), "/api/access/pending/%s/approve", id3);
    admin_post(&e, path, &r);
    CHECK(r.status == 409);
    snprintf(path, sizeof(path), "/api/access/pending/%s/deny", id3);
    admin_post(&e, path, &r);
    CHECK(r.status == 409);
    snprintf(cookie_hdr, sizeof(cookie_hdr), "%s=%s", TR_HOST_ACCESS_PENDING_COOKIE, secret2);
    do_remote(&e, "GET", TR_HOST_ACCESS_CLAIM_PATH, "100.64.0.8", "ExpireAgent/1.0",
              NULL, NULL, cookie_hdr, false, NULL, &r);
    CHECK(r.status == 404);
    claim = parse_json(&r);
    CHECK(strcmp(tr_jv_str(tr_jv_get(claim, "state"), ""), "expired") == 0);
    tr_json_free(claim);
    CHECK(access_json_fresh(&e, &r, &root));
    CHECK(tr_jv_len(tr_jv_get(root, "pending")) == 0);
    CHECK(tr_jv_len(tr_jv_get(root, "devices")) == 0);
    tr_json_free(root);

    /* Approved but never claimed before expiry: device remains revocable, no token leaks. */
    do_remote(&e, "GET", "/", "100.64.0.9", "OrphanAgent/1.0", NULL, NULL, NULL, true, NULL, &r);
    CHECK(r.status == 200);
    char secret3[129];
    extract_cookie(&r, TR_HOST_ACCESS_PENDING_COOKIE, secret3, sizeof(secret3));
    CHECK(access_json_fresh(&e, &r, &root));
    p = tr_jv_at(tr_jv_get(root, "pending"), 0);
    char id4[TR_HOST_ACCESS_ID_MAX + 1];
    snprintf(id4, sizeof(id4), "%s", tr_jv_str(tr_jv_get(p, "id"), ""));
    tr_json_free(root);
    snprintf(path, sizeof(path), "/api/access/pending/%s/approve", id4);
    admin_post(&e, path, &r);
    CHECK(r.status == 200);
    CHECK(access_json_fresh(&e, &r, &root));
    CHECK(tr_jv_len(tr_jv_get(root, "devices")) == 1);
    const tr_jv_t *d = tr_jv_at(tr_jv_get(root, "devices"), 0);
    char orphan_device[TR_HOST_ACCESS_ID_MAX + 1];
    snprintf(orphan_device, sizeof(orphan_device), "%s", tr_jv_str(tr_jv_get(d, "id"), ""));
    tr_json_free(root);
    tr_host_access_test_expire_all_pending(host);
    snprintf(cookie_hdr, sizeof(cookie_hdr), "%s=%s", TR_HOST_ACCESS_PENDING_COOKIE, secret3);
    do_remote(&e, "GET", TR_HOST_ACCESS_CLAIM_PATH, "100.64.0.9", "OrphanAgent/1.0",
              NULL, NULL, cookie_hdr, false, NULL, &r);
    CHECK(r.status == 404);
    claim = parse_json(&r);
    CHECK(strcmp(tr_jv_str(tr_jv_get(claim, "state"), ""), "expired") == 0);
    tr_json_free(claim);
    snprintf(path, sizeof(path), "/api/access/devices/%s/revoke", orphan_device);
    admin_post(&e, path, &r);
    CHECK(r.status == 200);
    tr_jv_t *rev = parse_json(&r);
    CHECK(tr_jv_bool(tr_jv_get(rev, "ok"), false));
    CHECK(tr_jv_i64(tr_jv_get(rev, "sessionsClosed"), -1) == 0);
    tr_json_free(rev);
    CHECK(access_json_fresh(&e, &r, &root));
    CHECK(tr_jv_len(tr_jv_get(root, "devices")) == 0);
    tr_json_free(root);

    env_stop(&e);
}

static void test_pending_caps_and_creation_rate(void) {
    /* Per-IP active-pending cap. */
    {
        test_env_t e;
        env_start(&e);
        http_resp_t r;
        char first_secret[129] = {0};
        for (int i = 0; i < TR_HOST_ACCESS_MAX_PENDING_PER_IP; ++i) {
            char ua[64];
            snprintf(ua, sizeof(ua), "CapAgent/%d", i);
            do_remote(&e, "GET", "/", "100.64.4.1", ua, NULL, NULL, NULL, true, NULL, &r);
            CHECK(r.status == 200);
            check_no_store(&r);
            char secret[129];
            extract_cookie(&r, TR_HOST_ACCESS_PENDING_COOKIE, secret, sizeof(secret));
            CHECK(is_hex_len(secret, 64));
            if (i == 0) snprintf(first_secret, sizeof(first_secret), "%s", secret);
        }
        /* Another no-cookie request from the same IP cannot exceed the cap. */
        do_remote(&e, "GET", "/", "100.64.4.1", "CapAgent/over", NULL, NULL, NULL, true,
                  NULL, &r);
        CHECK(r.status == 429);
        CHECK(strstr(r.body, "Too many approval requests") != NULL);
        CHECK(strstr(r.headers, "Retry-After: 60") != NULL);
        tr_jv_t *root = NULL;
        CHECK(access_json_fresh(&e, &r, &root));
        CHECK(tr_jv_len(tr_jv_get(root, "pending")) == TR_HOST_ACCESS_MAX_PENDING_PER_IP);
        tr_json_free(root);

        /* Reloading with the matching pending cookie reuses its own slot even
         * when this IP is at the active-pending cap. */
        char cookie[320];
        snprintf(cookie, sizeof(cookie), "%s=%s",
                 TR_HOST_ACCESS_PENDING_COOKIE, first_secret);
        do_remote(&e, "GET", "/", "100.64.4.1", "CapAgent/0", NULL, NULL, cookie, true,
                  NULL, &r);
        CHECK(r.status == 200);
        check_no_store(&r);
        char reused[129];
        extract_cookie(&r, TR_HOST_ACCESS_PENDING_COOKIE, reused, sizeof(reused));
        CHECK(is_hex_len(reused, 64));
        CHECK(strcmp(reused, first_secret) == 0);
        root = NULL;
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
        for (int i = 0; i < TR_HOST_ACCESS_MAX_PENDING; ++i) {
            char xff[64];
            snprintf(xff, sizeof(xff), "100.64.5.%d", i + 1);
            do_remote(&e, "GET", "/", xff, "FillAgent/1.0", NULL, NULL, NULL, true, NULL, &r);
            CHECK(r.status == 200);
            check_no_store(&r);
        }
        do_remote(&e, "GET", "/", "100.64.5.99", "FillAgent/1.0", NULL, NULL, NULL, true,
                  NULL, &r);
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
                snprintf(ua, sizeof(ua), "RateAgent/%d", created + i);
                do_remote(&e, "GET", "/", "100.64.6.1", ua, NULL, NULL, NULL, true, NULL, &r);
                CHECK(r.status == 200);
                check_no_store(&r);
                char secret[129];
                extract_cookie(&r, TR_HOST_ACCESS_PENDING_COOKIE, secret, sizeof(secret));
                CHECK(is_hex_len(secret, 64));
            }
            created += batch;
            /* Expire pending requests so the per-IP active-pending slots are
             * free; only the per-IP creation rate budget remains consumed. */
            tr_host_access_test_expire_all_pending(e.host);
        }
        do_remote(&e, "GET", "/", "100.64.6.1", "RateAgent/over", NULL, NULL, NULL, true,
                  NULL, &r);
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

static void test_persistence_load_and_permissions(void) {
    test_env_t e;
    env_start(&e);
    http_resp_t r;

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

    const char *token = "known-device-token-0123456789abcdef";
    char token_hash[65];
    CHECK(tr_host_access_sha256_hex(token, strlen(token), token_hash));
    char json[1024];
    snprintf(json, sizeof(json),
             "{\"version\":1,\"devices\":[{\"id\":\"0123456789abcdef0123456789abcdef\","
             "\"tokenHash\":\"%s\",\"login\":\"bob@example.com\",\"name\":\"Bob\","
             "\"peer\":\"bob.tailnet.ts.net\",\"ip\":\"100.64.0.20\","
             "\"userAgent\":\"PersistAgent/1.0\",\"createdAt\":1700000000,"
             "\"lastSeen\":1700000100}]}",
             token_hash);
    CHECK(tr_settings_write_atomic_0600(path, json, strlen(json)));

    tr_host_t *host = e.host;
    tr_host_access_destroy(host);
    CHECK(tr_host_access_init(host));
    tr_jv_t *root = NULL;
    CHECK(access_json_fresh(&e, &r, &root));
    CHECK(tr_jv_len(tr_jv_get(root, "devices")) == 1);
    CHECK(strcmp(tr_jv_str(tr_jv_get(tr_jv_at(tr_jv_get(root, "devices"), 0), "login"), ""),
                 "bob@example.com") == 0);
    tr_json_free(root);
    do_remote(&e, "GET", "/api/device", "100.64.0.20", "PersistAgent/1.0", "bob@example.com",
              "Bob", "tr_device=known-device-token-0123456789abcdef", false, NULL, &r);
    CHECK(r.status == 200);

    /* Group/world-readable registry is rejected (fail closed, re-approval needed). */
    tr_host_access_destroy(host);
    CHECK(chmod(path, 0644) == 0);
    CHECK(tr_host_access_init(host));
    CHECK(access_json_fresh(&e, &r, &root));
    CHECK(tr_jv_len(tr_jv_get(root, "devices")) == 0);
    tr_json_free(root);
    do_remote(&e, "GET", "/api/device", "100.64.0.20", "PersistAgent/1.0", "bob@example.com",
              "Bob", "tr_device=known-device-token-0123456789abcdef", false, NULL, &r);
    CHECK(r.status == 401);
    CHECK(chmod(path, 0600) == 0);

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
    test_pending_cookie_binding_regression();
    test_basic_approval_flow();
    test_deny_expired_and_fallbacks();
    test_pending_caps_and_creation_rate();
    test_persistence_load_and_permissions();
    printf("test_host_access: PASS\n");
#else
    test_compiled_off();
    printf("test_host_access_off: PASS\n");
#endif
    return 0;
}
