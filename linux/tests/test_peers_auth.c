#include "host/tr_host_internal.h"
#include "host/tr_tailscale_proxy_peer.h"
#include "host/direct/tr_direct.h"
#include "tr_json.h"
#include "tr_settings.h"
#include "wol/tr_wol.h"

#undef NDEBUG
#include <arpa/inet.h>
#include <assert.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

void tr_transfer_clipboard_begin(tr_transfer_t *t) { (void)t; }
void tr_transfer_clipboard_suppress(tr_transfer_t *t) { (void)t; }
void tr_transfer_download(tr_transfer_t *t, tailhttp_conn_t *conn, const tailhttp_req_t *req) {
    (void)t; (void)req;
    tailhttp_send_error(conn, 404, "File is no longer available.", NULL, false);
}

static bool g_trusted_proxy = true;

bool tr_tailscale_is_trusted_loopback_proxy(const char *peer_ip, uint16_t peer_port,
                                            uint16_t server_port) {
    (void)peer_ip;
    (void)peer_port;
    (void)server_port;
    return g_trusted_proxy;
}

/* Same-UID loopback verification is exercised by test_local_http_transport and
 * test_tailscale_proxy_peer; this test only needs the local path to succeed
 * for its own loopback connections. */
bool tr_loopback_peer_same_user(const char *peer_ip, uint16_t peer_port,
                                uint16_t server_port) {
    (void)peer_port;
    (void)server_port;
    return peer_ip && (!strcmp(peer_ip, "127.0.0.1") || !strcmp(peer_ip, "::1") ||
                       !strcmp(peer_ip, "::ffff:127.0.0.1"));
}

bool tr_loopback_connected_server_same_user(int fd) { (void)fd; return true; }

/* Minimal stubs for non-/api/peers host symbols referenced by tr_host_http.c */
uint64_t tr_host_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}
void tr_host_refresh_idle_inhibit_locked(tr_host_t *host) { (void)host; }
void tr_host_sync_sleep_inhibit(tr_host_t *host) { (void)host; }
void tr_host_sync_direct_mdns(tr_host_t *host) { (void)host; }
bool tr_host_detach_session_locked(tr_host_t *host, tr_session_t *s) { (void)host; (void)s; return false; }
void tr_host_wake_reaper(tr_host_t *host) { (void)host; }
bool tr_host_update_idle_state_locked(tr_host_t *host) { (void)host; return false; }
void tr_host_reap_stale_sessions(tr_host_t *host) { (void)host; }
void tr_host_reap_and_unlock(tr_host_t *host) { pthread_mutex_unlock(&host->mu); }
void tr_host_teardown_session_resources(tr_session_t *s) { (void)s; }
void tr_host_format_direct_share_url(const char *ip, uint16_t port, const char *token,
                                     char *out, size_t cap) {
    (void)token;
    if (!out || cap == 0) return;
    snprintf(out, cap, "https://%s:%u/", ip, (unsigned)port);
}
int tr_capture_list_displays_cached(tr_display_t *out, int max_out) { (void)out; (void)max_out; return 0; }
tr_capture_backend_t tr_capture_detect_backend(void) { return TR_CAPTURE_BACKEND_NONE; }
bool tr_capture_display_hdr(const tr_display_t *display) { (void)display; return false; }
bool tr_stylus_uinput_available(void) { return false; }
bool tr_encoder_supports_hdr10(void) { return false; }
bool tr_encoder_supports_hevc(void) { return false; }
bool tr_capture_supports_virtual_display(void) { return false; }
tr_portal_vdisp_caps_t tr_portal_detect_vdisp_caps(void) {
    tr_portal_vdisp_caps_t c = {0};
    return c;
}
bool tr_panel_autostart_is_enabled(void) { return false; }
void tr_host_write_display_json(tr_jb_t *jb, const tr_display_t *d, bool hdr, tr_capture_backend_t backend, bool reconnect) {
    (void)jb; (void)d; (void)hdr; (void)backend; (void)reconnect;
}
void tailrtc_get_stats(tailrtc_t *rtc, tailrtc_stats_t *out) {
    (void)rtc;
    if (out) memset(out, 0, sizeof(*out));
}
const char *tr_update_platform_key(void) { return NULL; }
static int g_unlock_calls;
static bool g_unlock_pre_session;
void tr_host_handle_unlock(tr_host_t *host, tailhttp_conn_t *conn, const tailhttp_req_t *req,
                           bool pre_session) {
    (void)host; (void)req;
    g_unlock_calls++;
    g_unlock_pre_session = pre_session;
    tailhttp_send_json(conn, 200, "{}", 2, NULL);
}

void tr_host_handle_offer(tr_host_t *h, tailhttp_conn_t *c, const tailhttp_req_t *r, bool d, uint64_t g) {
    (void)h; (void)r; (void)d; (void)g;
    tailhttp_send_error(c, 400, "stub", NULL, false);
}
int tailrtc_send_datachannel(tailrtc_t *rtc, const char *utf8, size_t len) {
    (void)rtc; (void)utf8; (void)len;
    return 0;
}
void tr_stylus_uinput_release(tr_stylus_uinput_t *st, tr_input_t *fallback_in) {
    (void)st; (void)fallback_in;
}
void tr_input_release_all(tr_input_t *in) { (void)in; }
void tr_host_handle_session_routes(tr_host_t *h, tailhttp_conn_t *c, const tailhttp_req_t *r, bool d) {
    (void)h; (void)r; (void)d;
    tailhttp_send_error(c, 404, "stub", NULL, false);
}
void tr_host_handle_displays(tr_host_t *h, tailhttp_conn_t *c, const tailhttp_req_t *r, bool direct) {
    (void)direct;
    (void)h; (void)r;
    tailhttp_send_error(c, 404, "stub", NULL, false);
}
void tr_host_handle_drop_target(tr_host_t *h, tailhttp_conn_t *c, const tailhttp_req_t *r) {
    (void)h; (void)r;
    tailhttp_send_error(c, 404, "stub", NULL, false);
}
void tr_host_handle_clipboard(tr_host_t *h, tailhttp_conn_t *c, const tailhttp_req_t *r) {
    (void)h; (void)r;
    tailhttp_send_error(c, 404, "stub", NULL, false);
}
void tr_host_handle_upload(tr_host_t *h, tailhttp_conn_t *c, const tailhttp_req_t *r) {
    (void)h; (void)r;
    tailhttp_send_error(c, 404, "stub", NULL, false);
}

typedef struct {
    int status;
    int discovery_complete;
    bool any_set_cookie;
    bool cache_no_store;
    char body[4096];
    char cookie[65];
} http_reply_t;

static http_reply_t parse_http_reply(const char *buf) {
    http_reply_t rep;
    memset(&rep, 0, sizeof(rep));
    rep.discovery_complete = strstr(buf, "X-Discovery-Complete: 1\r\n") ? 1 :
                             strstr(buf, "X-Discovery-Complete: 0\r\n") ? 0 : -1;
    rep.any_set_cookie = strstr(buf, "Set-Cookie:") != NULL;
    rep.cache_no_store = strstr(buf, "Cache-Control: no-store\r\n") != NULL;
    const char *set = strstr(buf, "Set-Cookie: tr_sess=");
    if (set) assert(sscanf(set, "Set-Cookie: tr_sess=%64[0-9a-f]", rep.cookie) == 1);
    const char *sp = strchr(buf, ' ');
    if (sp) rep.status = atoi(sp + 1);
    const char *sep = strstr(buf, "\r\n\r\n");
    if (sep) {
        snprintf(rep.body, sizeof(rep.body), "%s", sep + 4);
    }
    return rep;
}

static http_reply_t send_http(uint16_t port, const char *raw_req) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    assert(inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) == 1);
    assert(connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);

    size_t len = strlen(raw_req);
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, raw_req + off, len - off);
        if (n <= 0) break;
        off += (size_t)n;
    }

    char buf[8192];
    size_t total = 0;
    while (total + 1 < sizeof(buf)) {
        ssize_t n = read(fd, buf + total, sizeof(buf) - 1 - total);
        if (n <= 0) break;
        total += (size_t)n;
    }
    buf[total] = '\0';
    close(fd);
    return parse_http_reply(buf);
}

static http_reply_t send_admin_http(const char *sock_path, const char *raw_req) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(fd >= 0);
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    assert(strlen(sock_path) < sizeof(addr.sun_path));
    memcpy(addr.sun_path, sock_path, strlen(sock_path) + 1);
    assert(connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);

    size_t len = strlen(raw_req);
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, raw_req + off, len - off);
        assert(n > 0);
        off += (size_t)n;
    }
    char buf[8192];
    size_t total = 0;
    while (total + 1 < sizeof(buf)) {
        ssize_t n = read(fd, buf + total, sizeof(buf) - 1 - total);
        if (n <= 0) break;
        total += (size_t)n;
    }
    buf[total] = '\0';
    close(fd);
    return parse_http_reply(buf);
}

static void expect_admin_404(const char *sock_path, const char *method, const char *path,
                             const char *body) {
    char req[1024];
    if (body) {
        int n = snprintf(req, sizeof(req),
                         "%s %s HTTP/1.1\r\n"
                         "Host: localhost\r\n"
                         "Origin: http://evil.example\r\n"
                         "Content-Type: application/json\r\n"
                         "Content-Length: %zu\r\n"
                         "Connection: close\r\n\r\n%s",
                         method, path, strlen(body), body);
        assert(n > 0 && (size_t)n < sizeof(req));
    } else {
        int n = snprintf(req, sizeof(req),
                         "%s %s HTTP/1.1\r\n"
                         "Host: localhost\r\n"
                         "Origin: http://evil.example\r\n"
                         "Connection: close\r\n\r\n",
                         method, path);
        assert(n > 0 && (size_t)n < sizeof(req));
    }
    http_reply_t rep = send_admin_http(sock_path, req);
    assert(rep.status == 404);
    assert(!rep.any_set_cookie);
}

static void assert_peer_row_json(const char *body) {
    tr_jv_t *arr = tr_json_parse(body, strlen(body));
    assert(tr_jv_is_arr(arr));
    assert(tr_jv_len(arr) == 2);
    const tr_jv_t *legacy = tr_jv_at(arr, 0);
    const tr_jv_t *row = tr_jv_at(arr, 1);
    if (strcmp(tr_jv_str(tr_jv_get(row, "id"), ""), "peer-1") != 0) {
        const tr_jv_t *tmp = row;
        row = legacy;
        legacy = tmp;
    }
    assert(tr_jv_is_obj(row));
    assert(strcmp(tr_jv_str(tr_jv_get(row, "id"), ""), "peer-1") == 0);
    assert(strcmp(tr_jv_str(tr_jv_get(row, "deviceId"), ""), "0123456789abcdef0123456789abcdef") == 0);
    assert(strcmp(tr_jv_str(tr_jv_get(row, "name"), ""), "Studio") == 0);
    assert(strcmp(tr_jv_str(tr_jv_get(row, "dns"), ""), "studio.ts.net") == 0);
    assert(strcmp(tr_jv_str(tr_jv_get(row, "os"), ""), "macOS") == 0);
    assert(strcmp(tr_jv_str(tr_jv_get(row, "url"), ""), "https://studio.ts.net:7443") == 0);
    assert(strcmp(tr_jv_str(tr_jv_get(row, "deviceType"), ""), "desktop") == 0);
    assert(tr_jv_bool(tr_jv_get(row, "available"), true) == false);
    assert(tr_jv_bool(tr_jv_get(row, "canWake"), false) == true);
    assert(tr_jv_bool(tr_jv_get(row, "viewing"), true) == false);

    assert(tr_jv_is_obj(legacy));
    assert(strcmp(tr_jv_str(tr_jv_get(legacy, "id"), ""), "peer-legacy") == 0);
    assert(tr_jv_get(legacy, "deviceId") == NULL);
    tr_json_free(arr);
}

static double precise_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000 + (double)ts.tv_nsec / 1000000;
}

static atomic_int probe_count;
static void *slow_tls_peer(void *arg) {
    int listener = *(int *)arg;
    for (;;) {
        int fd = accept(listener, NULL, NULL);
        if (fd < 0) break;
        atomic_fetch_add(&probe_count, 1);
        usleep(300000);
        close(fd);
    }
    return NULL;
}
typedef struct {
    const char *sock_path;
    uint16_t port;
    const char *request;
    const char *last_seen;
} peer_call_t;

static http_reply_t send_call(const peer_call_t *call) {
    return call->sock_path ? send_admin_http(call->sock_path, call->request)
                           : send_http(call->port, call->request);
}

static void *concurrent_peers(void *arg) {
    peer_call_t *call = arg;
    http_reply_t reply = send_call(call);
    assert(reply.status == 200);
    assert_peer_row_json(reply.body);
    tr_jv_t *json = tr_json_parse(reply.body, strlen(reply.body));
    const tr_jv_t *r0 = tr_jv_at(json, 0);
    const tr_jv_t *r1 = tr_jv_at(json, 1);
    const tr_jv_t *studio = strcmp(tr_jv_str(tr_jv_get(r0, "id"), ""), "peer-1") == 0 ? r0 : r1;
    assert(strcmp(tr_jv_str(tr_jv_get(studio, "lastSeen"), ""), call->last_seen) == 0);
    tr_json_free(json);
    return NULL;
}

int main(void) {
    alarm(45);
    signal(SIGPIPE, SIG_IGN);
    unsetenv("DISPLAY");
    unsetenv("WAYLAND_DISPLAY");
    unsetenv("TAILREMOTE_ADMIN_SOCKET");
    char tmpl[] = "/tmp/tr-peers-auth-XXXXXX";
    char *dir = mkdtemp(tmpl);
    assert(dir != NULL);
    char settings_path[512];
    char wol_env[640];
    snprintf(settings_path, sizeof(settings_path), "%s/settings.json", dir);
    assert(setenv("TAILREMOTE_SETTINGS_PATH", settings_path, 1) == 0);
    snprintf(wol_env, sizeof(wol_env), "%s/wol-cache.json", dir);
    assert(setenv("TAILREMOTE_WOL_CACHE_PATH", wol_env, 1) == 0);

    char admin_main[700], admin_direct[700];
    snprintf(admin_main, sizeof(admin_main), "%s/admin-main.sock", dir);
    snprintf(admin_direct, sizeof(admin_direct), "%s/admin-direct.sock", dir);

    /* Provision a secure Serve device cookie up front so admin-channel and
     * Serve refresh-side-effect tests can use it without reordering setup. */
    char serve_cookie[65];
    memset(serve_cookie, 'a', 64);
    serve_cookie[64] = '\0';
    tr_auth_device_t sdev;
    memset(&sdev, 0, sizeof(sdev));
    snprintf(sdev.id, sizeof(sdev.id), "22222222222222222222222222222222");
    snprintf(sdev.name, sizeof(sdev.name), "Phone");
    snprintf(sdev.platform, sizeof(sdev.platform), "iOS");
    snprintf(sdev.transport, sizeof(sdev.transport), "serve");
    sdev.secure = true;
    sdev.created_at = 1700000000;
    sdev.last_seen = sdev.created_at;
    assert(tr_auth_sha256_hex(serve_cookie, sdev.cookie));
    assert(tr_credential_store_device(&sdev));

    tr_wol_cached_peer_t cached[2];
    memset(cached, 0, sizeof(cached));
    snprintf(cached[0].id, sizeof(cached[0].id), "peer-1");
    snprintf(cached[0].device_id, sizeof(cached[0].device_id), "0123456789abcdef0123456789abcdef");
    snprintf(cached[0].dns, sizeof(cached[0].dns), "studio.ts.net");
    snprintf(cached[0].name, sizeof(cached[0].name), "Studio");
    snprintf(cached[0].host_name, sizeof(cached[0].host_name), "Studio");
    snprintf(cached[0].device_type, sizeof(cached[0].device_type), "desktop");
    tr_lan_iface_t cached_lan[2];
    memset(cached_lan, 0, sizeof(cached_lan));
    cached[0].lans = &cached_lan[0];
    cached[0].lan_count = 1;
    snprintf(cached[0].lans[0].mac, sizeof(cached[0].lans[0].mac), "aa:bb:cc:dd:ee:ff");
    snprintf(cached[0].lans[0].broadcast, sizeof(cached[0].lans[0].broadcast), "192.168.1.255");
    snprintf(cached[0].lans[0].subnet, sizeof(cached[0].lans[0].subnet), "192.168.1.0/24");

    snprintf(cached[1].id, sizeof(cached[1].id), "peer-legacy");
    snprintf(cached[1].dns, sizeof(cached[1].dns), "legacy.ts.net");
    snprintf(cached[1].name, sizeof(cached[1].name), "Legacy");
    snprintf(cached[1].host_name, sizeof(cached[1].host_name), "Legacy");
    snprintf(cached[1].device_type, sizeof(cached[1].device_type), "desktop");
    cached[1].lans = &cached_lan[1];
    cached[1].lan_count = 1;
    snprintf(cached[1].lans[0].mac, sizeof(cached[1].lans[0].mac), "aa:bb:cc:dd:ee:11");
    snprintf(cached[1].lans[0].broadcast, sizeof(cached[1].lans[0].broadcast), "192.168.1.255");
    snprintf(cached[1].lans[0].subnet, sizeof(cached[1].lans[0].subnet), "192.168.1.0/24");
    assert(tr_wol_cache_merge_and_save(cached, 2));

    tr_host_t *host = (tr_host_t *)calloc(1, sizeof(*host));
    assert(host != NULL);
    pthread_mutex_init(&host->mu, NULL);
    tr_control_arbiter_init(&host->control);
    pthread_mutex_init(&host->direct_ctrl_mu, NULL);
    pthread_mutex_init(&host->reaper_mu, NULL);
    pthread_cond_init(&host->reaper_cv, NULL);
    snprintf(host->hostname, sizeof(host->hostname), "Omarchy-Test");
    host->ts.running = true;
    snprintf(host->ts.url, sizeof(host->ts.url), "https://linux.ts.net:7443");
    host->ts.peers = calloc(601, sizeof(*host->ts.peers));
    assert(host->ts.peers != NULL);
    host->ts.peer_count = 601;
    for (size_t i = 0; i < host->ts.peer_count; ++i) {
        host->ts.peers[i].online = true;
        host->ts.peers[i].mullvad_exit_node = true;
        snprintf(host->ts.peers[i].os, sizeof(host->ts.peers[i].os), "linux");
        snprintf(host->ts.peers[i].dns, sizeof(host->ts.peers[i].dns), "exit%zu.mullvad.ts.net", i);
    }
    host->ts.peers[253].mullvad_exit_node = false;
    snprintf(host->ts.peers[253].id, sizeof(host->ts.peers[253].id), "peer-legacy");
    snprintf(host->ts.peers[253].hostname, sizeof(host->ts.peers[253].hostname), "Legacy");
    snprintf(host->ts.peers[253].dns, sizeof(host->ts.peers[253].dns), "legacy.ts.net");
    snprintf(host->ts.peers[253].os, sizeof(host->ts.peers[253].os), "linux");
    host->ts.peers[253].online = false;

    host->ts.peers[254].mullvad_exit_node = false;
    host->ts.peers[255].mullvad_exit_node = false;
    host->ts.peers[580].mullvad_exit_node = false;
    snprintf(host->ts.peers[580].os, sizeof(host->ts.peers[580].os), "ios");
    snprintf(host->ts.peers[254].id, sizeof(host->ts.peers[254].id), "peer-1");
    snprintf(host->ts.peers[254].hostname, sizeof(host->ts.peers[254].hostname), "Studio");
    snprintf(host->ts.peers[254].dns, sizeof(host->ts.peers[254].dns), "studio.ts.net");
    snprintf(host->ts.peers[254].os, sizeof(host->ts.peers[254].os), "macOS");
    host->ts.peers[254].online = false;

    int slow = socket(AF_INET, SOCK_STREAM, 0);
    assert(slow >= 0);
    int reuse = 1;
    setsockopt(slow, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    struct sockaddr_in slow_addr = {.sin_family = AF_INET, .sin_port = htons(7443)};
    slow_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(bind(slow, (struct sockaddr *)&slow_addr, sizeof(slow_addr)) == 0);
    assert(listen(slow, 16) == 0);
    pthread_t slow_thread;
    assert(pthread_create(&slow_thread, NULL, slow_tls_peer, &slow) == 0);
    snprintf(host->ts.peers[255].id, sizeof(host->ts.peers[255].id), "slow-peer");
    snprintf(host->ts.peers[255].dns, sizeof(host->ts.peers[255].dns), "127.0.0.1");
    snprintf(host->ts.peers[255].os, sizeof(host->ts.peers[255].os), "linux");
    host->ts.peers[255].online = true;

    assert(tr_host_start_http(host) == 0);
    uint16_t main_port = tailhttp_port(host->http);
    assert(main_port > 0);

    host->direct_http = tr_host_start_direct_listener(host, 0);
    assert(host->direct_http != NULL);
    uint16_t direct_port = tailhttp_port(host->direct_http);
    assert(direct_port > 0);

    assert(setenv("TAILREMOTE_ADMIN_SOCKET", admin_main, 1) == 0);
    assert(tr_host_start_admin(host) == 0);
    assert(host->admin_http != NULL && host->admin_socket.active);
    assert(strcmp(host->admin_socket.socket_path, admin_main) == 0);
    char key_path[700];
    snprintf(key_path, sizeof(key_path), "%s/local.key", dir);
    assert(access(key_path, F_OK) != 0);

    char req[1024];
    char admin_req[1024];
    char admin_manual[1024];

    /* 1. Local panel request over the admin socket -> 200. Headers that used
     * to affect local authority (Host/Origin/proxy/key) are ignored. */
    snprintf(admin_req, sizeof(admin_req),
             "GET /api/peers HTTP/1.1\r\n"
             "Host: evil.example\r\n"
             "Origin: http://evil.example\r\n"
             "X-Forwarded-For: 203.0.113.9\r\n"
             "X-Real-IP: 203.0.113.9\r\n"
             "Forwarded: for=203.0.113.9\r\n"
             "X-TailRemote-Local: deadbeef\r\n"
             "Connection: close\r\n\r\n");
    snprintf(host->ts.peers[254].last_seen, sizeof(host->ts.peers[254].last_seen), "first");
    peer_call_t first = { .sock_path = admin_main, .request = admin_req, .last_seen = "first" };
    peer_call_t call = { .sock_path = admin_main, .request = admin_req, .last_seen = "second" };
    pthread_t callers[8];
    double cold_start = precise_ms();
    assert(pthread_create(&callers[0], NULL, concurrent_peers, &first) == 0);
    while (atomic_load(&probe_count) == 0) usleep(1000);
    pthread_mutex_lock(&host->mu);
    snprintf(host->ts.peers[254].last_seen, sizeof(host->ts.peers[254].last_seen), "second");
    pthread_mutex_unlock(&host->mu);
    for (size_t i = 1; i < 8; ++i)
        assert(pthread_create(&callers[i], NULL, concurrent_peers, &call) == 0);
    for (size_t i = 0; i < 8; ++i) pthread_join(callers[i], NULL);
    double cold_ms = precise_ms() - cold_start;
    assert(cold_ms >= 250);
    assert(atomic_load(&probe_count) == 1);
    double warm_start = precise_ms();
    http_reply_t r = send_admin_http(admin_main, admin_req);
    assert(r.status == 200);
    assert(r.discovery_complete == 1);
    assert(!r.any_set_cookie);
    assert(r.cache_no_store);
    assert_peer_row_json(r.body);

    double warm_ms = precise_ms() - warm_start;
    assert(warm_ms < 10);
    assert(atomic_load(&probe_count) == 1);
    snprintf(admin_manual, sizeof(admin_manual),
             "GET /api/peers?refresh=1 HTTP/1.1\r\n"
             "Host: localhost\r\nConnection: close\r\n\r\n");
    warm_start = precise_ms();
    assert(send_admin_http(admin_main, admin_manual).status == 200);
    assert(precise_ms() - warm_start < 10);
    for (size_t i = 0; i < 8; ++i)
        assert(send_admin_http(admin_main, admin_manual).status == 200);
    usleep(400000);
    assert(atomic_load(&probe_count) == 2);

    /* Serve may read the cache, but ?refresh=1 must not trigger discovery. */
    snprintf(req, sizeof(req),
             "GET /api/peers?refresh=1 HTTP/1.1\r\n"
             "Host: linux.ts.net:7443\r\n"
             "X-Forwarded-For: 100.64.0.99\r\n"
             "Cookie: tr_sess=%s\r\n"
             "Connection: close\r\n\r\n", serve_cookie);
    r = send_http(main_port, req);
    assert(r.status == 200);
    assert_peer_row_json(r.body);
    usleep(400000);
    assert(atomic_load(&probe_count) == 2);

    usleep(5100000);
    warm_start = precise_ms();
    assert(send_admin_http(admin_main, admin_req).status == 200);
    assert(precise_ms() - warm_start < 10);
    usleep(400000);
    assert(atomic_load(&probe_count) == 3);
    printf("peer cache: cold=%.3f ms warm=%.3f ms, 8 cold callers=1 sweep, manual/stale refresh=1 sweep each\n",
           cold_ms, warm_ms);

    /* 1c. Legacy token URLs and any other non-allowlisted route are 404 on the
     * admin socket. */
    expect_admin_404(admin_main, "GET", "/T/A3K9M7", NULL);
    expect_admin_404(admin_main, "GET", "/t/A3K9M7", NULL);

    /* Admin allowlist: allowed local routes work over UDS; viewer/auth routes
     * and wrong shapes/methods are rejected with 404 before handlers run. */
    snprintf(req, sizeof(req),
             "GET /api/access HTTP/1.1\r\n"
             "Host: evil.example\r\n"
             "Origin: http://evil.example\r\n"
             "X-Forwarded-For: 203.0.113.9\r\n"
             "X-TailRemote-Local: deadbeef\r\n"
             "Connection: close\r\n\r\n");
    r = send_admin_http(admin_main, req);
    assert(r.status == 200);
    assert(strstr(r.body, "\"enabled\":true") != NULL);
    assert(!r.any_set_cookie && r.cache_no_store);

    snprintf(req, sizeof(req),
             "POST /api/embedded-cursor HTTP/1.1\r\n"
             "Host: evil.example\r\nOrigin: http://evil.example\r\n"
             "Content-Type: application/json\r\nContent-Length: 17\r\n"
             "Connection: close\r\n\r\n{\"enabled\":false}");
    r = send_admin_http(admin_main, req);
    assert(r.status == 200);
    assert(strstr(r.body, "\"enabled\":false") != NULL);
    assert(!r.any_set_cookie && r.cache_no_store);

    snprintf(req, sizeof(req),
             "POST /api/scroll-direction HTTP/1.1\r\n"
             "Host: evil.example\r\nOrigin: http://evil.example\r\n"
             "Content-Type: application/json\r\nContent-Length: 27\r\n"
             "Connection: close\r\n\r\n{\"direction\":\"traditional\"}");
    r = send_admin_http(admin_main, req);
    assert(r.status == 200);
    assert(strstr(r.body, "\"direction\":\"traditional\"") != NULL);
    assert(!r.any_set_cookie && r.cache_no_store);

    expect_admin_404(admin_main, "GET", "/api/device", NULL);
    expect_admin_404(admin_main, "GET", "/api/auth-info", NULL);
    expect_admin_404(admin_main, "GET", "/api/control-state", NULL);
    expect_admin_404(admin_main, "GET", "/api/sessions/abc", NULL);
    expect_admin_404(admin_main, "POST", "/api/offer", "{}");
    expect_admin_404(admin_main, "GET", "/", NULL);
    expect_admin_404(admin_main, "GET", "/index.html", NULL);
    expect_admin_404(admin_main, "POST", "/api/status", NULL);
    expect_admin_404(admin_main, "GET", "/api/access/pending", NULL);
    expect_admin_404(admin_main, "DELETE", "/api/access", NULL);
    expect_admin_404(admin_main, "GET", "/api/access/devices/abc", NULL);
    expect_admin_404(admin_main, "POST", "/api/access/pending/id/approve/extra", "{}");
    expect_admin_404(admin_main, "GET", "/api/displays/id/modes/extra", NULL);
    expect_admin_404(admin_main, "DELETE", "/api/displays/id/extra", NULL);
    expect_admin_404(admin_main, "POST", "/api/direct/credentials", "{}");
    expect_admin_404(admin_main, "GET", "/api/direct/credentials/id/extra", NULL);
    expect_admin_404(admin_main, "GET", "/api/access/../status", NULL);

    /* Old loopback+key TCP requests grant nothing: admin-only routes 404 and
     * dual-use routes still need Serve auth. */
    snprintf(req, sizeof(req),
             "GET /api/access HTTP/1.1\r\n"
             "Host: 127.0.0.1:%u\r\n"
             "X-TailRemote-Local: deadbeef\r\n"
             "Connection: close\r\n\r\n", (unsigned)main_port);
    assert(send_http(main_port, req).status == 404);
    snprintf(req, sizeof(req),
             "POST /api/direct HTTP/1.1\r\n"
             "Host: 127.0.0.1:%u\r\n"
             "Origin: http://127.0.0.1:%u\r\n"
             "X-TailRemote-Local: deadbeef\r\n"
             "Content-Length: 2\r\nConnection: close\r\n\r\n{}",
             (unsigned)main_port, (unsigned)main_port);
    assert(send_http(main_port, req).status == 404);
    snprintf(req, sizeof(req),
             "POST /api/embedded-cursor HTTP/1.1\r\n"
             "Host: 127.0.0.1:%u\r\nOrigin: http://127.0.0.1:%u\r\n"
             "X-TailRemote-Local: deadbeef\r\n"
             "Content-Length: 16\r\nConnection: close\r\n\r\n{\"enabled\":true}",
             (unsigned)main_port, (unsigned)main_port);
    assert(send_http(main_port, req).status == 404);
    snprintf(req, sizeof(req),
             "GET /api/peers HTTP/1.1\r\n"
             "Host: 127.0.0.1:%u\r\n"
             "X-TailRemote-Local: deadbeef\r\n"
             "Connection: close\r\n\r\n", (unsigned)main_port);
    assert(send_http(main_port, req).status == 403);
    snprintf(req, sizeof(req),
             "GET /api/status HTTP/1.1\r\n"
             "Host: 127.0.0.1:%u\r\n"
             "X-TailRemote-Local: deadbeef\r\n"
             "Connection: close\r\n\r\n", (unsigned)main_port);
    assert(send_http(main_port, req).status == 403);

    /* 2. Serve transport now requires authentication: no cookie -> 401. */
    snprintf(req, sizeof(req),
             "GET /api/peers HTTP/1.1\r\n"
             "Host: linux.ts.net:7443\r\n"
             "X-Forwarded-For: 100.64.0.99\r\n"
             "Connection: close\r\n\r\n");
    r = send_http(main_port, req);
    assert(r.status == 401);
    assert(strstr(r.body, "\"authRequired\":true") != NULL);
    assert(strstr(r.body, "\"approvalRequired\":true") != NULL);

    /* 2b. The provisioned secure Serve device cookie authenticates peers. */

    snprintf(req, sizeof(req),
             "GET /api/peers HTTP/1.1\r\n"
             "Host: linux.ts.net:7443\r\n"
             "X-Forwarded-For: 100.64.0.99\r\n"
             "Cookie: tr_sess=%s\r\n"
             "Connection: close\r\n\r\n", serve_cookie);
    r = send_http(main_port, req);
    assert(r.status == 200);
    assert_peer_row_json(r.body);
    /* The same cookie from a different tailnet caller is still authenticated
     * (device cookie), while a non-tailnet XFF source is rejected. */
    snprintf(req, sizeof(req),
             "GET /api/peers HTTP/1.1\r\n"
             "Host: linux.ts.net:7443\r\n"
             "X-Forwarded-For: 192.168.1.50\r\n"
             "Cookie: tr_sess=%s\r\n"
             "Connection: close\r\n\r\n", serve_cookie);
    assert(send_http(main_port, req).status == 403);

    /* Admin-only routes are not registered on TCP: authenticated Serve
     * requests, Origin, and cookies cannot reach them. */
    const char *cursor_body = "{\"enabled\":false}";
    const char *scroll_body = "{\"direction\":\"natural\"}";
    snprintf(req, sizeof(req),
             "POST /api/access HTTP/1.1\r\n"
             "Host: linux.ts.net:7443\r\n"
             "X-Forwarded-For: 100.64.0.99\r\n"
             "Cookie: tr_sess=%s\r\n"
             "Content-Length: 2\r\nConnection: close\r\n\r\n{}",
             serve_cookie);
    r = send_http(main_port, req);
    assert(r.status == 404);

    snprintf(req, sizeof(req),
             "GET /api/access HTTP/1.1\r\n"
             "Host: linux.ts.net:7443\r\n"
             "X-Forwarded-For: 100.64.0.99\r\n"
             "Cookie: tr_sess=%s\r\n"
             "Connection: close\r\n\r\n", serve_cookie);
    assert(send_http(main_port, req).status == 404);

    snprintf(req, sizeof(req),
             "POST /api/direct HTTP/1.1\r\n"
             "Host: linux.ts.net:7443\r\n"
             "X-Forwarded-For: 100.64.0.99\r\n"
             "Origin: https://linux.ts.net:7443\r\n"
             "Cookie: tr_sess=%s\r\n"
             "Content-Type: application/json\r\n"
             "Content-Length: 17\r\n"
             "Connection: close\r\n\r\n"
             "{\"enabled\":false}", serve_cookie);
    assert(send_http(main_port, req).status == 404);

    snprintf(req, sizeof(req),
             "POST /api/embedded-cursor HTTP/1.1\r\n"
             "Host: linux.ts.net:7443\r\n"
             "X-Forwarded-For: 100.64.0.99\r\n"
             "Origin: https://linux.ts.net:7443\r\n"
             "Cookie: tr_sess=%s\r\n"
             "Content-Type: application/json\r\n"
             "Content-Length: %zu\r\n"
             "Connection: close\r\n\r\n%s",
             serve_cookie, strlen(cursor_body), cursor_body);
    assert(send_http(main_port, req).status == 404);

    snprintf(req, sizeof(req),
             "POST /api/scroll-direction HTTP/1.1\r\n"
             "Host: linux.ts.net:7443\r\n"
             "X-Forwarded-For: 100.64.0.99\r\n"
             "Origin: https://linux.ts.net:7443\r\n"
             "Cookie: tr_sess=%s\r\n"
             "Content-Type: application/json\r\n"
             "Content-Length: %zu\r\n"
             "Connection: close\r\n\r\n%s",
             serve_cookie, strlen(scroll_body), scroll_body);
    assert(send_http(main_port, req).status == 404);

    /* A remaining state-changing dual-use TCP route still enforces Origin. */
    snprintf(req, sizeof(req),
             "POST /api/wake HTTP/1.1\r\n"
             "Host: linux.ts.net:7443\r\n"
             "X-Forwarded-For: 100.64.0.99\r\n"
             "Origin: http://evil.example\r\n"
             "Cookie: tr_sess=%s\r\n"
             "Content-Length: 0\r\nConnection: close\r\n\r\n", serve_cookie);
    r = send_http(main_port, req);
    assert(r.status == 403);
    assert(strstr(r.body, "Open this action from TailRemote.") != NULL);

    /* Update install and control-state are not registered on remote listeners,
     * even with an approved cookie; they are rejected before Origin/auth. */
    snprintf(req, sizeof(req),
             "POST /api/update/install HTTP/1.1\r\n"
             "Host: linux.ts.net:7443\r\n"
             "X-Forwarded-For: 100.64.0.99\r\n"
             "Origin: http://evil.example\r\n"
             "Cookie: tr_sess=%s\r\n"
             "Content-Length: 0\r\nConnection: close\r\n\r\n", serve_cookie);
    r = send_http(main_port, req);
    assert(r.status == 404);

    snprintf(req, sizeof(req),
             "GET /api/control-state HTTP/1.1\r\n"
             "Host: linux.ts.net:7443\r\n"
             "X-Forwarded-For: 100.64.0.99\r\n"
             "Cookie: tr_sess=%s\r\n"
             "Connection: close\r\n\r\n", serve_cookie);
    r = send_http(main_port, req);
    assert(r.status == 404);

    /* /api/unlock pre-session selection: locked + can_unlock + no live
     * connected session reaches the handler without token headers; unlocked
     * or a live connected session requires the normal token+holder binding. */
    {
        int before = g_unlock_calls;
        pthread_mutex_lock(&host->mu);
        host->session_locked = true;
        host->can_unlock = true;
        pthread_mutex_unlock(&host->mu);
        snprintf(req, sizeof(req),
                 "POST /api/unlock HTTP/1.1\r\n"
                 "Host: linux.ts.net:7443\r\n"
                 "X-Forwarded-For: 100.64.0.99\r\n"
                 "Origin: https://linux.ts.net:7443\r\n"
                 "Cookie: tr_sess=%s\r\n"
                 "Content-Type: application/json\r\n"
                 "Content-Length: 16\r\nConnection: close\r\n\r\n"
                 "{\"password\":\"x\"}", serve_cookie);
        r = send_http(main_port, req);
        assert(r.status == 200);
        assert(g_unlock_calls == before + 1);
        assert(g_unlock_pre_session);
        pthread_mutex_lock(&host->mu);
        for (int i = 0; i < TR_MAX_SESSIONS; ++i) assert(host->sessions[i] == NULL);
        pthread_mutex_unlock(&host->mu);

        snprintf(req, sizeof(req),
                 "POST /api/unlock HTTP/1.1\r\n"
                 "Host: linux.ts.net:7443\r\n"
                 "X-Forwarded-For: 100.64.0.99\r\n"
                 "Origin: http://evil.example\r\n"
                 "Cookie: tr_sess=%s\r\n"
                 "Content-Type: application/json\r\n"
                 "Content-Length: 16\r\nConnection: close\r\n\r\n"
                 "{\"password\":\"x\"}", serve_cookie);
        r = send_http(main_port, req);
        assert(r.status == 403);
        assert(g_unlock_calls == before + 1);

        pthread_mutex_lock(&host->mu);
        host->session_locked = false;
        pthread_mutex_unlock(&host->mu);
        snprintf(req, sizeof(req),
                 "POST /api/unlock HTTP/1.1\r\n"
                 "Host: linux.ts.net:7443\r\n"
                 "X-Forwarded-For: 100.64.0.99\r\n"
                 "Origin: https://linux.ts.net:7443\r\n"
                 "Cookie: tr_sess=%s\r\n"
                 "Content-Type: application/json\r\n"
                 "Content-Length: 16\r\nConnection: close\r\n\r\n"
                 "{\"password\":\"x\"}", serve_cookie);
        r = send_http(main_port, req);
        assert(r.status == 403);
        assert(strstr(r.body, "viewer-reload-required") != NULL);
        assert(g_unlock_calls == before + 1);

        tr_session_t fake;
        memset(&fake, 0, sizeof(fake));
        atomic_init(&fake.connected, true);
        atomic_init(&fake.tearing_down, false);
        pthread_mutex_lock(&host->mu);
        host->session_locked = true;
        host->sessions[0] = &fake;
        pthread_mutex_unlock(&host->mu);
        snprintf(req, sizeof(req),
                 "POST /api/unlock HTTP/1.1\r\n"
                 "Host: linux.ts.net:7443\r\n"
                 "X-Forwarded-For: 100.64.0.99\r\n"
                 "Origin: https://linux.ts.net:7443\r\n"
                 "Cookie: tr_sess=%s\r\n"
                 "Content-Type: application/json\r\n"
                 "Content-Length: 16\r\nConnection: close\r\n\r\n"
                 "{\"password\":\"x\"}", serve_cookie);
        r = send_http(main_port, req);
        assert(r.status == 403);
        assert(strstr(r.body, "viewer-reload-required") != NULL);
        assert(g_unlock_calls == before + 1);
        pthread_mutex_lock(&host->mu);
        host->sessions[0] = NULL;
        host->session_locked = false;
        host->can_unlock = false;
        pthread_mutex_unlock(&host->mu);
    }

    /* 3. Direct listener is TLS-only; plaintext gets EOF before any HTTP. */
    snprintf(req, sizeof(req),
             "GET /api/status HTTP/1.1\r\n"
             "Host: 127.0.0.1:%u\r\n"
             "X-TailRemote-Local: deadbeef\r\n"
             "Connection: close\r\n\r\n",
             (unsigned)direct_port);
    r = send_http(direct_port, req);
    assert(r.status == 0 && r.body[0] == '\0');

    snprintf(req, sizeof(req),
             "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: close\r\n\r\n",
             (unsigned)direct_port);
    r = send_http(direct_port, req);
    assert(r.status == 0 && r.body[0] == '\0');

    snprintf(req, sizeof(req),
             "GET /api/peers HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: close\r\n\r\n",
             (unsigned)direct_port);
    r = send_http(direct_port, req);
    assert(r.status == 0 && r.body[0] == '\0');

    /* 4. Unauthenticated / untrusted remote requests on main listener -> 403 */
    snprintf(req, sizeof(req),
             "GET /api/peers HTTP/1.1\r\n"
             "Host: linux.ts.net:7443\r\n"
             "Connection: close\r\n\r\n");
    assert(send_http(main_port, req).status == 403);

    snprintf(req, sizeof(req),
             "GET /api/peers HTTP/1.1\r\n"
             "Host: other.ts.net:7443\r\n"
             "X-Forwarded-For: 100.64.0.99\r\n"
             "Connection: close\r\n\r\n");
    assert(send_http(main_port, req).status == 403);

    snprintf(req, sizeof(req),
             "GET /api/peers HTTP/1.1\r\n"
             "Host: linux.ts.net:7443\r\n"
             "X-Forwarded-For: 192.168.1.50\r\n"
             "Connection: close\r\n\r\n");
    assert(send_http(main_port, req).status == 403);

    snprintf(req, sizeof(req),
             "GET /api/peers HTTP/1.1\r\n"
             "Host: linux.ts.net:7443\r\n"
             "X-Forwarded-For: 100.64.0.99\r\n"
             "Tailscale-Funnel-Request: ?1\r\n"
             "Connection: close\r\n\r\n");
    assert(send_http(main_port, req).status == 403);

    g_trusted_proxy = false;
    snprintf(req, sizeof(req),
             "GET /api/peers HTTP/1.1\r\n"
             "Host: linux.ts.net:7443\r\n"
             "X-Forwarded-For: 100.64.0.99\r\n"
             "Connection: close\r\n\r\n");
    assert(send_http(main_port, req).status == 403);
    g_trusted_proxy = true;

    /* 5. Standalone Direct mode: the public listener is TLS-only and admin is
     * available exclusively through the AF_UNIX socket. */
    {
        tr_host_t *dh = (tr_host_t *)calloc(1, sizeof(*dh));
        assert(dh != NULL);
        pthread_mutex_init(&dh->mu, NULL);
        tr_control_arbiter_init(&dh->control);
        pthread_mutex_init(&dh->direct_ctrl_mu, NULL);
        pthread_mutex_init(&dh->reaper_mu, NULL);
        pthread_cond_init(&dh->reaper_cv, NULL);
        dh->cfg.direct_mode = true;
        snprintf(dh->hostname, sizeof(dh->hostname), "Direct-Test");
        dh->update.available = true;
        snprintf(dh->update.latest, sizeof(dh->update.latest), "9.9.9");
        assert(tr_host_start_http(dh) == 0);
        uint16_t dp = tailhttp_port(dh->http);
        assert(setenv("TAILREMOTE_ADMIN_SOCKET", admin_direct, 1) == 0);
        assert(tr_host_start_admin(dh) == 0);
        assert(dh->admin_http != NULL && dh->admin_socket.active);
        assert(strcmp(dh->admin_socket.socket_path, admin_direct) == 0);

        snprintf(req, sizeof(req),
                 "GET /api/status HTTP/1.1\r\n"
                 "Host: evil.example:%u\r\n"
                 "Origin: http://evil.example\r\n"
                 "X-Forwarded-For: 203.0.113.9\r\n"
                 "X-Real-IP: 203.0.113.9\r\n"
                 "Forwarded: for=203.0.113.9\r\n"
                 "X-TailRemote-Local: deadbeef\r\n"
                 "Connection: close\r\n\r\n",
                 (unsigned)dp);
        http_reply_t dr = send_admin_http(admin_direct, req);
        assert(dr.status == 200);
        assert(!dr.any_set_cookie && dr.cache_no_store);
        tr_jv_t *st = tr_json_parse(dr.body, strlen(dr.body));
        assert(tr_jv_is_obj(st));
        assert(!strcmp(tr_jv_str(tr_jv_get(st, "deviceId"), ""), dh->device_id));
        assert(tr_jv_bool(tr_jv_get(st, "localSettings"), false));
        const tr_jv_t *upd = tr_jv_get(st, "update");
        assert(strcmp(tr_jv_str(tr_jv_get(upd, "state"), ""), "available") == 0);
        assert(strcmp(tr_jv_str(tr_jv_get(upd, "latest"), ""), "9.9.9") == 0);
        const tr_jv_t *dir_obj = tr_jv_get(st, "direct");
        assert(tr_jv_bool(tr_jv_get(dir_obj, "enabled"), false));
        assert((uint16_t)tr_jv_num(tr_jv_get(dir_obj, "port"), 0) == dp);
        assert(tr_jv_get(dir_obj, "token") == NULL);
        assert(tr_jv_is_bool(tr_jv_get(st, "embeddedCursor")));
        assert(tr_jv_is_str(tr_jv_get(st, "scrollDirection")));
        const tr_jv_t *access_obj = tr_jv_get(st, "access");
        assert(tr_jv_is_obj(access_obj));
        assert(tr_jv_get(access_obj, "pendingCount") != NULL);
        assert(tr_jv_get(access_obj, "deviceCount") != NULL);
        tr_json_free(st);

        /* Direct-mode policy: /api/direct remains denied even on the admin
         * socket, while the other admin routes work. */
        snprintf(req, sizeof(req),
                 "POST /api/direct HTTP/1.1\r\n"
                 "Host: localhost\r\n"
                 "Origin: http://evil.example\r\n"
                 "Content-Type: application/json\r\n"
                 "Content-Length: 17\r\n"
                 "Connection: close\r\n\r\n{\"enabled\":false}");
        dr = send_admin_http(admin_direct, req);
        assert(dr.status == 403);
        assert(strstr(dr.body, "Local access required.") != NULL);

        snprintf(req, sizeof(req),
                 "GET /api/access HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        dr = send_admin_http(admin_direct, req);
        assert(dr.status == 200);
        tr_jv_t *acc = tr_json_parse(dr.body, strlen(dr.body));
        assert(tr_jv_is_obj(acc));
        assert(tr_jv_bool(tr_jv_get(acc, "enabled"), false));
        assert(tr_jv_is_arr(tr_jv_get(acc, "pending")));
        assert(tr_jv_is_arr(tr_jv_get(acc, "devices")));
        tr_json_free(acc);

        snprintf(req, sizeof(req),
                 "GET /api/peers HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        dr = send_admin_http(admin_direct, req);
        assert(dr.status == 200);
        assert(strcmp(dr.body, "[]") == 0);

        expect_admin_404(admin_direct, "GET", "/T/A3K9M7", NULL);
        expect_admin_404(admin_direct, "GET", "/api/device", NULL);
        expect_admin_404(admin_direct, "GET", "/api/auth-info", NULL);
        expect_admin_404(admin_direct, "POST", "/api/offer", "{}");

        /* Plaintext TCP requests to the Direct TLS listener get no HTTP
         * response at all, with or without the old local key/Host forms. */
        snprintf(req, sizeof(req),
                 "GET /api/status HTTP/1.1\r\n"
                 "Host: 127.0.0.1:%u\r\n"
                 "X-TailRemote-Local: deadbeef\r\n"
                 "Connection: close\r\n\r\n", (unsigned)dp);
        dr = send_http(dp, req);
        assert(dr.status == 0 && dr.body[0] == '\0');
        snprintf(req, sizeof(req),
                 "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: close\r\n\r\n",
                 (unsigned)dp);
        dr = send_http(dp, req);
        assert(dr.status == 0 && dr.body[0] == '\0');
        snprintf(req, sizeof(req),
                 "GET /api/status HTTP/1.1\r\n"
                 "Host: evil.example:%u\r\n"
                 "X-TailRemote-Local: deadbeef\r\n"
                 "Connection: close\r\n\r\n", (unsigned)dp);
        dr = send_http(dp, req);
        assert(dr.status == 0 && dr.body[0] == '\0');

        /* Channel-based identity: only admin_socket + non-direct is local;
         * TCP + loopback + Host + old key header never is. */
        tailhttp_req_t syn;
        memset(&syn, 0, sizeof(syn));
        syn.channel = TAILHTTP_CHANNEL_ADMIN_UNIX;
        snprintf(syn.peer_ip, sizeof(syn.peer_ip), "192.168.1.50");
        assert(tr_host_is_local_request(dh, &syn, false));
        assert(!tr_host_is_local_request(dh, &syn, true));
        memset(&syn, 0, sizeof(syn));
        syn.channel = TAILHTTP_CHANNEL_TCP;
        snprintf(syn.peer_ip, sizeof(syn.peer_ip), "127.0.0.1");
        char hval[64];
        snprintf(hval, sizeof(hval), "127.0.0.1:%u", (unsigned)dp);
        syn.headers[0].name = "Host";
        syn.headers[0].value = hval;
        syn.headers[1].name = "X-TailRemote-Local";
        syn.headers[1].value = "deadbeef";
        syn.header_count = 2;
        assert(!tr_host_is_local_request(dh, &syn, false));
        assert(!tr_host_is_local_request(dh, &syn, true));

        tr_host_stop_admin(dh);
        assert(access(admin_direct, F_OK) != 0);
        tailhttp_stop(dh->http);
        tailhttp_destroy(dh->http);
        pthread_cond_destroy(&dh->reaper_cv);
        pthread_mutex_destroy(&dh->reaper_mu);
        pthread_mutex_destroy(&dh->direct_ctrl_mu);
        pthread_mutex_destroy(&dh->mu);
        tr_direct_destroy(dh);
        tr_control_arbiter_destroy(&dh->control);
        free(dh);
    }

    tr_host_peers_stop(host);
    for (size_t i = 0; i < host->ts.peer_count; ++i) {
        if (i == 253 || i == 254) continue;
        tr_ts_peer_t *peer = &host->ts.peers[i];
        peer->mullvad_exit_node = false;
        snprintf(peer->os, sizeof(peer->os), "linux");
        snprintf(peer->dns, sizeof(peer->dns), "127.0.0.1");
    }
    double large_start = precise_ms();
    r = send_admin_http(admin_main, admin_manual);
    double large_ms = precise_ms() - large_start;
    assert(r.status == 200);
    assert_peer_row_json(r.body);
    assert(r.discovery_complete == 0);
    assert(large_ms < 1000);
    peer_call_t pending = { .sock_path = admin_main, .request = admin_manual,
                            .last_seen = "second" };
    pthread_t pending_thread;
    assert(pthread_create(&pending_thread, NULL, concurrent_peers, &pending) == 0);
    usleep(20000);
    uint64_t stop_start = tr_host_now_ms();
    pthread_mutex_lock(&host->mu);
    host->stopping = true;
    pthread_mutex_unlock(&host->mu);
    tr_host_peers_cancel(host);
    tr_host_stop_admin(host);
    tailhttp_stop(host->direct_http);
    tailhttp_destroy(host->direct_http);
    tailhttp_stop(host->http);
    tailhttp_destroy(host->http);
    tr_host_peers_stop(host);
    pthread_join(pending_thread, NULL);
    uint64_t stop_ms = tr_host_now_ms() - stop_start;
    assert(stop_ms < 250);
    printf("large sweep: first response=%.3f ms, in-flight request and probe shutdown=%llu ms\n",
           large_ms, (unsigned long long)stop_ms);
    pthread_cond_destroy(&host->reaper_cv);
    pthread_mutex_destroy(&host->reaper_mu);
    pthread_mutex_destroy(&host->direct_ctrl_mu);
    pthread_mutex_destroy(&host->mu);
    tr_control_arbiter_destroy(&host->control);
    tr_ts_status_free(&host->ts);
    tr_direct_destroy(host);
    free(host);
    shutdown(slow, SHUT_RDWR);
    close(slow);
    pthread_join(slow_thread, NULL);

    char wol_path[512];
    const char *files[] = { "wol-cache.json", "wol-cache.json.lock", "settings.json",
                            "settings.json.lock", "direct.pem", "direct.pem.lock",
                            "local.key", "local.key.lock", "local-admin.port",
                            "local-admin.port.lock", "admin-main.sock",
                            "admin-main.sock.lock", "admin-direct.sock",
                            "admin-direct.sock.lock",
                            "trusted-22222222222222222222222222222222",
                            "trusted-22222222222222222222222222222222.lock" };
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
        snprintf(wol_path, sizeof(wol_path), "%s/%s", dir, files[i]);
        (void)unlink(wol_path);
    }
    (void)rmdir(dir);
    unsetenv("TAILREMOTE_SETTINGS_PATH");
    unsetenv("TAILREMOTE_WOL_CACHE_PATH");
    unsetenv("TAILREMOTE_ADMIN_SOCKET");

    printf("test_peers_auth: PASS\n");
    return 0;
}
