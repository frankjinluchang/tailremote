#include "host/tr_host_internal.h"
#include "host/tr_tailscale_proxy_peer.h"
#include "tr_json.h"
#include "tr_settings.h"
#include "wol/tr_wol.h"

#undef NDEBUG
#include <arpa/inet.h>
#include <assert.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

void tr_transfer_clipboard_begin(tr_transfer_t *t) { (void)t; }
void tr_transfer_clipboard_suppress(tr_transfer_t *t) { (void)t; }
void tr_transfer_download(tr_transfer_t *t, tailhttp_conn_t *conn, const tailhttp_req_t *req) {
    (void)t; (void)req;
    tailhttp_send_error(conn, 404, "File is no longer available.", NULL, false);
}

static bool g_trusted_proxy = true;
static const char kDirectToken[] = "0123456789abcdef0123456789abcdef";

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
    return true;
}

/* Minimal stubs for non-/api/peers host symbols referenced by tr_host_http.c */
uint64_t tr_host_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}
int tr_host_generate_direct_token(char *out, size_t cap) {
    if (!out || cap < strlen(kDirectToken) + 1) return -1;
    snprintf(out, cap, "%s", kDirectToken);
    return 0;
}
bool tr_host_direct_token_matches(const char *candidate, const char *expected) {
    if (!candidate || !expected || !tr_settings_is_valid_direct_token(expected)) return false;
    size_t a = strlen(candidate), b = strlen(expected);
    if (a != b) return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < a; ++i) diff |= (unsigned char)(candidate[i] ^ expected[i]);
    return diff == 0;
}
void tr_host_refresh_idle_inhibit_locked(tr_host_t *host) { (void)host; }
void tr_host_sync_sleep_inhibit(tr_host_t *host) { (void)host; }
void tr_host_sync_direct_mdns(tr_host_t *host) { (void)host; }
bool tr_host_detach_session_locked(tr_host_t *host, tr_session_t *s) { (void)host; (void)s; return false; }
void tr_host_wake_reaper(tr_host_t *host) { (void)host; }
bool tr_host_update_idle_state_locked(tr_host_t *host) { (void)host; return false; }
void tr_host_reap_stale_sessions(tr_host_t *host) { (void)host; }
void tr_host_teardown_session_resources(tr_session_t *s) { (void)s; }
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
void tr_host_write_display_json(tr_jb_t *jb, const tr_display_t *d, bool hdr, tr_capture_backend_t backend) {
    (void)jb; (void)d; (void)hdr; (void)backend;
}
void tailrtc_get_stats(tailrtc_t *rtc, tailrtc_stats_t *out) {
    (void)rtc;
    if (out) memset(out, 0, sizeof(*out));
}
const char *tr_update_platform_key(void) { return NULL; }
void tr_host_handle_unlock(tr_host_t *host, tailhttp_conn_t *conn, const tailhttp_req_t *req) {
    (void)host; (void)req;
    tailhttp_send_json(conn, 200, "{}", 2, NULL);
}

/* Device approval is disabled in this auth-focused test. */
bool tr_host_access_is_claim_path(const tailhttp_req_t *req) { (void)req; return false; }
bool tr_host_access_is_admin_path(const char *path) { (void)path; return false; }
bool tr_host_access_gate_applies(const tr_host_t *host, bool is_direct_req, bool local) {
    (void)host; (void)is_direct_req; (void)local; return false;
}
bool tr_host_access_self_source(tr_host_t *host, const tailhttp_req_t *req, bool *self_out) {
    (void)host; (void)req;
    if (self_out) *self_out = false;
    return true;
}
bool tr_host_access_device_for_request(tr_host_t *host, const tailhttp_req_t *req,
                                       char *device_id, size_t device_id_cap,
                                       bool *stale_cookie_out) {
    (void)host; (void)req;
    if (device_id && device_id_cap > 0) device_id[0] = '\0';
    if (stale_cookie_out) *stale_cookie_out = false;
    return false;
}
void tr_host_access_handle_gate(tr_host_t *host, tailhttp_conn_t *conn,
                                const tailhttp_req_t *req, bool stale_device_cookie) {
    (void)host; (void)req; (void)stale_device_cookie;
    tailhttp_send_error(conn, 401, "Device approval required.", NULL, true);
}
void tr_host_access_handle_claim(tr_host_t *host, tailhttp_conn_t *conn,
                                 const tailhttp_req_t *req) {
    (void)host; (void)req;
    tailhttp_send_error(conn, 404, "Not found", NULL, false);
}
void tr_host_access_handle_admin(tr_host_t *host, tailhttp_conn_t *conn,
                                 const tailhttp_req_t *req) {
    (void)host; (void)req;
    tailhttp_send_error(conn, 404, "Not found", NULL, false);
}

void tr_host_handle_offer(tr_host_t *h, tailhttp_conn_t *c, const tailhttp_req_t *r, bool d, uint64_t g, const char *device_id) {
    (void)h; (void)r; (void)d; (void)g; (void)device_id;
    tailhttp_send_error(c, 400, "stub", NULL, false);
}
void tr_host_handle_control_state(tr_host_t *h, tailhttp_conn_t *c, const tailhttp_req_t *r, bool d) {
    (void)h; (void)r; (void)d;
    tailhttp_send_json(c, 200, "{}", 2, NULL);
}
void tr_host_handle_session_routes(tr_host_t *h, tailhttp_conn_t *c, const tailhttp_req_t *r, bool d) {
    (void)h; (void)r; (void)d;
    tailhttp_send_error(c, 404, "stub", NULL, false);
}
void tr_host_handle_displays(tr_host_t *h, tailhttp_conn_t *c, const tailhttp_req_t *r) {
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
    char headers[2048];
    char body[4096];
} http_reply_t;

static http_reply_t send_http_to_from(uint16_t port, const char *dest_ip, const char *source_ip,
                                      const char *raw_req, bool *connected_out) {
    http_reply_t rep;
    memset(&rep, 0, sizeof(rep));
    if (connected_out) *connected_out = false;

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);

    if (source_ip && source_ip[0]) {
        struct sockaddr_in local;
        memset(&local, 0, sizeof(local));
        local.sin_family = AF_INET;
        if (inet_pton(AF_INET, source_ip, &local.sin_addr) != 1 ||
            bind(fd, (struct sockaddr *)&local, sizeof(local)) != 0) {
            close(fd);
            return rep;
        }
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, dest_ip ? dest_ip : "127.0.0.1", &addr.sin_addr) != 1 ||
        connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return rep;
    }
    if (connected_out) *connected_out = true;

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

    rep.discovery_complete = strstr(buf, "X-Discovery-Complete: 1\r\n") ? 1 :
                             strstr(buf, "X-Discovery-Complete: 0\r\n") ? 0 : -1;
    char *sp = strchr(buf, ' ');
    if (sp) rep.status = atoi(sp + 1);
    char *sep = strstr(buf, "\r\n\r\n");
    if (sep) {
        size_t hlen = (size_t)(sep - buf);
        if (hlen >= sizeof(rep.headers)) hlen = sizeof(rep.headers) - 1;
        memcpy(rep.headers, buf, hlen);
        rep.headers[hlen] = '\0';
        snprintf(rep.body, sizeof(rep.body), "%s", sep + 4);
    }
    return rep;
}

static http_reply_t send_http_from(uint16_t port, const char *source_ip, const char *raw_req) {
    return send_http_to_from(port, "127.0.0.1", source_ip, raw_req, NULL);
}

static http_reply_t send_http(uint16_t port, const char *raw_req) {
    return send_http_to_from(port, "127.0.0.1", NULL, raw_req, NULL);
}

static bool find_lan_ipv4(char *out, size_t cap) {
    if (!out || cap == 0) return false;
    out[0] = '\0';
    struct ifaddrs *ifas = NULL;
    if (getifaddrs(&ifas) != 0) return false;
    bool found = false;
    for (struct ifaddrs *ifa = ifas; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) continue;
        if (!(ifa->ifa_flags & IFF_UP) || (ifa->ifa_flags & IFF_LOOPBACK)) continue;
        const struct sockaddr_in *sin = (const struct sockaddr_in *)ifa->ifa_addr;
        uint32_t a = ntohl(sin->sin_addr.s_addr);
        if ((a >> 24) == 0 || (a >> 24) == 127) continue;
        if (inet_ntop(AF_INET, &sin->sin_addr, out, (socklen_t)cap) == NULL) continue;
        found = true;
        break;
    }
    freeifaddrs(ifas);
    return found;
}

static http_reply_t send_local_post(uint16_t port, const char *path, const char *local_key,
                                    const char *origin, const char *body) {
    char req[1024];
    snprintf(req, sizeof(req),
             "POST %s HTTP/1.1\r\n"
             "Host: 127.0.0.1:%u\r\n"
             "X-TailRemote-Local: %s\r\n"
             "Origin: %s\r\n"
             "Content-Type: application/json\r\n"
             "Content-Length: %zu\r\n"
             "Connection: close\r\n\r\n%s",
             path, (unsigned)port, local_key, origin, strlen(body), body);
    return send_http(port, req);
}

static http_reply_t send_local_post_no_origin(uint16_t port, const char *path,
                                              const char *local_key, const char *body) {
    char req[1024];
    snprintf(req, sizeof(req),
             "POST %s HTTP/1.1\r\n"
             "Host: 127.0.0.1:%u\r\n"
             "X-TailRemote-Local: %s\r\n"
             "Content-Type: application/json\r\n"
             "Content-Length: %zu\r\n"
             "Connection: close\r\n\r\n%s",
             path, (unsigned)port, local_key, strlen(body), body);
    return send_http(port, req);
}

/* Direct-mode POST with optional tr_auth cookie, Origin, and Sec-Fetch-Site
 * headers. NULL omits a header; "" sends an empty header value. */
static http_reply_t send_direct_post(uint16_t port, const char *path, const char *direct_cookie,
                                     const char *origin, const char *sec_fetch_site,
                                     const char *body) {
    char req[1024];
    char cookie_hdr[320] = "";
    if (direct_cookie && direct_cookie[0]) {
        snprintf(cookie_hdr, sizeof(cookie_hdr), "Cookie: tr_auth=%s\r\n", direct_cookie);
    }
    char origin_hdr[160] = "";
    if (origin) snprintf(origin_hdr, sizeof(origin_hdr), "Origin: %s\r\n", origin);
    char sfs_hdr[160] = "";
    if (sec_fetch_site) {
        snprintf(sfs_hdr, sizeof(sfs_hdr), "Sec-Fetch-Site: %s\r\n", sec_fetch_site);
    }
    int n = snprintf(req, sizeof(req),
                     "POST %s HTTP/1.1\r\n"
                     "Host: 127.0.0.1:%u\r\n"
                     "%s%s%s"
                     "Content-Type: application/json\r\n"
                     "Content-Length: %zu\r\n"
                     "Connection: close\r\n\r\n%s",
                     path, (unsigned)port, cookie_hdr, origin_hdr, sfs_hdr,
                     strlen(body), body);
    assert(n > 0 && (size_t)n < sizeof(req));
    return send_http(port, req);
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
typedef struct { uint16_t port; const char *request; const char *last_seen; } peer_call_t;
static void *concurrent_peers(void *arg) {
    peer_call_t *call = arg;
    http_reply_t reply = send_http(call->port, call->request);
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
    alarm(20);
    char tmpl[] = "/tmp/tr-peers-auth-XXXXXX";
    char *dir = mkdtemp(tmpl);
    assert(dir != NULL);
    char settings_path[512];
    snprintf(settings_path, sizeof(settings_path), "%s/settings.json", dir);
    assert(setenv("TAILREMOTE_SETTINGS_PATH", settings_path, 1) == 0);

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
    pthread_mutex_init(&host->direct_ctrl_mu, NULL);
    pthread_mutex_init(&host->reaper_mu, NULL);
    pthread_cond_init(&host->reaper_cv, NULL);
    snprintf(host->hostname, sizeof(host->hostname), "Omarchy-Test");
    snprintf(host->local_key, sizeof(host->local_key),
             "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    snprintf(host->direct_token, sizeof(host->direct_token), "%s", kDirectToken);
    host->embedded_cursor = true;
    host->scroll_direction = TR_SCROLL_DIRECTION_NATURAL;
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

    char req[1024];

    /* 1. Local panel request -> 200 */
    snprintf(req, sizeof(req),
             "GET /api/peers HTTP/1.1\r\n"
             "Host: 127.0.0.1:%u\r\n"
             "X-TailRemote-Local: %s\r\n"
             "Connection: close\r\n\r\n",
             (unsigned)main_port, host->local_key);
    snprintf(host->ts.peers[254].last_seen, sizeof(host->ts.peers[254].last_seen), "first");
    peer_call_t first = {main_port, req, "first"};
    peer_call_t call = {main_port, req, "second"};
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
    http_reply_t r = send_http(main_port, req);
    assert(r.status == 200);
    assert(r.discovery_complete == 1);
    assert_peer_row_json(r.body);

    double warm_ms = precise_ms() - warm_start;
    assert(warm_ms < 10);
    assert(atomic_load(&probe_count) == 1);
    char manual[1024];
    snprintf(manual, sizeof(manual), "GET /api/peers?refresh=1 HTTP/1.1\r\n"
        "Host: 127.0.0.1:%u\r\nX-TailRemote-Local: %s\r\nConnection: close\r\n\r\n",
        (unsigned)main_port, host->local_key);
    warm_start = precise_ms();
    assert(send_http(main_port, manual).status == 200);
    assert(precise_ms() - warm_start < 10);
    for (size_t i = 0; i < 8; ++i) assert(send_http(main_port, manual).status == 200);
    usleep(400000);
    assert(atomic_load(&probe_count) == 2);
    usleep(5100000);
    warm_start = precise_ms();
    assert(send_http(main_port, req).status == 200);
    assert(precise_ms() - warm_start < 10);
    usleep(400000);
    assert(atomic_load(&probe_count) == 3);
    printf("peer cache: cold=%.3f ms warm=%.3f ms, 8 cold callers=1 sweep, manual/stale refresh=1 sweep each\n",
           cold_ms, warm_ms);

    /* 1b. /api/status and /api/device return matching persistent deviceId (and omit in --direct) */
    {
        char dev_req[512], st_req[512];
        snprintf(dev_req, sizeof(dev_req),
                 "GET /api/device HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n"
                 "X-TailRemote-Local: %s\r\nConnection: close\r\n\r\n",
                 (unsigned)main_port, host->local_key);
        snprintf(st_req, sizeof(st_req),
                 "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n"
                 "X-TailRemote-Local: %s\r\nConnection: close\r\n\r\n",
                 (unsigned)main_port, host->local_key);
        http_reply_t dev_rep = send_http(main_port, dev_req);
        http_reply_t st_rep = send_http(main_port, st_req);
        assert(dev_rep.status == 200 && st_rep.status == 200);
        tr_jv_t *dev_jv = tr_json_parse(dev_rep.body, strlen(dev_rep.body));
        tr_jv_t *st_jv = tr_json_parse(st_rep.body, strlen(st_rep.body));
        const char *did_dev = tr_jv_str(tr_jv_get(dev_jv, "deviceId"), "");
        const char *did_st = tr_jv_str(tr_jv_get(st_jv, "deviceId"), "");
        assert(tr_settings_is_valid_device_id(did_dev));
        assert(strcmp(did_dev, did_st) == 0);
        const tr_jv_t *status_cursor = tr_jv_get(st_jv, "embeddedCursor");
        assert(status_cursor && tr_jv_is_bool(status_cursor) &&
               tr_jv_bool(status_cursor, false) == true);
        assert(strcmp(tr_jv_str(tr_jv_get(st_jv, "scrollDirection"), ""), "natural") == 0);
        tr_json_free(dev_jv);
        tr_json_free(st_jv);

        char ephem_settings[512];
        snprintf(ephem_settings, sizeof(ephem_settings), "%s/ephemeral-settings.json", dir);
        snprintf(dev_req, sizeof(dev_req),
                 "GET /api/device HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n"
                 "Cookie: tr_auth=%s\r\nConnection: close\r\n\r\n",
                 (unsigned)main_port, host->direct_token);
        snprintf(st_req, sizeof(st_req),
                 "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n"
                 "Cookie: tr_auth=%s\r\nConnection: close\r\n\r\n",
                 (unsigned)main_port, host->direct_token);
        assert(setenv("TAILREMOTE_SETTINGS_PATH", ephem_settings, 1) == 0);
        host->cfg.direct_mode = true;
        dev_rep = send_http(main_port, dev_req);
        st_rep = send_http(main_port, st_req);
        host->cfg.direct_mode = false;
        assert(setenv("TAILREMOTE_SETTINGS_PATH", settings_path, 1) == 0);
        assert(dev_rep.status == 200 && st_rep.status == 200);
        dev_jv = tr_json_parse(dev_rep.body, strlen(dev_rep.body));
        st_jv = tr_json_parse(st_rep.body, strlen(st_rep.body));
        assert(tr_jv_get(dev_jv, "deviceId") == NULL);
        assert(tr_jv_get(st_jv, "deviceId") == NULL);
        assert(access(ephem_settings, F_OK) != 0);
        tr_json_free(dev_jv);
        tr_json_free(st_jv);
    }

    /* 1c. embedded cursor preference: status field + local-only POST */
    {
        char local_origin[64];
        snprintf(local_origin, sizeof(local_origin), "http://127.0.0.1:%u",
                 (unsigned)main_port);
        const char *body_false = "{\"enabled\":false}";
        const char *body_true = "{\"enabled\":true}";

        /* Malformed, missing, and non-boolean bodies are rejected. */
        assert(send_local_post(main_port, "/api/embedded-cursor", host->local_key,
                               local_origin, "{").status == 400);
        assert(send_local_post(main_port, "/api/embedded-cursor", host->local_key,
                               local_origin, "{}").status == 400);
        assert(send_local_post(main_port, "/api/embedded-cursor", host->local_key,
                               local_origin, "{\"enabled\":\"yes\"}").status == 400);

        http_reply_t off_rep = send_local_post(main_port, "/api/embedded-cursor",
                                               host->local_key, local_origin, body_false);
        assert(off_rep.status == 200);
        tr_jv_t *off_jv = tr_json_parse(off_rep.body, strlen(off_rep.body));
        assert(off_jv && tr_jv_is_obj(off_jv));
        const tr_jv_t *off_ok = tr_jv_get(off_jv, "ok");
        const tr_jv_t *off_enabled = tr_jv_get(off_jv, "enabled");
        assert(off_ok && tr_jv_is_bool(off_ok) && tr_jv_bool(off_ok, false));
        assert(off_enabled && tr_jv_is_bool(off_enabled) &&
               !tr_jv_bool(off_enabled, true));
        tr_json_free(off_jv);

        /* GET /api/status reflects the persisted preference. */
        char st_req[512];
        snprintf(st_req, sizeof(st_req),
                 "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n"
                 "X-TailRemote-Local: %s\r\nConnection: close\r\n\r\n",
                 (unsigned)main_port, host->local_key);
        http_reply_t st_rep = send_http(main_port, st_req);
        assert(st_rep.status == 200);
        tr_jv_t *st_jv = tr_json_parse(st_rep.body, strlen(st_rep.body));
        assert(st_jv && tr_jv_is_obj(st_jv));
        const tr_jv_t *st_cursor = tr_jv_get(st_jv, "embeddedCursor");
        assert(st_cursor && tr_jv_is_bool(st_cursor) && !tr_jv_bool(st_cursor, true));
        tr_json_free(st_jv);

        /* The POST persisted embeddedCursor into settings.json. */
        FILE *fp = fopen(settings_path, "rb");
        assert(fp != NULL);
        char raw[4096] = {0};
        size_t raw_n = fread(raw, 1, sizeof(raw) - 1, fp);
        fclose(fp);
        tr_jv_t *disk = tr_json_parse(raw, raw_n);
        assert(disk && tr_jv_is_obj(disk));
        const tr_jv_t *disk_cursor = tr_jv_get(disk, "embeddedCursor");
        assert(disk_cursor && tr_jv_is_bool(disk_cursor) &&
               !tr_jv_bool(disk_cursor, true));
        tr_json_free(disk);

        /* Local POST without a matching Origin is rejected. */
        assert(send_local_post(main_port, "/api/embedded-cursor", host->local_key,
                               "http://evil.example", body_true).status == 403);
        /* F4 exemption: local-key state changes do not require an Origin. */
        http_reply_t no_origin_rep = send_local_post_no_origin(
            main_port, "/api/embedded-cursor", host->local_key, body_false);
        assert(no_origin_rep.status == 200);
        assert(!host->embedded_cursor);
        tr_jv_t *no_origin_jv = tr_json_parse(no_origin_rep.body,
                                              strlen(no_origin_rep.body));
        assert(no_origin_jv && tr_jv_is_obj(no_origin_jv));
        const tr_jv_t *no_origin_ok = tr_jv_get(no_origin_jv, "ok");
        assert(no_origin_ok && tr_jv_is_bool(no_origin_ok) &&
               tr_jv_bool(no_origin_ok, false));
        tr_json_free(no_origin_jv);
        /* Localhost without the local key is not a local panel caller. */
        snprintf(req, sizeof(req),
                 "POST /api/embedded-cursor HTTP/1.1\r\n"
                 "Host: 127.0.0.1:%u\r\n"
                 "Origin: http://127.0.0.1:%u\r\n"
                 "Content-Type: application/json\r\n"
                 "Content-Length: %zu\r\n"
                 "Connection: close\r\n\r\n%s",
                 (unsigned)main_port, (unsigned)main_port, strlen(body_true), body_true);
        assert(send_http(main_port, req).status == 403);

        /* Remote Tailscale and Direct Network callers are refused even with
         * valid credentials; this is a local-key-only admin route. */
        snprintf(req, sizeof(req),
                 "POST /api/embedded-cursor HTTP/1.1\r\n"
                 "Host: linux.ts.net:7443\r\n"
                 "X-Forwarded-For: 100.64.0.99\r\n"
                 "Origin: https://linux.ts.net:7443\r\n"
                 "Content-Type: application/json\r\n"
                 "Content-Length: %zu\r\n"
                 "Connection: close\r\n\r\n%s",
                 strlen(body_false), body_false);
        assert(send_http(main_port, req).status == 403);
        snprintf(req, sizeof(req),
                 "POST /api/embedded-cursor HTTP/1.1\r\n"
                 "Host: 127.0.0.1:%u\r\n"
                 "Origin: http://127.0.0.1:%u\r\n"
                 "Cookie: tr_auth=%s\r\n"
                 "Content-Type: application/json\r\n"
                 "Content-Length: %zu\r\n"
                 "Connection: close\r\n\r\n%s",
                 (unsigned)direct_port, (unsigned)direct_port, host->direct_token,
                 strlen(body_false), body_false);
        assert(send_http(direct_port, req).status == 403);

        http_reply_t on_rep = send_local_post(main_port, "/api/embedded-cursor",
                                              host->local_key, local_origin, body_true);
        assert(on_rep.status == 200);
        tr_jv_t *on_jv = tr_json_parse(on_rep.body, strlen(on_rep.body));
        assert(on_jv && tr_jv_is_obj(on_jv));
        const tr_jv_t *on_ok = tr_jv_get(on_jv, "ok");
        const tr_jv_t *on_enabled = tr_jv_get(on_jv, "enabled");
        assert(on_ok && tr_jv_is_bool(on_ok) && tr_jv_bool(on_ok, false));
        assert(on_enabled && tr_jv_is_bool(on_enabled) &&
               tr_jv_bool(on_enabled, false));
        tr_json_free(on_jv);
        assert(host->embedded_cursor);
    }

    /* 1d. scroll direction preference: status field + local-only POST */
    {
        char local_origin[64];
        snprintf(local_origin, sizeof(local_origin), "http://127.0.0.1:%u",
                 (unsigned)main_port);
        const char *body_traditional = "{\"direction\":\"traditional\"}";
        const char *body_natural = "{\"direction\":\"natural\"}";

        /* Malformed, missing, wrong-type, and unsupported values are rejected. */
        assert(send_local_post(main_port, "/api/scroll-direction", host->local_key,
                               local_origin, "{").status == 400);
        assert(send_local_post(main_port, "/api/scroll-direction", host->local_key,
                               local_origin, "{}").status == 400);
        assert(send_local_post(main_port, "/api/scroll-direction", host->local_key,
                               local_origin, "{\"direction\":\"sideways\"}").status == 400);
        assert(send_local_post(main_port, "/api/scroll-direction", host->local_key,
                               local_origin, "{\"direction\":\"Natural\"}").status == 400);
        assert(send_local_post(main_port, "/api/scroll-direction", host->local_key,
                               local_origin, "{\"direction\":true}").status == 400);

        http_reply_t trad_rep = send_local_post(main_port, "/api/scroll-direction",
                                                host->local_key, local_origin, body_traditional);
        assert(trad_rep.status == 200);
        tr_jv_t *trad_jv = tr_json_parse(trad_rep.body, strlen(trad_rep.body));
        assert(trad_jv && tr_jv_is_obj(trad_jv));
        const tr_jv_t *trad_ok = tr_jv_get(trad_jv, "ok");
        assert(trad_ok && tr_jv_is_bool(trad_ok) && tr_jv_bool(trad_ok, false));
        assert(strcmp(tr_jv_str(tr_jv_get(trad_jv, "direction"), ""), "traditional") == 0);
        tr_json_free(trad_jv);
        assert(host->scroll_direction == TR_SCROLL_DIRECTION_TRADITIONAL);

        char st_req[512];
        snprintf(st_req, sizeof(st_req),
                 "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n"
                 "X-TailRemote-Local: %s\r\nConnection: close\r\n\r\n",
                 (unsigned)main_port, host->local_key);
        http_reply_t st_rep = send_http(main_port, st_req);
        assert(st_rep.status == 200);
        tr_jv_t *st_jv = tr_json_parse(st_rep.body, strlen(st_rep.body));
        assert(st_jv && tr_jv_is_obj(st_jv));
        assert(strcmp(tr_jv_str(tr_jv_get(st_jv, "scrollDirection"), ""), "traditional") == 0);
        tr_json_free(st_jv);

        /* The POST persisted scrollDirection and preserved embeddedCursor. */
        FILE *fp = fopen(settings_path, "rb");
        assert(fp != NULL);
        char raw[4096] = {0};
        size_t raw_n = fread(raw, 1, sizeof(raw) - 1, fp);
        fclose(fp);
        tr_jv_t *disk = tr_json_parse(raw, raw_n);
        assert(disk && tr_jv_is_obj(disk));
        assert(strcmp(tr_jv_str(tr_jv_get(disk, "scrollDirection"), ""), "traditional") == 0);
        const tr_jv_t *disk_cursor = tr_jv_get(disk, "embeddedCursor");
        assert(disk_cursor && tr_jv_is_bool(disk_cursor) && tr_jv_bool(disk_cursor, false));
        tr_json_free(disk);

        /* Local POST without a matching Origin is rejected. */
        assert(send_local_post(main_port, "/api/scroll-direction", host->local_key,
                               "http://evil.example", body_natural).status == 403);
        /* Localhost without the local key is not a local panel caller. */
        snprintf(req, sizeof(req),
                 "POST /api/scroll-direction HTTP/1.1\r\n"
                 "Host: 127.0.0.1:%u\r\n"
                 "Origin: http://127.0.0.1:%u\r\n"
                 "Content-Type: application/json\r\n"
                 "Content-Length: %zu\r\n"
                 "Connection: close\r\n\r\n%s",
                 (unsigned)main_port, (unsigned)main_port,
                 strlen(body_natural), body_natural);
        assert(send_http(main_port, req).status == 403);

        /* Remote Tailscale and Direct Network callers are refused. */
        snprintf(req, sizeof(req),
                 "POST /api/scroll-direction HTTP/1.1\r\n"
                 "Host: linux.ts.net:7443\r\n"
                 "X-Forwarded-For: 100.64.0.99\r\n"
                 "Origin: https://linux.ts.net:7443\r\n"
                 "Content-Type: application/json\r\n"
                 "Content-Length: %zu\r\n"
                 "Connection: close\r\n\r\n%s",
                 strlen(body_traditional), body_traditional);
        assert(send_http(main_port, req).status == 403);
        snprintf(req, sizeof(req),
                 "POST /api/scroll-direction HTTP/1.1\r\n"
                 "Host: 127.0.0.1:%u\r\n"
                 "Origin: http://127.0.0.1:%u\r\n"
                 "Cookie: tr_auth=%s\r\n"
                 "Content-Type: application/json\r\n"
                 "Content-Length: %zu\r\n"
                 "Connection: close\r\n\r\n%s",
                 (unsigned)direct_port, (unsigned)direct_port, host->direct_token,
                 strlen(body_traditional), body_traditional);
        assert(send_http(direct_port, req).status == 403);

        http_reply_t nat_rep = send_local_post(main_port, "/api/scroll-direction",
                                               host->local_key, local_origin, body_natural);
        assert(nat_rep.status == 200);
        tr_jv_t *nat_jv = tr_json_parse(nat_rep.body, strlen(nat_rep.body));
        assert(nat_jv && tr_jv_is_obj(nat_jv));
        const tr_jv_t *nat_ok = tr_jv_get(nat_jv, "ok");
        assert(nat_ok && tr_jv_is_bool(nat_ok) && tr_jv_bool(nat_ok, false));
        assert(strcmp(tr_jv_str(tr_jv_get(nat_jv, "direction"), ""), "natural") == 0);
        tr_json_free(nat_jv);
        assert(host->scroll_direction == TR_SCROLL_DIRECTION_NATURAL);
    }

    /* 2. Tailscale-authenticated remote request -> 200 */
    snprintf(req, sizeof(req),
             "GET /api/peers HTTP/1.1\r\n"
             "Host: linux.ts.net:7443\r\n"
             "X-Forwarded-For: 100.64.0.99\r\n"
             "Connection: close\r\n\r\n");
    r = send_http(main_port, req);
    assert(r.status == 200);
    assert_peer_row_json(r.body);

    snprintf(req, sizeof(req), "POST /api/unlock HTTP/1.1\r\n"
             "Host: 127.0.0.1:%u\r\nOrigin: http://127.0.0.1:%u\r\n"
             "Content-Length: 2\r\nConnection: close\r\n\r\n{}",
             (unsigned)direct_port, (unsigned)direct_port);
    assert(send_http(direct_port, req).status == 401);
    snprintf(req, sizeof(req), "POST /api/unlock HTTP/1.1\r\n"
             "Host: 127.0.0.1:%u\r\nOrigin: https://other.example\r\n"
             "Cookie: tr_auth=%s\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
             (unsigned)direct_port, host->direct_token);
    assert(send_http(direct_port, req).status == 403);
    snprintf(req, sizeof(req), "POST /api/unlock HTTP/1.1\r\n"
             "Host: 127.0.0.1:%u\r\nOrigin: http://127.0.0.1:%u\r\n"
             "Cookie: tr_auth=%s\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
             (unsigned)direct_port, (unsigned)direct_port, host->direct_token);
    assert(send_http(direct_port, req).status == 200);

    /* F4: Direct tr_auth-cookie state changes require Origin (or
     * Sec-Fetch-Site: same-origin when Origin is absent/empty). */
    r = send_direct_post(direct_port, "/api/unlock", host->direct_token, NULL, NULL, "{}");
    assert(r.status == 403);
    assert(strstr(r.body, "Open this action from TailRemote.") != NULL);
    assert(strstr(r.headers, "Set-Cookie:") == NULL);

    r = send_direct_post(direct_port, "/api/unlock", host->direct_token, "", NULL, "{}");
    assert(r.status == 403);
    assert(strstr(r.body, "Open this action from TailRemote.") != NULL);

    r = send_direct_post(direct_port, "/api/unlock", host->direct_token, NULL,
                         "same-origin", "{}");
    assert(r.status == 200);

    r = send_direct_post(direct_port, "/api/unlock", host->direct_token, NULL,
                         "cross-site", "{}");
    assert(r.status == 403);

    /* A valid Origin still wins over a conflicting Sec-Fetch-Site. */
    char direct_origin[64];
    snprintf(direct_origin, sizeof(direct_origin), "http://127.0.0.1:%u",
             (unsigned)direct_port);
    r = send_direct_post(direct_port, "/api/unlock", host->direct_token, direct_origin,
                         "cross-site", "{}");
    assert(r.status == 200);

    /* Unauthenticated state changes keep the normal 401 response. */
    r = send_direct_post(direct_port, "/api/unlock", NULL, NULL, NULL, "{}");
    assert(r.status == 401);
    assert(strstr(r.body, "Authentication required.") != NULL);

    /* Direct /api/auth token bootstrap stays exempt from the Origin rule. */
    char auth_body[160];
    snprintf(auth_body, sizeof(auth_body), "{\"token\":\"%s\"}", host->direct_token);
    r = send_direct_post(direct_port, "/api/auth", NULL, NULL, NULL, auth_body);
    assert(r.status == 200);
    char expected_cookie[192];
    snprintf(expected_cookie, sizeof(expected_cookie), "Set-Cookie: tr_auth=%s;",
             host->direct_token);
    assert(strstr(r.headers, expected_cookie) != NULL);

    /* 2a. Legacy short links and short tokens no longer authenticate. */
    {
        snprintf(req, sizeof(req),
                 "GET /T/A3K9M7 HTTP/1.1\r\n"
                 "Host: 127.0.0.1:%u\r\n"
                 "Connection: close\r\n\r\n",
                 (unsigned)direct_port);
        r = send_http(direct_port, req);
        assert(r.status == 302);
        assert(strstr(r.headers, "Set-Cookie: tr_auth=") == NULL);

        const char *legacy_body = "{\"token\":\"A3K9M7\"}";
        snprintf(req, sizeof(req),
                 "POST /api/auth HTTP/1.1\r\n"
                 "Host: 127.0.0.1:%u\r\n"
                 "Origin: http://127.0.0.1:%u\r\n"
                 "Content-Type: application/json\r\n"
                 "Content-Length: %zu\r\n"
                 "Connection: close\r\n\r\n%s",
                 (unsigned)direct_port, (unsigned)direct_port,
                 strlen(legacy_body), legacy_body);
        r = send_http(direct_port, req);
        assert(r.status == 401);
        assert(strstr(r.headers, "Set-Cookie: tr_auth=") == NULL);
        assert(strstr(r.body, kDirectToken) == NULL);

        /* The bootstrap route still accepts an exact valid token (both cases). */
        const char *bootstrap_paths[2] = { "/T/", "/t/" };
        for (size_t i = 0; i < 2; ++i) {
            snprintf(req, sizeof(req),
                     "GET %s%s HTTP/1.1\r\n"
                     "Host: 127.0.0.1:%u\r\n"
                     "Connection: close\r\n\r\n",
                     bootstrap_paths[i], kDirectToken, (unsigned)direct_port);
            r = send_http(direct_port, req);
            assert(r.status == 302);
            char cookie[160];
            snprintf(cookie, sizeof(cookie), "Set-Cookie: tr_auth=%s;", kDirectToken);
            assert(strstr(r.headers, cookie) != NULL);
            assert(strstr(r.headers, "Location: /") != NULL);
        }

        /* Discard the failures recorded by the rejected legacy attempts. */
        pthread_mutex_lock(&host->mu);
        memset(host->auth_fails, 0, sizeof(host->auth_fails));
        pthread_mutex_unlock(&host->mu);
    }

    /* 2b. Direct-mode status exposes no token or token-bearing URL, and a
     * local key alone must not authenticate in direct mode. */
    {
        char saved_url[sizeof(host->url)];
        snprintf(saved_url, sizeof(saved_url), "%s", host->url);
        host->cfg.direct_mode = true;
        snprintf(host->url, sizeof(host->url), "http://127.0.0.1:%u/?token=%s",
                 (unsigned)direct_port, kDirectToken);

        snprintf(req, sizeof(req),
                 "GET /api/status HTTP/1.1\r\n"
                 "Host: 127.0.0.1:%u\r\n"
                 "X-TailRemote-Local: %s\r\n"
                 "Connection: close\r\n\r\n",
                 (unsigned)main_port, host->local_key);
        r = send_http(main_port, req);
        assert(r.status == 401);
        assert(strstr(r.headers, "Set-Cookie: tr_auth=") == NULL);
        assert(strstr(r.body, kDirectToken) == NULL);

        snprintf(req, sizeof(req),
                 "GET /api/status HTTP/1.1\r\n"
                 "Host: 127.0.0.1:%u\r\n"
                 "X-TailRemote-Local: %s\r\n"
                 "Connection: close\r\n\r\n",
                 (unsigned)direct_port, host->local_key);
        r = send_http(direct_port, req);
        assert(r.status == 401);
        assert(strstr(r.body, kDirectToken) == NULL);

        snprintf(req, sizeof(req),
                 "GET /api/status HTTP/1.1\r\n"
                 "Host: 127.0.0.1:%u\r\n"
                 "Cookie: tr_auth=%s\r\n"
                 "Connection: close\r\n\r\n",
                 (unsigned)main_port, kDirectToken);
        r = send_http(main_port, req);
        assert(r.status == 200);
        assert(strstr(r.body, kDirectToken) == NULL);
        assert(strstr(r.body, "?token=") == NULL);
        tr_jv_t *st = tr_json_parse(r.body, strlen(r.body));
        assert(st && tr_jv_is_obj(st));
        assert(strstr(tr_jv_str(tr_jv_get(st, "url"), ""), "?token=") == NULL);
        assert(tr_jv_get(st, "direct") == NULL);
        tr_json_free(st);

        host->cfg.direct_mode = false;
        snprintf(host->url, sizeof(host->url), "%s", saved_url);

        /* Normal-mode local-key status remains the Hub retrieval path. */
        snprintf(req, sizeof(req),
                 "GET /api/status HTTP/1.1\r\n"
                 "Host: 127.0.0.1:%u\r\n"
                 "X-TailRemote-Local: %s\r\n"
                 "Connection: close\r\n\r\n",
                 (unsigned)main_port, host->local_key);
        r = send_http(main_port, req);
        assert(r.status == 200);
        st = tr_json_parse(r.body, strlen(r.body));
        assert(st && tr_jv_is_obj(st));
        const tr_jv_t *dn = tr_jv_get(st, "direct");
        assert(dn && tr_jv_is_obj(dn));
        assert(strcmp(tr_jv_str(tr_jv_get(dn, "token"), ""), kDirectToken) == 0);
        tr_json_free(st);

        /* A tailnet viewer cannot retrieve the Direct token object. */
        snprintf(req, sizeof(req),
                 "GET /api/status HTTP/1.1\r\n"
                 "Host: linux.ts.net:7443\r\n"
                 "X-Forwarded-For: 100.64.0.99\r\n"
                 "Connection: close\r\n\r\n");
        r = send_http(main_port, req);
        assert(r.status == 200);
        assert(strstr(r.body, kDirectToken) == NULL);
        st = tr_json_parse(r.body, strlen(r.body));
        assert(st && tr_jv_is_obj(st));
        assert(tr_jv_get(st, "direct") == NULL);
        assert(strstr(tr_jv_str(tr_jv_get(st, "url"), ""), "?token=") == NULL);
        tr_json_free(st);
    }

    /* 2c. Auth throttle aggregates every loopback source into one bucket so
     * rotating 127.0.0.0/8 cannot bypass the login limit. */
    {
        const char *bad_body = "{\"token\":\"ffffffffffffffffffffffffffffffff\"}";
        const char *sources[5] = {"127.0.0.2", "127.0.0.3", "127.0.0.4",
                                  "127.0.0.5", "127.0.0.6"};

        /* Non-loopback LAN peers remain per-IP throttled. Skip cleanly when
         * the test environment has no routable non-loopback IPv4 address. */
        char lan_ip[INET_ADDRSTRLEN] = {0};
        bool lan_tested = false;
        if (find_lan_ipv4(lan_ip, sizeof(lan_ip))) {
            bool connected = false;
            for (size_t i = 0; i < 5; ++i) {
                snprintf(req, sizeof(req),
                         "POST /api/auth HTTP/1.1\r\n"
                         "Host: 127.0.0.1:%u\r\n"
                         "Origin: http://127.0.0.1:%u\r\n"
                         "Content-Type: application/json\r\n"
                         "Content-Length: %zu\r\n"
                         "Connection: close\r\n\r\n%s",
                         (unsigned)direct_port, (unsigned)direct_port,
                         strlen(bad_body), bad_body);
                r = send_http_to_from(direct_port, lan_ip, lan_ip, req, &connected);
                if (!connected) break;
                assert(r.status == 401);
                assert(strstr(r.headers, "Set-Cookie: tr_auth=") == NULL);
                assert(strstr(r.body, kDirectToken) == NULL);
            }
            if (connected) {
                r = send_http_to_from(direct_port, lan_ip, lan_ip, req, &connected);
                if (connected) {
                    assert(r.status == 429);
                    assert(strstr(r.headers, "Retry-After:") != NULL);
                    assert(strstr(r.body, "Too many failed attempts") != NULL);
                    assert(strstr(r.body, kDirectToken) == NULL);
                    lan_tested = true;
                }
            }
        }

        for (size_t i = 0; i < 5; ++i) {
            snprintf(req, sizeof(req),
                     "POST /api/auth HTTP/1.1\r\n"
                     "Host: 127.0.0.1:%u\r\n"
                     "Origin: http://127.0.0.1:%u\r\n"
                     "Content-Type: application/json\r\n"
                     "Content-Length: %zu\r\n"
                     "Connection: close\r\n\r\n%s",
                     (unsigned)direct_port, (unsigned)direct_port,
                     strlen(bad_body), bad_body);
            r = send_http_from(direct_port, sources[i], req);
            assert(r.status == 401);
            assert(strstr(r.headers, "Set-Cookie: tr_auth=") == NULL);
            assert(strstr(r.body, kDirectToken) == NULL);
        }
        r = send_http_from(direct_port, "127.0.0.7", req);
        assert(r.status == 429);
        assert(strstr(r.headers, "Retry-After:") != NULL);
        assert(strstr(r.body, "Too many failed attempts") != NULL);
        assert(strstr(r.body, kDirectToken) == NULL);

        int loopback_buckets = 0;
        bool loopback_locked = false;
        int lan_buckets = 0;
        bool lan_locked = false;
        pthread_mutex_lock(&host->mu);
        for (size_t i = 0; i < sizeof(host->auth_fails) / sizeof(host->auth_fails[0]); ++i) {
            if (strcmp(host->auth_fails[i].ip, "loopback") == 0) {
                loopback_buckets++;
                loopback_locked = host->auth_fails[i].fails >= 5;
            }
            if (lan_tested && strcmp(host->auth_fails[i].ip, lan_ip) == 0) {
                lan_buckets++;
                lan_locked = host->auth_fails[i].fails >= 5;
            }
        }
        pthread_mutex_unlock(&host->mu);
        assert(loopback_buckets == 1);
        assert(loopback_locked);
        if (lan_tested) {
            assert(lan_buckets == 1);
            assert(lan_locked);
        }

        /* Clear the simulated failures so later direct-auth checks start clean. */
        pthread_mutex_lock(&host->mu);
        memset(host->auth_fails, 0, sizeof(host->auth_fails));
        pthread_mutex_unlock(&host->mu);
    }

    /* 3. Direct Network authenticated remote request -> 403 */
    snprintf(req, sizeof(req),
             "GET /api/peers HTTP/1.1\r\n"
             "Host: 127.0.0.1:%u\r\n"
             "Cookie: tr_auth=%s\r\n"
             "Connection: close\r\n\r\n",
             (unsigned)direct_port, host->direct_token);
    r = send_http(direct_port, req);
    assert(r.status == 403);

    /* 4. Direct Network unauthenticated remote request -> 401 */
    snprintf(req, sizeof(req),
             "GET /api/peers HTTP/1.1\r\n"
             "Host: 127.0.0.1:%u\r\n"
             "Connection: close\r\n\r\n",
             (unsigned)direct_port);
    r = send_http(direct_port, req);
    assert(r.status == 401);

    /* 5. Unauthenticated / untrusted remote requests on main listener -> 403 */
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

    /* 6. Local-only admin route remains 403 for Tailscale remote viewer */
    snprintf(req, sizeof(req),
             "POST /api/direct HTTP/1.1\r\n"
             "Host: linux.ts.net:7443\r\n"
             "X-Forwarded-For: 100.64.0.99\r\n"
             "Origin: https://linux.ts.net:7443\r\n"
             "Content-Type: application/json\r\n"
             "Content-Length: 17\r\n"
             "Connection: close\r\n\r\n"
             "{\"enabled\":false}");
    assert(send_http(main_port, req).status == 403);

    tr_host_peers_stop(host);
    for (size_t i = 0; i < host->ts.peer_count; ++i) {
        if (i == 253 || i == 254) continue;
        tr_ts_peer_t *peer = &host->ts.peers[i];
        peer->mullvad_exit_node = false;
        snprintf(peer->os, sizeof(peer->os), "linux");
        snprintf(peer->dns, sizeof(peer->dns), "127.0.0.1");
    }
    double large_start = precise_ms();
    r = send_http(main_port, manual);
    double large_ms = precise_ms() - large_start;
    assert(r.status == 200);
    assert_peer_row_json(r.body);
    assert(r.discovery_complete == 0);
    assert(large_ms < 1000);
    peer_call_t pending = {main_port, manual, "second"};
    pthread_t pending_thread;
    assert(pthread_create(&pending_thread, NULL, concurrent_peers, &pending) == 0);
    usleep(20000);
    uint64_t stop_start = tr_host_now_ms();
    pthread_mutex_lock(&host->mu);
    host->stopping = true;
    pthread_mutex_unlock(&host->mu);
    tr_host_peers_cancel(host);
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
    tr_ts_status_free(&host->ts);
    free(host);
    shutdown(slow, SHUT_RDWR);
    close(slow);
    pthread_join(slow_thread, NULL);

    char wol_path[512];
    snprintf(wol_path, sizeof(wol_path), "%s/wol-cache.json", dir);
    (void)unlink(wol_path);
    (void)unlink(settings_path);
    (void)rmdir(dir);
    unsetenv("TAILREMOTE_SETTINGS_PATH");

    printf("test_peers_auth: PASS\n");
    return 0;
}
