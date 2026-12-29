#include "host/tr_host_internal.h"
#include "tr_settings.h"
#include "wol/tr_wol.h"

#undef NDEBUG
#include <arpa/inet.h>
#include <assert.h>
#include <limits.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static bool g_tailscale_installed = false;
static bool g_key_file_at_http_start = false;
static bool g_key_memory_at_http_start = false;
static char g_key_memory_snapshot_at_http_start[TR_LOCAL_KEY_HEX_LEN + 1] = {0};

static void lifecycle_http_handler(tailhttp_conn_t *conn, const tailhttp_req_t *req,
                                   void *userdata) {
    (void)req;
    (void)userdata;
    tailhttp_send_json(conn, 200, "{}", 2, NULL);
}

bool tr_tailscale_is_installed(void) { return g_tailscale_installed; }
int tr_tailscale_query(tr_ts_status_t *out, uint16_t https_port) {
    (void)out; (void)https_port; return -1;
}
size_t tr_tailscale_local_ipv4s(char out[][64], size_t max_out) {
    (void)out; (void)max_out; return 0;
}
int tr_tailscale_serve_start(uint16_t lp, uint16_t hp, char *err, size_t cap) {
    (void)lp; (void)hp; (void)err; (void)cap; return -1;
}
int tr_tailscale_serve_stop(uint16_t hp) { (void)hp; return 0; }
bool tr_tailscale_serve_is_active(uint16_t hp) { (void)hp; return false; }
void tr_ts_status_free(tr_ts_status_t *st) { (void)st; }

tr_input_t *tr_input_create(void) { return NULL; }
void tr_input_destroy(tr_input_t *in) { (void)in; }
void tr_input_set_idle_inhibit(tr_input_t *in, bool active) { (void)in; (void)active; }
void tr_sleep_inhibit_init(tr_sleep_inhibit_t *inh) { if (inh) { inh->pid = -1; inh->pipe_fd = -1; } }
void tr_sleep_inhibit_set(tr_sleep_inhibit_t *inh, bool active) { (void)inh; (void)active; }
bool tr_omarchy_read_theme(tr_omarchy_theme_t *out) { if (out) memset(out, 0, sizeof(*out)); return false; }
int tr_omarchy_notify(const char *t, const char *b) { (void)t; (void)b; return 0; }
tr_transfer_t *tr_transfer_create(void) { return NULL; }
void tr_transfer_destroy(tr_transfer_t *t) { (void)t; }

bool tr_capture_is_active(const tr_capture_t *cap) { (void)cap; return false; }
int tr_capture_list_displays(tr_display_t *out, int max_out) { (void)out; (void)max_out; return 0; }
int tr_capture_ensure_headless(int w, int h, int fps, float sc, char *n, size_t cap,
                               bool *cr, bool prefer_embedded) {
    (void)w; (void)h; (void)fps; (void)sc; (void)n; (void)cap; (void)cr;
    (void)prefer_embedded; return -1;
}
int tr_capture_remove_headless(const char *name) { (void)name; return 0; }

void tr_host_lock_start(tr_host_t *host) { (void)host; }
void tr_host_lock_stop(tr_host_t *host) { (void)host; }
int tr_host_start_http(tr_host_t *host) {
    char key_path[PATH_MAX] = {0};
    g_key_file_at_http_start =
        tr_settings_local_key_path(key_path, sizeof(key_path)) && access(key_path, F_OK) == 0;
    pthread_mutex_lock(&host->mu);
    g_key_memory_at_http_start = host->local_key[0] != '\0';
    snprintf(g_key_memory_snapshot_at_http_start, sizeof(g_key_memory_snapshot_at_http_start),
             "%s", host->local_key);
    pthread_mutex_unlock(&host->mu);

    tailhttp_config_t hcfg;
    memset(&hcfg, 0, sizeof(hcfg));
    hcfg.bind_addr = host->cfg.direct_mode ? "0.0.0.0" : "127.0.0.1";
    hcfg.port = host->cfg.port;
    hcfg.on_request = lifecycle_http_handler;
    hcfg.userdata = host;
    host->http = tailhttp_create(&hcfg);
    if (!host->http) return -1;
    if (tailhttp_start(host->http) != 0) {
        tailhttp_destroy(host->http);
        host->http = NULL;
        return -1;
    }
    return 0;
}

tailhttp_server_t *tr_host_start_direct_listener(tr_host_t *host, uint16_t port) {
    (void)host; (void)port; return NULL;
}
bool tr_host_refresh_tailscale_state(tr_host_t *host, bool force) { (void)host; (void)force; return false; }
void tr_host_teardown_session_resources(tr_session_t *s) { (void)s; }
void tr_host_peers_cancel(tr_host_t *host) { (void)host; }
void tr_host_peers_stop(tr_host_t *host) { (void)host; }

const char *tr_update_platform_key(void) { return NULL; }
bool tr_update_launch_terminal(const char *v, const char *u, const char *s) {
    (void)v; (void)u; (void)s; return false;
}
bool tr_update_refresh_if_stale(const char *v, const atomic_bool *stop, tr_update_info_t *info,
                                uint64_t *checked, uint64_t now, uint64_t min_age) {
    (void)v; (void)stop; (void)info; (void)checked; (void)now; (void)min_age; return false;
}

size_t tr_wol_active_lan_interfaces(tr_lan_iface_t *out, size_t cap) { (void)out; (void)cap; return 0; }
tr_mdns_t *tr_mdns_start(const tr_mdns_config_t *cfg) { (void)cfg; return NULL; }
void tr_mdns_stop(tr_mdns_t *mdns) { (void)mdns; }
bool tr_mdns_matches(const tr_mdns_t *mdns, const tr_mdns_config_t *cfg) { (void)mdns; (void)cfg; return false; }

static void cleanup_settings_dir(const char *dir, const char *cfg_dir, const char *settings_path) {
    char lock_path[PATH_MAX];
    char key_path[PATH_MAX];
    char key_lock_path[PATH_MAX];
    snprintf(lock_path, sizeof(lock_path), "%s.lock", settings_path);
    snprintf(key_path, sizeof(key_path), "%s/local.key", cfg_dir);
    snprintf(key_lock_path, sizeof(key_lock_path), "%s/local.key.lock", cfg_dir);
    (void)unlink(settings_path);
    (void)unlink(lock_path);
    (void)unlink(key_path);
    (void)unlink(key_lock_path);
    (void)rmdir(cfg_dir);
    (void)rmdir(dir);
}

static void make_settings_dir(char *dir, size_t dir_cap, char *cfg_dir, size_t cfg_cap,
                              char *settings_path, size_t settings_cap) {
    char tmpl[] = "/tmp/tr-local-key-XXXXXX";
    char *root = mkdtemp(tmpl);
    assert(root != NULL);
    snprintf(dir, dir_cap, "%s", root);
    snprintf(cfg_dir, cfg_cap, "%s/cfg", root);
    snprintf(settings_path, settings_cap, "%s/settings.json", cfg_dir);
    assert(setenv("TAILREMOTE_SETTINGS_PATH", settings_path, 1) == 0);
}

static uint16_t pick_free_loopback_port(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    assert(bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    socklen_t len = sizeof(addr);
    assert(getsockname(fd, (struct sockaddr *)&addr, &len) == 0);
    uint16_t port = ntohs(addr.sin_port);
    assert(port != 0);
    close(fd);
    return port;
}

static bool is_lower_hex32(const char *token) {
    if (!token || strlen(token) != 32) return false;
    for (size_t i = 0; i < 32; ++i) {
        unsigned char c = (unsigned char)token[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

static bool loopback_status_request(uint16_t port, const char *key, int *status_out) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return false;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return false;
    }
    char req[512];
    int rlen = snprintf(req, sizeof(req),
                        "GET /api/status HTTP/1.0\r\n"
                        "Host: 127.0.0.1:%u\r\n"
                        "%s: %s\r\n"
                        "Connection: close\r\n\r\n",
                        (unsigned)port, TR_LOCAL_KEY_HEADER, key);
    if (rlen <= 0 || (size_t)rlen >= sizeof(req) ||
        send(fd, req, (size_t)rlen, 0) != rlen) {
        close(fd);
        return false;
    }
    char buf[512];
    ssize_t n = recv(fd, buf, sizeof(buf) - 1, 0);
    close(fd);
    if (n <= 0) return false;
    buf[n] = '\0';
    const char *sp = strchr(buf, ' ');
    if (!sp) return false;
    if (status_out) *status_out = atoi(sp + 1);
    return true;
}

static void test_local_key_written_after_bind_and_removed_on_stop(void) {
    char dir[PATH_MAX], cfg_dir[PATH_MAX], settings_path[PATH_MAX];
    make_settings_dir(dir, sizeof(dir), cfg_dir, sizeof(cfg_dir), settings_path,
                      sizeof(settings_path));
    g_tailscale_installed = false;

    tr_host_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.port = pick_free_loopback_port();
    cfg.https_port = TR_TS_DEFAULT_HTTPS_PORT;

    tr_host_t *host = tr_host_create(&cfg);
    assert(host != NULL);
    g_key_file_at_http_start = true;
    g_key_memory_at_http_start = false;
    g_key_memory_snapshot_at_http_start[0] = '\0';
    assert(tr_host_start(host) == 0);
    assert(!g_key_file_at_http_start);
    assert(g_key_memory_at_http_start);
    assert(tr_settings_is_valid_local_key(g_key_memory_snapshot_at_http_start));

    char key_path[PATH_MAX];
    assert(tr_settings_local_key_path(key_path, sizeof(key_path)));
    struct stat st;
    assert(lstat(key_path, &st) == 0);
    assert(S_ISREG(st.st_mode));
    assert((st.st_mode & 0777) == 0600);
    assert(st.st_uid == geteuid());
    char key[TR_LOCAL_KEY_HEX_LEN + 1] = {0};
    assert(tr_settings_read_local_key(key, sizeof(key)));
    /* The key published to worker threads before bind is the same key that is
     * persisted after bind; the file is not written before the bind succeeds. */
    assert(strcmp(key, g_key_memory_snapshot_at_http_start) == 0);
    assert(strcmp(key, host->local_key) == 0);
    assert(host->local_key_written);

    int status = 0;
    assert(loopback_status_request(cfg.port, key, &status));
    assert(status == 200);

    tr_host_stop(host);
    assert(!host->local_key_written);
    assert(lstat(key_path, &st) != 0);
    tr_host_destroy(host);

    unsetenv("TAILREMOTE_SETTINGS_PATH");
    cleanup_settings_dir(dir, cfg_dir, settings_path);
}

static void test_bind_collision_preserves_running_key(void) {
    char dir[PATH_MAX], cfg_dir[PATH_MAX], settings_path[PATH_MAX];
    make_settings_dir(dir, sizeof(dir), cfg_dir, sizeof(cfg_dir), settings_path,
                      sizeof(settings_path));
    g_tailscale_installed = false;

    uint16_t port = pick_free_loopback_port();
    struct stat st;
    tr_host_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.port = port;
    cfg.https_port = TR_TS_DEFAULT_HTTPS_PORT;

    tr_host_t *first = tr_host_create(&cfg);
    assert(first != NULL);
    assert(tr_host_start(first) == 0);
    char key_path[PATH_MAX];
    assert(tr_settings_local_key_path(key_path, sizeof(key_path)));
    char original[TR_LOCAL_KEY_HEX_LEN + 1] = {0};
    assert(tr_settings_read_local_key(original, sizeof(original)));
    char original_file[TR_LOCAL_KEY_HEX_LEN + 2] = {0};
    assert(strlen(original) == TR_LOCAL_KEY_HEX_LEN);
    snprintf(original_file, sizeof(original_file), "%s\n", original);

    tr_host_t *second = tr_host_create(&cfg);
    assert(second != NULL);
    g_key_file_at_http_start = false;
    g_key_memory_at_http_start = false;
    g_key_memory_snapshot_at_http_start[0] = '\0';
    assert(tr_host_start(second) != 0);
    assert(g_key_file_at_http_start);
    assert(g_key_memory_at_http_start);
    assert(tr_settings_is_valid_local_key(g_key_memory_snapshot_at_http_start));
    assert(strcmp(g_key_memory_snapshot_at_http_start, original) != 0);
    assert(second->local_key[0] == '\0');
    assert(!second->local_key_written);

    char current[TR_LOCAL_KEY_HEX_LEN + 1] = {0};
    assert(tr_settings_read_local_key(current, sizeof(current)));
    assert(strcmp(current, original) == 0);
    char raw[TR_LOCAL_KEY_HEX_LEN + 2] = {0};
    FILE *fp = fopen(key_path, "rb");
    assert(fp != NULL);
    size_t raw_n = fread(raw, 1, sizeof(raw) - 1, fp);
    fclose(fp);
    assert(raw_n == strlen(original_file));
    assert(strcmp(raw, original_file) == 0);

    /* The loser's cleanup passes stop semantics and must leave the winner's
     * key and listener intact. */
    tr_host_stop(second);
    assert(tr_settings_read_local_key(current, sizeof(current)));
    assert(strcmp(current, original) == 0);
    int status = 0;
    assert(loopback_status_request(port, original, &status));
    assert(status == 200);

    tr_host_stop(first);
    assert(lstat(key_path, &st) != 0);
    tr_host_destroy(second);
    tr_host_destroy(first);

    unsetenv("TAILREMOTE_SETTINGS_PATH");
    cleanup_settings_dir(dir, cfg_dir, settings_path);
}

static void test_bind_failure_without_key_leaves_no_key(void) {
    char dir[PATH_MAX], cfg_dir[PATH_MAX], settings_path[PATH_MAX];
    make_settings_dir(dir, sizeof(dir), cfg_dir, sizeof(cfg_dir), settings_path,
                      sizeof(settings_path));
    g_tailscale_installed = false;

    uint16_t port = pick_free_loopback_port();
    int holder = socket(AF_INET, SOCK_STREAM, 0);
    assert(holder >= 0);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    assert(bind(holder, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    assert(listen(holder, 4) == 0);

    tr_host_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.port = port;
    cfg.https_port = TR_TS_DEFAULT_HTTPS_PORT;
    tr_host_t *host = tr_host_create(&cfg);
    assert(host != NULL);
    g_key_file_at_http_start = true;
    g_key_memory_at_http_start = false;
    g_key_memory_snapshot_at_http_start[0] = '\0';
    assert(tr_host_start(host) != 0);
    assert(!g_key_file_at_http_start);
    assert(g_key_memory_at_http_start);
    assert(tr_settings_is_valid_local_key(g_key_memory_snapshot_at_http_start));
    assert(host->local_key[0] == '\0');
    assert(!host->local_key_written);
    char key_path[PATH_MAX];
    assert(tr_settings_local_key_path(key_path, sizeof(key_path)));
    struct stat st;
    assert(lstat(key_path, &st) != 0);

    tr_host_stop(host);
    tr_host_destroy(host);
    close(holder);
    unsetenv("TAILREMOTE_SETTINGS_PATH");
    cleanup_settings_dir(dir, cfg_dir, settings_path);
}

static void test_stop_removes_only_matching_key(void) {
    char dir[PATH_MAX], cfg_dir[PATH_MAX], settings_path[PATH_MAX];
    make_settings_dir(dir, sizeof(dir), cfg_dir, sizeof(cfg_dir), settings_path,
                      sizeof(settings_path));
    g_tailscale_installed = false;

    tr_host_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.port = pick_free_loopback_port();
    cfg.https_port = TR_TS_DEFAULT_HTTPS_PORT;
    tr_host_t *host = tr_host_create(&cfg);
    assert(host != NULL);
    assert(tr_host_start(host) == 0);

    static const char replacement[] =
        "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    assert(tr_settings_write_local_key(replacement));
    tr_host_stop(host);
    char current[TR_LOCAL_KEY_HEX_LEN + 1] = {0};
    assert(tr_settings_read_local_key(current, sizeof(current)));
    assert(strcmp(current, replacement) == 0);
    assert(!host->local_key_written);
    assert(host->local_key[0] == '\0');
    tr_host_destroy(host);

    unsetenv("TAILREMOTE_SETTINGS_PATH");
    cleanup_settings_dir(dir, cfg_dir, settings_path);
}

static void test_fresh_normal_mode_persists_token_across_restarts(void) {
    char tmpl[] = "/tmp/tr-direct-tok-XXXXXX";
    char *dir = mkdtemp(tmpl);
    assert(dir != NULL);

    char cfg_dir[PATH_MAX];
    char settings_path[PATH_MAX];
    snprintf(cfg_dir, sizeof(cfg_dir), "%s/cfg", dir);
    snprintf(settings_path, sizeof(settings_path), "%s/settings.json", cfg_dir);
    assert(setenv("TAILREMOTE_SETTINGS_PATH", settings_path, 1) == 0);

    g_tailscale_installed = false;

    tr_host_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.port = 7442;
    cfg.https_port = TR_TS_DEFAULT_HTTPS_PORT;

    tr_host_t *h1 = tr_host_create(&cfg);
    assert(h1 != NULL);
    assert(h1->embedded_cursor);
    assert(h1->scroll_direction == TR_SCROLL_DIRECTION_NATURAL);
    char tok1[65];
    snprintf(tok1, sizeof(tok1), "%s", tr_host_direct_token(h1));
    assert(is_lower_hex32(tok1));
    assert(tr_host_is_valid_direct_token(tok1));
    tr_host_destroy(h1);

    struct stat st;
    assert(lstat(settings_path, &st) == 0);
    assert((st.st_mode & 0777) == 0600);

    tr_direct_settings_t ds;
    tr_settings_load_direct(&ds);
    assert(ds.has_enabled && ds.enabled);
    assert(ds.port == TR_DIRECT_DEFAULT_PORT);
    assert(strcmp(ds.token, tok1) == 0);

    tr_host_t *h2 = tr_host_create(&cfg);
    assert(h2 != NULL);
    assert(strcmp(tr_host_direct_token(h2), tok1) == 0);
    tr_host_destroy(h2);

    /* Ephemeral --direct mode must not overwrite the saved settings.json token. */
    tr_host_config_t direct_cfg = cfg;
    direct_cfg.direct_mode = true;
    tr_host_t *h3 = tr_host_create(&direct_cfg);
    assert(h3 != NULL);
    assert(is_lower_hex32(tr_host_direct_token(h3)));
    tr_host_destroy(h3);

    tr_settings_load_direct(&ds);
    assert(ds.has_enabled && ds.enabled);
    assert(strcmp(ds.token, tok1) == 0);

    unsetenv("TAILREMOTE_SETTINGS_PATH");
    cleanup_settings_dir(dir, cfg_dir, settings_path);
}

static void test_enabled_without_token_preserves_port_and_persists_token(void) {
    char tmpl[] = "/tmp/tr-direct-tok-XXXXXX";
    char *dir = mkdtemp(tmpl);
    assert(dir != NULL);

    char cfg_dir[PATH_MAX];
    char settings_path[PATH_MAX];
    snprintf(cfg_dir, sizeof(cfg_dir), "%s/cfg", dir);
    snprintf(settings_path, sizeof(settings_path), "%s/settings.json", cfg_dir);
    assert(setenv("TAILREMOTE_SETTINGS_PATH", settings_path, 1) == 0);

    const char *seed = "{\"directNetwork\":{\"enabled\":true,\"port\":7455},"
                       "\"shareTab\":\"direct\",\"embeddedCursor\":false,"
                       "\"scrollDirection\":\"traditional\"}";
    assert(tr_settings_write_atomic_0600(settings_path, seed, strlen(seed)));

    g_tailscale_installed = true;

    tr_host_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.port = 7442;
    cfg.https_port = TR_TS_DEFAULT_HTTPS_PORT;

    tr_host_t *h1 = tr_host_create(&cfg);
    assert(h1 != NULL);
    assert(!h1->embedded_cursor);
    assert(h1->scroll_direction == TR_SCROLL_DIRECTION_TRADITIONAL);
    char tok1[65];
    snprintf(tok1, sizeof(tok1), "%s", tr_host_direct_token(h1));
    assert(is_lower_hex32(tok1));
    tr_host_destroy(h1);

    tr_direct_settings_t ds;
    tr_settings_load_direct(&ds);
    assert(ds.has_enabled && ds.enabled);
    assert(ds.port == 7455);
    assert(strcmp(ds.token, tok1) == 0);
    assert(tr_settings_load_share_tab_is_direct());
    /* Saving direct-network settings must preserve the cursor preference. */
    assert(!tr_settings_load_embedded_cursor());
    assert(tr_settings_load_scroll_direction() == TR_SCROLL_DIRECTION_TRADITIONAL);

    tr_host_t *h2 = tr_host_create(&cfg);
    assert(h2 != NULL);
    assert(!h2->embedded_cursor);
    assert(h2->scroll_direction == TR_SCROLL_DIRECTION_TRADITIONAL);
    assert(strcmp(tr_host_direct_token(h2), tok1) == 0);
    tr_host_destroy(h2);

    unsetenv("TAILREMOTE_SETTINGS_PATH");
    cleanup_settings_dir(dir, cfg_dir, settings_path);
}

static void test_preconfigured_token_and_ephemeral_fresh_setup(void) {
    char tmpl[] = "/tmp/tr-direct-tok-XXXXXX";
    char *dir = mkdtemp(tmpl);
    assert(dir != NULL);

    char cfg_dir[PATH_MAX];
    char settings_path[PATH_MAX];
    snprintf(cfg_dir, sizeof(cfg_dir), "%s/cfg", dir);
    snprintf(settings_path, sizeof(settings_path), "%s/settings.json", cfg_dir);
    assert(setenv("TAILREMOTE_SETTINGS_PATH", settings_path, 1) == 0);

    /* Fresh --direct ephemeral mode must not create settings.json. */
    g_tailscale_installed = false;
    tr_host_config_t direct_cfg;
    memset(&direct_cfg, 0, sizeof(direct_cfg));
    direct_cfg.port = 7442;
    direct_cfg.https_port = TR_TS_DEFAULT_HTTPS_PORT;
    direct_cfg.direct_mode = true;

    tr_host_t *hd = tr_host_create(&direct_cfg);
    assert(hd != NULL);
    assert(is_lower_hex32(tr_host_direct_token(hd)));
    tr_host_sync_direct_mdns(hd);
    tr_host_destroy(hd);

    struct stat st;
    assert(lstat(settings_path, &st) != 0);

    /* Persistent deviceId survives save_direct and save_share_tab_is_direct. */
    char dev_id1[64] = {0}, dev_id2[64] = {0};
    assert(tr_settings_load_or_create_device_id(dev_id1, sizeof(dev_id1)));
    assert(tr_settings_is_valid_device_id(dev_id1));

    /* A valid pre-configured token in settings.json must be preserved. */
    const char *valid_seed = "0123456789abcdef0123456789abcdef";
    tr_direct_settings_t seed;
    memset(&seed, 0, sizeof(seed));
    seed.enabled = true;
    seed.port = 7446;
    snprintf(seed.token, sizeof(seed.token), "%s", valid_seed);
    assert(tr_settings_save_direct(&seed));

    tr_host_config_t normal_cfg;
    memset(&normal_cfg, 0, sizeof(normal_cfg));
    normal_cfg.port = 7442;
    normal_cfg.https_port = TR_TS_DEFAULT_HTTPS_PORT;

    tr_host_t *hn = tr_host_create(&normal_cfg);
    assert(hn != NULL);
    assert(strcmp(tr_host_direct_token(hn), valid_seed) == 0);
    tr_host_destroy(hn);

    tr_direct_settings_t loaded;
    tr_settings_load_direct(&loaded);
    assert(loaded.has_enabled && loaded.enabled);
    assert(loaded.port == 7446);
    assert(strcmp(loaded.token, valid_seed) == 0);
    assert(tr_settings_save_share_tab_is_direct(true));
    assert(tr_settings_load_or_create_device_id(dev_id2, sizeof(dev_id2)));
    assert(strcmp(dev_id1, dev_id2) == 0);

    FILE *fp = fopen(settings_path, "rb");
    assert(fp != NULL);
    char raw_json[1024] = {0};
    size_t raw_n = fread(raw_json, 1, sizeof(raw_json) - 1, fp);
    fclose(fp);
    tr_jv_t *on_disk = tr_json_parse(raw_json, raw_n);
    assert(tr_jv_is_obj(on_disk));
    assert(strcmp(tr_jv_str(tr_jv_get(on_disk, "deviceId"), ""), dev_id1) == 0);
    tr_json_free(on_disk);

    unsetenv("TAILREMOTE_SETTINGS_PATH");
    cleanup_settings_dir(dir, cfg_dir, settings_path);
}

static void test_short_persisted_token_rotates_and_matches_exact(void) {
    char tmpl[] = "/tmp/tr-direct-rot-XXXXXX";
    char *dir = mkdtemp(tmpl);
    assert(dir != NULL);
    char cfg_dir[PATH_MAX];
    char settings_path[PATH_MAX];
    snprintf(cfg_dir, sizeof(cfg_dir), "%s/cfg", dir);
    snprintf(settings_path, sizeof(settings_path), "%s/settings.json", cfg_dir);
    assert(setenv("TAILREMOTE_SETTINGS_PATH", settings_path, 1) == 0);
    g_tailscale_installed = false;

    tr_direct_settings_t seed;
    memset(&seed, 0, sizeof(seed));
    seed.enabled = true;
    seed.port = TR_DIRECT_DEFAULT_PORT;
    snprintf(seed.token, sizeof(seed.token), "ABCD23");
    assert(tr_settings_save_direct(&seed));

    tr_host_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.port = 7442;
    cfg.https_port = TR_TS_DEFAULT_HTTPS_PORT;
    tr_host_t *host = tr_host_create(&cfg);
    assert(host != NULL);
    const char *rotated = tr_host_direct_token(host);
    assert(is_lower_hex32(rotated));
    char rotated_copy[65] = {0};
    snprintf(rotated_copy, sizeof(rotated_copy), "%s", rotated);
    assert(strcmp(rotated, "ABCD23") != 0);
    assert(!tr_host_direct_token_matches("ABCD23", rotated));
    assert(!tr_host_direct_token_matches(rotated, "ABCD23"));
    assert(tr_host_direct_token_matches(rotated, rotated));

    char upper[65] = {0};
    for (size_t i = 0; i < 32; ++i) {
        char c = rotated[i];
        upper[i] = (c >= 'a' && c <= 'f') ? (char)(c - 32) : c;
    }
    assert(!tr_host_direct_token_matches(upper, rotated));
    assert(!tr_host_is_valid_direct_token("ABCD23"));
    assert(!tr_host_is_valid_direct_token("0123456789abcdef"));

    char share[256];
    tr_host_format_direct_share_url("192.168.1.42", 7444, rotated, share, sizeof(share));
    char expected[256];
    snprintf(expected, sizeof(expected), "http://192.168.1.42:7444/?token=%s", rotated);
    assert(strcmp(share, expected) == 0);
    tr_host_destroy(host);

    tr_direct_settings_t loaded;
    tr_settings_load_direct(&loaded);
    assert(loaded.has_enabled && loaded.enabled);
    assert(strcmp(loaded.token, rotated_copy) == 0);
    struct stat st;
    assert(lstat(settings_path, &st) == 0);
    assert((st.st_mode & 0777) == 0600);

    unsetenv("TAILREMOTE_SETTINGS_PATH");
    cleanup_settings_dir(dir, cfg_dir, settings_path);
}

int main(void) {
    test_local_key_written_after_bind_and_removed_on_stop();
    test_bind_collision_preserves_running_key();
    test_bind_failure_without_key_leaves_no_key();
    test_stop_removes_only_matching_key();
    test_fresh_normal_mode_persists_token_across_restarts();
    test_enabled_without_token_preserves_port_and_persists_token();
    test_preconfigured_token_and_ephemeral_fresh_setup();
    test_short_persisted_token_rotates_and_matches_exact();
    printf("test_direct_token_persistence: PASS\n");
    return 0;
}
