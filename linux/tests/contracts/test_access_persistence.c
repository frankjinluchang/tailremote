#include "host/tr_host_internal.h"
#include "host/tr_host_access.h"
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
    if (host->cfg.direct_mode) {
        /* Mirror production: a non-loopback HTTPS listener requires the host's
         * certificate identity, which also populates host->tls for the URL. */
        char tls_err[192] = {0};
        if (tr_host_tls_ensure(host, false, NULL, tls_err, sizeof(tls_err)) != 0) {
            return -1;
        }
        hcfg.tls = tr_host_tls_get(host);
        if (!hcfg.tls) return -1;
    }
    host->http = tailhttp_create(&hcfg);
    if (hcfg.tls) tailhttp_tls_free(hcfg.tls);
    if (!host->http) return -1;
    if (tailhttp_start(host->http) != 0) {
        tailhttp_destroy(host->http);
        host->http = NULL;
        return -1;
    }
    return 0;
}

int tr_host_start_admin_http(tr_host_t *host) {
    tailhttp_config_t hcfg;
    memset(&hcfg, 0, sizeof(hcfg));
    hcfg.bind_addr = "127.0.0.1";
    hcfg.port = 0;
    hcfg.on_request = lifecycle_http_handler;
    hcfg.userdata = host;
    tailhttp_server_t *srv = tailhttp_create(&hcfg);
    if (!srv || tailhttp_start(srv) != 0) {
        if (srv) tailhttp_destroy(srv);
        return -1;
    }
    host->admin_http = srv;
    host->admin_port = tailhttp_port(srv);
    return 0;
}

void tr_host_stop_admin_http(tr_host_t *host) {
    if (!host || !host->admin_http) return;
    tailhttp_stop(host->admin_http);
    tailhttp_destroy(host->admin_http);
    host->admin_http = NULL;
    host->admin_port = 0;
}

tailhttp_server_t *tr_host_start_direct_listener(tr_host_t *host, uint16_t port) {
    (void)host; (void)port; return NULL;
}
void tr_host_tls_reaper_check(tr_host_t *host) { (void)host; }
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
    (void)dir;
    char lock_path[PATH_MAX];
    char key_path[PATH_MAX];
    char key_lock_path[PATH_MAX];
    char port_path[PATH_MAX];
    char port_lock_path[PATH_MAX];
    char access_path[PATH_MAX];
    char access_lock_path[PATH_MAX];
    char tls_dir_path[PATH_MAX];
    char tls_cert_path[PATH_MAX];
    char tls_key_path[PATH_MAX];
    char tls_meta_path[PATH_MAX];
    snprintf(lock_path, sizeof(lock_path), "%s.lock", settings_path);
    snprintf(key_path, sizeof(key_path), "%s/local.key", cfg_dir);
    snprintf(key_lock_path, sizeof(key_lock_path), "%s/local.key.lock", cfg_dir);
    snprintf(port_path, sizeof(port_path), "%s/local-admin.port", cfg_dir);
    snprintf(port_lock_path, sizeof(port_lock_path), "%s/local-admin.port.lock", cfg_dir);
    snprintf(access_path, sizeof(access_path), "%s/access.json", dir);
    snprintf(access_lock_path, sizeof(access_lock_path), "%s/access.json.lock", dir);
    snprintf(tls_dir_path, sizeof(tls_dir_path), "%s/tls", cfg_dir);
    snprintf(tls_cert_path, sizeof(tls_cert_path), "%s/tls/cert.pem", cfg_dir);
    snprintf(tls_key_path, sizeof(tls_key_path), "%s/tls/key.pem", cfg_dir);
    snprintf(tls_meta_path, sizeof(tls_meta_path), "%s/tls/meta.json", cfg_dir);
    (void)unlink(settings_path);
    (void)unlink(lock_path);
    (void)unlink(key_path);
    (void)unlink(key_lock_path);
    (void)unlink(port_path);
    (void)unlink(port_lock_path);
    (void)unlink(access_path);
    (void)unlink(access_lock_path);
    (void)unlink(tls_cert_path);
    (void)unlink(tls_key_path);
    (void)unlink(tls_meta_path);
    (void)rmdir(tls_dir_path);
    (void)rmdir(cfg_dir);
    (void)rmdir(dir);
}

static void make_settings_dir(char *dir, size_t dir_cap, char *cfg_dir, size_t cfg_cap,
                              char *settings_path, size_t settings_cap) {
    char tmpl[] = "/tmp/tr-access-persist-XXXXXX";
    char *root = mkdtemp(tmpl);
    assert(root != NULL);
    chmod(root, 0700);
    snprintf(dir, dir_cap, "%s", root);
    snprintf(cfg_dir, cfg_cap, "%s/cfg", root);
    snprintf(settings_path, settings_cap, "%s/settings.json", cfg_dir);
    assert(setenv("TAILREMOTE_SETTINGS_PATH", settings_path, 1) == 0);
    char access_path[PATH_MAX];
    snprintf(access_path, sizeof(access_path), "%s/access.json", root);
    assert(setenv("TAILREMOTE_ACCESS_PATH", access_path, 1) == 0);
    unsetenv("XDG_CONFIG_HOME");
}

static void finish_settings_dir(const char *dir, const char *cfg_dir, const char *settings_path) {
    unsetenv("TAILREMOTE_SETTINGS_PATH");
    unsetenv("TAILREMOTE_ACCESS_PATH");
    cleanup_settings_dir(dir, cfg_dir, settings_path);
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

static void assert_file_0600(const char *path) {
    struct stat st;
    assert(lstat(path, &st) == 0);
    assert(S_ISREG(st.st_mode));
    assert((st.st_mode & 0777) == 0600);
    assert(st.st_uid == geteuid());
}

static void assert_no_path(const char *path) {
    struct stat st;
    assert(lstat(path, &st) != 0);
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
    assert_file_0600(key_path);
    char key[TR_LOCAL_KEY_HEX_LEN + 1] = {0};
    assert(tr_settings_read_local_key(key, sizeof(key)));
    assert(strcmp(key, g_key_memory_snapshot_at_http_start) == 0);
    assert(strcmp(key, host->local_key) == 0);
    assert(host->local_key_written);

    /* Normal mode publishes the main loopback port for CLI discovery. */
    uint16_t port_file_port = 0;
    assert(tr_settings_read_local_admin_port(&port_file_port));
    assert(port_file_port == cfg.port);
    assert(host->admin_port == cfg.port);
    char port_path[PATH_MAX];
    assert(tr_settings_local_admin_port_path(port_path, sizeof(port_path)));
    assert_file_0600(port_path);

    int status = 0;
    assert(loopback_status_request(cfg.port, key, &status));
    assert(status == 200);

    tr_host_stop(host);
    assert(!host->local_key_written);
    assert_no_path(key_path);
    assert_no_path(port_path);
    tr_host_destroy(host);

    finish_settings_dir(dir, cfg_dir, settings_path);
}

static void test_bind_collision_preserves_running_key_and_port(void) {
    char dir[PATH_MAX], cfg_dir[PATH_MAX], settings_path[PATH_MAX];
    make_settings_dir(dir, sizeof(dir), cfg_dir, sizeof(cfg_dir), settings_path,
                      sizeof(settings_path));
    g_tailscale_installed = false;

    uint16_t port = pick_free_loopback_port();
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
    uint16_t original_port = 0;
    assert(tr_settings_read_local_admin_port(&original_port));
    assert(original_port == port);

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
    uint16_t current_port = 0;
    assert(tr_settings_read_local_admin_port(&current_port));
    assert(current_port == original_port);

    tr_host_stop(second);
    assert(tr_settings_read_local_key(current, sizeof(current)));
    assert(strcmp(current, original) == 0);
    assert(tr_settings_read_local_admin_port(&current_port));
    assert(current_port == original_port);
    int status = 0;
    assert(loopback_status_request(port, original, &status));
    assert(status == 200);

    tr_host_stop(first);
    struct stat st;
    assert(lstat(key_path, &st) != 0);
    tr_host_destroy(second);
    tr_host_destroy(first);

    finish_settings_dir(dir, cfg_dir, settings_path);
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
    assert_no_path(key_path);

    tr_host_stop(host);
    tr_host_destroy(host);
    close(holder);
    finish_settings_dir(dir, cfg_dir, settings_path);
}

static void test_stop_removes_only_matching_key_and_port(void) {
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
    assert(tr_settings_write_local_admin_port(65530));
    tr_host_stop(host);
    char current[TR_LOCAL_KEY_HEX_LEN + 1] = {0};
    assert(tr_settings_read_local_key(current, sizeof(current)));
    assert(strcmp(current, replacement) == 0);
    uint16_t current_port = 0;
    assert(tr_settings_read_local_admin_port(&current_port));
    assert(current_port == 65530);
    assert(!host->local_key_written);
    assert(host->local_key[0] == '\0');
    tr_host_destroy(host);

    finish_settings_dir(dir, cfg_dir, settings_path);
}

static void test_headless_direct_starts_admin_listener_and_port_file(void) {
    char dir[PATH_MAX], cfg_dir[PATH_MAX], settings_path[PATH_MAX];
    make_settings_dir(dir, sizeof(dir), cfg_dir, sizeof(cfg_dir), settings_path,
                      sizeof(settings_path));
    g_tailscale_installed = false;

    tr_host_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.port = pick_free_loopback_port();
    cfg.https_port = TR_TS_DEFAULT_HTTPS_PORT;
    cfg.direct_mode = true;

    tr_host_t *host = tr_host_create(&cfg);
    assert(host != NULL);
    assert(host->access != NULL);
    assert(tr_host_access_enabled(host));
    assert(tr_host_access_gate_applies(host, true, false));
    assert(!tr_host_access_gate_applies(host, true, true));
    assert(tr_host_admin_port(host) == 0);

    assert(tr_host_start(host) == 0);
    char key_path[PATH_MAX];
    assert(tr_settings_local_key_path(key_path, sizeof(key_path)));
    assert_file_0600(key_path);
    char key[TR_LOCAL_KEY_HEX_LEN + 1] = {0};
    assert(tr_settings_read_local_key(key, sizeof(key)));

    char port_path[PATH_MAX];
    assert(tr_settings_local_admin_port_path(port_path, sizeof(port_path)));
    assert_file_0600(port_path);
    uint16_t admin_port = 0;
    assert(tr_settings_read_local_admin_port(&admin_port));
    assert(admin_port != 0);
    assert(admin_port != cfg.port);
    assert(host->admin_port == admin_port);
    assert(tr_host_admin_port(host) == admin_port);
    assert(tr_host_http_port(host) == cfg.port);

    /* The public URL carries no token. */
    assert(strstr(host->url, "https://") == host->url);
    assert(strstr(host->url, "token") == NULL);
    assert(strstr(host->url, "?") == NULL);

    int status = 0;
    assert(loopback_status_request(admin_port, key, &status));
    assert(status == 200);

    tr_host_stop(host);
    assert_no_path(key_path);
    assert_no_path(port_path);
    assert(host->admin_port == 0);
    assert(host->admin_http == NULL);
    tr_host_destroy(host);

    finish_settings_dir(dir, cfg_dir, settings_path);
}

static void test_legacy_settings_token_ignored_and_omitted_on_save(void) {
    char dir[PATH_MAX], cfg_dir[PATH_MAX], settings_path[PATH_MAX];
    make_settings_dir(dir, sizeof(dir), cfg_dir, sizeof(cfg_dir), settings_path,
                      sizeof(settings_path));
    const char *seed =
        "{\"directNetwork\":{\"enabled\":true,\"port\":7455,"
        "\"token\":\"0123456789abcdef0123456789abcdef\"},"
        "\"shareTab\":\"direct\",\"embeddedCursor\":false,"
        "\"scrollDirection\":\"traditional\"}";
    assert(tr_settings_write_atomic_0600(settings_path, seed, strlen(seed)));
    g_tailscale_installed = true;

    tr_host_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.port = 7442;
    cfg.https_port = TR_TS_DEFAULT_HTTPS_PORT;
    tr_host_t *host = tr_host_create(&cfg);
    assert(host != NULL);
    assert(!host->embedded_cursor);
    assert(host->scroll_direction == TR_SCROLL_DIRECTION_TRADITIONAL);
    assert(host->direct_want_enabled);
    assert(host->direct_port == 7455);
    /* No tr_device is synthesized from the legacy shared token. */
    char access_path[PATH_MAX];
    snprintf(access_path, sizeof(access_path), "%s/access.json", dir);
    assert_no_path(access_path);
    tr_host_destroy(host);

    tr_direct_settings_t ds;
    tr_settings_load_direct(&ds);
    assert(ds.has_enabled && ds.enabled);
    assert(ds.port == 7455);
    assert(tr_settings_save_direct(&ds));

    FILE *fp = fopen(settings_path, "rb");
    assert(fp != NULL);
    char raw_json[1024] = {0};
    size_t raw_n = fread(raw_json, 1, sizeof(raw_json) - 1, fp);
    fclose(fp);
    tr_jv_t *on_disk = tr_json_parse(raw_json, raw_n);
    assert(tr_jv_is_obj(on_disk));
    const tr_jv_t *dn = tr_jv_get(on_disk, "directNetwork");
    assert(tr_jv_is_obj(dn));
    assert(tr_jv_get(dn, "token") == NULL);
    assert(tr_jv_bool(tr_jv_get(dn, "enabled"), false));
    assert(tr_jv_i64(tr_jv_get(dn, "port"), 0) == 7455);
    assert(tr_settings_load_share_tab_is_direct());
    assert(!tr_settings_load_embedded_cursor());
    assert(tr_settings_load_scroll_direction() == TR_SCROLL_DIRECTION_TRADITIONAL);
    tr_json_free(on_disk);

    finish_settings_dir(dir, cfg_dir, settings_path);
}

static void test_headless_direct_does_not_touch_settings_or_token(void) {
    char dir[PATH_MAX], cfg_dir[PATH_MAX], settings_path[PATH_MAX];
    make_settings_dir(dir, sizeof(dir), cfg_dir, sizeof(cfg_dir), settings_path,
                      sizeof(settings_path));
    g_tailscale_installed = false;

    tr_host_config_t direct_cfg;
    memset(&direct_cfg, 0, sizeof(direct_cfg));
    direct_cfg.port = 7442;
    direct_cfg.https_port = TR_TS_DEFAULT_HTTPS_PORT;
    direct_cfg.direct_mode = true;
    tr_host_t *hd = tr_host_create(&direct_cfg);
    assert(hd != NULL);
    tr_host_sync_direct_mdns(hd);
    tr_host_destroy(hd);
    struct stat st;
    assert(lstat(settings_path, &st) != 0);

    /* deviceId survives direct-settings saves. */
    char dev_id1[64] = {0}, dev_id2[64] = {0};
    assert(tr_settings_load_or_create_device_id(dev_id1, sizeof(dev_id1)));
    assert(tr_settings_is_valid_device_id(dev_id1));
    tr_direct_settings_t ds;
    memset(&ds, 0, sizeof(ds));
    ds.enabled = true;
    ds.port = 7446;
    assert(tr_settings_save_direct(&ds));
    assert(tr_settings_save_share_tab_is_direct(true));
    assert(tr_settings_load_or_create_device_id(dev_id2, sizeof(dev_id2)));
    assert(strcmp(dev_id1, dev_id2) == 0);

    const char *legacy =
        "{\"directNetwork\":{\"enabled\":true,\"port\":7446,"
        "\"token\":\"0123456789abcdef0123456789abcdef\"}}";
    assert(tr_settings_write_atomic_0600(settings_path, legacy, strlen(legacy)));

    tr_host_config_t normal_cfg;
    memset(&normal_cfg, 0, sizeof(normal_cfg));
    normal_cfg.port = 7442;
    normal_cfg.https_port = TR_TS_DEFAULT_HTTPS_PORT;
    tr_host_t *hn = tr_host_create(&normal_cfg);
    assert(hn != NULL);
    tr_host_destroy(hn);

    /* Creating a host never rewrites the settings file on its own. */
    FILE *fp = fopen(settings_path, "rb");
    assert(fp != NULL);
    char raw_json[1024] = {0};
    size_t raw_n = fread(raw_json, 1, sizeof(raw_json) - 1, fp);
    fclose(fp);
    tr_jv_t *on_disk = tr_json_parse(raw_json, raw_n);
    const tr_jv_t *dn = tr_jv_get(on_disk, "directNetwork");
    assert(tr_jv_is_obj(dn));
    assert(tr_jv_get(dn, "token") != NULL);
    tr_json_free(on_disk);

    finish_settings_dir(dir, cfg_dir, settings_path);
}

int main(void) {
    test_local_key_written_after_bind_and_removed_on_stop();
    test_bind_collision_preserves_running_key_and_port();
    test_bind_failure_without_key_leaves_no_key();
    test_stop_removes_only_matching_key_and_port();
    test_headless_direct_starts_admin_listener_and_port_file();
    test_legacy_settings_token_ignored_and_omitted_on_save();
    test_headless_direct_does_not_touch_settings_or_token();
    printf("test_access_persistence: PASS\n");
    return 0;
}
