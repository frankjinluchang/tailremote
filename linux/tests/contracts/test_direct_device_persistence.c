#include "host/tr_host_internal.h"
#include "host/direct/tr_direct.h"
#include "tr_settings.h"
#include "wol/tr_wol.h"

#undef NDEBUG
#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static bool g_tailscale_installed = false;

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

bool tr_host_auth_client_ip(const tr_host_t *host, const tailhttp_req_t *req,
                            bool is_direct_req, char *out, size_t cap) {
    (void)host; (void)req; (void)is_direct_req; (void)out; (void)cap;
    return false;
}
bool tr_host_is_local_request(const tr_host_t *host, const tailhttp_req_t *req,
                              bool is_direct_req) {
    (void)host; (void)req; (void)is_direct_req;
    return false;
}

bool tr_capture_is_active(const tr_capture_t *cap) { (void)cap; return false; }
int tr_capture_list_displays(tr_display_t *out, int max_out) { (void)out; (void)max_out; return 0; }
int tr_capture_ensure_headless(int w, int h, int fps, float sc, char *n, size_t cap,
                               bool *cr, bool prefer_embedded) {
    (void)w; (void)h; (void)fps; (void)sc; (void)n; (void)cap; (void)cr;
    (void)prefer_embedded;
    return -1;
}
int tr_capture_remove_headless(const char *name) { (void)name; return 0; }

static int g_start_http_rc = -1;
static int g_start_admin_rc = 0;
static int g_admin_start_calls = 0;
static int g_admin_stop_calls = 0;
void tr_host_lock_start(tr_host_t *host) { (void)host; }
void tr_host_lock_stop(tr_host_t *host) { (void)host; }
int tr_host_start_http(tr_host_t *host) {
    return tr_direct_tls_init(host) ? g_start_http_rc : -1;
}
int tr_host_start_admin(tr_host_t *host) {
    (void)host;
    g_admin_start_calls++;
    return g_start_admin_rc;
}
void tr_host_stop_admin(tr_host_t *host) {
    (void)host;
    g_admin_stop_calls++;
}
tailhttp_server_t *tr_host_start_direct_listener(tr_host_t *host, uint16_t port) {
    (void)host; (void)port; return NULL;
}
bool tr_host_refresh_tailscale_state(tr_host_t *host, bool force) { (void)host; (void)force; return false; }
void tr_host_teardown_session_resources(tr_session_t *s) { (void)s; }
int tailrtc_send_datachannel(tailrtc_t *rtc, const char *utf8, size_t len) {
    (void)rtc; (void)utf8; (void)len;
    return 0;
}
void tr_stylus_uinput_release(tr_stylus_uinput_t *st, tr_input_t *fallback_in) {
    (void)st; (void)fallback_in;
}
void tr_input_release_all(tr_input_t *in) { (void)in; }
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
    char p[PATH_MAX];
    snprintf(p, sizeof(p), "%s.lock", settings_path);
    (void)unlink(p);
    snprintf(p, sizeof(p), "%s/local.key", cfg_dir);
    (void)unlink(p);
    snprintf(p, sizeof(p), "%s/local.key.lock", cfg_dir);
    (void)unlink(p);
    snprintf(p, sizeof(p), "%s/local-admin.port", cfg_dir);
    (void)unlink(p);
    snprintf(p, sizeof(p), "%s/local-admin.port.lock", cfg_dir);
    (void)unlink(p);
    snprintf(p, sizeof(p), "%s/direct.pem", cfg_dir);
    (void)unlink(p);
    snprintf(p, sizeof(p), "%s/direct.pem.lock", cfg_dir);
    (void)unlink(p);
    (void)unlink(settings_path);
    (void)rmdir(cfg_dir);
    (void)rmdir(dir);
}


static void test_fresh_host_has_no_direct_token(void) {
    char tmpl[] = "/tmp/tr-direct-dev-XXXXXX";
    char *dir = mkdtemp(tmpl);
    assert(dir != NULL);

    char cfg_dir[PATH_MAX];
    char settings_path[PATH_MAX];
    snprintf(cfg_dir, sizeof(cfg_dir), "%s/cfg", dir);
    snprintf(settings_path, sizeof(settings_path), "%s/settings.json", cfg_dir);
    assert(mkdir(cfg_dir, 0700) == 0);
    assert(setenv("TAILREMOTE_SETTINGS_PATH", settings_path, 1) == 0);

    g_tailscale_installed = false;
    tr_host_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.port = 7442;
    cfg.https_port = TR_TS_DEFAULT_HTTPS_PORT;

    tr_host_t *h1 = tr_host_create(&cfg);
    assert(h1 != NULL);
    struct stat st;
    assert(lstat(settings_path, &st) != 0);
    tr_host_destroy(h1);

    /* Saving Direct settings never emits a token field. */
    tr_direct_settings_t ds;
    memset(&ds, 0, sizeof(ds));
    ds.enabled = true;
    ds.port = 7455;
    assert(tr_settings_save_direct(&ds));
    FILE *fp = fopen(settings_path, "rb");
    assert(fp != NULL);
    char raw[2048] = {0};
    size_t raw_n = fread(raw, 1, sizeof(raw) - 1, fp);
    fclose(fp);
    raw[raw_n] = '\0';
    assert(strstr(raw, "\"token\"") == NULL);
    assert(strstr(raw, "A3K9M7") == NULL);

    tr_host_t *h2 = tr_host_create(&cfg);
    assert(h2 != NULL);
    tr_host_destroy(h2);

    /* Ephemeral --direct mode must not overwrite saved Direct settings. */
    tr_host_config_t direct_cfg = cfg;
    direct_cfg.direct_mode = true;
    tr_host_t *h3 = tr_host_create(&direct_cfg);
    assert(h3 != NULL);
    tr_host_destroy(h3);

    tr_settings_load_direct(&ds);
    assert(ds.has_enabled && ds.enabled && ds.port == 7455);

    unsetenv("TAILREMOTE_SETTINGS_PATH");
    cleanup_settings_dir(dir, cfg_dir, settings_path);
}

static void test_device_store_v2_and_no_legacy_migration(void) {
    char tmpl[] = "/tmp/tr-direct-store-XXXXXX";
    char *dir = mkdtemp(tmpl);
    assert(dir != NULL);

    char cfg_dir[PATH_MAX];
    char settings_path[PATH_MAX];
    snprintf(cfg_dir, sizeof(cfg_dir), "%s/cfg", dir);
    snprintf(settings_path, sizeof(settings_path), "%s/settings.json", cfg_dir);
    assert(mkdir(cfg_dir, 0700) == 0);
    assert(setenv("TAILREMOTE_SETTINGS_PATH", settings_path, 1) == 0);

    /* Legacy fork/upstream v1 device files must not be loaded or migrated. */
    const char *legacy_id = "0123456789abcdef0123456789abcdef";
    char legacy_path[PATH_MAX];
    snprintf(legacy_path, sizeof(legacy_path), "%s/trusted-%s", cfg_dir, legacy_id);
    assert(tr_settings_write_atomic_0600(legacy_path, "deadbeefdeadbeef", 16));
    assert(tr_credential_count() == 0);
    assert(!tr_credential_exists(legacy_id));
    tr_auth_device_t loaded_legacy;
    assert(!tr_credential_find_cookie("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                                      &loaded_legacy));

    /* v2 device persists cookie digest + metadata, not the raw cookie. */
    const char *cookie = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const char *secret = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    tr_auth_device_t dev;
    memset(&dev, 0, sizeof(dev));
    strcpy(dev.id, "11111111111111111111111111111111");
    strcpy(dev.name, "iPad");
    strcpy(dev.platform, "iPadOS");
    strcpy(dev.transport, "direct");
    strcpy(dev.ip, "192.168.1.50");
    strcpy(dev.login, "frank");
    dev.created_at = 1700000000;
    dev.last_seen = 1700000010;
    dev.secure = true;
    assert(tr_auth_sha256_hex(cookie, dev.cookie));
    assert(tr_auth_sha256_hex(secret, dev.digest));
    assert(tr_credential_store_device(&dev));

    char dev_path[PATH_MAX];
    snprintf(dev_path, sizeof(dev_path), "%s/trusted-%s", cfg_dir, dev.id);
    struct stat st;
    assert(stat(dev_path, &st) == 0);
    assert((st.st_mode & 0777) == 0600);
    FILE *fp = fopen(dev_path, "rb");
    assert(fp != NULL);
    char raw[2048] = {0};
    size_t raw_n = fread(raw, 1, sizeof(raw) - 1, fp);
    fclose(fp);
    raw[raw_n] = '\0';
    assert(strstr(raw, "\"v\":2") != NULL);
    assert(strstr(raw, cookie) == NULL);
    assert(strstr(raw, secret) == NULL);

    assert(tr_credential_count() == 1);
    tr_auth_device_t out;
    memset(&out, 0, sizeof(out));
    assert(tr_credential_find_cookie(dev.cookie, &out));
    assert(strcmp(out.id, dev.id) == 0);
    assert(strcmp(out.name, "iPad") == 0);
    assert(out.secure && out.unattended == false);
    tr_auth_device_t auth_out;
    assert(tr_credential_auth(dev.id, secret, &auth_out));
    assert(strcmp(auth_out.platform, "iPadOS") == 0);
    assert(!tr_credential_auth(dev.id, cookie, NULL));

    /* Another host instance reloads the device store from disk. */
    assert(tr_credential_count() == 1);

    assert(unlink(dev_path) == 0);
    assert(unlink(legacy_path) == 0);

    unsetenv("TAILREMOTE_SETTINGS_PATH");
    cleanup_settings_dir(dir, cfg_dir, settings_path);
}

static void test_direct_mode_admin_lifecycle(void) {
    char tmpl[] = "/tmp/tr-direct-lkey-XXXXXX";
    char *dir = mkdtemp(tmpl);
    assert(dir != NULL);

    char cfg_dir[PATH_MAX];
    char settings_path[PATH_MAX];
    char key_path[PATH_MAX];
    char port_path[PATH_MAX];
    snprintf(cfg_dir, sizeof(cfg_dir), "%s/cfg", dir);
    snprintf(settings_path, sizeof(settings_path), "%s/settings.json", cfg_dir);
    snprintf(key_path, sizeof(key_path), "%s/local.key", cfg_dir);
    snprintf(port_path, sizeof(port_path), "%s/local-admin.port", cfg_dir);
    assert(setenv("TAILREMOTE_SETTINGS_PATH", settings_path, 1) == 0);

    tr_host_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.port = 7442;
    cfg.https_port = TR_TS_DEFAULT_HTTPS_PORT;
    cfg.direct_mode = true;

    g_start_http_rc = -1;
    g_start_admin_rc = 0;
    g_admin_start_calls = 0;
    g_admin_stop_calls = 0;
    tr_host_t *h1 = tr_host_create(&cfg);
    assert(h1 != NULL);
    assert(tr_host_start(h1) == -1);
    assert(g_admin_start_calls == 0);
    struct stat st;
    assert(lstat(key_path, &st) != 0);
    assert(lstat(port_path, &st) != 0);
    assert(lstat(settings_path, &st) == 0);
    char device[64], key[44];
    strcpy(device, h1->device_id);
    strcpy(key, h1->host_key);
    tr_host_destroy(h1);
    g_admin_start_calls = 0;
    g_admin_stop_calls = 0;

    /* Admin-socket startup failure must tear startup back down without
     * emitting key or port files. */
    g_start_http_rc = 0;
    g_start_admin_rc = -1;
    tr_host_t *h2 = tr_host_create(&cfg);
    assert(h2 != NULL);
    assert(tr_host_start(h2) == -1);
    assert(g_admin_start_calls == 1);
    assert(g_admin_stop_calls == 1);
    assert(lstat(key_path, &st) != 0);
    assert(lstat(port_path, &st) != 0);
    assert(lstat(settings_path, &st) == 0);
    tr_host_destroy(h2);
    g_admin_start_calls = 0;
    g_admin_stop_calls = 0;

    /* Successful startup uses the admin socket only: no local.key is written,
     * and the persistent device identity survives a stop/start cycle. */
    g_start_admin_rc = 0;
    tr_host_t *h3 = tr_host_create(&cfg);
    assert(h3 != NULL);
    assert(tr_host_start(h3) == 0);
    assert(g_admin_start_calls == 1 && g_admin_stop_calls == 0);
    assert(!strcmp(device, h3->device_id) && !strcmp(key, h3->host_key));
    assert(lstat(key_path, &st) != 0);
    tr_host_stop(h3);
    assert(g_admin_stop_calls == 1);
    assert(lstat(key_path, &st) != 0);
    assert(lstat(port_path, &st) != 0);
    tr_host_destroy(h3);
    g_start_http_rc = -1;

    unsetenv("TAILREMOTE_SETTINGS_PATH");
    cleanup_settings_dir(dir, cfg_dir, settings_path);
}

int main(void) {
    test_fresh_host_has_no_direct_token();
    test_device_store_v2_and_no_legacy_migration();
    test_direct_mode_admin_lifecycle();
    printf("test_direct_device_persistence: PASS\n");
    return 0;
}
