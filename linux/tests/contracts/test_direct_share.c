#include "host/tr_host.h"
#include "panel/tr_panel_state.h"

#undef NDEBUG
#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int main(void) {
    char dir[] = "/tmp/tr-direct-share-XXXXXX";
    assert(mkdtemp(dir) && !chdir(dir));
    char cfg_dir[PATH_MAX];
    char settings_path[PATH_MAX];
    snprintf(cfg_dir, sizeof(cfg_dir), "%s/cfg", dir);
    assert(mkdir(cfg_dir, 0700) == 0);
    snprintf(settings_path, sizeof(settings_path), "%s/settings.json", cfg_dir);
    assert(!setenv("TAILREMOTE_SETTINGS_PATH", settings_path, 1));

    tr_host_config_t cfg = { .port = 7442 };
    for (int enabled = 0; enabled <= 1; ++enabled) {
        tr_direct_settings_t ds = { .enabled = enabled, .port = 7455 };
        assert(tr_settings_save_direct(&ds));
        tr_host_t *host = tr_host_create(&cfg);
        assert(host);
        tr_settings_load_direct(&ds);
        assert(ds.enabled == enabled && ds.port == 7455);
        tr_host_destroy(host);
    }

    /* Legacy token fields in settings are ignored and never written back. */
    const char *seed = "{\"directNetwork\":{\"enabled\":true,\"port\":7455,"
                       "\"token\":\"LEGACY\"},\"shareTab\":\"direct\"}";
    assert(tr_settings_write_atomic_0600(settings_path, seed, strlen(seed)));
    tr_direct_settings_t ds;
    tr_settings_load_direct(&ds);
    assert(ds.enabled && ds.port == 7455);
    assert(tr_settings_save_direct(&ds));
    FILE *fp = fopen(settings_path, "rb");
    assert(fp != NULL);
    char raw[2048] = {0};
    size_t raw_n = fread(raw, 1, sizeof(raw) - 1, fp);
    fclose(fp);
    assert(raw_n > 0);
    assert(strstr(raw, "LEGACY") == NULL);
    assert(strstr(raw, "\"token\"") == NULL);

    /* Share URL builder ignores any token argument and yields the HTTPS origin. */
    char url[128];
    tr_host_format_direct_share_url("192.168.1.20", 7444, "A3K9M7", url, sizeof(url));
    assert(!strcmp(url, "https://192.168.1.20:7444/"));
    tr_host_format_direct_share_url("192.168.1.20", 7444, NULL, url, sizeof(url));
    assert(!strcmp(url, "https://192.168.1.20:7444/"));

    tr_panel_state_t panel = {
        .direct_enabled = true, .direct_port = 7444, .direct_addr_count = 1,
        .direct_addrs = { "192.168.1.20" }
    };
    tr_panel_update_direct_url_and_qr(&panel);
    assert(panel.direct_qr_valid && miniqr_getSize(panel.direct_qr_buf) > 0);
    assert(!strcmp(panel.direct_url, "https://192.168.1.20:7444/"));
    assert(!strcmp(panel.direct_qr_url, "https://192.168.1.20:7444/"));

    char lock_path[PATH_MAX];
    snprintf(lock_path, sizeof(lock_path), "%s.lock", settings_path);
    (void)unlink(settings_path);
    (void)unlink(lock_path);
    char extra[PATH_MAX];
    snprintf(extra, sizeof(extra), "%s/local-admin.port", cfg_dir);
    (void)unlink(extra);
    snprintf(extra, sizeof(extra), "%s/local-admin.port.lock", cfg_dir);
    (void)unlink(extra);
    assert(!chdir("/") && rmdir(cfg_dir) == 0 && rmdir(dir) == 0);
    return 0;
}
