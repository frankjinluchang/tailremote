#include "tr_panel_state.h"
#include "host/tr_update.h"
#include "host/tr_host.h"
#include "host/tr_tailscale_proxy_peer.h"
#include "tr_capture.h"
#include "tr_json.h"
#include "tr_proc.h"
#include "tr_settings.h"
#include "tr_uds_http.h"

#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <stdio.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

int64_t tr_panel_monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000LL);
}

const char *tr_panel_access_display_label(const char *name, const char *login,
                                          const char *ip) {
    if (name && name[0]) return name;
    if (login && login[0]) return login;
    if (ip && ip[0]) return ip;
    return "Unknown device";
}

static void update_qr_cache(tr_panel_state_t *st) {
    if (!st->url[0]) {
        st->qr_valid = false;
        st->qr_url[0] = '\0';
        return;
    }
    if (st->qr_valid && strcmp(st->qr_url, st->url) == 0) {
        return;
    }
    size_t len = strlen(st->url);
    st->qr_valid = miniqr_encode((const uint8_t *)st->url, len, st->qr_buf);
    if (st->qr_valid) {
        snprintf(st->qr_url, sizeof(st->qr_url), "%s", st->url);
    } else {
        st->qr_url[0] = '\0';
    }
}

void tr_panel_update_direct_url_and_qr(tr_panel_state_t *st) {
    if (st->direct_port == 0) st->direct_port = 7444;

    if (!st->direct_enabled || st->direct_addr_count == 0) {
        st->direct_url[0] = '\0';
        st->direct_qr_valid = false;
        st->direct_qr_url[0] = '\0';
        return;
    }
    if (st->direct_addr_index >= st->direct_addr_count) {
        st->direct_addr_index = 0;
    }
    /* Direct links are origin-only HTTPS URLs: browser access is always
     * approval-based and no token or secret belongs in the URL.  The host
     * builder keeps its token argument for backwards compatibility and
     * ignores it; the panel never passes one. */
    const char *addr = st->direct_addrs[st->direct_addr_index];
    tr_host_format_direct_share_url(addr, st->direct_port, NULL,
                                    st->direct_url, sizeof(st->direct_url));
    const char *qr_target = st->direct_url;

    if (st->direct_qr_valid && strcmp(st->direct_qr_url, qr_target) == 0) {
        return;
    }
    size_t len = strlen(qr_target);
    st->direct_qr_valid = miniqr_encode((const uint8_t *)qr_target, len, st->direct_qr_buf);
    if (st->direct_qr_valid) {
        snprintf(st->direct_qr_url, sizeof(st->direct_qr_url), "%s", qr_target);
    } else {
        st->direct_qr_url[0] = '\0';
    }
}

static const char *const k_systemd_service_name = "tailremote-host.service";

typedef enum {
    AUTOSTART_SD_UNAVAILABLE = 0,
    AUTOSTART_SD_DISABLED = 1,
    AUTOSTART_SD_ENABLED = 2,
} autostart_sd_state_t;

static autostart_sd_state_t autostart_sd_query(void) {
    if (!tr_proc_find_in_path("systemctl")) return AUTOSTART_SD_UNAVAILABLE;
    const char *argv[] = { "systemctl", "--user", "is-enabled", k_systemd_service_name, NULL };
    char *out = NULL;
    size_t out_len = 0;
    int rc = -1;
    if (tr_proc_capture(argv, 1500, 512, false, &out, &out_len, &rc) != 0 || !out) {
        free(out);
        return AUTOSTART_SD_UNAVAILABLE;
    }
    while (out_len > 0 &&
           (out[out_len - 1] == '\n' || out[out_len - 1] == '\r' ||
            out[out_len - 1] == ' ' || out[out_len - 1] == '\t')) {
        out[--out_len] = '\0';
    }
    autostart_sd_state_t st = AUTOSTART_SD_UNAVAILABLE;
    if (rc == 0 && (strcmp(out, "enabled") == 0 || strcmp(out, "enabled-runtime") == 0)) {
        st = AUTOSTART_SD_ENABLED;
    } else if (strcmp(out, "disabled") == 0 || strcmp(out, "static") == 0 ||
               strcmp(out, "indirect") == 0 || strcmp(out, "masked") == 0 ||
               strcmp(out, "masked-runtime") == 0) {
        st = AUTOSTART_SD_DISABLED;
    }
    free(out);
    return st;
}

static bool autostart_sd_run(const char *action, const char *unit) {
    if (!action || !action[0] || !tr_proc_find_in_path("systemctl")) return false;
    const char *argv[5];
    int argc = 0;
    argv[argc++] = "systemctl";
    argv[argc++] = "--user";
    argv[argc++] = action;
    if (unit && unit[0]) argv[argc++] = unit;
    argv[argc] = NULL;

    char *out = NULL;
    int rc = -1;
    int cap_rc = tr_proc_capture(argv, 3000, 512, true, &out, NULL, &rc);
    free(out);
    return cap_rc == 0 && rc == 0;
}

static bool autostart_desktop_path(char *out, size_t cap) {
    const char *xdg = getenv("XDG_CONFIG_HOME");
    if (xdg && xdg[0]) {
        int n = snprintf(out, cap, "%s/autostart/tailremote.desktop", xdg);
        return n > 0 && (size_t)n < cap;
    }
    const char *home = getenv("HOME");
    if (!home || !home[0]) return false;
    int n = snprintf(out, cap, "%s/.config/autostart/tailremote.desktop", home);
    return n > 0 && (size_t)n < cap;
}

static bool autostart_desktop_enabled(void) {
    char path[PATH_MAX];
    if (!autostart_desktop_path(path, sizeof(path))) return false;
    struct stat sb;
    if (stat(path, &sb) != 0 || !S_ISREG(sb.st_mode)) return false;

    FILE *fp = fopen(path, "r");
    if (!fp) return false;
    char line[256];
    bool enabled = true;
    while (fgets(line, sizeof(line), fp)) {
        if (strncmp(line, "Hidden=true", 11) == 0 ||
            strncmp(line, "X-GNOME-Autostart-enabled=false", 31) == 0) {
            enabled = false;
            break;
        }
    }
    fclose(fp);
    return enabled;
}

static void mkdir_parents(const char *dir) {
    char tmp[PATH_MAX];
    int n = snprintf(tmp, sizeof(tmp), "%s", dir);
    if (n <= 0 || (size_t)n >= sizeof(tmp)) return;
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    (void)mkdir(tmp, 0755);
}

bool tr_panel_autostart_is_enabled(void) {
    if (autostart_sd_query() == AUTOSTART_SD_ENABLED) return true;
    return autostart_desktop_enabled();
}

bool tr_panel_autostart_set_enabled(bool enable) {
    char path[PATH_MAX];
    bool has_desktop_path = autostart_desktop_path(path, sizeof(path));

    if (!enable) {
        bool ok = true;
        if (has_desktop_path && unlink(path) != 0 && errno != ENOENT) {
            ok = false;
        }
        if (autostart_sd_query() == AUTOSTART_SD_ENABLED) {
            if (!autostart_sd_run("disable", k_systemd_service_name)) {
                ok = false;
            }
        }
        return ok;
    }

    autostart_sd_state_t sd = autostart_sd_query();
    if (sd != AUTOSTART_SD_UNAVAILABLE) {
        (void)autostart_sd_run("daemon-reload", NULL);
        bool ok = autostart_sd_run("reenable", k_systemd_service_name);
        if (!ok) {
            ok = autostart_sd_run("enable", k_systemd_service_name);
        }
        if (ok && has_desktop_path) {
            (void)unlink(path);
        }
        return ok;
    }

    if (!has_desktop_path) return false;
    char dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s", path);
    char *slash = strrchr(dir, '/');
    if (slash) {
        *slash = '\0';
        mkdir_parents(dir);
    }
    const char *exec_bin = (access("/usr/bin/tailremote", X_OK) == 0)
                               ? "/usr/bin/tailremote"
                               : "tailremote";
    FILE *fp = fopen(path, "w");
    if (!fp) return false;
    fprintf(fp,
            "[Desktop Entry]\n"
            "Type=Application\n"
            "Name=TailRemote\n"
            "Exec=%s up\n"
            "X-GNOME-Autostart-enabled=true\n",
            exec_bin);
    fclose(fp);
    return true;
}

bool tr_panel_sync_peer_incoming_flags(tr_panel_state_t *st) {
    if (!st) return false;
    bool changed = false;
    for (size_t i = 0; i < st->peer_count; ++i) {
        tr_panel_peer_t *peer = &st->peers[i];
        bool next = false;
        for (size_t j = 0; j < st->incoming_ip_count; ++j) {
            const char *ip = st->incoming_ips[j];
            if (!ip[0]) continue;
            if ((peer->ipv4[0] && strcmp(peer->ipv4, ip) == 0) ||
                (peer->ipv6[0] && strcmp(peer->ipv6, ip) == 0)) {
                next = true;
                break;
            }
        }
        if (peer->incoming != next) {
            peer->incoming = next;
            changed = true;
        }
    }
    return changed;
}

static void panel_wipe(void *ptr, size_t len) {
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len--) *p++ = 0;
}

/* The panel polls the admin socket continuously; log an override refusal once
 * per process instead of spamming stderr every refresh. */
static atomic_bool g_admin_override_warned;

/* Local admin requests use the per-user AF_UNIX admin socket for <port>. */
bool tr_panel_local_http_request(uint16_t port, const char *method, const char *path,
                                 const char *json_body, int timeout_ms,
                                 char *resp_buf, size_t resp_cap,
                                 const char **body_out, size_t *body_len_out,
                                 int *http_status_out) {
    if (http_status_out) *http_status_out = 0;
    if (body_out) *body_out = NULL;
    if (body_len_out) *body_len_out = 0;
    if (!resp_buf || resp_cap < 32) return false;

    int status = 0;
    char *raw = NULL;
    size_t raw_len = 0;
    tr_uds_http_err_t err = tr_uds_http_request(port, method, path, json_body, timeout_ms,
                                                &status, &raw, &raw_len);
    if (http_status_out) *http_status_out = status;
    if (err != TR_UDS_HTTP_OK || !raw) {
        const char *detail = tr_uds_http_last_error();
        if (detail && detail[0] && !atomic_exchange(&g_admin_override_warned, true)) {
            fprintf(stderr, "TailRemote panel: %s\n", detail);
        }
        if (raw) {
            if (raw_len > 0) panel_wipe(raw, raw_len);
            free(raw);
        }
        return false;
    }
    if (raw_len + 1 > resp_cap) {
        if (raw_len > 0) panel_wipe(raw, raw_len);
        free(raw);
        return false;
    }
    memcpy(resp_buf, raw, raw_len);
    resp_buf[raw_len] = '\0';
    if (raw_len > 0) panel_wipe(raw, raw_len);
    free(raw);
    if (body_out) *body_out = resp_buf;
    if (body_len_out) *body_len_out = raw_len;
    return status > 0;
}

static bool fetch_local_status_port(uint16_t port, tr_panel_state_t *st, bool check_update) {
    char buf[32768];
    const char *body = NULL;
    size_t blen = 0;
    int status = 0;
    const char *path = check_update ? "/api/status?checkUpdate=1" : "/api/status";
    bool status_ok = tr_panel_local_http_request(port, "GET", path, NULL, 350,
                                                 buf, sizeof(buf), &body, &blen, &status);
    if (!status_ok || status != 200 || blen == 0) {
        const char *detail = tr_uds_http_last_error();
        snprintf(st->admin_error, sizeof(st->admin_error), "%s",
                 (detail && detail[0]) ? detail : "");
        return false;
    }
    st->admin_error[0] = '\0';

    tr_jv_t *root = tr_json_parse(body, blen);
    if (!root || !tr_jv_is_obj(root)) {
        tr_json_free(root);
        return false;
    }

    st->host_running = true;
    st->host_port = port;
    const char *name = tr_jv_str(tr_jv_get(root, "name"), NULL);
    if (name && name[0]) snprintf(st->hostname, sizeof(st->hostname), "%s", name);

    const char *url = tr_jv_str(tr_jv_get(root, "url"), NULL);
    if (url && url[0]) snprintf(st->url, sizeof(st->url), "%s", url);

    const char *nerr = tr_jv_str(tr_jv_get(root, "networkError"), NULL);
    snprintf(st->network_error, sizeof(st->network_error), "%s", nerr ? nerr : "");

    st->active_sessions = (int)tr_jv_i64(tr_jv_get(root, "connections"), 0);
    st->incoming_ip_count = 0;
    const tr_jv_t *sessions = tr_jv_get(root, "sessions");
    if (tr_jv_is_arr(sessions)) {
        size_t sn = tr_jv_len(sessions);
        for (size_t si = 0; si < sn && st->incoming_ip_count < 16; ++si) {
            const tr_jv_t *item = tr_jv_at(sessions, si);
            if (!tr_jv_is_obj(item)) continue;
            const char *cip = tr_jv_str(tr_jv_get(item, "clientIp"), NULL);
            if (!cip || !cip[0]) cip = tr_jv_str(tr_jv_get(item, "owner"), NULL);
            if (cip && cip[0]) {
                snprintf(st->incoming_ips[st->incoming_ip_count++],
                         sizeof(st->incoming_ips[0]), "%s", cip);
            }
        }
    }
    tr_panel_sync_peer_incoming_flags(st);

    const tr_jv_t *dn = tr_jv_get(root, "direct");
    if (tr_jv_is_obj(dn)) {
        st->direct_enabled = tr_jv_bool(tr_jv_get(dn, "enabled"), false);
        int64_t dp = tr_jv_i64(tr_jv_get(dn, "port"), 7444);
        if (dp > 0 && dp <= 65535) st->direct_port = (uint16_t)dp;
        const char *derr = tr_jv_str(tr_jv_get(dn, "error"), NULL);
        snprintf(st->direct_error, sizeof(st->direct_error), "%s", derr ? derr : "");
    }

    const tr_jv_t *embedded_cursor = tr_jv_get(root, "embeddedCursor");
    if (tr_jv_is_bool(embedded_cursor)) {
        st->embedded_cursor = tr_jv_bool(embedded_cursor, true);
        st->embedded_cursor_known = true;
    }

    const char *scroll_dir = tr_jv_str(tr_jv_get(root, "scrollDirection"), NULL);
    if (scroll_dir && scroll_dir[0]) {
        if (strcmp(scroll_dir, "natural") == 0) {
            st->scroll_direction = TR_SCROLL_DIRECTION_NATURAL;
            st->scroll_direction_known = true;
        } else if (strcmp(scroll_dir, "traditional") == 0) {
            st->scroll_direction = TR_SCROLL_DIRECTION_TRADITIONAL;
            st->scroll_direction_known = true;
        }
    }

    const tr_jv_t *upd = tr_jv_get(root, "update");
    const char *ver = tr_jv_str(tr_jv_get(upd, "current"), NULL);
    if (ver && ver[0]) snprintf(st->version, sizeof(st->version), "%s", ver);
    const char *ustate = tr_jv_str(tr_jv_get(upd, "state"), NULL);
    const char *ulatest = tr_jv_str(tr_jv_get(upd, "latest"), NULL);
    if (ustate && (strcmp(ustate, "available") == 0 || strcmp(ustate, "error") == 0) && ulatest && ulatest[0]) {
        st->update_available = true;
        snprintf(st->update_latest, sizeof(st->update_latest), "%s", ulatest);
        const char *unotes = tr_jv_str(tr_jv_get(upd, "notes"), NULL);
        snprintf(st->update_notes, sizeof(st->update_notes), "%s", unotes ? unotes : "");
        const char *urel = tr_jv_str(tr_jv_get(upd, "releaseUrl"), NULL);
        snprintf(st->update_release_url, sizeof(st->update_release_url), "%s", urel ? urel : "");
        const char *upkg = tr_jv_str(tr_jv_get(upd, "pkgUrl"), NULL);
        snprintf(st->update_pkg_url, sizeof(st->update_pkg_url), "%s", upkg ? upkg : "");
        const char *usha = tr_jv_str(tr_jv_get(upd, "sha256"), NULL);
        snprintf(st->update_sha256, sizeof(st->update_sha256), "%s", usha ? usha : "");
        const tr_jv_t *uauto = tr_jv_get(upd, "autoInstall");
        st->update_auto_install = tr_jv_is_bool(uauto) ? tr_jv_bool(uauto, true) : true;
    } else {
        st->update_available = false;
        st->update_latest[0] = '\0';
        st->update_notes[0] = '\0';
        st->update_release_url[0] = '\0';
        st->update_pkg_url[0] = '\0';
        st->update_sha256[0] = '\0';
        st->update_auto_install = true;
    }

    const tr_jv_t *disps = tr_jv_get(root, "displays");
    if (tr_jv_is_arr(disps)) {
        st->display_count = (int)tr_jv_len(disps);
    }

    tr_json_free(root);
    return true;
}

bool tr_panel_post_local_direct(uint16_t port, const char *json_body, tr_panel_state_t *st,
                                char *err_out, size_t err_cap) {
    if (err_out && err_cap > 0) err_out[0] = '\0';
    if (port == 0) return false;

    char buf[4096];
    const char *body = NULL;
    size_t blen = 0;
    int status = 0;
    if (!tr_panel_local_http_request(port, "POST", "/api/direct", json_body, 1500,
                                     buf, sizeof(buf), &body, &blen, &status)) {
        return false;
    }
    tr_jv_t *root = (body && blen > 0) ? tr_json_parse(body, blen) : NULL;
    if (status != 200) {
        if (err_out && err_cap > 0 && tr_jv_is_obj(root)) {
            const char *e = tr_jv_str(tr_jv_get(root, "error"), NULL);
            if (e && e[0]) snprintf(err_out, err_cap, "%s", e);
        }
        tr_json_free(root);
        return false;
    }
    if (!root || !tr_jv_is_obj(root)) {
        tr_json_free(root);
        return false;
    }
    st->direct_enabled = tr_jv_bool(tr_jv_get(root, "enabled"), false);
    int64_t dp = tr_jv_i64(tr_jv_get(root, "port"), TR_DIRECT_DEFAULT_PORT);
    if (dp > 0 && dp <= 65535) st->direct_port = (uint16_t)dp;
    st->direct_error[0] = '\0';
    tr_json_free(root);
    return true;
}

static void access_copy_field(const tr_jv_t *obj, const char *key, char *dst, size_t cap) {
    const char *s = tr_jv_str(tr_jv_get(obj, key), NULL);
    if (s && s[0]) {
        snprintf(dst, cap, "%s", s);
    } else if (cap > 0) {
        dst[0] = '\0';
    }
}

/* Local admin socket endpoint for device approval: GET /api/access.  Response
 * shape is defined by the host: pending rows expose the display-only 6-letter
 * code and device rows expose transport/security metadata; no raw secrets or
 * credentials ever appear here. */
static bool fetch_local_access_port(uint16_t port, tr_panel_state_t *st) {
    if (!st || port == 0) return false;

    char buf[163840];
    const char *body = NULL;
    size_t blen = 0;
    int status = 0;
    if (!tr_panel_local_http_request(port, "GET", "/api/access", NULL, 500,
                                     buf, sizeof(buf), &body, &blen, &status) ||
        status != 200 || !body || blen == 0) {
        snprintf(st->access_error, sizeof(st->access_error), "%s",
                 "Could not load device approval");
        return false;
    }

    tr_jv_t *root = tr_json_parse(body, blen);
    if (!root || !tr_jv_is_obj(root)) {
        tr_json_free(root);
        snprintf(st->access_error, sizeof(st->access_error), "%s",
                 "Invalid device approval response");
        return false;
    }

    st->access_enabled = tr_jv_bool(tr_jv_get(root, "enabled"), false);
    st->access_error[0] = '\0';
    st->access_pending_count = 0;
    st->access_device_count = 0;
    st->access_denied_count = 0;
    if (st->access_enabled) {
        const tr_jv_t *pending = tr_jv_get(root, "pending");
        if (tr_jv_is_arr(pending)) {
            size_t n = tr_jv_len(pending);
            for (size_t i = 0; i < n && st->access_pending_count < TR_PANEL_ACCESS_MAX_PENDING; ++i) {
                const tr_jv_t *item = tr_jv_at(pending, i);
                if (!tr_jv_is_obj(item)) continue;
                tr_panel_access_pending_t rec;
                memset(&rec, 0, sizeof(rec));
                access_copy_field(item, "id", rec.id, sizeof(rec.id));
                if (!rec.id[0]) continue;
                access_copy_field(item, "name", rec.name, sizeof(rec.name));
                access_copy_field(item, "platform", rec.platform, sizeof(rec.platform));
                access_copy_field(item, "transport", rec.transport, sizeof(rec.transport));
                access_copy_field(item, "ip", rec.ip, sizeof(rec.ip));
                access_copy_field(item, "login", rec.login, sizeof(rec.login));
                access_copy_field(item, "code", rec.code, sizeof(rec.code));
                rec.created_at = tr_jv_i64(tr_jv_get(item, "createdAt"), 0);
                rec.expires_at = tr_jv_i64(tr_jv_get(item, "expiresAt"), 0);
                st->access_pending[st->access_pending_count++] = rec;
            }
        }
        const tr_jv_t *devices = tr_jv_get(root, "devices");
        if (tr_jv_is_arr(devices)) {
            size_t n = tr_jv_len(devices);
            for (size_t i = 0; i < n && st->access_device_count < TR_PANEL_ACCESS_MAX_DEVICES; ++i) {
                const tr_jv_t *item = tr_jv_at(devices, i);
                if (!tr_jv_is_obj(item)) continue;
                tr_panel_access_device_t rec;
                memset(&rec, 0, sizeof(rec));
                access_copy_field(item, "id", rec.id, sizeof(rec.id));
                if (!rec.id[0]) continue;
                access_copy_field(item, "name", rec.name, sizeof(rec.name));
                access_copy_field(item, "platform", rec.platform, sizeof(rec.platform));
                access_copy_field(item, "transport", rec.transport, sizeof(rec.transport));
                access_copy_field(item, "ip", rec.ip, sizeof(rec.ip));
                access_copy_field(item, "login", rec.login, sizeof(rec.login));
                rec.created_at = tr_jv_i64(tr_jv_get(item, "createdAt"), 0);
                rec.last_seen = tr_jv_i64(tr_jv_get(item, "lastSeen"), 0);
                int64_t sessions = tr_jv_i64(tr_jv_get(item, "activeSessions"), 0);
                rec.active_sessions = sessions > 0 ? (int)sessions : 0;
                rec.unattended = tr_jv_bool(tr_jv_get(item, "unattended"), false);
                rec.secure = tr_jv_bool(tr_jv_get(item, "secure"), true);
                st->access_devices[st->access_device_count++] = rec;
            }
        }
        const tr_jv_t *denied = tr_jv_get(root, "denied");
        if (tr_jv_is_arr(denied)) {
            size_t n = tr_jv_len(denied);
            for (size_t i = 0; i < n && st->access_denied_count < TR_PANEL_ACCESS_MAX_DENIED; ++i) {
                const tr_jv_t *item = tr_jv_at(denied, i);
                if (!tr_jv_is_obj(item)) continue;
                tr_panel_access_denied_t rec;
                memset(&rec, 0, sizeof(rec));
                access_copy_field(item, "ip", rec.ip, sizeof(rec.ip));
                access_copy_field(item, "transport", rec.transport, sizeof(rec.transport));
                if (!rec.ip[0] ||
                    (strcmp(rec.transport, "serve") != 0 && strcmp(rec.transport, "direct") != 0))
                    continue;
                st->access_denied[st->access_denied_count++] = rec;
            }
        }
    }
    st->access_loaded = true;
    tr_json_free(root);
    return true;
}

static void populate_mock_peers(tr_panel_state_t *st) {
    st->peer_count = 3;
    memset(st->peers, 0, 3 * sizeof(tr_panel_peer_t));

    snprintf(st->peers[0].hostname, sizeof(st->peers[0].hostname), "macbook-pro");
    snprintf(st->peers[0].dns, sizeof(st->peers[0].dns), "macbook-pro.tail9a2f.ts.net");
    snprintf(st->peers[0].url, sizeof(st->peers[0].url), "https://macbook-pro.tail9a2f.ts.net:7443");
    st->peers[0].online = true;
    st->peers[0].is_relayed = false;
    st->peers[0].latency_ms = 11;

    snprintf(st->peers[1].hostname, sizeof(st->peers[1].hostname), "studio-desktop");
    snprintf(st->peers[1].dns, sizeof(st->peers[1].dns), "studio-desktop.tail9a2f.ts.net");
    snprintf(st->peers[1].url, sizeof(st->peers[1].url), "https://studio-desktop.tail9a2f.ts.net:7443");
    snprintf(st->peers[1].relay, sizeof(st->peers[1].relay), "sjc");
    st->peers[1].online = true;
    st->peers[1].is_relayed = true;
    st->peers[1].is_desktop = true;
    st->peers[1].latency_ms = 42;

    snprintf(st->peers[2].hostname, sizeof(st->peers[2].hostname), "thinkpad-x1");
    snprintf(st->peers[2].dns, sizeof(st->peers[2].dns), "thinkpad-x1.tail9a2f.ts.net");
    snprintf(st->peers[2].url, sizeof(st->peers[2].url), "https://thinkpad-x1.tail9a2f.ts.net:7443");
    st->peers[2].online = false;
    st->peers[2].can_wake = true;
    st->peers[2].latency_ms = -1;
    st->peers[2].last_seen_epoch = (int64_t)time(NULL) - 7200;
}

static void populate_sample_access(tr_panel_state_t *st) {
    if (!st) return;
    int64_t now = (int64_t)time(NULL);
    memset(st->access_pending, 0, sizeof(st->access_pending));
    memset(st->access_devices, 0, sizeof(st->access_devices));
    memset(st->access_denied, 0, sizeof(st->access_denied));
    st->access_pending_count = 2;
    st->access_device_count = 2;
    st->access_denied_count = 2;
    st->access_enabled = true;
    st->access_loaded = true;
    st->access_error[0] = '\0';

    tr_panel_access_pending_t *p0 = &st->access_pending[0];
    snprintf(p0->id, sizeof(p0->id), "req-7f3a9c21");
    snprintf(p0->name, sizeof(p0->name), "Frank's Laptop");
    snprintf(p0->platform, sizeof(p0->platform), "linux");
    snprintf(p0->transport, sizeof(p0->transport), "serve");
    snprintf(p0->ip, sizeof(p0->ip), "100.64.0.12");
    snprintf(p0->login, sizeof(p0->login), "frank@example.com");
    snprintf(p0->code, sizeof(p0->code), "KQMWXA");
    p0->created_at = now - 120;
    p0->expires_at = now + 480;

    tr_panel_access_pending_t *p1 = &st->access_pending[1];
    snprintf(p1->id, sizeof(p1->id), "req-2b8e4d10");
    snprintf(p1->name, sizeof(p1->name), "iPhone");
    snprintf(p1->platform, sizeof(p1->platform), "ios");
    snprintf(p1->transport, sizeof(p1->transport), "direct");
    snprintf(p1->ip, sizeof(p1->ip), "100.64.0.23");
    snprintf(p1->code, sizeof(p1->code), "HFRDZU");
    p1->created_at = now - 35;
    p1->expires_at = now + 565;

    tr_panel_access_device_t *d0 = &st->access_devices[0];
    snprintf(d0->id, sizeof(d0->id), "dev-91c4e7aa");
    snprintf(d0->name, sizeof(d0->name), "Frank's Laptop");
    snprintf(d0->platform, sizeof(d0->platform), "linux");
    snprintf(d0->transport, sizeof(d0->transport), "serve");
    snprintf(d0->ip, sizeof(d0->ip), "100.64.0.12");
    snprintf(d0->login, sizeof(d0->login), "frank@example.com");
    d0->created_at = now - 3 * 86400;
    d0->last_seen = now - 45;
    d0->active_sessions = 1;
    d0->unattended = false;
    d0->secure = true;

    tr_panel_access_device_t *d1 = &st->access_devices[1];
    snprintf(d1->id, sizeof(d1->id), "dev-3af8c620");
    snprintf(d1->name, sizeof(d1->name), "Office Mac");
    snprintf(d1->platform, sizeof(d1->platform), "macos");
    snprintf(d1->transport, sizeof(d1->transport), "direct");
    snprintf(d1->ip, sizeof(d1->ip), "100.64.0.44");
    snprintf(d1->login, sizeof(d1->login), "frank@example.com");
    d1->created_at = now - 10 * 86400;
    d1->last_seen = now - 7200;
    d1->active_sessions = 0;
    d1->unattended = true;
    d1->secure = true;

    tr_panel_access_denied_t *b0 = &st->access_denied[0];
    snprintf(b0->ip, sizeof(b0->ip), "100.64.0.77");
    snprintf(b0->transport, sizeof(b0->transport), "serve");

    tr_panel_access_denied_t *b1 = &st->access_denied[1];
    snprintf(b1->ip, sizeof(b1->ip), "100.64.0.88");
    snprintf(b1->transport, sizeof(b1->transport), "direct");
}

void tr_panel_init_state_defaults(tr_panel_state_t *st) {
    if (!st) return;
    if (!st->embedded_cursor_known) {
        /* Host and UI default to embedding the host cursor. */
        st->embedded_cursor = true;
        st->embedded_cursor_known = true;
    }
    if (!st->scroll_direction_known) {
        /* Host and UI default to natural mouse scrolling. */
        st->scroll_direction = TR_SCROLL_DIRECTION_NATURAL;
        st->scroll_direction_known = true;
    }
    if (!st->version[0]) {
        snprintf(st->version, sizeof(st->version), "%s", TAILREMOTE_VERSION);
    }
    if (st->direct_port == 0) {
        st->direct_port = 7444;
    }
    if (!st->hostname[0]) {
        char hbuf[128] = { 0 };
        if (gethostname(hbuf, sizeof(hbuf) - 1) == 0 && hbuf[0]) {
            snprintf(st->hostname, sizeof(st->hostname), "%s", hbuf);
        } else {
            snprintf(st->hostname, sizeof(st->hostname), "linux-host");
        }
    }
}

void tr_panel_refresh_live_state(tr_panel_state_t *st, uint16_t host_port, bool fuzz_mode,
                                 bool check_update) {
    if (!st->version[0]) {
        snprintf(st->version, sizeof(st->version), "%s", TAILREMOTE_VERSION);
    }
    if (st->direct_port == 0) {
        st->direct_port = 7444;
    }

    if (!fuzz_mode) {
        st->launch_at_login = tr_panel_autostart_is_enabled();
    }

    st->host_running = false;
    uint16_t p1 = host_port ? host_port : 7442;
    (void)fetch_local_status_port(p1, st, check_update);

    if (!fuzz_mode && st->host_running) {
        (void)fetch_local_access_port(st->host_port, st);
    }

    /* Refresh displays directly if host HTTP wasn't reachable */
    if (!st->host_running) {
        st->network_error[0] = '\0';
        tr_display_t disps[16];
        int n = tr_capture_list_displays(disps, 16);
        st->display_count = (n > 0) ? n : 0;
    }

    /* Collect local non-loopback IPv4 interfaces for Direct Network (LAN / VPN) */
    st->direct_addr_count = tr_tailscale_local_ipv4s(st->direct_addrs, 8);
    if (st->direct_addr_index >= st->direct_addr_count) {
        st->direct_addr_index = 0;
    }

    if (fuzz_mode) {
        if (!st->embedded_cursor_known) {
            st->embedded_cursor = true;
            st->embedded_cursor_known = true;
        }
        if (!st->scroll_direction_known) {
            st->scroll_direction = TR_SCROLL_DIRECTION_NATURAL;
            st->scroll_direction_known = true;
        }
        if (!st->access_loaded) {
            populate_sample_access(st);
        }
        if (st->peer_count == 0) populate_mock_peers(st);
    } else if (!st->host_running || !st->hostname[0] || !st->url[0]) {
        /* Query live Tailscale status for fallback URL/hostname */
        tr_ts_status_t ts = {0};
        if (tr_tailscale_query(&ts, TR_TS_DEFAULT_HTTPS_PORT) == 0) {
            if (!st->hostname[0] && ts.hostname[0]) {
                snprintf(st->hostname, sizeof(st->hostname), "%s", ts.hostname);
            }
            if (!st->url[0] && ts.url[0]) {
                snprintf(st->url, sizeof(st->url), "%s", ts.url);
            }
        } else if (!st->network_error[0] && ts.error[0]) {
            snprintf(st->network_error, sizeof(st->network_error), "%s", ts.error);
        }
        tr_ts_status_free(&ts);
    }

    tr_panel_init_state_defaults(st);
    update_qr_cache(st);
    tr_panel_update_direct_url_and_qr(st);
}

static bool copy_str_changed(char *dst, size_t cap, const char *src) {
    if (strncmp(dst, src, cap) == 0) return false;
    snprintf(dst, cap, "%s", src);
    return true;
}

bool tr_panel_merge_live_state(tr_panel_state_t *dst, const tr_panel_state_t *src) {
    if (!dst || !src) return false;
    bool changed = false;

    if (src->hostname[0]) changed |= copy_str_changed(dst->hostname, sizeof(dst->hostname), src->hostname);
    if (src->url[0]) changed |= copy_str_changed(dst->url, sizeof(dst->url), src->url);
    if (src->version[0]) changed |= copy_str_changed(dst->version, sizeof(dst->version), src->version);
    changed |= copy_str_changed(dst->network_error, sizeof(dst->network_error), src->network_error);

    if (dst->host_running != src->host_running) { dst->host_running = src->host_running; changed = true; }
    if (dst->display_count != src->display_count) { dst->display_count = src->display_count; changed = true; }
    if (dst->launch_at_login != src->launch_at_login) { dst->launch_at_login = src->launch_at_login; changed = true; }

    if (src->host_running) {
        if (dst->host_port != src->host_port) { dst->host_port = src->host_port; changed = true; }
        if (dst->active_sessions != src->active_sessions) { dst->active_sessions = src->active_sessions; changed = true; }
        if (src->embedded_cursor_known &&
            (dst->embedded_cursor != src->embedded_cursor || !dst->embedded_cursor_known)) {
            dst->embedded_cursor = src->embedded_cursor;
            dst->embedded_cursor_known = true;
            changed = true;
        }
        if (src->scroll_direction_known &&
            (dst->scroll_direction != src->scroll_direction || !dst->scroll_direction_known)) {
            dst->scroll_direction = src->scroll_direction;
            dst->scroll_direction_known = true;
            changed = true;
        }
        if (dst->direct_enabled != src->direct_enabled) { dst->direct_enabled = src->direct_enabled; changed = true; }
        if (dst->direct_port != src->direct_port) { dst->direct_port = src->direct_port; changed = true; }
        changed |= copy_str_changed(dst->direct_error, sizeof(dst->direct_error), src->direct_error);

        if (dst->incoming_ip_count != src->incoming_ip_count) {
            dst->incoming_ip_count = src->incoming_ip_count;
            changed = true;
        }
        for (size_t i = 0; i < src->incoming_ip_count && i < 16; ++i) {
            changed |= copy_str_changed(dst->incoming_ips[i], sizeof(dst->incoming_ips[i]), src->incoming_ips[i]);
        }

        if (!dst->update_available || !src->update_available ||
            !tr_update_semver_is_newer(dst->update_latest, src->update_latest)) {
            if (dst->update_available != src->update_available) {
                dst->update_available = src->update_available;
                changed = true;
            }
            if (!src->update_available && dst->update_sheet_open) {
                dst->update_sheet_open = false;
                changed = true;
            }
            changed |= copy_str_changed(dst->update_latest, sizeof(dst->update_latest), src->update_latest);
            changed |= copy_str_changed(dst->update_notes, sizeof(dst->update_notes), src->update_notes);
            changed |= copy_str_changed(dst->update_release_url, sizeof(dst->update_release_url), src->update_release_url);
            changed |= copy_str_changed(dst->update_pkg_url, sizeof(dst->update_pkg_url), src->update_pkg_url);
            changed |= copy_str_changed(dst->update_sha256, sizeof(dst->update_sha256), src->update_sha256);
            if (dst->update_auto_install != src->update_auto_install) {
                dst->update_auto_install = src->update_auto_install;
                changed = true;
            }
        }
    }

    /* Device approval state: only replace lists when the refresh actually fetched them */
    if (src->access_loaded) {
        if (dst->access_enabled != src->access_enabled) {
            dst->access_enabled = src->access_enabled;
            changed = true;
        }
        if (dst->access_pending_count != src->access_pending_count) {
            dst->access_pending_count = src->access_pending_count;
            changed = true;
        }
        if (src->access_pending_count > 0 &&
            memcmp(dst->access_pending, src->access_pending,
                   src->access_pending_count * sizeof(dst->access_pending[0])) != 0) {
            memcpy(dst->access_pending, src->access_pending,
                   src->access_pending_count * sizeof(dst->access_pending[0]));
            changed = true;
        }
        if (dst->access_device_count != src->access_device_count) {
            dst->access_device_count = src->access_device_count;
            changed = true;
        }
        if (src->access_device_count > 0 &&
            memcmp(dst->access_devices, src->access_devices,
                   src->access_device_count * sizeof(dst->access_devices[0])) != 0) {
            memcpy(dst->access_devices, src->access_devices,
                   src->access_device_count * sizeof(dst->access_devices[0]));
            changed = true;
        }
        if (dst->access_denied_count != src->access_denied_count) {
            dst->access_denied_count = src->access_denied_count;
            changed = true;
        }
        if (src->access_denied_count > 0 &&
            memcmp(dst->access_denied, src->access_denied,
                   src->access_denied_count * sizeof(dst->access_denied[0])) != 0) {
            memcpy(dst->access_denied, src->access_denied,
                   src->access_denied_count * sizeof(dst->access_denied[0]));
            changed = true;
        }
        if (!src->access_enabled) {
            if (dst->access_pending_count != 0) {
                dst->access_pending_count = 0;
                changed = true;
            }
            if (dst->access_device_count != 0) {
                dst->access_device_count = 0;
                changed = true;
            }
            if (dst->access_denied_count != 0) {
                dst->access_denied_count = 0;
                changed = true;
            }
        }
        if (!dst->access_loaded) {
            dst->access_loaded = true;
            changed = true;
        }
    }
    changed |= copy_str_changed(dst->access_error, sizeof(dst->access_error), src->access_error);
    changed |= copy_str_changed(dst->admin_error, sizeof(dst->admin_error), src->admin_error);
    if (dst->share_tab == TR_TAB_ACCESS && !dst->access_enabled) {
        dst->share_tab = TR_TAB_TAILSCALE;
        changed = true;
    }

    if (dst->direct_addr_count != src->direct_addr_count) {
        dst->direct_addr_count = src->direct_addr_count;
        changed = true;
    }
    for (size_t i = 0; i < src->direct_addr_count && i < 8; ++i) {
        changed |= copy_str_changed(dst->direct_addrs[i], sizeof(dst->direct_addrs[i]), src->direct_addrs[i]);
    }
    if (dst->direct_addr_index >= dst->direct_addr_count && dst->direct_addr_index != 0) {
        dst->direct_addr_index = 0;
        changed = true;
    }

    if (dst->peer_count == 0 && src->peer_count > 0) {
        size_t n = src->peer_count <= TR_DISCOVERY_MAX_PEERS ? src->peer_count : TR_DISCOVERY_MAX_PEERS;
        memcpy(dst->peers, src->peers, n * sizeof(dst->peers[0]));
        dst->peer_count = n;
        changed = true;
    }

    bool prev_qr = dst->qr_valid;
    bool prev_dqr = dst->direct_qr_valid;
    tr_panel_init_state_defaults(dst);
    changed |= tr_panel_sync_peer_incoming_flags(dst);
    update_qr_cache(dst);
    tr_panel_update_direct_url_and_qr(dst);
    if (dst->qr_valid != prev_qr || dst->direct_qr_valid != prev_dqr) changed = true;
    return changed;
}

void tr_panel_populate_preview_state(tr_panel_state_t *st) {
    memset(st, 0, sizeof(*st));
    snprintf(st->hostname, sizeof(st->hostname), "omarchy-workstation");
    snprintf(st->url, sizeof(st->url), "https://omarchy-workstation.tail9a2f.ts.net:7443");
    snprintf(st->version, sizeof(st->version), "%s", TAILREMOTE_VERSION);
    st->host_running = true;
    st->active_sessions = 0;
    st->display_count = 1;
    st->launch_at_login = true;
    st->embedded_cursor = true;
    st->embedded_cursor_known = true;
    st->scroll_direction = TR_SCROLL_DIRECTION_NATURAL;
    st->scroll_direction_known = true;

    const char *preview_cursor = getenv("TAILREMOTE_PREVIEW_EMBEDDED_CURSOR");
    if (preview_cursor && preview_cursor[0] &&
        (strcmp(preview_cursor, "0") == 0 || strcmp(preview_cursor, "off") == 0)) {
        st->embedded_cursor = false;
    }
    const char *preview_cursor_busy = getenv("TAILREMOTE_PREVIEW_EMBEDDED_CURSOR_BUSY");
    if (preview_cursor_busy && preview_cursor_busy[0] &&
        strcmp(preview_cursor_busy, "0") != 0 && strcmp(preview_cursor_busy, "off") != 0) {
        st->embedded_cursor_busy = true;
    }
    const char *preview_cursor_error = getenv("TAILREMOTE_PREVIEW_EMBEDDED_CURSOR_ERROR");
    if (preview_cursor_error && preview_cursor_error[0] &&
        strcmp(preview_cursor_error, "0") != 0 && strcmp(preview_cursor_error, "off") != 0) {
        snprintf(st->embedded_cursor_error, sizeof(st->embedded_cursor_error),
                 "%s", preview_cursor_error);
    }
    const char *preview_scroll = getenv("TAILREMOTE_PREVIEW_SCROLL_DIRECTION");
    if (preview_scroll && strcmp(preview_scroll, "traditional") == 0) {
        st->scroll_direction = TR_SCROLL_DIRECTION_TRADITIONAL;
    }
    const char *preview_scroll_busy = getenv("TAILREMOTE_PREVIEW_SCROLL_DIRECTION_BUSY");
    if (preview_scroll_busy && preview_scroll_busy[0] &&
        strcmp(preview_scroll_busy, "0") != 0 && strcmp(preview_scroll_busy, "off") != 0) {
        st->scroll_direction_busy = true;
    }
    const char *preview_scroll_error = getenv("TAILREMOTE_PREVIEW_SCROLL_DIRECTION_ERROR");
    if (preview_scroll_error && preview_scroll_error[0] &&
        strcmp(preview_scroll_error, "0") != 0 && strcmp(preview_scroll_error, "off") != 0) {
        snprintf(st->scroll_direction_error, sizeof(st->scroll_direction_error),
                 "%s", preview_scroll_error);
    }

    const char *preview_upd = getenv("TAILREMOTE_PREVIEW_UPDATE");
    if (preview_upd && preview_upd[0]) {
        st->update_available = true;
        st->update_auto_install = false;
        snprintf(st->update_latest, sizeof(st->update_latest), "%s", preview_upd);
        snprintf(st->update_notes, sizeof(st->update_notes),
                 "Native Wayland fractional scaling, PipeWire portal capture, and panel visual polish.");
        snprintf(st->update_release_url, sizeof(st->update_release_url),
                 TR_UPDATE_FORK_RELEASE_BASE "/tag/v%s", preview_upd);
    }

    st->share_tab = TR_TAB_TAILSCALE;
    st->direct_enabled = false;
    st->direct_port = 7444;
    snprintf(st->direct_addrs[0], sizeof(st->direct_addrs[0]), "192.168.1.42");
    st->direct_addr_count = 1;
    st->direct_addr_index = 0;
    const char *preview_direct = getenv("TAILREMOTE_PREVIEW_DIRECT");
    if (preview_direct && preview_direct[0] == '1') {
        st->direct_enabled = true;
    }

    st->peer_count = 3;

    /* Peer 0: Online direct low-latency */
    snprintf(st->peers[0].hostname, sizeof(st->peers[0].hostname), "macbook-pro");
    snprintf(st->peers[0].dns, sizeof(st->peers[0].dns), "macbook-pro.tail9a2f.ts.net");
    snprintf(st->peers[0].url, sizeof(st->peers[0].url), "https://macbook-pro.tail9a2f.ts.net:7443");
    st->peers[0].online = true;
    st->peers[0].is_relayed = false;
    st->peers[0].latency_ms = 11;

    /* Peer 1: Online DERP relayed */
    snprintf(st->peers[1].hostname, sizeof(st->peers[1].hostname), "studio-desktop");
    snprintf(st->peers[1].dns, sizeof(st->peers[1].dns), "studio-desktop.tail9a2f.ts.net");
    snprintf(st->peers[1].url, sizeof(st->peers[1].url), "https://studio-desktop.tail9a2f.ts.net:7443");
    snprintf(st->peers[1].relay, sizeof(st->peers[1].relay), "sjc");
    st->peers[1].online = true;
    st->peers[1].is_relayed = true;
    st->peers[1].is_desktop = true;
    st->peers[1].latency_ms = 42;

    /* Peer 2: Offline wakeable */
    snprintf(st->peers[2].hostname, sizeof(st->peers[2].hostname), "thinkpad-x1");
    snprintf(st->peers[2].dns, sizeof(st->peers[2].dns), "thinkpad-x1.tail9a2f.ts.net");
    snprintf(st->peers[2].url, sizeof(st->peers[2].url), "https://thinkpad-x1.tail9a2f.ts.net:7443");
    st->peers[2].online = false;
    st->peers[2].can_wake = true;
    st->peers[2].latency_ms = -1;
    st->peers[2].last_seen_epoch = (int64_t)time(NULL) - 7200;

    populate_sample_access(st);
    const char *preview_access = getenv("TAILREMOTE_PREVIEW_ACCESS");
    if (preview_access && preview_access[0] == '0') {
        st->access_enabled = false;
        st->access_pending_count = 0;
        st->access_device_count = 0;
        st->access_denied_count = 0;
    } else {
        const char *preview_access_denied_only = getenv("TAILREMOTE_PREVIEW_ACCESS_DENIED_ONLY");
        if (preview_access_denied_only && preview_access_denied_only[0] == '1') {
            st->access_pending_count = 0;
            st->access_device_count = 0;
        }
        const char *preview_access_empty = getenv("TAILREMOTE_PREVIEW_ACCESS_EMPTY");
        if (preview_access_empty && preview_access_empty[0] == '1') {
            st->access_pending_count = 0;
            st->access_device_count = 0;
            st->access_denied_count = 0;
        }
        const char *preview_access_error = getenv("TAILREMOTE_PREVIEW_ACCESS_ERROR");
        if (preview_access_error && preview_access_error[0] &&
            strcmp(preview_access_error, "0") != 0) {
            snprintf(st->access_error, sizeof(st->access_error), "%s", preview_access_error);
        }
        const char *preview_access_busy = getenv("TAILREMOTE_PREVIEW_ACCESS_BUSY");
        if (preview_access_busy && preview_access_busy[0]) {
            tr_access_action_t busy_kind = TR_ACCESS_ACT_NONE;
            const char *busy_id = NULL;
            if (strcmp(preview_access_busy, "approve") == 0 && st->access_pending_count > 0) {
                busy_kind = TR_ACCESS_ACT_APPROVE;
                busy_id = st->access_pending[0].id;
            } else if (strcmp(preview_access_busy, "deny") == 0 && st->access_pending_count > 0) {
                busy_kind = TR_ACCESS_ACT_DENY;
                busy_id = st->access_pending[0].id;
            } else if (strcmp(preview_access_busy, "revoke") == 0 && st->access_device_count > 0) {
                busy_kind = TR_ACCESS_ACT_REVOKE;
                busy_id = st->access_devices[0].id;
            }
            if (busy_id && busy_kind != TR_ACCESS_ACT_NONE) {
                snprintf(st->access_busy_id, sizeof(st->access_busy_id), "%s", busy_id);
                st->access_busy_kind = busy_kind;
                st->access_busy_until_ms = tr_panel_monotonic_ms() + 60000;
            }
            if (strcmp(preview_access_busy, "remove") == 0 && st->access_denied_count > 0) {
                snprintf(st->access_busy_id, sizeof(st->access_busy_id), "%s|%s",
                         st->access_denied[0].transport, st->access_denied[0].ip);
                st->access_busy_kind = TR_ACCESS_ACT_REMOVE_DENIED;
                st->access_busy_until_ms = tr_panel_monotonic_ms() + 60000;
            }
        }
    }
    const char *preview_tab = getenv("TAILREMOTE_PREVIEW_TAB");
    if (preview_tab && preview_tab[0]) {
        if (strcmp(preview_tab, "access") == 0 && st->access_enabled) {
            st->share_tab = TR_TAB_ACCESS;
        } else if (strcmp(preview_tab, "direct") == 0) {
            st->share_tab = TR_TAB_DIRECT;
        }
    }

    update_qr_cache(st);
    tr_panel_update_direct_url_and_qr(st);
}

void tr_panel_apply_preview_update_sheet(tr_panel_state_t *st, bool force_open) {
    if (!st) return;
    const char *env = getenv("TAILREMOTE_PREVIEW_UPDATE_SHEET");
    if (!force_open && (!env || !env[0] || env[0] == '0')) return;
    if (!st->update_available) {
        st->update_available = true;
        st->update_auto_install = false;
        snprintf(st->update_latest, sizeof(st->update_latest), "2.4.0");
        snprintf(st->update_notes, sizeof(st->update_notes),
                 "Native Wayland fractional scaling, PipeWire portal capture, and panel visual polish.");
        snprintf(st->update_release_url, sizeof(st->update_release_url),
                 TR_UPDATE_FORK_RELEASE_BASE "/tag/v%s", st->update_latest);
    }
    st->update_sheet_open = true;
}
