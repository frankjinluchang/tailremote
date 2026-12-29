#include "tr_panel_state.h"
#include "host/tr_tailscale_proxy_peer.h"
#include "host/tr_update.h"
#include "tr_capture.h"
#include "tr_json.h"
#include "tr_proc.h"
#include "tr_settings.h"
#include "tailtls/tailtls.h"

#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <stdio.h>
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
                                          const char *peer, const char *ip) {
    if (name && name[0]) return name;
    if (login && login[0]) return login;
    if (peer && peer[0]) return peer;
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

static bool panel_tls_sha_is_valid(const char *sha) {
    if (!sha || strlen(sha) != TAILTLS_SHA256_HEX_LEN) return false;
    for (size_t i = 0; i < TAILTLS_SHA256_HEX_LEN; ++i) {
        char c = sha[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

/* Parse self-signed certificate metadata from a status "tls" object (or a
 * direct object carrying TLS fields directly, for older payloads/tests). */
static void panel_parse_direct_tls(tr_panel_state_t *st, const tr_jv_t *holder) {
    st->direct_tls_ready = false;
    st->direct_tls_sha256[0] = '\0';
    st->direct_tls_sha256_display[0] = '\0';
    st->direct_tls_short_code[0] = '\0';
    st->direct_tls_not_after[0] = '\0';
    st->direct_tls_cert_path[0] = '\0';
    st->direct_tls_rotated = false;

    if (!tr_jv_is_obj(holder)) return;
    const tr_jv_t *tls = tr_jv_get(holder, "tls");
    if (!tr_jv_is_obj(tls)) {
        const char *direct_sha = tr_jv_str(tr_jv_get(holder, "certSha256"), NULL);
        if (!direct_sha || !direct_sha[0]) {
            direct_sha = tr_jv_str(tr_jv_get(holder, "sha256"), NULL);
        }
        tls = (direct_sha && direct_sha[0]) ? holder : NULL;
    }
    if (!tr_jv_is_obj(tls)) return;

    const char *sha = tr_jv_str(tr_jv_get(tls, "certSha256"), NULL);
    if (!sha || !sha[0]) sha = tr_jv_str(tr_jv_get(tls, "sha256"), NULL);
    if (!panel_tls_sha_is_valid(sha)) return;
    st->direct_tls_ready = true;
    snprintf(st->direct_tls_sha256, sizeof(st->direct_tls_sha256), "%s", sha);

    const char *display = tr_jv_str(tr_jv_get(tls, "sha256Display"), NULL);
    if (display && display[0]) {
        snprintf(st->direct_tls_sha256_display,
                 sizeof(st->direct_tls_sha256_display), "%s", display);
    } else {
        (void)tailtls_display_from_hex(sha, st->direct_tls_sha256_display);
    }
    const char *code = tr_jv_str(tr_jv_get(tls, "shortCode"), NULL);
    if (code && code[0]) {
        snprintf(st->direct_tls_short_code, sizeof(st->direct_tls_short_code),
                 "%s", code);
    } else {
        (void)tailtls_short_code_from_hex(sha, st->direct_tls_short_code);
    }
    const char *not_after = tr_jv_str(tr_jv_get(tls, "notAfter"), NULL);
    if (not_after && not_after[0]) {
        snprintf(st->direct_tls_not_after, sizeof(st->direct_tls_not_after),
                 "%s", not_after);
    }
    const char *path = tr_jv_str(tr_jv_get(tls, "certPath"), NULL);
    if (path && path[0]) {
        snprintf(st->direct_tls_cert_path, sizeof(st->direct_tls_cert_path),
                 "%s", path);
    }
    st->direct_tls_rotated = tr_jv_bool(tr_jv_get(tls, "rotated"), false);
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
    const char *addr = st->direct_addrs[st->direct_addr_index];
    /* Browser access is approval-only; direct links are base HTTPS URLs plus
     * the non-secret certificate fingerprint fragment. */
    char base[220];
    snprintf(base, sizeof(base), "https://%s:%u/", addr, (unsigned)st->direct_port);
    if (st->direct_tls_ready && panel_tls_sha_is_valid(st->direct_tls_sha256)) {
        snprintf(st->direct_url, sizeof(st->direct_url), "%s#cert=%s",
                 base, st->direct_tls_sha256);
    } else {
        snprintf(st->direct_url, sizeof(st->direct_url), "%s", base);
    }

    if (st->direct_qr_valid && strcmp(st->direct_qr_url, st->direct_url) == 0) {
        return;
    }
    size_t len = strlen(st->direct_url);
    st->direct_qr_valid = miniqr_encode((const uint8_t *)st->direct_url, len, st->direct_qr_buf);
    if (st->direct_qr_valid) {
        snprintf(st->direct_qr_url, sizeof(st->direct_qr_url), "%s", st->direct_url);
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

/* Shared non-blocking loopback HTTP client for 127.0.0.1:<port> */
bool tr_panel_local_http_request(uint16_t port, const char *method, const char *path,
                                 const char *json_body, int timeout_ms,
                                 char *resp_buf, size_t resp_cap,
                                 const char **body_out, size_t *body_len_out,
                                 int *http_status_out) {
    if (http_status_out) *http_status_out = 0;
    if (body_out) *body_out = NULL;
    if (body_len_out) *body_len_out = 0;
    if (!resp_buf || resp_cap < 32) return false;

    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return false;

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    if (rc < 0 && errno != EINPROGRESS) {
        close(fd);
        return false;
    }

    struct pollfd pfd = { .fd = fd, .events = POLLOUT };
    if (poll(&pfd, 1, 300) <= 0) {
        close(fd);
        return false;
    }
    int so_err = 0;
    socklen_t so_len = sizeof(so_err);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &so_len) != 0 || so_err != 0) {
        close(fd);
        return false;
    }

    /* Fail closed: never read or send X-TailRemote-Local until the accepted
     * loopback server socket is proven to be owned by this user. */
    if (!tr_loopback_connected_server_same_user(fd)) {
        close(fd);
        return false;
    }

    char local_key[TR_LOCAL_KEY_HEX_LEN + 1] = {0};
    char local_hdr[128] = {0};
    if (tr_settings_read_local_key(local_key, sizeof(local_key))) {
        snprintf(local_hdr, sizeof(local_hdr), "%s: %s\r\n", TR_LOCAL_KEY_HEADER, local_key);
    }

    char req[1280];
    int rlen = 0;
    if (json_body) {
        size_t blen = strlen(json_body);
        rlen = snprintf(req, sizeof(req),
                        "%s %s HTTP/1.1\r\n"
                        "Host: 127.0.0.1:%u\r\n"
                        "Origin: http://127.0.0.1:%u\r\n"
                        "%s"
                        "Content-Type: application/json\r\n"
                        "Content-Length: %zu\r\n"
                        "Connection: close\r\n\r\n%s",
                        method, path, (unsigned)port, (unsigned)port, local_hdr, blen, json_body);
    } else {
        rlen = snprintf(req, sizeof(req),
                        "%s %s HTTP/1.1\r\n"
                        "Host: 127.0.0.1:%u\r\n"
                        "%s"
                        "Connection: close\r\n\r\n",
                        method, path, (unsigned)port, local_hdr);
    }
    if (rlen <= 0 || (size_t)rlen >= sizeof(req) ||
        send(fd, req, (size_t)rlen, MSG_NOSIGNAL) != rlen) {
        close(fd);
        return false;
    }

    size_t total = 0;
    int64_t deadline = tr_panel_monotonic_ms() + timeout_ms;
    while (total + 1 < resp_cap) {
        int64_t rem = deadline - tr_panel_monotonic_ms();
        if (rem <= 0) break;
        pfd.events = POLLIN;
        if (poll(&pfd, 1, (int)rem) <= 0) break;
        ssize_t n = recv(fd, resp_buf + total, resp_cap - 1 - total, 0);
        if (n <= 0) break;
        total += (size_t)n;
    }
    close(fd);
    resp_buf[total] = '\0';

    int status = 0;
    if (strncmp(resp_buf, "HTTP/1.", 7) == 0) {
        const char *sp = strchr(resp_buf, ' ');
        if (sp) status = atoi(sp + 1);
    }
    if (http_status_out) *http_status_out = status;

    const char *body = strstr(resp_buf, "\r\n\r\n");
    if (!body) return false;
    body += 4;
    if (body_out) *body_out = body;
    if (body_len_out) *body_len_out = total - (size_t)(body - resp_buf);
    return status > 0;
}

static bool fetch_local_status_port(uint16_t port, tr_panel_state_t *st) {
    char buf[32768];
    const char *body = NULL;
    size_t blen = 0;
    int status = 0;
    if (!tr_panel_local_http_request(port, "GET", "/api/status", NULL, 350,
                                     buf, sizeof(buf), &body, &blen, &status) ||
        status != 200 || blen == 0) {
        return false;
    }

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
        st->direct_approval = tr_jv_bool(tr_jv_get(dn, "approvalRequired"),
                                         tr_jv_bool(tr_jv_get(dn, "approval"), false));
        const char *derr = tr_jv_str(tr_jv_get(dn, "error"), NULL);
        snprintf(st->direct_error, sizeof(st->direct_error), "%s", derr ? derr : "");
    }
    panel_parse_direct_tls(st, dn);
    if (!st->direct_tls_ready) panel_parse_direct_tls(st, root);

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
    } else {
        st->update_available = false;
        st->update_latest[0] = '\0';
        st->update_notes[0] = '\0';
        st->update_release_url[0] = '\0';
        st->update_pkg_url[0] = '\0';
        st->update_sha256[0] = '\0';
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
    st->direct_approval = tr_jv_bool(tr_jv_get(root, "approvalRequired"),
                                     tr_jv_bool(tr_jv_get(root, "approval"), false));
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

/* Local-key admin endpoint for device approval: GET /api/access */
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
                 status == 401 ? "Host rejected the local key"
                               : "Could not load device approval");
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
    st->access_self_enroll_active = false;
    st->access_self_enroll_expires_at = 0;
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
                access_copy_field(item, "login", rec.login, sizeof(rec.login));
                access_copy_field(item, "name", rec.name, sizeof(rec.name));
                access_copy_field(item, "peer", rec.peer, sizeof(rec.peer));
                access_copy_field(item, "ip", rec.ip, sizeof(rec.ip));
                access_copy_field(item, "userAgent", rec.user_agent, sizeof(rec.user_agent));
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
                access_copy_field(item, "login", rec.login, sizeof(rec.login));
                access_copy_field(item, "name", rec.name, sizeof(rec.name));
                access_copy_field(item, "peer", rec.peer, sizeof(rec.peer));
                access_copy_field(item, "ip", rec.ip, sizeof(rec.ip));
                access_copy_field(item, "userAgent", rec.user_agent, sizeof(rec.user_agent));
                rec.created_at = tr_jv_i64(tr_jv_get(item, "createdAt"), 0);
                rec.last_seen = tr_jv_i64(tr_jv_get(item, "lastSeen"), 0);
                int64_t sessions = tr_jv_i64(tr_jv_get(item, "activeSessions"), 0);
                rec.active_sessions = sessions > 0 ? (int)sessions : 0;
                rec.unattended = tr_jv_bool(tr_jv_get(item, "unattended"), false);
                st->access_devices[st->access_device_count++] = rec;
            }
        }
        const tr_jv_t *self_enroll = tr_jv_get(root, "selfEnroll");
        if (tr_jv_is_obj(self_enroll)) {
            st->access_self_enroll_active =
                tr_jv_bool(tr_jv_get(self_enroll, "active"), false);
            st->access_self_enroll_expires_at =
                tr_jv_i64(tr_jv_get(self_enroll, "expiresAt"), 0);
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
    st->access_pending_count = 2;
    st->access_device_count = 2;
    st->access_enabled = true;
    st->access_loaded = true;
    st->access_error[0] = '\0';

    tr_panel_access_pending_t *p0 = &st->access_pending[0];
    snprintf(p0->id, sizeof(p0->id), "req-7f3a9c21");
    snprintf(p0->login, sizeof(p0->login), "frank@example.com");
    snprintf(p0->name, sizeof(p0->name), "Frank's Laptop");
    snprintf(p0->peer, sizeof(p0->peer), "laptop.tail9a2f.ts.net");
    snprintf(p0->ip, sizeof(p0->ip), "100.64.0.12");
    snprintf(p0->user_agent, sizeof(p0->user_agent),
             "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
             "Chrome/131.0.0.0 Safari/537.36");
    snprintf(p0->code, sizeof(p0->code), "KQMWXA");
    p0->created_at = now - 120;
    p0->expires_at = now + 480;

    tr_panel_access_pending_t *p1 = &st->access_pending[1];
    snprintf(p1->id, sizeof(p1->id), "req-2b8e4d10");
    snprintf(p1->peer, sizeof(p1->peer), "iphone.tail9a2f.ts.net");
    snprintf(p1->ip, sizeof(p1->ip), "100.64.0.23");
    snprintf(p1->code, sizeof(p1->code), "HFRDZU");
    p1->created_at = now - 35;
    p1->expires_at = now + 565;

    tr_panel_access_device_t *d0 = &st->access_devices[0];
    snprintf(d0->id, sizeof(d0->id), "dev-91c4e7aa");
    snprintf(d0->login, sizeof(d0->login), "frank@example.com");
    snprintf(d0->name, sizeof(d0->name), "Frank's Laptop");
    snprintf(d0->peer, sizeof(d0->peer), "laptop.tail9a2f.ts.net");
    snprintf(d0->ip, sizeof(d0->ip), "100.64.0.12");
    snprintf(d0->user_agent, sizeof(d0->user_agent),
             "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
             "Chrome/131.0.0.0 Safari/537.36");
    d0->created_at = now - 3 * 86400;
    d0->last_seen = now - 45;
    d0->active_sessions = 1;

    tr_panel_access_device_t *d1 = &st->access_devices[1];
    snprintf(d1->id, sizeof(d1->id), "dev-3af8c620");
    snprintf(d1->ip, sizeof(d1->ip), "100.64.0.44");
    snprintf(d1->user_agent, sizeof(d1->user_agent), "TailRemote/2.5.1");
    d1->created_at = now - 10 * 86400;
    d1->last_seen = now - 7200;
    d1->active_sessions = 0;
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

void tr_panel_refresh_live_state(tr_panel_state_t *st, uint16_t host_port, bool fuzz_mode) {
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
    (void)fetch_local_status_port(p1, st);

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
        if (dst->direct_approval != src->direct_approval) { dst->direct_approval = src->direct_approval; changed = true; }
        if (dst->direct_port != src->direct_port) { dst->direct_port = src->direct_port; changed = true; }
        changed |= copy_str_changed(dst->direct_error, sizeof(dst->direct_error), src->direct_error);
        if (dst->direct_tls_ready != src->direct_tls_ready) {
            dst->direct_tls_ready = src->direct_tls_ready;
            changed = true;
        }
        changed |= copy_str_changed(dst->direct_tls_sha256,
                                    sizeof(dst->direct_tls_sha256), src->direct_tls_sha256);
        changed |= copy_str_changed(dst->direct_tls_sha256_display,
                                    sizeof(dst->direct_tls_sha256_display),
                                    src->direct_tls_sha256_display);
        changed |= copy_str_changed(dst->direct_tls_short_code,
                                    sizeof(dst->direct_tls_short_code),
                                    src->direct_tls_short_code);
        changed |= copy_str_changed(dst->direct_tls_not_after,
                                    sizeof(dst->direct_tls_not_after),
                                    src->direct_tls_not_after);
        changed |= copy_str_changed(dst->direct_tls_cert_path,
                                    sizeof(dst->direct_tls_cert_path),
                                    src->direct_tls_cert_path);
        if (dst->direct_tls_rotated != src->direct_tls_rotated) {
            dst->direct_tls_rotated = src->direct_tls_rotated;
            changed = true;
        }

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
        if (!src->access_enabled) {
            if (dst->access_pending_count != 0) {
                dst->access_pending_count = 0;
                changed = true;
            }
            if (dst->access_device_count != 0) {
                dst->access_device_count = 0;
                changed = true;
            }
        }
        if (dst->access_self_enroll_active != src->access_self_enroll_active) {
            dst->access_self_enroll_active = src->access_self_enroll_active;
            changed = true;
        }
        if (dst->access_self_enroll_expires_at != src->access_self_enroll_expires_at) {
            dst->access_self_enroll_expires_at = src->access_self_enroll_expires_at;
            changed = true;
        }
        if (!dst->access_loaded) {
            dst->access_loaded = true;
            changed = true;
        }
    }
    changed |= copy_str_changed(dst->access_error, sizeof(dst->access_error), src->access_error);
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
    if (preview_cursor_busy && preview_cursor_busy[0] == '1') {
        st->embedded_cursor_busy = true;
    }
    const char *preview_cursor_error = getenv("TAILREMOTE_PREVIEW_EMBEDDED_CURSOR_ERROR");
    if (preview_cursor_error && preview_cursor_error[0] == '1' && !st->embedded_cursor_busy) {
        snprintf(st->embedded_cursor_error, sizeof(st->embedded_cursor_error),
                 "Failed to persist the embedded cursor setting.");
    }
    const char *preview_scroll = getenv("TAILREMOTE_PREVIEW_SCROLL_DIRECTION");
    if (preview_scroll && strcmp(preview_scroll, "traditional") == 0) {
        st->scroll_direction = TR_SCROLL_DIRECTION_TRADITIONAL;
    }
    const char *preview_scroll_busy = getenv("TAILREMOTE_PREVIEW_SCROLL_DIRECTION_BUSY");
    if (preview_scroll_busy && preview_scroll_busy[0] == '1') {
        st->scroll_direction_busy = true;
    }
    const char *preview_scroll_error = getenv("TAILREMOTE_PREVIEW_SCROLL_DIRECTION_ERROR");
    if (preview_scroll_error && preview_scroll_error[0] == '1' && !st->scroll_direction_busy) {
        snprintf(st->scroll_direction_error, sizeof(st->scroll_direction_error),
                 "Failed to persist the scroll direction setting.");
    }

    const char *preview_upd = getenv("TAILREMOTE_PREVIEW_UPDATE");
    if (preview_upd && preview_upd[0]) {
        st->update_available = true;
        snprintf(st->update_latest, sizeof(st->update_latest), "%s", preview_upd);
        snprintf(st->update_notes, sizeof(st->update_notes),
                 "Native Wayland fractional scaling, PipeWire portal capture, and panel visual polish.");
        snprintf(st->update_release_url, sizeof(st->update_release_url),
                 "https://github.com/LewisOrton/tailremote/releases/tag/v%s", preview_upd);
    }

    st->share_tab = TR_TAB_TAILSCALE;
    st->direct_enabled = false;
    st->direct_port = 7444;
    snprintf(st->direct_addrs[0], sizeof(st->direct_addrs[0]), "192.168.1.42");
    st->direct_addr_count = 1;
    st->direct_addr_index = 0;
    /* Preview-only Direct fixtures for TLS/QR screenshots; live state still
     * comes exclusively from /api/status and /api/direct. */
    const char *preview_direct = getenv("TAILREMOTE_PREVIEW_DIRECT");
    if (preview_direct && preview_direct[0] == '1') {
        st->direct_enabled = true;
    }
    const char *preview_direct_tls = getenv("TAILREMOTE_PREVIEW_DIRECT_TLS");
    if (preview_direct && preview_direct[0] == '1' &&
        preview_direct_tls && preview_direct_tls[0] == '1') {
        static const char fixture_sha[] =
            "3f1fd4b34fbcead61565bd9c67fffc84da3476e9d7dcc9b6688ce100cd8e9b41";
        st->direct_tls_ready = true;
        snprintf(st->direct_tls_sha256, sizeof(st->direct_tls_sha256), "%s", fixture_sha);
        (void)tailtls_display_from_hex(fixture_sha, st->direct_tls_sha256_display);
        (void)tailtls_short_code_from_hex(fixture_sha, st->direct_tls_short_code);
        snprintf(st->direct_tls_not_after, sizeof(st->direct_tls_not_after),
                 "2028-01-30T06:22:47Z");
        snprintf(st->direct_tls_cert_path, sizeof(st->direct_tls_cert_path),
                 "~/.config/tailremote/tls/cert.pem");
        const char *preview_rotated = getenv("TAILREMOTE_PREVIEW_DIRECT_TLS_ROTATED");
        st->direct_tls_rotated = preview_rotated && preview_rotated[0] == '1';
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
        snprintf(st->update_latest, sizeof(st->update_latest), "2.4.0");
        snprintf(st->update_notes, sizeof(st->update_notes),
                 "Native Wayland fractional scaling, PipeWire portal capture, and panel visual polish.");
    }
    st->update_sheet_open = true;
}
