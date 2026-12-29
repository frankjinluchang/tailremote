#include "cli/tr_cli.h"
#include "tr_capture.h"
#include "tr_encoder.h"
#include "host/tr_host.h"
#include "tr_json.h"
#include "tr_omarchy.h"
#include "panel/tr_panel.h"
#include "tr_settings.h"
#include "tr_tailscale.h"
#include "util/tr_diag.h"
#include "util/tr_hypr.h"

#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#ifndef TAILREMOTE_VERSION
#define TAILREMOTE_VERSION "2.0.0"
#endif

static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static bool dir_has_index(const char *dir) {
    if (!dir || !dir[0]) return false;
    char p[PATH_MAX];
    int n = snprintf(p, sizeof(p), "%s/index.html", dir);
    if (n <= 0 || (size_t)n >= sizeof(p)) return false;
    struct stat st;
    return stat(p, &st) == 0 && S_ISREG(st.st_mode);
}

static void resolve_default_web_dir(char *out, size_t cap) {
    const char *candidates[] = {
        "web",
        "../web",
        "/usr/share/tailremote/web",
        "/usr/local/share/tailremote/web",
    };
    for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); ++i) {
        if (dir_has_index(candidates[i])) {
            snprintf(out, cap, "%s", candidates[i]);
            return;
        }
    }
    snprintf(out, cap, "web");
}

static void redact_url_token(const char *url, char *out, size_t cap) {
    if (!out || cap == 0) return;
    out[0] = '\0';
    if (!url) return;
    size_t n = strlen(url);
    if (strstr(url, "token=") != NULL) {
        const char *q = strchr(url, '?');
        if (q) n = (size_t)(q - url);
    }
    if (n >= cap) n = cap - 1;
    memcpy(out, url, n);
    out[n] = '\0';
}

static void print_help(void) {
    printf(
        "TailRemote %s (Linux / Omarchy native host)\n\n"
        "Usage:\n"
        "  tailremote                         Open the native Wayland Hub UI (or 'up' when headless)\n"
        "  tailremote start                   Start tailremote-host.service and wait until ready\n"
        "  tailremote stop                    Stop the running TailRemote host\n"
        "  tailremote status [--port N] [--json]  Show host status, URL, displays, and diagnostics\n"
        "  tailremote direct on [--port N]    Enable Direct Network (LAN / VPN) listener\n"
        "  tailremote direct off              Disable Direct Network listener\n"
        "  tailremote direct rotate-token     Generate a new Direct Network access token\n"
        "  tailremote direct port <N>         Set Direct Network listener port\n"
        "  tailremote direct status           Show Direct Network status\n"
        "  tailremote update [--check]        Check for updates and install if available\n"
        "  tailremote wake <peer|mac> [--broadcast <ip>]\n"
        "                                     Send Wake-on-LAN packet to an offline peer or MAC\n"
        "  tailremote panel [options]         Open the native Wayland / Omarchy Hub UI\n"
        "  tailremote up [options]            Run the TailRemote host server in the foreground\n"
        "  tailremote --version, -v           Print version\n"
        "  tailremote --help, -h              Show this help\n\n"
        "Options for 'panel':\n"
        "  --port <N>                         Local host HTTP port to query (default: 7442)\n"
        "  --theme <colors.toml>              Override Omarchy theme palette file\n"
        "  --render-preview <out.png>         Render headless 2x HiDPI PNG screenshot and exit\n"
        "  --scale <1..4>                     Scale factor for --render-preview (default: 2)\n\n"
        "Options for 'up':\n"
        "  --port <N>                         Local HTTP listen port (default: 7442)\n"
        "  --https-port <N>                   Tailscale Serve HTTPS port (default: 7443)\n"
        "  --web-dir <DIR>                    Path to web/ static assets\n"
        "  --headless                         Create a headless Hyprland output if no display exists\n"
        "  --direct                           Direct Network mode (0.0.0.0 + session token auth)\n"
        "  --token-file <PATH>                Read custom token from an owner-only 0600 file (with --direct)\n"
        "  --token-stdin                      Read custom token from standard input (with --direct)\n"
        "  --token-export <PATH>              Write direct token/URL to an owner-only 0600 file (prints path only)\n"
        "  --no-serve                         Do not run 'tailscale serve --bg'\n"
        "  --allow-local                      Allow WebRTC offers from 127.0.0.1 (testing)\n\n"
        "Troubleshooting & agent guide: https://tailremote.com/SKILL.md\n",
        TAILREMOTE_VERSION);
}

typedef enum {
    STATUS_Q_OK = 0,
    STATUS_Q_NOT_RUNNING = 1,
    STATUS_Q_TIMEOUT = 2,
    STATUS_Q_BAD_RESPONSE = 3,
    STATUS_Q_UNVERIFIED = 4,
} status_query_err_t;

static tr_jv_t *query_local_status(uint16_t port, status_query_err_t *err_out) {
    if (err_out) *err_out = STATUS_Q_BAD_RESPONSE;
    int http_status = 0;
    char *body = NULL;
    size_t body_len = 0;
    tr_cli_http_err_t err = tr_cli_local_http(port, "GET", "/api/status", NULL, 3000,
                                              &http_status, &body, &body_len);
    if (err != TR_CLI_HTTP_OK) {
        free(body);
        if (err_out) {
            if (err == TR_CLI_HTTP_NOT_RUNNING) *err_out = STATUS_Q_NOT_RUNNING;
            else if (err == TR_CLI_HTTP_TIMEOUT) *err_out = STATUS_Q_TIMEOUT;
            else if (err == TR_CLI_HTTP_UNVERIFIED) *err_out = STATUS_Q_UNVERIFIED;
        }
        return NULL;
    }
    if (http_status != 200 || !body) {
        free(body);
        return NULL;
    }

    tr_jv_t *root = tr_json_parse(body, body_len);
    free(body);
    if (root && tr_jv_is_obj(root)) {
        if (err_out) *err_out = STATUS_Q_OK;
        return root;
    }
    tr_json_free(root);
    return NULL;
}

static bool has_executable_in_path(const char *name) {
    const char *path = getenv("PATH");
    if (!path || !path[0]) return false;
    const char *p = path;
    while (*p) {
        const char *colon = strchr(p, ':');
        size_t dir_len = colon ? (size_t)(colon - p) : strlen(p);
        if (dir_len > 0 && dir_len + 1 + strlen(name) + 1 < PATH_MAX) {
            char full[PATH_MAX];
            memcpy(full, p, dir_len);
            full[dir_len] = '/';
            strcpy(full + dir_len + 1, name);
            if (access(full, X_OK) == 0) return true;
        }
        if (!colon) break;
        p = colon + 1;
    }
    return false;
}

static const char *probe_pipewire_state(void) {
#ifndef TAILREMOTE_HAS_PIPEWIRE
    return "disabled";
#else
    const char *remote = getenv("PIPEWIRE_REMOTE");
    if (!remote || !remote[0]) remote = "pipewire-0";
    const char *dirs[2] = { getenv("PIPEWIRE_RUNTIME_DIR"), getenv("XDG_RUNTIME_DIR") };
    for (int i = 0; i < 2; ++i) {
        if (!dirs[i] || !dirs[i][0]) continue;
        char sock[PATH_MAX];
        int n = snprintf(sock, sizeof(sock), "%s/%s", dirs[i], remote);
        if (n > 0 && (size_t)n < sizeof(sock) && access(sock, F_OK) == 0) {
            return "ok";
        }
    }
    return "no-socket";
#endif
}

static bool probe_gbm_available(void) {
    bool has_rw_node = false;
    for (int idx = 128; idx <= 135; ++idx) {
        char dev[32];
        snprintf(dev, sizeof(dev), "/dev/dri/renderD%d", idx);
        if (access(dev, R_OK | W_OK) == 0) {
            has_rw_node = true;
            break;
        }
    }
    if (!has_rw_node) return false;
    void *gbm = dlopen("libgbm.so.1", RTLD_LAZY | RTLD_LOCAL);
    if (!gbm) return false;
    dlclose(gbm);
    return true;
}

static void print_local_diagnostics(void) {
    char sys_line[256];
    tr_diag_format_system_line(sys_line, sizeof(sys_line));
    printf("System:     %s\n", sys_line);

    const char *sess_type = getenv("XDG_SESSION_TYPE");
    const char *desktop = getenv("XDG_CURRENT_DESKTOP");
    const char *wl_dpy = getenv("WAYLAND_DISPLAY");
    const char *hypr_sig = getenv("HYPRLAND_INSTANCE_SIGNATURE");
    printf("Env:        %s/%s, WAYLAND_DISPLAY=%s, hyprland=%s\n",
           (sess_type && sess_type[0]) ? sess_type : "unset",
           (desktop && desktop[0]) ? desktop : "unset",
           (wl_dpy && wl_dpy[0]) ? wl_dpy : "unset",
           (hypr_sig && hypr_sig[0]) ? "yes" : "no");

    char render_nodes[192];
    tr_diag_format_render_nodes(render_nodes, sizeof(render_nodes));

    tr_encoder_probe_t enc;
    tr_encoder_probe(&enc);
    const char *codecs = "none";
    if (enc.hevc && enc.h264) codecs = "H265,H264";
    else if (enc.hevc) codecs = "H265";
    else if (enc.h264) codecs = "H264";

    const char *gbm_state = probe_gbm_available() ? "yes" : "no";
    if (enc.vendor[0]) {
        printf("GPU/Enc:    %s, encoder=%s (%s), codecs=%s, gbm=%s\n",
               render_nodes, enc.backend, enc.vendor, codecs, gbm_state);
    } else {
        printf("GPU/Enc:    %s, encoder=%s, codecs=%s, gbm=%s\n",
               render_nodes, enc.backend, codecs, gbm_state);
    }

    const char *pw_state = probe_pipewire_state();
    bool has_wl_clip = has_executable_in_path("wl-copy") && has_executable_in_path("wl-paste");
    const char *portal_state = tr_diag_probe_portal();
    printf("Subsystems: pipewire=%s, portal=%s, wl-clipboard=%s\n",
           pw_state, portal_state, has_wl_clip ? "ok" : "missing");
    printf("Logs:       journalctl --user -u tailremote-host.service -n 50 --no-pager\n");
}

static void append_meta(char *buf, size_t cap, size_t *len, const char *part) {
    if (!part || !part[0] || *len + 1 >= cap) return;
    int n = snprintf(buf + *len, cap - *len, "%s%s", *len > 0 ? ", " : "", part);
    if (n > 0) {
        size_t added = (size_t)n;
        *len = (*len + added < cap) ? (*len + added) : (cap - 1);
    }
}

static const char *detect_platform_tag(const tr_jv_t *status_root) {
    if (status_root != NULL) {
        if (tr_jv_is_obj(tr_jv_get(status_root, "omarchy"))) {
            return "linux/omarchy";
        }
    } else {
        tr_omarchy_theme_t omarchy;
        if (tr_omarchy_read_theme(&omarchy) && omarchy.detected) {
            return "linux/omarchy";
        }
    }
    if (tr_hypr_detect()) {
        return "linux/hyprland";
    }
    return "linux/wayland";
}

static int cmd_status(int argc, char **argv) {
    uint16_t port = tr_cli_host_port();
    bool json = false;
    for (int i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            int v = atoi(argv[++i]);
            if (v > 0 && v <= 65535) port = (uint16_t)v;
        } else if (strcmp(argv[i], "--json") == 0) {
            json = true;
        }
    }

    if (json) {
        int http_status = 0;
        char *body = NULL;
        size_t body_len = 0;
        tr_cli_http_err_t err = tr_cli_local_http(port, "GET", "/api/status", NULL, 3000,
                                                  &http_status, &body, &body_len);
        if (err != TR_CLI_HTTP_OK || http_status != 200 || !body) {
            if (err == TR_CLI_HTTP_NOT_RUNNING) {
                fprintf(stderr, "TailRemote host is not running on 127.0.0.1:%u.\n", (unsigned)port);
            } else if (err == TR_CLI_HTTP_UNVERIFIED) {
                fprintf(stderr, "Local host on 127.0.0.1:%u is not owned by the current user; refusing to connect.\n",
                        (unsigned)port);
            } else if (err == TR_CLI_HTTP_TIMEOUT) {
                fprintf(stderr, "Timed out querying 127.0.0.1:%u.\n", (unsigned)port);
            } else {
                fprintf(stderr, "TailRemote host is unavailable on 127.0.0.1:%u.\n", (unsigned)port);
            }
            free(body);
            return 1;
        }
        size_t safe_len = 0;
        char *safe = tr_cli_status_json_redacted(body, body_len, &safe_len);
        free(body);
        if (!safe) {
            fprintf(stderr, "Refusing to print status JSON because it could not be redacted.\n");
            return 1;
        }
        if (safe_len > 0) fwrite(safe, 1, safe_len, stdout);
        if (safe_len == 0 || safe[safe_len - 1] != '\n') fputc('\n', stdout);
        free(safe);
        return 0;
    }

    status_query_err_t qerr = STATUS_Q_OK;
    tr_jv_t *root = query_local_status(port, &qerr);

    printf("TailRemote %s (%s)\n", TAILREMOTE_VERSION, detect_platform_tag(root));

    if (!root) {
        if (qerr == STATUS_Q_NOT_RUNNING) {
            printf("Status:     Not running (start with: systemctl --user start tailremote-host.service)\n");
        } else if (qerr == STATUS_Q_TIMEOUT) {
            printf("Status:     Unresponsive (timed out querying 127.0.0.1:%u/api/status)\n", (unsigned)port);
        } else if (qerr == STATUS_Q_UNVERIFIED) {
            printf("Status:     Unavailable (local host on 127.0.0.1:%u is not owned by the current user; refusing to connect)\n",
                   (unsigned)port);
        } else {
            printf("Status:     Error (invalid response from 127.0.0.1:%u/api/status)\n", (unsigned)port);
        }
        print_local_diagnostics();
        return 1;
    }

    printf("Status:     Running\n");

    const char *url = tr_jv_str(tr_jv_get(root, "url"), "");
    char printable_url[320];
    redact_url_token(url, printable_url, sizeof(printable_url));
    printf("URL:        %s\n", printable_url[0] ? printable_url : "(unavailable)");

    const tr_jv_t *direct = tr_jv_get(root, "direct");
    bool direct_enabled = tr_jv_bool(tr_jv_get(direct, "enabled"), false);
    int64_t direct_port = tr_jv_i64(tr_jv_get(direct, "port"), 7444);
    if (direct_enabled) {
        printf("Direct:     enabled (port %lld)\n", (long long)direct_port);
    } else {
        printf("Direct:     disabled\n");
    }

    const tr_jv_t *displays = tr_jv_get(root, "displays");
    size_t disp_count = tr_jv_is_arr(displays) ? tr_jv_len(displays) : 0;
    if (disp_count > 0) {
        printf("Displays:   %zu\n", disp_count);
        for (size_t i = 0; i < disp_count; ++i) {
            const tr_jv_t *d = tr_jv_at(displays, i);
            const char *name = tr_jv_str(tr_jv_get(d, "name"), "");
            if (!name[0]) name = tr_jv_str(tr_jv_get(d, "id"), "Display");
            int64_t w = tr_jv_i64(tr_jv_get(d, "width"), 0);
            int64_t h = tr_jv_i64(tr_jv_get(d, "height"), 0);
            int64_t pw = tr_jv_i64(tr_jv_get(d, "pixelWidth"), 0);
            int64_t ph = tr_jv_i64(tr_jv_get(d, "pixelHeight"), 0);
            int64_t hz = tr_jv_i64(tr_jv_get(d, "refreshRate"), 0);

            char meta[256];
            meta[0] = '\0';
            size_t mlen = 0;
            char tmp[64];
            if (w > 0 && h > 0) {
                snprintf(tmp, sizeof(tmp), "%lldx%lld", (long long)w, (long long)h);
                append_meta(meta, sizeof(meta), &mlen, tmp);
            }
            if (pw > 0 && ph > 0 && (pw != w || ph != h)) {
                snprintf(tmp, sizeof(tmp), "%lldx%lld px", (long long)pw, (long long)ph);
                append_meta(meta, sizeof(meta), &mlen, tmp);
            }
            if (hz > 0) {
                snprintf(tmp, sizeof(tmp), "%lldHz", (long long)hz);
                append_meta(meta, sizeof(meta), &mlen, tmp);
            }
            if (tr_jv_bool(tr_jv_get(d, "primary"), false)) append_meta(meta, sizeof(meta), &mlen, "primary");
            if (tr_jv_bool(tr_jv_get(d, "isVirtual"), false)) append_meta(meta, sizeof(meta), &mlen, "virtual");
            if (mlen > 0) {
                printf("  - %s (%s)\n", name, meta);
            } else {
                printf("  - %s\n", name);
            }
        }
    } else {
        printf("Displays:   none\n");
    }

    const tr_jv_t *sessions = tr_jv_get(root, "sessions");
    size_t sess_count = tr_jv_is_arr(sessions) ? tr_jv_len(sessions) : 0;
    int64_t conns = tr_jv_i64(tr_jv_get(root, "connections"), 0);
    bool any_relayed = false;
    char relay_regions[128];
    relay_regions[0] = '\0';
    size_t rlen = 0;

    if (sess_count > 0) {
        printf("Sessions:\n");
        for (size_t i = 0; i < sess_count; ++i) {
            const tr_jv_t *s = tr_jv_at(sessions, i);
            int64_t w = tr_jv_i64(tr_jv_get(s, "width"), 0);
            int64_t h = tr_jv_i64(tr_jv_get(s, "height"), 0);
            int64_t fps = tr_jv_i64(tr_jv_get(s, "fps"), 0);
            const char *enc = tr_jv_str(tr_jv_get(s, "encoder"), "");
            const char *cap = tr_jv_str(tr_jv_get(s, "capture"), "");
            const char *npath = tr_jv_str(tr_jv_get(s, "networkPath"), "");
            bool is_direct = tr_jv_bool(tr_jv_get(s, "direct"), false);
            const char *cstate = tr_jv_str(tr_jv_get(s, "connectionState"), "");
            const char *istate = tr_jv_str(tr_jv_get(s, "iceState"), "");
            const tr_jv_t *frames_v = tr_jv_get(s, "framesEncoded");

            if (strncmp(npath, "relay:", 6) == 0) {
                any_relayed = true;
                const char *reg = npath + 6;
                if (reg[0] && !strstr(relay_regions, reg)) {
                    append_meta(relay_regions, sizeof(relay_regions), &rlen, reg);
                }
            }

            char meta[384];
            meta[0] = '\0';
            size_t mlen = 0;
            char tmp[64];
            if (w > 0 && h > 0) {
                snprintf(tmp, sizeof(tmp), "%lldx%lld", (long long)w, (long long)h);
                append_meta(meta, sizeof(meta), &mlen, tmp);
            }
            if (fps > 0) {
                snprintf(tmp, sizeof(tmp), "%lldfps", (long long)fps);
                append_meta(meta, sizeof(meta), &mlen, tmp);
            }
            if (enc[0]) append_meta(meta, sizeof(meta), &mlen, enc);
            if (cap[0]) append_meta(meta, sizeof(meta), &mlen, cap);
            if (npath[0]) append_meta(meta, sizeof(meta), &mlen, npath);
            else if (is_direct) append_meta(meta, sizeof(meta), &mlen, "direct");
            if (cstate[0]) append_meta(meta, sizeof(meta), &mlen, cstate);
            if (istate[0] && strcmp(istate, "connected") != 0) {
                snprintf(tmp, sizeof(tmp), "ice=%s", istate);
                append_meta(meta, sizeof(meta), &mlen, tmp);
            }
            if (tr_jv_is_num(frames_v)) {
                snprintf(tmp, sizeof(tmp), "frames=%lld", (long long)tr_jv_i64(frames_v, 0));
                append_meta(meta, sizeof(meta), &mlen, tmp);
            }
            if (mlen > 0) {
                printf("  - %s\n", meta);
            } else {
                const char *sid = tr_jv_str(tr_jv_get(s, "id"), "active");
                printf("  - %s\n", sid[0] ? sid : "active");
            }
        }
    } else if (conns > 0) {
        printf("Sessions:   %lld\n", (long long)conns);
    } else {
        printf("Sessions:   none\n");
    }

    const char *last_err = tr_jv_str(tr_jv_get(root, "lastSessionError"), "");
    if (last_err[0]) {
        printf("LastError:  %s\n", last_err);
    }
    const char *net_err = tr_jv_str(tr_jv_get(root, "networkError"), "");
    if (net_err[0]) {
        printf("NetworkError: %s\n", net_err);
    }

    print_local_diagnostics();

    if (any_relayed) {
        printf("\nHints:\n");
        if (relay_regions[0]) {
            printf("  - Active session is relayed via DERP (%s). Run `tailscale netcheck` and check proxy bypass (Tailscale app, 100.64.0.0/10, fd7a:115c:a1e0::/48), IPv6, or router UPnP/NAT-PMP.\n",
                   relay_regions);
        } else {
            printf("  - Active session is relayed via DERP. Run `tailscale netcheck` and check proxy bypass (Tailscale app, 100.64.0.0/10, fd7a:115c:a1e0::/48), IPv6, or router UPnP/NAT-PMP.\n");
        }
    }

    tr_json_free(root);
    return 0;
}

static bool read_bounded_token_fd(int fd, char *out, size_t cap) {
    char buf[TR_DIRECT_TOKEN_MAX_LEN + 3];
    size_t total = 0;
    while (total < sizeof(buf)) {
        ssize_t r = read(fd, buf + total, sizeof(buf) - total);
        if (r < 0) {
            if (errno == EINTR) continue;
            memset(buf, 0, sizeof(buf));
            return false;
        }
        if (r == 0) break;
        total += (size_t)r;
    }
    if (total > TR_DIRECT_TOKEN_MAX_LEN + 2) {
        memset(buf, 0, sizeof(buf));
        return false;
    }
    size_t len = total;
    if (len > 0 && buf[len - 1] == '\n') {
        len--;
    }
    if (len < TR_DIRECT_TOKEN_MIN_LEN || len > TR_DIRECT_TOKEN_MAX_LEN || len >= cap ||
        memchr(buf, '\0', len) != NULL) {
        memset(buf, 0, sizeof(buf));
        return false;
    }
    memcpy(out, buf, len);
    out[len] = '\0';
    memset(buf, 0, sizeof(buf));
    return tr_settings_is_valid_direct_token(out);
}

static bool read_token_file(const char *path, char *out, size_t cap) {
    if (out && cap > 0) out[0] = '\0';
    if (!path || !path[0] || !out || cap == 0) return false;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
        (st.st_mode & 07777) != 0600 || st.st_size < 0 ||
        st.st_size > (off_t)(TR_DIRECT_TOKEN_MAX_LEN + 2)) {
        close(fd);
        return false;
    }
    bool ok = read_bounded_token_fd(fd, out, cap);
    close(fd);
    if (!ok) out[0] = '\0';
    return ok;
}

static bool export_parent_is_safe(const char *path) {
    char dir[PATH_MAX];
    int n = snprintf(dir, sizeof(dir), "%s", path);
    if (n <= 0 || (size_t)n >= sizeof(dir)) return false;
    char *slash = strrchr(dir, '/');
    if (!slash) {
        snprintf(dir, sizeof(dir), ".");
    } else if (slash == dir) {
        dir[1] = '\0';
    } else {
        *slash = '\0';
    }
    struct stat st;
    if (lstat(dir, &st) != 0 || !S_ISDIR(st.st_mode)) return false;
    if (st.st_uid == geteuid()) return (st.st_mode & 0022) == 0;
    return st.st_uid == 0 && (st.st_mode & S_ISVTX) != 0;
}

static bool export_direct_credentials(const char *path, const char *token, const char *url) {
    if (!path || !path[0] || !tr_host_is_valid_direct_token(token) || !url || !url[0]) {
        return false;
    }
    if (!export_parent_is_safe(path)) return false;
    char tmp[PATH_MAX];
    int n = snprintf(tmp, sizeof(tmp), "%s.tmp.XXXXXX", path);
    if (n <= 0 || (size_t)n >= sizeof(tmp)) return false;
    int fd = mkstemp(tmp);
    if (fd < 0) return false;
    (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
    bool ok = fchmod(fd, 0600) == 0;
    char payload[512];
    int plen = snprintf(payload, sizeof(payload), "token=%s\nurl=%s\n", token, url);
    if (plen <= 0 || (size_t)plen >= sizeof(payload)) ok = false;
    size_t off = 0;
    while (ok && off < (size_t)plen) {
        ssize_t w = write(fd, payload + off, (size_t)plen - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            ok = false;
            break;
        }
        if (w == 0) {
            ok = false;
            break;
        }
        off += (size_t)w;
    }
    if (ok && fsync(fd) != 0) ok = false;
    if (close(fd) != 0) ok = false;
    memset(payload, 0, sizeof(payload));
    if (ok && rename(tmp, path) != 0) ok = false;
    if (!ok) (void)unlink(tmp);
    return ok;
}

static int cmd_up(int argc, char **argv) {
    tr_host_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.port = 7442;
    cfg.https_port = TR_TS_DEFAULT_HTTPS_PORT;
    const char *token_file = NULL;
    const char *token_export = NULL;
    bool token_stdin = false;

    char default_web[PATH_MAX];
    resolve_default_web_dir(default_web, sizeof(default_web));
    cfg.web_dir = default_web;

    for (int i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            int p = atoi(argv[++i]);
            if (p <= 0 || p > 65535) {
                fprintf(stderr, "Invalid --port value\n");
                return 1;
            }
            cfg.port = (uint16_t)p;
        } else if (strcmp(argv[i], "--https-port") == 0 && i + 1 < argc) {
            int p = atoi(argv[++i]);
            if (p <= 0 || p > 65535) {
                fprintf(stderr, "Invalid --https-port value\n");
                return 1;
            }
            cfg.https_port = (uint16_t)p;
        } else if (strcmp(argv[i], "--web-dir") == 0 && i + 1 < argc) {
            cfg.web_dir = argv[++i];
        } else if (strcmp(argv[i], "--headless") == 0) {
            cfg.headless = true;
        } else if (strcmp(argv[i], "--direct") == 0) {
            cfg.direct_mode = true;
        } else if (strcmp(argv[i], "--token") == 0 ||
                   strncmp(argv[i], "--token=", 8) == 0) {
            fprintf(stderr, "--token is no longer accepted; use --token-file or --token-stdin.\n");
            return 1;
        } else if (strcmp(argv[i], "--token-file") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Missing path after --token-file.\n");
                return 1;
            }
            token_file = argv[++i];
        } else if (strcmp(argv[i], "--token-stdin") == 0) {
            token_stdin = true;
        } else if (strcmp(argv[i], "--token-export") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Missing path after --token-export.\n");
                return 1;
            }
            token_export = argv[++i];
        } else if (strcmp(argv[i], "--no-serve") == 0) {
            cfg.no_serve = true;
        } else if (strcmp(argv[i], "--allow-local") == 0) {
            cfg.allow_local_offer = true;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_help();
            return 0;
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            return 1;
        }
    }

    if ((token_file || token_stdin) && !cfg.direct_mode) {
        fprintf(stderr, "Custom Direct token input requires --direct.\n");
        return 1;
    }
    if (token_export && !cfg.direct_mode) {
        fprintf(stderr, "--token-export requires --direct.\n");
        return 1;
    }
    if (token_file && token_stdin) {
        fprintf(stderr, "Use either --token-file or --token-stdin, not both.\n");
        return 1;
    }
    char custom_token[TR_DIRECT_TOKEN_MAX_LEN + 1] = {0};
    if (token_file || token_stdin) {
        bool ok = token_file ? read_token_file(token_file, custom_token, sizeof(custom_token))
                             : read_bounded_token_fd(STDIN_FILENO, custom_token, sizeof(custom_token));
        if (!ok) {
            memset(custom_token, 0, sizeof(custom_token));
            fprintf(stderr, "Invalid Direct token: provide 32-64 URL-safe characters from a regular owner-only 0600 file or stdin.\n");
            return 1;
        }
        cfg.direct_token = custom_token;
    }

    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    tr_host_t *host = tr_host_create(&cfg);
    if (!host) {
        fprintf(stderr, "Failed to initialize TailRemote host\n");
        return 1;
    }
    if (tr_host_start(host) != 0) {
        fprintf(stderr, "Failed to start HTTP server on port %u\n", (unsigned)cfg.port);
        tr_host_destroy(host);
        memset(custom_token, 0, sizeof(custom_token));
        return 1;
    }
    if (cfg.direct_mode && token_export) {
        if (!export_direct_credentials(token_export, tr_host_direct_token(host), tr_host_url(host))) {
            fprintf(stderr, "Failed to export Direct token/URL file.\n");
            tr_host_stop(host);
            tr_host_destroy(host);
            memset(custom_token, 0, sizeof(custom_token));
            return 1;
        }
    }

    printf("TailRemote %s running\n", TAILREMOTE_VERSION);
    printf("  Local HTTP: http://%s:%u\n",
           cfg.direct_mode ? "0.0.0.0" : "127.0.0.1",
           (unsigned)tr_host_http_port(host));
    char printable_url[512];
    redact_url_token(tr_host_url(host), printable_url, sizeof(printable_url));
    printf("  Viewer URL: %s\n", printable_url);
    if (cfg.direct_mode && token_export) {
        printf("  Token export: %s\n", token_export);
    } else if (cfg.direct_mode) {
        printf("  Direct token is not printed; use --token-file/--token-stdin or --token-export <path>.\n");
    }
    printf("Press Ctrl+C to stop.\n");
    fflush(stdout);

    struct timespec ts = { .tv_sec = 0, .tv_nsec = 200000000L };
    while (!g_stop) {
        nanosleep(&ts, NULL);
    }

    printf("\nShutting down TailRemote...\n");
    memset(custom_token, 0, sizeof(custom_token));
    tr_host_destroy(host);
    return 0;
}

static int cmd_panel(int argc, char **argv) {
    tr_panel_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.host_port = 7442;
    cfg.preview_scale = 2;

    for (int i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            int p = atoi(argv[++i]);
            if (p <= 0 || p > 65535) {
                fprintf(stderr, "Invalid --port value\n");
                return 1;
            }
            cfg.host_port = (uint16_t)p;
        } else if (strcmp(argv[i], "--theme") == 0 && i + 1 < argc) {
            cfg.theme_path = argv[++i];
        } else if (strcmp(argv[i], "--render-preview") == 0 && i + 1 < argc) {
            cfg.render_preview_path = argv[++i];
        } else if (strcmp(argv[i], "--preview-update-sheet") == 0) {
            cfg.preview_update_sheet = true;
        } else if (strcmp(argv[i], "--scale") == 0 && i + 1 < argc) {
            int s = atoi(argv[++i]);
            if (s < 1 || s > 4) {
                fprintf(stderr, "Invalid --scale value (expected 1..4)\n");
                return 1;
            }
            cfg.preview_scale = s;
        } else if (strcmp(argv[i], "--fuzz-seed") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Invalid --fuzz-seed value\n");
                return 1;
            }
            const char *s = argv[++i];
            char *end = NULL;
            errno = 0;
            unsigned long long v = strtoull(s, &end, 0);
            if (s[0] < '0' || s[0] > '9' || errno != 0 || !end || *end != '\0') {
                fprintf(stderr, "Invalid --fuzz-seed value\n");
                return 1;
            }
            cfg.fuzz_seed = (uint64_t)v;
        } else if (strcmp(argv[i], "--fuzz-steps") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Invalid --fuzz-steps value\n");
                return 1;
            }
            const char *s = argv[++i];
            char *end = NULL;
            errno = 0;
            long long v = strtoll(s, &end, 10);
            if (s[0] < '0' || s[0] > '9' || errno != 0 || !end || *end != '\0' || v < 1 || v > INT_MAX) {
                fprintf(stderr, "Invalid --fuzz-steps value\n");
                return 1;
            }
            cfg.fuzz_steps = (int)v;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_help();
            return 0;
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            return 1;
        }
    }

    if (cfg.render_preview_path && cfg.render_preview_path[0]) {
        return tr_panel_render_preview(&cfg);
    }
    return tr_panel_run(&cfg);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        const char *wl = getenv("WAYLAND_DISPLAY");
        if (wl && wl[0] != '\0') {
            return cmd_panel(0, NULL);
        }
        return cmd_up(0, NULL);
    }
    if (strcmp(argv[1], "--version") == 0 || strcmp(argv[1], "-v") == 0) {
        printf("tailremote %s (%s)\n", TAILREMOTE_VERSION, detect_platform_tag(NULL));
        return 0;
    }
    if (strcmp(argv[1], "help") == 0 || strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
        print_help();
        return 0;
    }
    if (strcmp(argv[1], "start") == 0) {
        return tr_cli_cmd_start(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "stop") == 0) {
        return tr_cli_cmd_stop(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "status") == 0) {
        return cmd_status(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "direct") == 0) {
        return tr_cli_cmd_direct(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "update") == 0) {
        return tr_cli_cmd_update(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "wake") == 0) {
        return tr_cli_cmd_wake(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "panel") == 0) {
        return cmd_panel(argc - 2, argv + 2);
    }
    if (strcmp(argv[1], "--render-preview") == 0) {
        return cmd_panel(argc - 1, argv + 1);
    }
    if (strcmp(argv[1], "up") == 0) {
        return cmd_up(argc - 2, argv + 2);
    }
    fprintf(stderr, "Error: Unknown command: %s\n\n", argv[1]);
    print_help();
    return 2;
}
