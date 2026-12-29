#include "cli/tr_cli.h"
#include "host/tr_host.h"
#include "host/tr_tailscale_proxy_peer.h"
#include "tr_settings.h"
#include "tr_tailscale.h"

#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define TR_CLI_HTTP_INITIAL_RESPONSE_CAP (64u * 1024u)
#define TR_CLI_HTTP_MAX_RESPONSE_CAP (512u * 1024u)

static void cli_wipe_http(void *ptr, size_t len) {
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len--) *p++ = 0;
}

static int64_t cli_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
}

int tr_cli_fail(const char *msg) {
    fprintf(stderr, "Error: %s\n", (msg && msg[0]) ? msg : "Operation failed.");
    return 1;
}

bool tr_cli_parse_int_strict(const char *s, int *out) {
    if (!s || !s[0]) return false;
    if (s[0] < '0' || s[0] > '9') return false;
    char *end = NULL;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno != 0 || !end || *end != '\0' || v < 0 || v > INT_MAX) return false;
    if (out) *out = (int)v;
    return true;
}

uint16_t tr_cli_host_port(void) {
    return tr_cli_resolve_port(0);
}

uint16_t tr_cli_resolve_port(int override_port) {
    if (override_port > 0 && override_port <= 65535) return (uint16_t)override_port;
    const char *env = getenv("TAILREMOTE_HOST_PORT");
    int p = 0;
    if (env && env[0] && tr_cli_parse_int_strict(env, &p) && p > 0 && p <= 65535) {
        return (uint16_t)p;
    }
    uint16_t file_port = 0;
    if (tr_settings_read_local_admin_port(&file_port)) return file_port;
    return 7442;
}

tr_cli_http_err_t tr_cli_local_http(uint16_t port, const char *method, const char *path,
                                    const char *json_body, int timeout_ms,
                                    int *http_status_out, char **body_out, size_t *body_len_out) {
    if (http_status_out) *http_status_out = 0;
    if (body_out) *body_out = NULL;
    if (body_len_out) *body_len_out = 0;
    if (!method || !path) return TR_CLI_HTTP_ERROR;

    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return TR_CLI_HTTP_ERROR;

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    if (rc < 0 && errno != EINPROGRESS) {
        int e = errno;
        close(fd);
        return (e == ECONNREFUSED || e == ENOENT) ? TR_CLI_HTTP_NOT_RUNNING : TR_CLI_HTTP_ERROR;
    }

    int conn_timeout = timeout_ms < 500 ? timeout_ms : 500;
    if (conn_timeout <= 0) conn_timeout = 500;
    struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
    int pr = poll(&pfd, 1, conn_timeout);
    if (pr <= 0) {
        close(fd);
        return pr == 0 ? TR_CLI_HTTP_TIMEOUT : TR_CLI_HTTP_ERROR;
    }

    int so_err = 0;
    socklen_t so_len = sizeof(so_err);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &so_len) != 0) {
        close(fd);
        return TR_CLI_HTTP_ERROR;
    }
    if (so_err != 0) {
        close(fd);
        return (so_err == ECONNREFUSED || so_err == ENOENT)
                   ? TR_CLI_HTTP_NOT_RUNNING
                   : TR_CLI_HTTP_ERROR;
    }

    /* Loopback is not trusted by itself: prove the accepted server socket is
     * owned by this user before reading or transmitting the local key. */
    if (!tr_loopback_connected_server_same_user(fd)) {
        close(fd);
        return TR_CLI_HTTP_UNVERIFIED;
    }

    char local_key[TR_LOCAL_KEY_HEX_LEN + 1] = {0};
    char local_hdr[128] = {0};
    if (tr_settings_read_local_key(local_key, sizeof(local_key))) {
        snprintf(local_hdr, sizeof(local_hdr), "%s: %s\r\n", TR_LOCAL_KEY_HEADER, local_key);
    }

    bool need_origin = (strcmp(method, "GET") != 0 && strcmp(method, "HEAD") != 0);
    size_t blen = json_body ? strlen(json_body) : 0;
    size_t req_cap = 512 + blen;
    char *req = (char *)malloc(req_cap);
    if (!req) {
        close(fd);
        return TR_CLI_HTTP_ERROR;
    }

    int rlen = 0;
    if (json_body) {
        rlen = snprintf(req, req_cap,
                        "%s %s HTTP/1.1\r\n"
                        "Host: 127.0.0.1:%u\r\n"
                        "Origin: http://127.0.0.1:%u\r\n"
                        "%s"
                        "Content-Type: application/json\r\n"
                        "Content-Length: %zu\r\n"
                        "Connection: close\r\n\r\n%s",
                        method, path, (unsigned)port, (unsigned)port,
                        local_hdr, blen, json_body);
    } else if (need_origin) {
        rlen = snprintf(req, req_cap,
                        "%s %s HTTP/1.1\r\n"
                        "Host: 127.0.0.1:%u\r\n"
                        "Origin: http://127.0.0.1:%u\r\n"
                        "%s"
                        "Content-Length: 0\r\n"
                        "Connection: close\r\n\r\n",
                        method, path, (unsigned)port, (unsigned)port, local_hdr);
    } else {
        rlen = snprintf(req, req_cap,
                        "%s %s HTTP/1.1\r\n"
                        "Host: 127.0.0.1:%u\r\n"
                        "%s"
                        "Connection: close\r\n\r\n",
                        method, path, (unsigned)port, local_hdr);
    }

    if (rlen <= 0 || (size_t)rlen >= req_cap) {
        free(req);
        close(fd);
        return TR_CLI_HTTP_ERROR;
    }

    int64_t deadline = cli_now_ms() + (timeout_ms > 0 ? timeout_ms : 3000);
    size_t sent = 0;
    while (sent < (size_t)rlen) {
        int64_t rem = deadline - cli_now_ms();
        if (rem <= 0) {
            free(req);
            close(fd);
            return TR_CLI_HTTP_TIMEOUT;
        }
        pfd.events = POLLOUT;
        pr = poll(&pfd, 1, (int)rem);
        if (pr <= 0) {
            free(req);
            close(fd);
            return pr == 0 ? TR_CLI_HTTP_TIMEOUT : TR_CLI_HTTP_ERROR;
        }
        ssize_t n = send(fd, req + sent, (size_t)rlen - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            free(req);
            close(fd);
            return TR_CLI_HTTP_ERROR;
        }
        sent += (size_t)n;
    }
    free(req);

    /* Access state can exceed the old 64 KiB fixed response buffer (a full
     * 64-device registry with maximum-length escaped fields is well over
     * 100 KiB). Grow the bounded buffer as needed instead of truncating or
     * failing on valid, larger local admin responses. */
    size_t cap = TR_CLI_HTTP_INITIAL_RESPONSE_CAP;
    char *buf = (char *)malloc(cap);
    if (!buf) {
        close(fd);
        return TR_CLI_HTTP_ERROR;
    }

    size_t total = 0;
    bool timed_out = false;
    bool too_large = false;
    for (;;) {
        if (total + 1 >= cap) {
            if (cap >= TR_CLI_HTTP_MAX_RESPONSE_CAP) {
                too_large = true;
                break;
            }
            size_t next = cap * 2;
            if (next > TR_CLI_HTTP_MAX_RESPONSE_CAP) next = TR_CLI_HTTP_MAX_RESPONSE_CAP;
            char *grown = (char *)realloc(buf, next);
            if (!grown) {
                cli_wipe_http(buf, cap);
                free(buf);
                close(fd);
                return TR_CLI_HTTP_ERROR;
            }
            buf = grown;
            cap = next;
        }
        int64_t rem = deadline - cli_now_ms();
        if (rem <= 0) {
            timed_out = true;
            break;
        }
        pfd.events = POLLIN;
        pr = poll(&pfd, 1, (int)rem);
        if (pr == 0) {
            timed_out = true;
            break;
        }
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        ssize_t n = recv(fd, buf + total, cap - 1 - total, 0);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            break;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    close(fd);
    if (too_large) {
        cli_wipe_http(buf, cap);
        free(buf);
        return TR_CLI_HTTP_TOO_LARGE;
    }
    buf[total] = '\0';

    if (timed_out) {
        cli_wipe_http(buf, cap);
        free(buf);
        return TR_CLI_HTTP_TIMEOUT;
    }
    if (strncmp(buf, "HTTP/1.", 7) != 0) {
        cli_wipe_http(buf, cap);
        free(buf);
        return TR_CLI_HTTP_ERROR;
    }
    const char *sp = strchr(buf, ' ');
    int status = sp ? atoi(sp + 1) : 0;
    const char *sep = strstr(buf, "\r\n\r\n");
    if (status <= 0 || !sep) {
        cli_wipe_http(buf, cap);
        free(buf);
        return TR_CLI_HTTP_ERROR;
    }
    const char *body = sep + 4;
    size_t body_len = total - (size_t)(body - buf);

    if (http_status_out) *http_status_out = status;
    if (body_out) {
        char *copy = (char *)malloc(body_len + 1);
        if (!copy) {
            cli_wipe_http(buf, cap);
            free(buf);
            return TR_CLI_HTTP_ERROR;
        }
        memcpy(copy, body, body_len);
        copy[body_len] = '\0';
        *body_out = copy;
    }
    if (body_len_out) *body_len_out = body_len;
    /* The raw local admin response is not needed once copied; in particular,
     * a device-create response contains the one-time raw cookie value. */
    cli_wipe_http(buf, cap);
    free(buf);
    return TR_CLI_HTTP_OK;
}

tr_jv_t *tr_cli_fetch_status(uint16_t port, tr_cli_http_err_t *err_out) {
    int status = 0;
    char *body = NULL;
    size_t body_len = 0;
    tr_cli_http_err_t err = tr_cli_local_http(port, "GET", "/api/status", NULL, 3000,
                                              &status, &body, &body_len);
    if (err_out) *err_out = err;
    if (err != TR_CLI_HTTP_OK || status != 200 || !body) {
        if (body && body_len > 0) cli_wipe_http(body, body_len);
        free(body);
        if (err == TR_CLI_HTTP_OK && err_out) *err_out = TR_CLI_HTTP_ERROR;
        return NULL;
    }
    tr_jv_t *root = tr_json_parse(body, body_len);
    if (body && body_len > 0) cli_wipe_http(body, body_len);
    free(body);
    if (!root || !tr_jv_is_obj(root)) {
        tr_json_free(root);
        if (err_out) *err_out = TR_CLI_HTTP_ERROR;
        return NULL;
    }
    return root;
}

bool tr_cli_extract_error(const char *body, size_t body_len, char *out, size_t cap) {
    if (out && cap > 0) out[0] = '\0';
    if (!body || body_len == 0 || !out || cap == 0) return false;
    tr_jv_t *root = tr_json_parse(body, body_len);
    bool found = false;
    if (tr_jv_is_obj(root)) {
        const char *err = tr_jv_str(tr_jv_get(root, "error"), NULL);
        if (err && err[0]) {
            snprintf(out, cap, "%s", err);
            found = true;
        }
    }
    tr_json_free(root);
    return found;
}

void tr_cli_print_direct_details(const tr_jv_t *direct) {
    if (!tr_jv_is_obj(direct)) return;
    const char *durl = tr_jv_str(tr_jv_get(direct, "url"), "");
    if (durl[0]) printf("Direct URL: %s\n", durl);
    const tr_jv_t *tls = tr_jv_get(direct, "tls");
    if (!tr_jv_is_obj(tls)) tls = direct;
    const char *sha = tr_jv_str(tr_jv_get(tls, "certSha256"), "");
    if (!sha[0]) sha = tr_jv_str(tr_jv_get(tls, "sha256"), "");
    if (!sha[0]) return;
    const char *display = tr_jv_str(tr_jv_get(tls, "sha256Display"), "");
    if (!display[0]) display = sha;
    const char *code = tr_jv_str(tr_jv_get(tls, "shortCode"), "");
    const char *not_after = tr_jv_str(tr_jv_get(tls, "notAfter"), "");
    const char *path = tr_jv_str(tr_jv_get(tls, "certPath"), "");
    printf("Certificate: self-signed; SHA-256 %s; code %s; valid until %s\n",
           display, code[0] ? code : "(unknown)",
           not_after[0] ? not_after : "(unknown)");
    if (path[0]) printf("Certificate path: %s\n", path);
}

void tr_cli_print_status_summary(const tr_jv_t *status) {
    if (!status) return;
    const char *url = tr_jv_str(tr_jv_get(status, "url"), "");
    const char *net_err = tr_jv_str(tr_jv_get(status, "networkError"), "");
    const tr_jv_t *direct = tr_jv_get(status, "direct");
    bool direct_enabled = tr_jv_bool(tr_jv_get(direct, "enabled"), false);
    int64_t direct_port = tr_jv_i64(tr_jv_get(direct, "port"), TR_DIRECT_DEFAULT_PORT);
    const tr_jv_t *displays = tr_jv_get(status, "displays");
    size_t disp_count = tr_jv_is_arr(displays) ? tr_jv_len(displays) : 0;

    printf("Status:     Running\n");
    printf("URL:        %s\n", url[0] ? url : "(unavailable)");
    if (direct_enabled) {
        printf("Direct:     enabled (port %lld)\n", (long long)direct_port);
        tr_cli_print_direct_details(direct);
    } else {
        printf("Direct:     disabled\n");
    }
    if (disp_count > 0) {
        printf("Displays:   %zu\n", disp_count);
    } else {
        printf("Displays:   none\n");
    }
    if (net_err[0]) {
        printf("NetworkError: %s\n", net_err);
    }
}
