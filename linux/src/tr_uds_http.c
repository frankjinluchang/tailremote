#include "tr_uds_http.h"
#include "tr_settings.h"

#include <errno.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define TR_UDS_HTTP_INITIAL_RESPONSE_CAP (64u * 1024u)
#define TR_UDS_HTTP_MAX_RESPONSE_CAP (512u * 1024u)
#define TR_UDS_HTTP_MAX_BODY (1024u * 1024u)

static void wipe(void *ptr, size_t len) {
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len--) *p++ = 0;
}

static _Thread_local char g_last_error[384];

static void set_last_error(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g_last_error, sizeof(g_last_error), fmt, ap);
    va_end(ap);
}

const char *tr_uds_http_last_error(void) {
    return g_last_error;
}

static int64_t now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
}

static tr_uds_http_err_t map_connect_errno(int e) {
    if (e == ENOENT || e == ECONNREFUSED) return TR_UDS_HTTP_NOT_RUNNING;
    if (e == EACCES || e == EPERM) return TR_UDS_HTTP_PERMISSION_DENIED;
    if (e == ETIMEDOUT) return TR_UDS_HTTP_TIMEOUT;
    return TR_UDS_HTTP_ERROR;
}

static tr_uds_http_err_t connect_admin(uint16_t port, int *fd_out, int64_t deadline) {
    *fd_out = -1;
    char path[TR_ADMIN_SOCKET_SUN_PATH_MAX];
    const char *override = getenv("TAILREMOTE_ADMIN_SOCKET");
    if (!tr_settings_admin_socket_path(port, path, sizeof(path))) {
        if (override && override[0]) {
            set_last_error("TAILREMOTE_ADMIN_SOCKET override is invalid: it must be an "
                           "absolute path inside a parent directory, without relative "
                           "components, and fit within the %d-byte local socket path limit",
                           TR_ADMIN_SOCKET_SUN_PATH_MAX - 1);
        }
        return TR_UDS_HTTP_ERROR;
    }
    if (override && override[0]) {
        /* Defense in depth: the host refuses an override outside a private
         * 0700 parent, but a client must also refuse it before connecting so
         * a malicious environment cannot redirect local admin requests into an
         * attacker-writable directory. Every checked ancestor is owned by the
         * current user or root (the filesystem root is always trusted) and not
         * writable by other users, so no other local user can replace a
         * checked component between this validation and connect(). */
        char verr[256];
        if (!tr_settings_validate_admin_socket_override(path, verr, sizeof(verr))) {
            set_last_error("%s", verr[0] ? verr : "TAILREMOTE_ADMIN_SOCKET override is not private");
            return TR_UDS_HTTP_INSECURE_OVERRIDE;
        }
    }

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return TR_UDS_HTTP_ERROR;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path, strlen(path) + 1);

    int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    if (rc < 0 && errno == EINPROGRESS) {
        int64_t rem = deadline - now_ms();
        if (rem <= 0) {
            close(fd);
            return TR_UDS_HTTP_TIMEOUT;
        }
        int conn_timeout = rem > 1000 ? 1000 : (int)rem;
        struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
        int pr;
        do {
            pr = poll(&pfd, 1, conn_timeout);
        } while (pr < 0 && errno == EINTR);
        if (pr == 0) {
            close(fd);
            return TR_UDS_HTTP_TIMEOUT;
        }
        if (pr < 0) {
            close(fd);
            return TR_UDS_HTTP_ERROR;
        }
        int so_err = 0;
        socklen_t slen = sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0) {
            close(fd);
            return TR_UDS_HTTP_ERROR;
        }
        if (so_err != 0) {
            close(fd);
            return map_connect_errno(so_err);
        }
    } else if (rc < 0) {
        int e = errno;
        close(fd);
        return map_connect_errno(e);
    }
    *fd_out = fd;
    return TR_UDS_HTTP_OK;
}

tr_uds_http_err_t tr_uds_http_request(uint16_t port, const char *method, const char *path,
                                      const char *json_body, int timeout_ms,
                                      int *http_status_out, char **body_out,
                                      size_t *body_len_out) {
    if (http_status_out) *http_status_out = 0;
    if (body_out) *body_out = NULL;
    if (body_len_out) *body_len_out = 0;
    g_last_error[0] = '\0';
    if (!method || !method[0] || !path || !path[0]) return TR_UDS_HTTP_ERROR;
    if (json_body && json_body[0] && strlen(json_body) > TR_UDS_HTTP_MAX_BODY)
        return TR_UDS_HTTP_ERROR;
    if (timeout_ms <= 0) timeout_ms = 3000;
    int64_t deadline = now_ms() + timeout_ms;

    int fd = -1;
    tr_uds_http_err_t err = connect_admin(port, &fd, deadline);
    if (err != TR_UDS_HTTP_OK) return err;

    size_t blen = json_body ? strlen(json_body) : 0;
    bool send_body = json_body != NULL;
    bool need_content_length = send_body ||
                               (strcmp(method, "GET") != 0 && strcmp(method, "HEAD") != 0);
    char content_len[64] = "";
    if (need_content_length) snprintf(content_len, sizeof(content_len), "%zu", blen);
    size_t req_cap = 512 + blen;
    char *req = (char *)malloc(req_cap);
    if (!req) {
        close(fd);
        return TR_UDS_HTTP_ERROR;
    }
    int rlen;
    if (send_body) {
        rlen = snprintf(req, req_cap,
                        "%s %s HTTP/1.1\r\n"
                        "Host: localhost\r\n"
                        "Content-Type: application/json\r\n"
                        "Content-Length: %s\r\n"
                        "Connection: close\r\n\r\n%s",
                        method, path, content_len, json_body);
    } else if (need_content_length) {
        rlen = snprintf(req, req_cap,
                        "%s %s HTTP/1.1\r\n"
                        "Host: localhost\r\n"
                        "Content-Length: %s\r\n"
                        "Connection: close\r\n\r\n",
                        method, path, content_len);
    } else {
        rlen = snprintf(req, req_cap,
                        "%s %s HTTP/1.1\r\n"
                        "Host: localhost\r\n"
                        "Connection: close\r\n\r\n",
                        method, path);
    }
    if (rlen <= 0 || (size_t)rlen >= req_cap) {
        wipe(req, req_cap);
        free(req);
        close(fd);
        return TR_UDS_HTTP_ERROR;
    }

    size_t sent = 0;
    struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
    while (sent < (size_t)rlen) {
        int64_t rem = deadline - now_ms();
        if (rem <= 0) {
            wipe(req, req_cap);
            free(req);
            close(fd);
            return TR_UDS_HTTP_TIMEOUT;
        }
        pfd.events = POLLOUT;
        int pr;
        do {
            pr = poll(&pfd, 1, (int)rem);
        } while (pr < 0 && errno == EINTR);
        if (pr == 0) {
            wipe(req, req_cap);
            free(req);
            close(fd);
            return TR_UDS_HTTP_TIMEOUT;
        }
        if (pr < 0) {
            wipe(req, req_cap);
            free(req);
            close(fd);
            return TR_UDS_HTTP_ERROR;
        }
        ssize_t n = send(fd, req + sent, (size_t)rlen - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            wipe(req, req_cap);
            free(req);
            close(fd);
            return TR_UDS_HTTP_ERROR;
        }
        if (n == 0) {
            wipe(req, req_cap);
            free(req);
            close(fd);
            return TR_UDS_HTTP_ERROR;
        }
        sent += (size_t)n;
    }
    wipe(req, req_cap);
    free(req);

    size_t cap = TR_UDS_HTTP_INITIAL_RESPONSE_CAP;
    char *buf = (char *)malloc(cap);
    if (!buf) {
        close(fd);
        return TR_UDS_HTTP_ERROR;
    }
    size_t total = 0;
    bool timed_out = false;
    bool too_large = false;
    for (;;) {
        if (total + 1 >= cap) {
            if (cap >= TR_UDS_HTTP_MAX_RESPONSE_CAP) {
                too_large = true;
                break;
            }
            size_t next = cap * 2;
            if (next > TR_UDS_HTTP_MAX_RESPONSE_CAP) next = TR_UDS_HTTP_MAX_RESPONSE_CAP;
            char *grown = (char *)realloc(buf, next);
            if (!grown) {
                wipe(buf, cap);
                free(buf);
                close(fd);
                return TR_UDS_HTTP_ERROR;
            }
            buf = grown;
            cap = next;
        }
        int64_t rem = deadline - now_ms();
        if (rem <= 0) {
            timed_out = true;
            break;
        }
        pfd.events = POLLIN;
        int pr;
        do {
            pr = poll(&pfd, 1, (int)rem);
        } while (pr < 0 && errno == EINTR);
        if (pr == 0) {
            timed_out = true;
            break;
        }
        if (pr < 0) break;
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
        wipe(buf, cap);
        free(buf);
        return TR_UDS_HTTP_TOO_LARGE;
    }
    buf[total] = '\0';
    if (timed_out) {
        wipe(buf, cap);
        free(buf);
        return TR_UDS_HTTP_TIMEOUT;
    }
    if (strncmp(buf, "HTTP/1.", 7) != 0) {
        wipe(buf, cap);
        free(buf);
        return TR_UDS_HTTP_ERROR;
    }
    const char *sp = strchr(buf, ' ');
    int status = sp ? atoi(sp + 1) : 0;
    const char *sep = strstr(buf, "\r\n\r\n");
    if (status <= 0 || !sep) {
        wipe(buf, cap);
        free(buf);
        return TR_UDS_HTTP_ERROR;
    }
    const char *body = sep + 4;
    size_t body_len = total - (size_t)(body - buf);
    char *copy = (char *)malloc(body_len + 1);
    if (!copy) {
        wipe(buf, cap);
        free(buf);
        return TR_UDS_HTTP_ERROR;
    }
    memcpy(copy, body, body_len);
    copy[body_len] = '\0';
    wipe(buf, cap);
    free(buf);
    if (http_status_out) *http_status_out = status;
    if (body_len_out) *body_len_out = body_len;
    if (body_out) *body_out = copy;
    else {
        wipe(copy, body_len);
        free(copy);
    }
    return TR_UDS_HTTP_OK;
}
