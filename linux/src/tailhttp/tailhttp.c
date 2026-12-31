#include "tailhttp_request_internal.h"
#include <limits.h>
#include <openssl/ssl.h>
#include <sys/stat.h>
#include <sys/un.h>
typedef struct {
    char *buf;
    size_t len;
    size_t cap;
    bool overflow;
} body_accum_t;

static bool accum_chunk(const uint8_t *data, size_t len, void *userdata) {
    body_accum_t *a = (body_accum_t *)userdata;
    if (a->len + len > TAILHTTP_MAX_BODY_BYTES) {
        a->overflow = true;
        return false;
    }
    if (a->len + len + 1 > a->cap) {
        size_t ncap = a->cap ? a->cap * 2 : 4096;
        while (ncap < a->len + len + 1) ncap *= 2;
        if (ncap > TAILHTTP_MAX_BODY_BYTES + 1) ncap = TAILHTTP_MAX_BODY_BYTES + 1;
        char *nb = (char *)realloc(a->buf, ncap);
        if (!nb) {
            a->overflow = true;
            return false;
        }
        a->buf = nb;
        a->cap = ncap;
    }
    memcpy(a->buf + a->len, data, len);
    a->len += len;
    a->buf[a->len] = '\0';
    return true;
}

static int wait_for_request_bytes(tailhttp_conn_t *conn, int timeout_ms) {
    if (conn->rx_pos < conn->rx_len) return 1;
    ssize_t n = tailhttp_recv_interruptible(conn, conn->rx_buf, conn->rx_cap, timeout_ms);
    if (n > 0) {
        conn->rx_pos = 0;
        conn->rx_len = (size_t)n;
        return 1;
    }
    return 0;
}

static void *conn_worker(void *arg) {
    tailhttp_conn_t *conn = (tailhttp_conn_t *)arg;
    tailhttp_server_t *srv = conn->srv;

    sigset_t pipe_mask;
    sigemptyset(&pipe_mask);
    sigaddset(&pipe_mask, SIGPIPE);
    pthread_sigmask(SIG_BLOCK, &pipe_mask, NULL);

    struct timeval tv = { .tv_sec = 30, .tv_usec = 0 };
    setsockopt(conn->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(conn->fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#ifdef SO_NOSIGPIPE
    int one = 1;
    setsockopt(conn->fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    if (!srv->unix_mode) {
        int nodelay = 1;
        setsockopt(conn->fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
    }

    int req_count = 0;
    if (!srv->unix_mode && srv->tls && !tailhttp_negotiate(conn)) goto finish;
    while (atomic_load_explicit(&srv->running, memory_order_relaxed)) {
        if (conn->rx_pos >= conn->rx_len) {
            int idle_ms = (req_count == 0) ? TAILHTTP_INITIAL_IDLE_MS : TAILHTTP_KEEPALIVE_IDLE_MS;
            if (wait_for_request_bytes(conn, idle_ms) <= 0) {
                break;
            }
        }

        conn->content_length = -1;
        conn->chunked = false;
        conn->response_sent = false;
        conn->keep_alive = false;
        conn->body_complete = true;
        conn->send_failed = false;
        conn->is_head = false;

        tailhttp_req_t req;
        parse_status_t ps = tailhttp_parse_request_head(conn, &req);
        if (ps == PARSE_EOF) {
            break;
        }
        if (ps == PARSE_BAD_REQUEST) {
            conn->keep_alive = false;
            tailhttp_send_error(conn, 400, "Bad request", NULL, false);
            break;
        }
        if (ps == PARSE_HEADER_TOO_LARGE) {
            conn->keep_alive = false;
            tailhttp_send_error(conn, 431, "Request header fields too large", NULL, false);
            break;
        }

        req.is_tls = conn->ssl != NULL;
        req_count++;
        bool streaming = srv->is_streaming && srv->is_streaming(&req, srv->userdata);
        bool body_ok = true;
        if (!streaming && (req.chunked || req.content_length > 0)) {
            if (!req.chunked && req.content_length > TAILHTTP_MAX_BODY_BYTES) {
                conn->keep_alive = false;
                tailhttp_send_error(conn, 413, "Payload too large", NULL, false);
                body_ok = false;
            } else {
                body_accum_t acc = {0};
                if (tailhttp_stream_body(conn, accum_chunk, &acc) != 0) {
                    free(acc.buf);
                    conn->keep_alive = false;
                    tailhttp_send_error(conn, acc.overflow ? 413 : 400,
                                        acc.overflow ? "Payload too large" : "Invalid request body",
                                        NULL, false);
                    body_ok = false;
                } else {
                    req.body = acc.buf;
                    req.body_len = acc.len;
                }
            }
        }
        if (body_ok && srv->on_request) {
            srv->on_request(conn, &req, srv->userdata);
            if (!conn->response_sent) {
                conn->keep_alive = false;
                tailhttp_send_error(conn, 404, "Not found", NULL, false);
            }
        }
        tailhttp_free_req(&req);

        if (!body_ok || !conn->keep_alive || !conn->body_complete || conn->send_failed) {
            break;
        }
    }

finish:
    if (conn->ssl) {
        if (conn->response_sent && !conn->send_failed) SSL_shutdown(conn->ssl);
        SSL_free(conn->ssl);
    } else if (!conn->body_complete && conn->response_sent && !conn->send_failed) {
        shutdown(conn->fd, SHUT_WR);
    }
    close(conn->fd);
    free(conn->rx_buf);
    free(conn);
    atomic_fetch_sub(&srv->active_conns, 1);
    return NULL;
}

static void *accept_loop(void *arg) {
    tailhttp_server_t *srv = (tailhttp_server_t *)arg;
    struct pollfd pfds[2];
    pfds[0].fd = srv->listen_fd;
    pfds[0].events = POLLIN;
    pfds[1].fd = srv->wake_pipe[0];
    pfds[1].events = POLLIN;

    while (atomic_load(&srv->running)) {
        int rc = poll(pfds, 2, 500);
        if (rc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (rc == 0) continue;
        if (pfds[1].revents & POLLIN) {
            char drain[16];
            ssize_t ign = read(srv->wake_pipe[0], drain, sizeof(drain));
            (void)ign;
            if (!atomic_load(&srv->running)) break;
        }
        if (pfds[0].revents & POLLIN) {
            struct sockaddr_storage ss;
            socklen_t slen = sizeof(ss);
            int cfd = accept(srv->listen_fd, (struct sockaddr *)&ss, &slen);
            if (cfd < 0) continue;

            uid_t peer_uid = (uid_t)-1;
            if (srv->unix_mode) {
                struct ucred cred;
                socklen_t clen = sizeof(cred);
                if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0 ||
                    clen != sizeof(cred) || cred.uid != geteuid()) {
                    close(cfd);
                    continue;
                }
                peer_uid = cred.uid;
            }

            if (atomic_load(&srv->active_conns) >= TAILHTTP_MAX_CONNS) {
                close(cfd);
                continue;
            }

            tailhttp_conn_t *conn = (tailhttp_conn_t *)calloc(1, sizeof(*conn));
            if (!conn) {
                close(cfd);
                continue;
            }
            conn->fd = cfd;
            conn->srv = srv;
            conn->peer_uid = peer_uid;
            conn->rx_cap = 16384;
            conn->rx_buf = (uint8_t *)malloc(conn->rx_cap);
            if (!conn->rx_buf) {
                close(cfd);
                free(conn);
                continue;
            }
            if (srv->unix_mode) {
                snprintf(conn->peer_ip, sizeof(conn->peer_ip), "unix");
                conn->peer_port = 0;
            } else if (ss.ss_family == AF_INET) {
                struct sockaddr_in *s4 = (struct sockaddr_in *)&ss;
                inet_ntop(AF_INET, &s4->sin_addr, conn->peer_ip, sizeof(conn->peer_ip));
                conn->peer_port = ntohs(s4->sin_port);
            } else if (ss.ss_family == AF_INET6) {
                struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&ss;
                inet_ntop(AF_INET6, &s6->sin6_addr, conn->peer_ip, sizeof(conn->peer_ip));
                conn->peer_port = ntohs(s6->sin6_port);
            }

            atomic_fetch_add(&srv->active_conns, 1);
            pthread_t th;
            pthread_attr_t attr;
            pthread_attr_init(&attr);
            pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
            size_t stack_sz = 0;
            size_t min_stack = 512 * 1024;
#ifdef PTHREAD_STACK_MIN
            long pmin = PTHREAD_STACK_MIN;
            if (pmin > 0 && (size_t)pmin > min_stack) min_stack = (size_t)pmin;
#endif
            if (pthread_attr_getstacksize(&attr, &stack_sz) == 0 && stack_sz < min_stack) {
                (void)pthread_attr_setstacksize(&attr, min_stack);
            }
            if (pthread_create(&th, &attr, conn_worker, conn) != 0) {
                atomic_fetch_sub(&srv->active_conns, 1);
                close(cfd);
                free(conn->rx_buf);
                free(conn);
            }
            pthread_attr_destroy(&attr);
        }
    }
    return NULL;
}

tailhttp_server_t *tailhttp_create(const tailhttp_config_t *cfg) {
    if (!cfg || !cfg->on_request) return NULL;
    tailhttp_server_t *srv = (tailhttp_server_t *)calloc(1, sizeof(*srv));
    if (!srv) return NULL;
    snprintf(srv->bind_addr, sizeof(srv->bind_addr), "%s",
             (cfg->bind_addr && cfg->bind_addr[0]) ? cfg->bind_addr : "127.0.0.1");
    srv->port = cfg->port;
    srv->tls = cfg->tls;
    srv->channel = cfg->channel;
    srv->unix_mode = cfg->unix_socket_path != NULL && cfg->unix_socket_path[0] != '\0';
    if (srv->unix_mode) {
        size_t path_len = strlen(cfg->unix_socket_path);
        if (path_len < sizeof(srv->unix_path)) {
            memcpy(srv->unix_path, cfg->unix_socket_path, path_len + 1);
        } else {
            srv->unix_path[0] = '\0';
        }
    }
    srv->listen_fd = -1;
    srv->wake_pipe[0] = -1;
    srv->wake_pipe[1] = -1;
    srv->on_request = cfg->on_request;
    srv->is_streaming = cfg->is_streaming;
    srv->userdata = cfg->userdata;
    atomic_init(&srv->running, false);
    atomic_init(&srv->active_conns, 0);
    return srv;
}

static void reset_wake_pipe(tailhttp_server_t *srv) {
    if (srv->wake_pipe[0] >= 0) {
        close(srv->wake_pipe[0]);
        srv->wake_pipe[0] = -1;
    }
    if (srv->wake_pipe[1] >= 0) {
        close(srv->wake_pipe[1]);
        srv->wake_pipe[1] = -1;
    }
}

static bool unix_parent_is_private(const char *path) {
    char parent[sizeof(((tailhttp_server_t *)0)->unix_path)];
    int n = snprintf(parent, sizeof(parent), "%s", path);
    if (n <= 0 || (size_t)n >= sizeof(parent)) return false;
    char *slash = strrchr(parent, '/');
    if (!slash || slash == parent) return false;
    *slash = '\0';
    struct stat st;
    if (lstat(parent, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != geteuid()) {
        return false;
    }
    /* Only the current user may add or remove entries in this directory. */
    return (st.st_mode & (S_IWGRP | S_IWOTH)) == 0;
}

static void cleanup_unix_path(tailhttp_server_t *srv) {
    if (!srv->unix_mode || !srv->unix_bound) return;
    bool may_unlink = false;
    struct stat st;
    if (lstat(srv->unix_path, &st) == 0) {
        if (S_ISSOCK(st.st_mode) && st.st_uid == geteuid()) {
            if (srv->unix_identity_known) {
                may_unlink = st.st_dev == srv->unix_dev && st.st_ino == srv->unix_ino;
            } else {
                /* bind() succeeded but the first lstat() failed. Removing the
                 * just-bound path is safe only when no other user can modify
                 * the parent directory. */
                may_unlink = unix_parent_is_private(srv->unix_path);
            }
        }
    } else if (errno != ENOENT && unix_parent_is_private(srv->unix_path)) {
        /* The path cannot be inspected, but in a private parent no other user
         * can have replaced the entry created by our successful bind(). */
        may_unlink = true;
    }
    if (may_unlink) (void)unlink(srv->unix_path);
    srv->unix_bound = false;
    srv->unix_identity_known = false;
}

int tailhttp_start(tailhttp_server_t *srv) {
    if (!srv || srv->started) return -1;
    if (srv->unix_mode) {
        if (srv->tls || srv->channel != TAILHTTP_CHANNEL_ADMIN_UNIX) return -1;
        size_t path_len = strlen(srv->unix_path);
        if (path_len == 0 || path_len >= sizeof(srv->unix_path) || srv->unix_path[0] != '/') {
            return -1;
        }
    } else {
        if (srv->channel != TAILHTTP_CHANNEL_TCP) return -1;
        /* Fail closed: a listener without TLS must never bind a non-loopback
         * address. Remote access is HTTPS-only. */
        if (!srv->tls) {
            struct in_addr bind_addr;
            if (inet_pton(AF_INET, srv->bind_addr, &bind_addr) != 1 ||
                (ntohl(bind_addr.s_addr) & 0xFF000000u) != 0x7F000000u) {
                return -1;
            }
        }
    }
    if (pipe(srv->wake_pipe) != 0) return -1;
    srv->unix_bound = false;
    srv->unix_identity_known = false;

    int fd = -1;
    if (srv->unix_mode) {
        fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) goto fail;
        struct sockaddr_un addr;
        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        memcpy(addr.sun_path, srv->unix_path, strlen(srv->unix_path) + 1);
        if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) goto fail;
        /* From here the path belongs to this bind(); cleanup_unix_path() must
         * remove it if any later setup or verification step fails. */
        srv->unix_bound = true;

        struct stat st1;
        if (lstat(srv->unix_path, &st1) != 0) {
            if (errno == ENOENT) srv->unix_bound = false;
            goto fail;
        }
        if (!S_ISSOCK(st1.st_mode) || st1.st_uid != geteuid()) {
            /* The path was replaced after bind; never unlink someone else's file. */
            srv->unix_bound = false;
            goto fail;
        }
        srv->unix_dev = st1.st_dev;
        srv->unix_ino = st1.st_ino;
        srv->unix_identity_known = true;
        if (listen(fd, 64) != 0) goto fail;
        if (chmod(srv->unix_path, 0600) != 0) goto fail;
        struct stat st2;
        if (lstat(srv->unix_path, &st2) != 0 || !S_ISSOCK(st2.st_mode) ||
            st2.st_uid != geteuid() || (st2.st_mode & 0777) != 0600 ||
            st2.st_dev != st1.st_dev || st2.st_ino != st1.st_ino) {
            goto fail;
        }
    } else {
        fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) goto fail;

        int opt = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_port = htons(srv->port);
        if (inet_pton(AF_INET, srv->bind_addr, &addr.sin_addr) != 1) {
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        }

        if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(fd, 64) != 0) goto fail;

        socklen_t alen = sizeof(addr);
        if (getsockname(fd, (struct sockaddr *)&addr, &alen) == 0) {
            srv->port = ntohs(addr.sin_port);
        }
    }

    srv->listen_fd = fd;
    atomic_store(&srv->running, true);
    if (pthread_create(&srv->accept_thread, NULL, accept_loop, srv) != 0) {
        atomic_store(&srv->running, false);
        close(fd);
        srv->listen_fd = -1;
        cleanup_unix_path(srv);
        reset_wake_pipe(srv);
        return -1;
    }
    srv->started = true;
    return 0;

fail:
    if (fd >= 0) close(fd);
    cleanup_unix_path(srv);
    reset_wake_pipe(srv);
    return -1;
}

void tailhttp_stop(tailhttp_server_t *srv) {
    if (!srv || !srv->started) return;
    atomic_store(&srv->running, false);
    if (srv->wake_pipe[1] >= 0) {
        char b = 1;
        ssize_t ign = write(srv->wake_pipe[1], &b, 1);
        (void)ign;
    }
    pthread_join(srv->accept_thread, NULL);
    while (atomic_load(&srv->active_conns) > 0) {
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 5000000L };
        nanosleep(&ts, NULL);
    }
    srv->started = false;
    if (srv->listen_fd >= 0) {
        close(srv->listen_fd);
        srv->listen_fd = -1;
    }
    cleanup_unix_path(srv);
    reset_wake_pipe(srv);
}

void tailhttp_destroy(tailhttp_server_t *srv) {
    if (!srv) return;
    tailhttp_stop(srv);
    free(srv);
}

uint16_t tailhttp_port(const tailhttp_server_t *srv) {
    return srv ? srv->port : 0;
}
