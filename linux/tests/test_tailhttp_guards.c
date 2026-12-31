#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "tailhttp/tailhttp.h"
#include "tailhttp/tailhttp_internal.h"
#include "transfer_pacer.h"

#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <openssl/ssl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static int g_fail_lstat_count;

/* Test-only fault injection for the post-bind lstat() window. All other calls
 * are forwarded to libc; the fail count is zero outside the specific test. */
int lstat(const char *restrict path, struct stat *restrict st) {
    static int (*real_lstat)(const char *restrict, struct stat *restrict);
    if (!real_lstat) {
        real_lstat = (int (*)(const char *restrict, struct stat *restrict))dlsym(
            RTLD_NEXT, "lstat");
        if (!real_lstat) {
            errno = ENOSYS;
            return -1;
        }
    }
    if (g_fail_lstat_count > 0) {
        g_fail_lstat_count--;
        errno = EIO;
        return -1;
    }
    return real_lstat(path, st);
}

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            exit(1);                                                             \
        }                                                                        \
    } while (0)

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL);
}

static size_t drain_fd(int fd, char *buf, size_t cap) {
    size_t total = 0;
    while (total < cap) {
        ssize_t n = recv(fd, buf + total, cap - total, MSG_DONTWAIT);
        if (n <= 0) break;
        total += (size_t)n;
    }
    return total;
}

static void test_suppressed_second_response_after_bytes(void) {
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

    tailhttp_conn_t conn;
    memset(&conn, 0, sizeof(conn));
    conn.fd = sv[0];
    conn.keep_alive = true;
    conn.body_complete = true;

    CHECK(tailhttp_send_bytes(&conn, 200, "text/plain", "hello", 5, NULL) == 0);
    CHECK(conn.response_sent == true);

    /* Any subsequent response attempt must be suppressed without writing bytes. */
    CHECK(tailhttp_send_error(&conn, 404, "Not found", NULL, false) == -1);
    CHECK(tailhttp_send_bytes(&conn, 500, "text/plain", "boom", 4, NULL) == -1);
    CHECK(tailhttp_send_json(&conn, 200, "{}", 2, NULL) == -1);

    char wire[4096];
    size_t got = drain_fd(sv[1], wire, sizeof(wire) - 1);
    wire[got] = '\0';
    CHECK(strstr(wire, "HTTP/1.1 200 OK\r\n") == wire);
    CHECK(strstr(wire, "hello") != NULL);
    CHECK(strstr(wire, "404") == NULL);
    CHECK(strstr(wire, "500") == NULL);
    CHECK(strstr(wire, "boom") == NULL);

    close(sv[0]);
    close(sv[1]);
}

static void test_suppressed_second_response_after_send_failed(void) {
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

    tailhttp_conn_t conn;
    memset(&conn, 0, sizeof(conn));
    conn.fd = sv[0];
    conn.keep_alive = true;
    conn.body_complete = true;
    conn.response_sent = true;
    conn.send_failed = true;

    CHECK(tailhttp_send_error(&conn, 404, "Not found", NULL, false) == -1);
    CHECK(tailhttp_send_bytes(&conn, 200, "text/plain", "ok", 2, NULL) == -1);

    char wire[256];
    CHECK(drain_fd(sv[1], wire, sizeof(wire)) == 0);

    close(sv[0]);
    close(sv[1]);
}

static void test_final_slice_pacing_accounting(void) {
    char tmpl[] = "/tmp/tailhttp-pace-test-XXXXXX";
    int ffd = mkstemp(tmpl);
    CHECK(ffd >= 0);

    const size_t file_sz = 256u * 1024u;
    uint8_t *zeros = (uint8_t *)calloc(1, file_sz);
    CHECK(zeros != NULL);
    size_t off = 0;
    while (off < file_sz) {
        ssize_t w = write(ffd, zeros + off, file_sz - off);
        CHECK(w > 0);
        off += (size_t)w;
    }
    free(zeros);
    close(ffd);

    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    int rcvbuf = 2 * 1024 * 1024;
    setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &rcvbuf, sizeof(rcvbuf));
    setsockopt(sv[1], SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));

    tailhttp_pacer_session_started();
    tailhttp_pacer_note_congestion();
    CHECK(tailhttp_pacer_current_cap_bps() == TR_PACER_INITIAL_BYTES_PER_SEC);

    /* Two back-to-back 256 KiB files (512 KiB total) at 2 MiB/s => ~250ms nominal,
       minus up to 20ms initial burst => >= 200ms when final slices are paced. */
    uint64_t t0 = now_ms();
    for (int i = 0; i < 2; ++i) {
        tailhttp_conn_t conn;
        memset(&conn, 0, sizeof(conn));
        conn.fd = sv[0];
        conn.keep_alive = true;
        conn.body_complete = true;
        CHECK(tailhttp_send_file(&conn, tmpl, "application/octet-stream", NULL) == 0);
        char discard[65536];
        while (drain_fd(sv[1], discard, sizeof(discard)) > 0) {}
    }
    uint64_t elapsed_ms = now_ms() - t0;

    tailhttp_pacer_session_ended();
    unlink(tmpl);
    close(sv[0]);
    close(sv[1]);

    CHECK(elapsed_ms >= 200);
    printf("test_tailhttp_guards: OK (paced 512 KiB elapsed=%llums)\n",
           (unsigned long long)elapsed_ms);
}

typedef struct {
    const char *file_path;
} head_test_ctx_t;

static void head_test_handler(tailhttp_conn_t *conn, tailhttp_req_t *req, void *userdata) {
    head_test_ctx_t *ctx = (head_test_ctx_t *)userdata;
    if (strcmp(req->path, "/bytes") == 0) {
        tailhttp_send_bytes(conn, 200, "text/plain", "PAYLOAD_BYTES_12345", 19, NULL);
        return;
    }
    if (strcmp(req->path, "/file") == 0) {
        tailhttp_send_file(conn, ctx->file_path, "application/octet-stream", NULL);
        return;
    }
    if (strcmp(req->path, "/no-content") == 0) {
        tailhttp_send_json(conn, 204, "{}", 2, NULL);
        return;
    }
    if (strcmp(req->path, "/early-hints") == 0) {
        CHECK(tailhttp_send_bytes(conn, 103, NULL, NULL, 0,
                                  "Link: </app.js>; rel=preload\r\n") == 0);
        CHECK(tailhttp_send_bytes(conn, 200, "text/plain", "FINAL_BODY", 10, NULL) == 0);
        return;
    }
    tailhttp_send_error(conn, 404, "Not found", NULL, false);
}

static size_t read_until_eof(int fd, char *buf, size_t cap) {
    size_t total = 0;
    while (total < cap) {
        ssize_t n = recv(fd, buf + total, cap - total, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        total += (size_t)n;
    }
    return total;
}

static void assert_pipelined_head_get(uint16_t port, const char *path,
                                      const char *expected_cl, const char *expected_body) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0);
    struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);

    char req[512];
    int rlen = snprintf(req, sizeof(req),
                        "HEAD %s HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n\r\n"
                        "GET %s HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: close\r\n\r\n",
                        path, (unsigned)port, path, (unsigned)port);
    CHECK(rlen > 0 && (size_t)rlen < sizeof(req));
    CHECK(send(fd, req, (size_t)rlen, 0) == rlen);

    char wire[8192];
    size_t got = read_until_eof(fd, wire, sizeof(wire) - 1);
    wire[got] = '\0';
    close(fd);

    /* First response must be 200 OK with exact Content-Length and Connection: keep-alive. */
    CHECK(strncmp(wire, "HTTP/1.1 200 OK\r\n", 17) == 0);
    char *sep1 = strstr(wire, "\r\n\r\n");
    CHECK(sep1 != NULL);
    *sep1 = '\0';
    CHECK(strstr(wire, expected_cl) != NULL);
    CHECK(strstr(wire, "Connection: keep-alive") != NULL);

    /* Immediately after HEAD \r\n\r\n must be the second response status line (no HEAD body). */
    char *resp2 = sep1 + 4;
    CHECK(strncmp(resp2, "HTTP/1.1 200 OK\r\n", 17) == 0);
    char *sep2 = strstr(resp2, "\r\n\r\n");
    CHECK(sep2 != NULL);
    char *body2 = sep2 + 4;
    CHECK(strcmp(body2, expected_body) == 0);
}

static void assert_pipelined_204_get(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0);
    struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);

    char req[512];
    int rlen = snprintf(req, sizeof(req),
                        "GET /no-content HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n\r\n"
                        "GET /bytes HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: close\r\n\r\n",
                        (unsigned)port, (unsigned)port);
    CHECK(rlen > 0 && (size_t)rlen < sizeof(req));
    CHECK(send(fd, req, (size_t)rlen, 0) == rlen);

    char wire[8192];
    size_t got = read_until_eof(fd, wire, sizeof(wire) - 1);
    wire[got] = '\0';
    close(fd);

    CHECK(strncmp(wire, "HTTP/1.1 204 No Content\r\n", 25) == 0);
    char *sep1 = strstr(wire, "\r\n\r\n");
    CHECK(sep1 != NULL);
    *sep1 = '\0';
    CHECK(strstr(wire, "Content-Length:") == NULL);
    CHECK(strstr(wire, "Connection: keep-alive") != NULL);

    /* Immediately after 204 \r\n\r\n must be the second response status line (no "{}" body). */
    char *resp2 = sep1 + 4;
    CHECK(strncmp(resp2, "HTTP/1.1 200 OK\r\n", 17) == 0);
    char *sep2 = strstr(resp2, "\r\n\r\n");
    CHECK(sep2 != NULL);
    CHECK(strcmp(sep2 + 4, "PAYLOAD_BYTES_12345") == 0);
}

static void assert_pipelined_103_200_get(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0);
    struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);

    char req[512];
    int rlen = snprintf(req, sizeof(req),
                        "GET /early-hints HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n\r\n"
                        "GET /bytes HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: close\r\n\r\n",
                        (unsigned)port, (unsigned)port);
    CHECK(rlen > 0 && (size_t)rlen < sizeof(req));
    CHECK(send(fd, req, (size_t)rlen, 0) == rlen);

    char wire[8192];
    size_t got = read_until_eof(fd, wire, sizeof(wire) - 1);
    wire[got] = '\0';
    close(fd);

    CHECK(strncmp(wire, "HTTP/1.1 103 Early Hints\r\n", 26) == 0);
    char *sep1 = strstr(wire, "\r\n\r\n");
    CHECK(sep1 != NULL);
    *sep1 = '\0';
    CHECK(strstr(wire, "Link: </app.js>; rel=preload") != NULL);
    CHECK(strstr(wire, "Content-Length:") == NULL);
    CHECK(strstr(wire, "Connection:") == NULL);

    char *resp2 = sep1 + 4;
    CHECK(strncmp(resp2, "HTTP/1.1 200 OK\r\n", 17) == 0);
    char *sep2 = strstr(resp2, "\r\n\r\n");
    CHECK(sep2 != NULL);
    *sep2 = '\0';
    CHECK(strstr(resp2, "Content-Length: 10\r\n") != NULL);
    CHECK(strstr(resp2, "Connection: keep-alive") != NULL);

    char *body2 = sep2 + 4;
    CHECK(strncmp(body2, "FINAL_BODY", 10) == 0);

    char *resp3 = body2 + 10;
    CHECK(strncmp(resp3, "HTTP/1.1 200 OK\r\n", 17) == 0);
    char *sep3 = strstr(resp3, "\r\n\r\n");
    CHECK(sep3 != NULL);
    CHECK(strcmp(sep3 + 4, "PAYLOAD_BYTES_12345") == 0);
}

static void assert_stop_during_partial_pipelined_request(tailhttp_server_t *srv, uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0);
    struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);

    char req[256];
    int rlen = snprintf(req, sizeof(req),
                        "GET /bytes HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n\r\nG",
                        (unsigned)port);
    CHECK(rlen > 0 && (size_t)rlen < sizeof(req));
    CHECK(send(fd, req, (size_t)rlen, 0) == rlen);

    /* Wait until the first response arrives so the worker is blocked reading the partial "G". */
    char resp[1024];
    size_t got = 0;
    while (got < sizeof(resp) - 1) {
        ssize_t n = recv(fd, resp + got, sizeof(resp) - 1 - got, 0);
        CHECK(n > 0);
        got += (size_t)n;
        resp[got] = '\0';
        if (strstr(resp, "PAYLOAD_BYTES_12345") != NULL) break;
    }

    uint64_t t0 = now_ms();
    tailhttp_stop(srv);
    uint64_t elapsed_ms = now_ms() - t0;
    close(fd);

    CHECK(elapsed_ms < 500);
}

static void test_pipelined_head_and_get(void) {
    char tmpl[] = "/tmp/tailhttp-head-test-XXXXXX";
    int ffd = mkstemp(tmpl);
    CHECK(ffd >= 0);
    const char *file_body = "SENDFILE_BODY_0123456789_ABCDEF";
    size_t flen = strlen(file_body);
    CHECK(write(ffd, file_body, flen) == (ssize_t)flen);
    close(ffd);

    head_test_ctx_t ctx = { .file_path = tmpl };
    tailhttp_config_t cfg = {
        .bind_addr = "127.0.0.1",
        .port = 0,
        .on_request = head_test_handler,
        .is_streaming = NULL,
        .userdata = &ctx,
    };
    tailhttp_server_t *srv = tailhttp_create(&cfg);
    CHECK(srv != NULL);
    CHECK(tailhttp_start(srv) == 0);
    uint16_t port = tailhttp_port(srv);
    CHECK(port > 0);

    assert_pipelined_head_get(port, "/bytes", "Content-Length: 19\r\n", "PAYLOAD_BYTES_12345");
    assert_pipelined_head_get(port, "/file", "Content-Length: 31\r\n", file_body);
    assert_pipelined_204_get(port);
    assert_pipelined_103_200_get(port);
    assert_stop_during_partial_pipelined_request(srv, port);

    tailhttp_destroy(srv);
    unlink(tmpl);
}

static void test_admin_response_header_filter(void) {
    tailhttp_server_t fake;
    memset(&fake, 0, sizeof(fake));
    atomic_init(&fake.running, true);
    fake.channel = TAILHTTP_CHANNEL_ADMIN_UNIX;

    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    tailhttp_conn_t conn;
    memset(&conn, 0, sizeof(conn));
    conn.fd = sv[0];
    conn.srv = &fake;
    conn.keep_alive = true;
    conn.body_complete = true;
    CHECK(tailhttp_send_json(&conn, 200, "{\"ok\":true}", 11,
                             "Set-Cookie: tr_sess=abc; Path=/\r\nX-Extra: 1\r\n") == 0);
    close(sv[0]);
    char wire[4096];
    size_t got = read_until_eof(sv[1], wire, sizeof(wire) - 1);
    wire[got] = '\0';
    close(sv[1]);
    CHECK(strncmp(wire, "HTTP/1.1 200 OK\r\n", 17) == 0);
    CHECK(strstr(wire, "Set-Cookie:") == NULL);
    CHECK(strstr(wire, "Cache-Control: no-store\r\n") != NULL);
    CHECK(strstr(wire, "X-Extra: 1\r\n") != NULL);
    CHECK(strstr(wire, "\r\n\r\n{\"ok\":true}") != NULL);

    /* Plain send_bytes (no Cache-Control supplied) gets no-store added too. */
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    memset(&conn, 0, sizeof(conn));
    conn.fd = sv[0];
    conn.srv = &fake;
    conn.keep_alive = true;
    conn.body_complete = true;
    CHECK(tailhttp_send_bytes(&conn, 200, "text/plain", "hi", 2,
                              "Set-Cookie: tr_sess=xyz\r\n") == 0);
    close(sv[0]);
    got = read_until_eof(sv[1], wire, sizeof(wire) - 1);
    wire[got] = '\0';
    close(sv[1]);
    CHECK(strstr(wire, "Set-Cookie:") == NULL);
    CHECK(strstr(wire, "Cache-Control: no-store\r\n") != NULL);

    /* TCP responses keep cookie-setting behavior for approval/session routes. */
    fake.channel = TAILHTTP_CHANNEL_TCP;
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    memset(&conn, 0, sizeof(conn));
    conn.fd = sv[0];
    conn.srv = &fake;
    conn.keep_alive = true;
    conn.body_complete = true;
    CHECK(tailhttp_send_json(&conn, 200, "{}", 2,
                             "Set-Cookie: tr_sess=abc; Path=/\r\n") == 0);
    close(sv[0]);
    got = read_until_eof(sv[1], wire, sizeof(wire) - 1);
    wire[got] = '\0';
    close(sv[1]);
    CHECK(strstr(wire, "Set-Cookie: tr_sess=abc; Path=/\r\n") != NULL);
}

typedef struct {
    tailhttp_channel_t channel;
    uid_t peer_uid;
    char peer_ip[32];
    uint16_t peer_port;
    bool is_tls;
    int calls;
} uds_ctx_t;

static void uds_handler(tailhttp_conn_t *conn, tailhttp_req_t *req, void *userdata) {
    uds_ctx_t *ctx = (uds_ctx_t *)userdata;
    ctx->calls++;
    ctx->channel = req->channel;
    ctx->peer_uid = req->peer_uid;
    snprintf(ctx->peer_ip, sizeof(ctx->peer_ip), "%s", req->peer_ip);
    ctx->peer_port = req->peer_port;
    ctx->is_tls = req->is_tls;
    tailhttp_send_json(conn, 200, "{\"ok\":true}", 11,
                       "Set-Cookie: tr_sess=must-not-leak\r\n");
}

static int connect_unix_socket(const char *path) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(fd >= 0);
    struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    CHECK(strlen(path) < sizeof(addr.sun_path));
    memcpy(addr.sun_path, path, strlen(path) + 1);
    CHECK(connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    return fd;
}

static void test_unix_transport_and_peer_identity(void) {
    char path[] = "/tmp/tailhttp-uds-XXXXXX";
    int tfd = mkstemp(path);
    CHECK(tfd >= 0);
    close(tfd);
    CHECK(unlink(path) == 0);

    uds_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    tailhttp_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.unix_socket_path = path;
    cfg.channel = TAILHTTP_CHANNEL_ADMIN_UNIX;
    cfg.on_request = uds_handler;
    cfg.userdata = &ctx;
    tailhttp_server_t *srv = tailhttp_create(&cfg);
    CHECK(srv != NULL);
    CHECK(tailhttp_start(srv) == 0);
    CHECK(srv->unix_mode);
    CHECK(srv->channel == TAILHTTP_CHANNEL_ADMIN_UNIX);
    CHECK(strcmp(srv->unix_path, path) == 0);

    struct stat st;
    CHECK(lstat(path, &st) == 0);
    CHECK(S_ISSOCK(st.st_mode));
    CHECK(st.st_uid == geteuid());
    CHECK((st.st_mode & 0777) == 0600);

    int fd = connect_unix_socket(path);
    const char req[] =
        "GET /api/status HTTP/1.1\r\n"
        "Host: evil.example\r\n"
        "Origin: http://evil.example\r\n"
        "X-Forwarded-For: 203.0.113.9\r\n"
        "Connection: close\r\n\r\n";
    CHECK(send(fd, req, sizeof(req) - 1, 0) == (ssize_t)(sizeof(req) - 1));
    char wire[4096];
    size_t got = read_until_eof(fd, wire, sizeof(wire) - 1);
    wire[got] = '\0';
    close(fd);
    CHECK(strncmp(wire, "HTTP/1.1 200 OK\r\n", 17) == 0);
    CHECK(strstr(wire, "Set-Cookie:") == NULL);
    CHECK(strstr(wire, "Cache-Control: no-store\r\n") != NULL);
    CHECK(ctx.calls == 1);
    CHECK(ctx.channel == TAILHTTP_CHANNEL_ADMIN_UNIX);
    CHECK(ctx.peer_uid == geteuid());
    CHECK(strcmp(ctx.peer_ip, "unix") == 0);
    CHECK(ctx.peer_port == 0);
    CHECK(!ctx.is_tls);

    tailhttp_stop(srv);
    CHECK(lstat(path, &st) != 0 && errno == ENOENT);
    tailhttp_destroy(srv);
}

static void test_unix_cleanup_respects_identity(void) {
    char path[] = "/tmp/tailhttp-id-XXXXXX";
    int tfd = mkstemp(path);
    CHECK(tfd >= 0);
    close(tfd);
    CHECK(unlink(path) == 0);

    uds_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    tailhttp_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.unix_socket_path = path;
    cfg.channel = TAILHTTP_CHANNEL_ADMIN_UNIX;
    cfg.on_request = uds_handler;
    cfg.userdata = &ctx;
    tailhttp_server_t *srv = tailhttp_create(&cfg);
    CHECK(srv != NULL);
    CHECK(tailhttp_start(srv) == 0);

    /* Same-user replacement: stop must only unlink the inode it created. */
    CHECK(unlink(path) == 0);
    int rfd = open(path, O_CREAT | O_TRUNC | O_WRONLY | O_CLOEXEC, 0600);
    CHECK(rfd >= 0);
    CHECK(write(rfd, "replacement", 11) == 11);
    close(rfd);

    tailhttp_stop(srv);
    tailhttp_destroy(srv);
    struct stat st;
    CHECK(lstat(path, &st) == 0 && S_ISREG(st.st_mode));
    char buf[16] = {0};
    rfd = open(path, O_RDONLY | O_CLOEXEC);
    CHECK(rfd >= 0);
    CHECK(read(rfd, buf, 11) == 11);
    close(rfd);
    CHECK(strcmp(buf, "replacement") == 0);
    CHECK(unlink(path) == 0);
}

static void expect_unix_start_fails(tailhttp_config_t *cfg) {
    tailhttp_server_t *srv = tailhttp_create(cfg);
    CHECK(srv != NULL);
    CHECK(tailhttp_start(srv) != 0);
    tailhttp_destroy(srv);
}

static void test_unix_rejects_invalid_configs(void) {
    char path[] = "/tmp/tailhttp-bad-XXXXXX";
    int tfd = mkstemp(path);
    CHECK(tfd >= 0);
    close(tfd);
    CHECK(unlink(path) == 0);

    tailhttp_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.on_request = uds_handler;

    /* Relative and overlong socket paths fail closed. */
    cfg.unix_socket_path = "relative.sock";
    cfg.channel = TAILHTTP_CHANNEL_ADMIN_UNIX;
    expect_unix_start_fails(&cfg);

    char long_path[256];
    memset(long_path, 'a', sizeof(long_path));
    long_path[0] = '/';
    long_path[sizeof(long_path) - 1] = '\0';
    cfg.unix_socket_path = long_path;
    expect_unix_start_fails(&cfg);

    /* A Unix path without the admin channel, and an admin channel without a
     * Unix path, are both rejected (no TCP admin channel can exist). */
    cfg.unix_socket_path = path;
    cfg.channel = TAILHTTP_CHANNEL_TCP;
    expect_unix_start_fails(&cfg);
    CHECK(access(path, F_OK) != 0);

    cfg.unix_socket_path = NULL;
    cfg.channel = TAILHTTP_CHANNEL_ADMIN_UNIX;
    expect_unix_start_fails(&cfg);

    /* TLS is never accepted on the admin socket. */
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    CHECK(ctx != NULL);
    cfg.unix_socket_path = path;
    cfg.channel = TAILHTTP_CHANNEL_ADMIN_UNIX;
    cfg.tls = ctx;
    expect_unix_start_fails(&cfg);
    cfg.tls = NULL;
    SSL_CTX_free(ctx);

    /* An existing non-socket path is left untouched by TailHTTP's bind path. */
    int rfd = open(path, O_CREAT | O_TRUNC | O_WRONLY | O_CLOEXEC, 0600);
    CHECK(rfd >= 0);
    CHECK(write(rfd, "keep", 4) == 4);
    close(rfd);
    expect_unix_start_fails(&cfg);
    struct stat st;
    CHECK(lstat(path, &st) == 0 && S_ISREG(st.st_mode));
    CHECK(unlink(path) == 0);
}

static void test_unix_post_bind_lstat_failure_cleanup(void) {
    /* 1 failure: only the post-bind lstat() in tailhttp_start() fails.
     * 2 failures: cleanup's own lstat() also fails, forcing the private-parent
     * fallback instead of the identity-unknown lstat branch. */
    for (int failures = 1; failures <= 2; ++failures) {
        char dir[] = "/tmp/tailhttp-cleanup-priv-XXXXXX";
        CHECK(mkdtemp(dir) != NULL);
        char path[256];
        snprintf(path, sizeof(path), "%s/admin.sock", dir);

        tailhttp_config_t cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.unix_socket_path = path;
        cfg.channel = TAILHTTP_CHANNEL_ADMIN_UNIX;
        cfg.on_request = uds_handler;
        tailhttp_server_t *srv = tailhttp_create(&cfg);
        CHECK(srv != NULL);

        g_fail_lstat_count = failures;
        CHECK(tailhttp_start(srv) != 0);
        g_fail_lstat_count = 0;

        /* The private 0700 parent lets cleanup remove the just-bound socket. */
        struct stat st;
        CHECK(lstat(path, &st) != 0 && errno == ENOENT);
        tailhttp_destroy(srv);
        CHECK(rmdir(dir) == 0);
    }
}

static void test_unix_post_bind_lstat_failure_nonprivate_parent(void) {
    char dir[] = "/tmp/tailhttp-cleanup-open-XXXXXX";
    CHECK(mkdtemp(dir) != NULL);
    CHECK(chmod(dir, 0777) == 0);
    char path[256];
    snprintf(path, sizeof(path), "%s/admin.sock", dir);

    tailhttp_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.unix_socket_path = path;
    cfg.channel = TAILHTTP_CHANNEL_ADMIN_UNIX;
    cfg.on_request = uds_handler;
    tailhttp_server_t *srv = tailhttp_create(&cfg);
    CHECK(srv != NULL);

    g_fail_lstat_count = 1;
    CHECK(tailhttp_start(srv) != 0);
    g_fail_lstat_count = 0;

    /* A world-writable parent is not private, so cleanup must not blindly
     * unlink the path when identity could not be established. */
    struct stat st;
    CHECK(lstat(path, &st) == 0 && S_ISSOCK(st.st_mode));
    CHECK(unlink(path) == 0);
    tailhttp_destroy(srv);
    CHECK(rmdir(dir) == 0);
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    test_suppressed_second_response_after_bytes();
    test_suppressed_second_response_after_send_failed();
    test_final_slice_pacing_accounting();
    test_pipelined_head_and_get();
    test_admin_response_header_filter();
    test_unix_transport_and_peer_identity();
    test_unix_cleanup_respects_identity();
    test_unix_rejects_invalid_configs();
    test_unix_post_bind_lstat_failure_cleanup();
    test_unix_post_bind_lstat_failure_nonprivate_parent();
    return 0;
}
