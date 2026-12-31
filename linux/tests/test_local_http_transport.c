#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "cli/tr_cli.h"
#include "host/tr_host.h"
#include "tr_settings.h"
#include "tr_tailscale.h"

#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

/* Stubs for objects linked into the production CLI but not this transport test. */
size_t tr_tailscale_local_ipv4s(char out[][64], size_t max_out) {
    (void)out;
    (void)max_out;
    return 0;
}

void tr_host_format_direct_share_url(const char *ip, uint16_t port, const char *cert_sha256,
                                     char *out, size_t cap) {
    (void)ip;
    (void)port;
    (void)cert_sha256;
    if (out && cap > 0) out[0] = '\0';
}

typedef struct {
    int listen_fd;
    char path[PATH_MAX];
    bool oversized;
    size_t response_body_len;
    bool close_without_response;
    int stall_ms;
    bool accepted;
    ssize_t bytes_read;
    char request[4096];
    size_t request_len;
} fake_server_t;

static void make_temp_root(char *root, size_t cap) {
    char tmpl[] = "/tmp/tr-local-http-XXXXXX";
    char *dir = mkdtemp(tmpl);
    assert(dir != NULL);
    snprintf(root, cap, "%s", dir);
    assert(setenv("XDG_CONFIG_HOME", root, 1) == 0);
    unsetenv("TAILREMOTE_SETTINGS_PATH");
    unsetenv("TAILREMOTE_ADMIN_SOCKET");
}

static void ensure_cfg_dir(const char *root) {
    char cfg[PATH_MAX];
    snprintf(cfg, sizeof(cfg), "%s/tailremote", root);
    if (mkdir(cfg, 0700) != 0) assert(errno == EEXIST);
    assert(chmod(cfg, 0700) == 0);
}

static void start_fake_server(fake_server_t *srv, const char *path) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    assert(fd >= 0);
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    assert(strlen(path) < sizeof(addr.sun_path));
    memcpy(addr.sun_path, path, strlen(path) + 1);
    (void)unlink(path);
    assert(bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    assert(listen(fd, 4) == 0);
    srv->listen_fd = fd;
    snprintf(srv->path, sizeof(srv->path), "%s", path);
}

static void read_request(int acc, fake_server_t *srv) {
    struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
    setsockopt(acc, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    srv->request_len = 0;
    srv->request[0] = '\0';
    for (;;) {
        char buf[1024];
        ssize_t n = recv(acc, buf, sizeof(buf), 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        srv->bytes_read += n;
        size_t copy = (size_t)n;
        if (copy > sizeof(srv->request) - 1 - srv->request_len)
            copy = sizeof(srv->request) - 1 - srv->request_len;
        memcpy(srv->request + srv->request_len, buf, copy);
        srv->request_len += copy;
        srv->request[srv->request_len] = '\0';
        char *end = strstr(srv->request, "\r\n\r\n");
        if (end) {
            size_t have = srv->request_len - (size_t)(end + 4 - srv->request);
            size_t want = 0;
            const char *cl = strstr(srv->request, "\r\nContent-Length: ");
            if (cl) want = (size_t)strtoul(cl + strlen("\r\nContent-Length: "), NULL, 10);
            if (have >= want) break;
        }
        if (srv->request_len >= sizeof(srv->request) - 1) break;
    }
}

static void send_all(int fd, const void *data, size_t len) {
    const char *p = (const char *)data;
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, p + sent, len - sent, MSG_NOSIGNAL);
        if (n <= 0) break;
        sent += (size_t)n;
    }
}

static void send_fake_response(int acc, const fake_server_t *srv) {
    if (srv->close_without_response) return;
    if (srv->stall_ms > 0) {
        usleep((useconds_t)srv->stall_ms * 1000);
        return;
    }
    size_t body_len = srv->response_body_len ? srv->response_body_len : 2;
    char hdr[256];
    int hn = snprintf(hdr, sizeof(hdr),
                      "HTTP/1.1 200 OK\r\n"
                      "Content-Type: application/json\r\n"
                      "Content-Length: %zu\r\n"
                      "Connection: close\r\n\r\n",
                      body_len);
    assert(hn > 0 && (size_t)hn < sizeof(hdr));
    send_all(acc, hdr, (size_t)hn);
    if (!srv->response_body_len) {
        send_all(acc, "{}", 2);
        return;
    }
    char chunk[4096];
    memset(chunk, 'a', sizeof(chunk));
    size_t sent = 0;
    while (sent < srv->response_body_len) {
        size_t want = srv->response_body_len - sent;
        if (want > sizeof(chunk)) want = sizeof(chunk);
        ssize_t n = send(acc, chunk, want, MSG_NOSIGNAL);
        if (n <= 0) break;
        sent += (size_t)n;
    }
}

static void *fake_server_thread(void *arg) {
    fake_server_t *srv = (fake_server_t *)arg;
    int acc = accept(srv->listen_fd, NULL, NULL);
    if (acc < 0) {
        close(srv->listen_fd);
        return NULL;
    }
    srv->accepted = true;
    read_request(acc, srv);
    send_fake_response(acc, srv);
    close(acc);
    close(srv->listen_fd);
    return NULL;
}

static void run_server_and_call(fake_server_t *srv, uint16_t port, const char *method,
                                const char *path, const char *json_body, int timeout_ms,
                                tr_cli_http_err_t *err_out, int *status_out,
                                char **body_out, size_t *body_len_out) {
    pthread_t thread;
    assert(pthread_create(&thread, NULL, fake_server_thread, srv) == 0);
    int status = -1;
    char *body = (char *)0x1;
    size_t body_len = 99;
    tr_cli_http_err_t err = tr_cli_local_http(port, method, path, json_body, timeout_ms,
                                              &status, &body, &body_len);
    assert(pthread_join(thread, NULL) == 0);
    if (err_out) *err_out = err;
    if (status_out) *status_out = status;
    if (body_out) *body_out = body;
    else free(body);
    if (body_len_out) *body_len_out = body_len;
}

static void test_default_host_port(void) {
    char tmpl[] = "/tmp/tr-port-resolve-XXXXXX";
    char *root = mkdtemp(tmpl);
    assert(root != NULL);
    unsetenv("TAILREMOTE_HOST_PORT");
    unsetenv("TAILREMOTE_SETTINGS_PATH");
    unsetenv("TAILREMOTE_ADMIN_SOCKET");
    assert(setenv("XDG_CONFIG_HOME", root, 1) == 0);
    assert(tr_cli_host_port() == 7442);
    assert(setenv("TAILREMOTE_HOST_PORT", "7443", 1) == 0);
    assert(tr_cli_host_port() == 7443);
    assert(setenv("TAILREMOTE_HOST_PORT", "not-a-port", 1) == 0);
    assert(tr_cli_host_port() == 7442);
    unsetenv("TAILREMOTE_HOST_PORT");
    assert(tr_settings_write_local_admin_port(7557));
    assert(tr_cli_host_port() == 7557);
    assert(tr_cli_resolve_port(7666) == 7666);
    assert(setenv("TAILREMOTE_HOST_PORT", "7443", 1) == 0);
    assert(tr_cli_host_port() == 7443);
    assert(tr_cli_resolve_port(7666) == 7666);
    unsetenv("TAILREMOTE_HOST_PORT");
    tr_settings_remove_local_admin_port(7557);
    assert(tr_cli_host_port() == 7442);
    char cfg[PATH_MAX], port_path[PATH_MAX], lock_path[PATH_MAX];
    snprintf(cfg, sizeof(cfg), "%s/tailremote", root);
    snprintf(port_path, sizeof(port_path), "%s/local-admin.port", cfg);
    snprintf(lock_path, sizeof(lock_path), "%s/local-admin.port.lock", cfg);
    unlink(lock_path);
    rmdir(cfg);
    rmdir(root);
}

static void test_absent_and_stale_socket(void) {
    char root[PATH_MAX];
    make_temp_root(root, sizeof(root));
    ensure_cfg_dir(root);

    int status = -1;
    char *body = (char *)0x1;
    size_t body_len = 99;
    tr_cli_http_err_t err = tr_cli_local_http(18201, "GET", "/api/status", NULL, 1000,
                                              &status, &body, &body_len);
    assert(err == TR_CLI_HTTP_NOT_RUNNING);
    assert(status == 0 && body == NULL && body_len == 0);

    /* A stale socket file (bind then close, no listener) is reported as not
     * running, exactly like an absent socket. */
    char path[PATH_MAX];
    snprintf(path, sizeof(path), "%s/tailremote/admin-18202.sock", root);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    assert(fd >= 0);
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path, strlen(path) + 1);
    assert(bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    close(fd);
    err = tr_cli_local_http(18202, "GET", "/api/status", NULL, 1000,
                            &status, &body, &body_len);
    assert(err == TR_CLI_HTTP_NOT_RUNNING);
    assert(status == 0 && body == NULL && body_len == 0);
    unlink(path);
    char cfg[PATH_MAX];
    snprintf(cfg, sizeof(cfg), "%s/tailremote", root);
    rmdir(cfg);
    rmdir(root);
}

static void test_request_shape_and_no_legacy_credentials(void) {
    char root[PATH_MAX];
    make_temp_root(root, sizeof(root));
    ensure_cfg_dir(root);
    char path[PATH_MAX];
    uint16_t port = 18203;
    snprintf(path, sizeof(path), "%s/tailremote/admin-%u.sock", root, (unsigned)port);

    fake_server_t srv;
    memset(&srv, 0, sizeof(srv));
    start_fake_server(&srv, path);
    tr_cli_http_err_t err;
    int status = 0;
    char *body = NULL;
    size_t body_len = 0;
    run_server_and_call(&srv, port, "GET", "/api/status", NULL, 1500,
                        &err, &status, &body, &body_len);
    assert(err == TR_CLI_HTTP_OK);
    assert(status == 200);
    assert(body != NULL && strcmp(body, "{}") == 0 && body_len == 2);
    free(body);
    assert(srv.accepted && srv.bytes_read > 0);
    assert(strstr(srv.request, "GET /api/status HTTP/1.1\r\n") != NULL);
    assert(strstr(srv.request, "Host: localhost\r\n") != NULL);
    assert(strstr(srv.request, "X-TailRemote-Local") == NULL);
    assert(strstr(srv.request, "Origin:") == NULL);
    assert(strstr(srv.request, "X-Forwarded-For") == NULL);
    assert(strstr(srv.request, "Forwarded:") == NULL);
    assert(strstr(srv.request, "X-Real-IP") == NULL);
    assert(strstr(srv.request, "127.0.0.1") == NULL);
    unlink(path);

    /* JSON POST framing. */
    memset(&srv, 0, sizeof(srv));
    start_fake_server(&srv, path);
    err = TR_CLI_HTTP_ERROR;
    run_server_and_call(&srv, port, "POST", "/api/direct", "{\"enabled\":false}", 1500,
                        &err, &status, &body, &body_len);
    assert(err == TR_CLI_HTTP_OK);
    assert(status == 200 && body != NULL && strcmp(body, "{}") == 0 && body_len == 2);
    free(body);
    assert(strstr(srv.request, "POST /api/direct HTTP/1.1\r\n") != NULL);
    assert(strstr(srv.request, "Content-Type: application/json\r\n") != NULL);
    assert(strstr(srv.request, "Content-Length: 17\r\n") != NULL);
    assert(strstr(srv.request, "\r\n\r\n{\"enabled\":false}") != NULL);
    assert(strstr(srv.request, "Origin:") == NULL);
    assert(strstr(srv.request, "X-TailRemote-Local") == NULL);
    unlink(path);

    /* Bodyless POST still carries Content-Length: 0. */
    memset(&srv, 0, sizeof(srv));
    start_fake_server(&srv, path);
    err = TR_CLI_HTTP_ERROR;
    run_server_and_call(&srv, port, "POST", "/api/wake", NULL, 1500,
                        &err, &status, &body, &body_len);
    assert(err == TR_CLI_HTTP_OK && status == 200);
    free(body);
    assert(strstr(srv.request, "Content-Length: 0\r\n") != NULL);
    unlink(path);

    char cfg[PATH_MAX];
    snprintf(cfg, sizeof(cfg), "%s/tailremote", root);
    rmdir(cfg);
    rmdir(root);
}

static void test_override_socket_path(void) {
    char root[PATH_MAX];
    make_temp_root(root, sizeof(root));
    char path[PATH_MAX];
    snprintf(path, sizeof(path), "%s/custom.sock", root);
    assert(setenv("TAILREMOTE_ADMIN_SOCKET", path, 1) == 0);

    fake_server_t srv;
    memset(&srv, 0, sizeof(srv));
    start_fake_server(&srv, path);
    tr_cli_http_err_t err;
    int status = 0;
    char *body = NULL;
    size_t body_len = 0;
    /* The port is irrelevant when the explicit override is set. */
    run_server_and_call(&srv, 19999, "GET", "/api/access", NULL, 1500,
                        &err, &status, &body, &body_len);
    assert(err == TR_CLI_HTTP_OK && status == 200);
    assert(body != NULL && strcmp(body, "{}") == 0);
    free(body);
    unlink(path);
    unsetenv("TAILREMOTE_ADMIN_SOCKET");
    rmdir(root);
}

static void test_permission_denied_mapping(void) {
    if (geteuid() == 0) return; /* root bypasses directory mode checks. */
    char root[PATH_MAX];
    make_temp_root(root, sizeof(root));
    char priv[PATH_MAX], path[PATH_MAX];
    snprintf(priv, sizeof(priv), "%s/private", root);
    assert(mkdir(priv, 0700) == 0);
    snprintf(path, sizeof(path), "%s/admin.sock", priv);
    assert(setenv("TAILREMOTE_ADMIN_SOCKET", path, 1) == 0);
    assert(chmod(priv, 0000) == 0);

    int status = -1;
    char *body = (char *)0x1;
    size_t body_len = 99;
    tr_cli_http_err_t err = tr_cli_local_http(18204, "GET", "/api/status", NULL, 1000,
                                              &status, &body, &body_len);
    assert(err == TR_CLI_HTTP_PERMISSION_DENIED);
    assert(status == 0 && body == NULL && body_len == 0);

    assert(chmod(priv, 0700) == 0);
    unsetenv("TAILREMOTE_ADMIN_SOCKET");
    rmdir(priv);
    rmdir(root);
}

static void test_large_valid_response(void) {
    char root[PATH_MAX];
    make_temp_root(root, sizeof(root));
    ensure_cfg_dir(root);
    char path[PATH_MAX];
    uint16_t port = 18205;
    snprintf(path, sizeof(path), "%s/tailremote/admin-%u.sock", root, (unsigned)port);

    fake_server_t srv;
    memset(&srv, 0, sizeof(srv));
    srv.response_body_len = 100000;
    start_fake_server(&srv, path);
    tr_cli_http_err_t err;
    int status = 0;
    char *body = NULL;
    size_t body_len = 0;
    run_server_and_call(&srv, port, "GET", "/api/access", NULL, 3000,
                        &err, &status, &body, &body_len);
    assert(err == TR_CLI_HTTP_OK && status == 200);
    assert(body != NULL && body_len == 100000);
    assert(body[0] == 'a' && body[body_len - 1] == 'a' && body[body_len] == '\0');
    free(body);
    unlink(path);
    char cfg[PATH_MAX];
    snprintf(cfg, sizeof(cfg), "%s/tailremote", root);
    rmdir(cfg);
    rmdir(root);
}

static void test_oversized_response_fails_closed(void) {
    char root[PATH_MAX];
    make_temp_root(root, sizeof(root));
    ensure_cfg_dir(root);
    char path[PATH_MAX];
    uint16_t port = 18206;
    snprintf(path, sizeof(path), "%s/tailremote/admin-%u.sock", root, (unsigned)port);

    fake_server_t srv;
    memset(&srv, 0, sizeof(srv));
    srv.oversized = true;
    srv.response_body_len = (512u * 1024u) + 4096u;
    start_fake_server(&srv, path);
    tr_cli_http_err_t err;
    int status = -1;
    char *body = (char *)0x1;
    size_t body_len = 99;
    run_server_and_call(&srv, port, "GET", "/api/access", NULL, 3000,
                        &err, &status, &body, &body_len);
    assert(err == TR_CLI_HTTP_TOO_LARGE);
    assert(status == 0 && body == NULL && body_len == 0);
    assert(srv.accepted && srv.bytes_read > 0);
    unlink(path);
    char cfg[PATH_MAX];
    snprintf(cfg, sizeof(cfg), "%s/tailremote", root);
    rmdir(cfg);
    rmdir(root);
}

static void test_timeout_and_connection_errors(void) {
    char root[PATH_MAX];
    make_temp_root(root, sizeof(root));
    ensure_cfg_dir(root);
    char path[PATH_MAX];
    uint16_t port = 18207;
    snprintf(path, sizeof(path), "%s/tailremote/admin-%u.sock", root, (unsigned)port);

    fake_server_t srv;
    memset(&srv, 0, sizeof(srv));
    srv.stall_ms = 400;
    start_fake_server(&srv, path);
    tr_cli_http_err_t err;
    int status = -1;
    char *body = (char *)0x1;
    size_t body_len = 99;
    run_server_and_call(&srv, port, "GET", "/api/status", NULL, 150,
                        &err, &status, &body, &body_len);
    assert(err == TR_CLI_HTTP_TIMEOUT);
    assert(status == 0 && body == NULL && body_len == 0);
    unlink(path);

    /* EOF before any valid HTTP response is an error, not success. */
    memset(&srv, 0, sizeof(srv));
    srv.close_without_response = true;
    start_fake_server(&srv, path);
    err = TR_CLI_HTTP_TIMEOUT;
    status = -1;
    body = (char *)0x1;
    body_len = 99;
    run_server_and_call(&srv, port, "GET", "/api/status", NULL, 1500,
                        &err, &status, &body, &body_len);
    assert(err == TR_CLI_HTTP_ERROR);
    assert(status == 0 && body == NULL && body_len == 0);
    unlink(path);

    /* Invalid overrides fail before any connection. */
    char too_long[512];
    memset(too_long, 'x', sizeof(too_long));
    too_long[0] = '/';
    too_long[sizeof(too_long) - 1] = '\0';
    assert(setenv("TAILREMOTE_ADMIN_SOCKET", too_long, 1) == 0);
    err = tr_cli_local_http(port, "GET", "/api/status", NULL, 500,
                            &status, &body, &body_len);
    assert(err == TR_CLI_HTTP_ERROR);
    assert(status == 0 && body == NULL && body_len == 0);
    assert(setenv("TAILREMOTE_ADMIN_SOCKET", "relative.sock", 1) == 0);
    err = tr_cli_local_http(port, "GET", "/api/status", NULL, 500,
                            &status, &body, &body_len);
    assert(err == TR_CLI_HTTP_ERROR);
    unsetenv("TAILREMOTE_ADMIN_SOCKET");

    char cfg[PATH_MAX];
    snprintf(cfg, sizeof(cfg), "%s/tailremote", root);
    rmdir(cfg);
    rmdir(root);
}

int main(void) {
    test_default_host_port();
    test_absent_and_stale_socket();
    test_request_shape_and_no_legacy_credentials();
    test_override_socket_path();
    test_permission_denied_mapping();
    test_large_valid_response();
    test_oversized_response_fails_closed();
    test_timeout_and_connection_errors();
    printf("test_local_http_transport: PASS\n");
    return 0;
}
