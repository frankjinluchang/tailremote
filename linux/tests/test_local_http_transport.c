#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "cli/tr_cli.h"
#include "host/tr_host.h"
#include "host/tr_tailscale_proxy_peer.h"
#include "tr_settings.h"
#include "tr_tailscale.h"

#undef NDEBUG
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

static const char kKey[] =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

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
    uint16_t server_port;
    char fixture_path[PATH_MAX];
    bool inject_mismatch;
    bool oversized;
    size_t oversized_body_len;
    bool accepted;
    ssize_t bytes_read;
    char request[2048];
    size_t request_len;
} fake_server_t;

static void write_fixture_line(const char *path, uint16_t server_port, uint16_t client_port,
                               uint32_t uid) {
    char tmp[PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    FILE *fp = fopen(tmp, "w");
    assert(fp != NULL);
    fprintf(fp,
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
            "   0: 0100007F:%04X 0100007F:%04X 01 00000000:00000000 00:00000000 00000000 %5u        0 12345\n",
            (unsigned)server_port, (unsigned)client_port, (unsigned)uid);
    assert(fflush(fp) == 0);
    assert(fclose(fp) == 0);
    assert(rename(tmp, path) == 0);
}

static uint16_t start_fake_server(fake_server_t *srv, int *listen_fd_out) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    assert(bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    assert(listen(fd, 4) == 0);
    socklen_t len = sizeof(addr);
    assert(getsockname(fd, (struct sockaddr *)&addr, &len) == 0);
    srv->listen_fd = fd;
    srv->server_port = ntohs(addr.sin_port);
    if (listen_fd_out) *listen_fd_out = fd;
    return srv->server_port;
}

static void *fake_server_thread(void *arg) {
    fake_server_t *srv = (fake_server_t *)arg;
    int acc = accept(srv->listen_fd, NULL, NULL);
    assert(acc >= 0);
    srv->accepted = true;

    if (srv->inject_mismatch) {
        struct sockaddr_in peer;
        socklen_t plen = sizeof(peer);
        assert(getpeername(acc, (struct sockaddr *)&peer, &plen) == 0);
        uint16_t client_port = ntohs(peer.sin_port);
        assert(client_port != 0);
        write_fixture_line(srv->fixture_path, srv->server_port, client_port,
                           (uint32_t)geteuid() ^ 1u);
    }

    struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
    setsockopt(acc, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    char buf[2048];
    srv->request_len = 0;
    while (srv->request_len + 1 < sizeof(srv->request)) {
        ssize_t n = recv(acc, buf, sizeof(buf), 0);
        if (n <= 0) break;
        srv->bytes_read += n;
        size_t copy = (size_t)n;
        if (copy > sizeof(srv->request) - 1 - srv->request_len) {
            copy = sizeof(srv->request) - 1 - srv->request_len;
        }
        memcpy(srv->request + srv->request_len, buf, copy);
        srv->request_len += copy;
        srv->request[srv->request_len] = '\0';
        if (strstr(srv->request, "\r\n\r\n") != NULL) break;
    }

    if (!srv->inject_mismatch && srv->bytes_read > 0) {
        if (srv->oversized) {
            char hdr[192];
            int hn = snprintf(hdr, sizeof(hdr),
                              "HTTP/1.1 200 OK\r\n"
                              "Content-Type: application/json\r\n"
                              "Content-Length: %zu\r\n"
                              "Connection: close\r\n\r\n",
                              srv->oversized_body_len);
            assert(hn > 0 && (size_t)hn < sizeof(hdr));
            if (send(acc, hdr, (size_t)hn, MSG_NOSIGNAL) == hn) {
                char chunk[4096];
                memset(chunk, 'x', sizeof(chunk));
                size_t sent = 0;
                while (sent < srv->oversized_body_len) {
                    size_t want = srv->oversized_body_len - sent;
                    if (want > sizeof(chunk)) want = sizeof(chunk);
                    ssize_t n = send(acc, chunk, want, MSG_NOSIGNAL);
                    if (n <= 0) break;
                    sent += (size_t)n;
                }
            }
        } else {
            static const char resp[] =
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: application/json\r\n"
                "Content-Length: 2\r\n"
                "Connection: close\r\n\r\n{}";
            ssize_t n = send(acc, resp, sizeof(resp) - 1, MSG_NOSIGNAL);
            assert(n == (ssize_t)(sizeof(resp) - 1));
        }
    }
    close(acc);
    close(srv->listen_fd);
    return NULL;
}

static void make_temp_key_env(char *root, size_t cap) {
    char tmpl[] = "/tmp/tr-local-http-XXXXXX";
    char *dir = mkdtemp(tmpl);
    assert(dir != NULL);
    snprintf(root, cap, "%s", dir);
    assert(setenv("XDG_CONFIG_HOME", root, 1) == 0);
    unsetenv("TAILREMOTE_SETTINGS_PATH");
    assert(tr_settings_write_local_key(kKey));
}

static void cleanup_temp_key_env(const char *root) {
    char path[PATH_MAX];
    char lock_path[PATH_MAX];
    char cfg_dir[PATH_MAX];
    snprintf(cfg_dir, sizeof(cfg_dir), "%s/tailremote", root);
    snprintf(path, sizeof(path), "%s/local.key", cfg_dir);
    snprintf(lock_path, sizeof(lock_path), "%s/local.key.lock", cfg_dir);
    unlink(path);
    unlink(lock_path);
    rmdir(cfg_dir);
    rmdir(root);
}

static void test_default_host_port(void) {
    char tmpl[] = "/tmp/tr-port-resolve-XXXXXX";
    char *root = mkdtemp(tmpl);
    assert(root != NULL);
    unsetenv("TAILREMOTE_HOST_PORT");
    unsetenv("TAILREMOTE_SETTINGS_PATH");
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

static void test_no_listener_never_sends_key(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    assert(bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    socklen_t len = sizeof(addr);
    assert(getsockname(fd, (struct sockaddr *)&addr, &len) == 0);
    uint16_t port = ntohs(addr.sin_port);
    close(fd);

    int status = -1;
    char *body = (char *)0x1;
    size_t body_len = 99;
    tr_cli_http_err_t err = tr_cli_local_http(port, "GET", "/api/status", NULL, 1000,
                                              &status, &body, &body_len);
    assert(err == TR_CLI_HTTP_NOT_RUNNING);
    assert(status == 0);
    assert(body == NULL);
    assert(body_len == 0);
}

static void test_uid_mismatch_aborts_without_sending_key(void) {
    char root[PATH_MAX];
    make_temp_key_env(root, sizeof(root));

    char fixture[] = "/tmp/tr-local-http-fixture-XXXXXX";
    int ffd = mkstemp(fixture);
    assert(ffd >= 0);
    close(ffd);

    fake_server_t srv;
    memset(&srv, 0, sizeof(srv));
    srv.inject_mismatch = true;
    snprintf(srv.fixture_path, sizeof(srv.fixture_path), "%s", fixture);
    start_fake_server(&srv, NULL);
    pthread_t thread;
    assert(pthread_create(&thread, NULL, fake_server_thread, &srv) == 0);

    tr_proxy_peer_test_set_proc_paths(fixture, NULL);
    int status = -1;
    char *body = (char *)0x1;
    size_t body_len = 99;
    tr_cli_http_err_t err = tr_cli_local_http(srv.server_port, "GET", "/api/status", NULL,
                                              1500, &status, &body, &body_len);
    tr_proxy_peer_test_set_proc_paths(NULL, NULL);
    assert(err == TR_CLI_HTTP_UNVERIFIED);
    assert(status == 0);
    assert(body == NULL);
    assert(body_len == 0);

    assert(pthread_join(thread, NULL) == 0);
    assert(srv.accepted);
    assert(srv.bytes_read == 0);
    assert(strstr(srv.request, kKey) == NULL);

    unlink(fixture);
    cleanup_temp_key_env(root);
}

static void test_verified_same_uid_server_receives_request(void) {
    char root[PATH_MAX];
    make_temp_key_env(root, sizeof(root));

    fake_server_t srv;
    memset(&srv, 0, sizeof(srv));
    srv.inject_mismatch = false;
    start_fake_server(&srv, NULL);
    pthread_t thread;
    assert(pthread_create(&thread, NULL, fake_server_thread, &srv) == 0);

    int status = 0;
    char *body = NULL;
    size_t body_len = 0;
    tr_cli_http_err_t err = tr_cli_local_http(srv.server_port, "GET", "/api/status", NULL,
                                              1500, &status, &body, &body_len);
    assert(err == TR_CLI_HTTP_OK);
    assert(status == 200);
    assert(body != NULL);
    assert(strcmp(body, "{}") == 0);
    assert(body_len == 2);
    free(body);

    assert(pthread_join(thread, NULL) == 0);
    assert(srv.accepted);
    assert(srv.bytes_read > 0);
    char header[128];
    snprintf(header, sizeof(header), "%s: %s", TR_LOCAL_KEY_HEADER, kKey);
    assert(strstr(srv.request, header) != NULL);

    cleanup_temp_key_env(root);
}

static void test_oversized_response_fails_closed(void) {
    char root[PATH_MAX];
    make_temp_key_env(root, sizeof(root));

    fake_server_t srv;
    memset(&srv, 0, sizeof(srv));
    srv.oversized = true;
    srv.oversized_body_len = (512u * 1024u) + 4096u;
    start_fake_server(&srv, NULL);
    pthread_t thread;
    assert(pthread_create(&thread, NULL, fake_server_thread, &srv) == 0);

    int status = -1;
    char *body = (char *)0x1;
    size_t body_len = 99;
    tr_cli_http_err_t err = tr_cli_local_http(srv.server_port, "GET", "/api/access", NULL,
                                              3000, &status, &body, &body_len);
    assert(err == TR_CLI_HTTP_TOO_LARGE);
    assert(status == 0);
    assert(body == NULL);
    assert(body_len == 0);

    assert(pthread_join(thread, NULL) == 0);
    assert(srv.accepted);
    assert(srv.bytes_read > 0);
    cleanup_temp_key_env(root);
}

int main(void) {
    test_default_host_port();
    test_no_listener_never_sends_key();
    test_uid_mismatch_aborts_without_sending_key();
    test_verified_same_uid_server_receives_request();
    test_oversized_response_fails_closed();
    printf("test_local_http_transport: PASS\n");
    return 0;
}
