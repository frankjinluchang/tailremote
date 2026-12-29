#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "tailhttp/tailhttp.h"
#include "tailtls/tailtls.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include <openssl/ssl.h>
#include <openssl/x509.h>

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            exit(1);                                                             \
        }                                                                        \
    } while (0)

typedef struct {
    char file_path[PATH_MAX];
} handler_ctx_t;

static void handler(tailhttp_conn_t *conn, const tailhttp_req_t *req, void *userdata) {
    handler_ctx_t *ctx = (handler_ctx_t *)userdata;
    if (strcmp(req->path, "/bytes") == 0) {
        static const char body[] = "TLS_BYTES_OK";
        tailhttp_send_bytes(conn, 200, "text/plain", body, sizeof(body) - 1, NULL);
    } else if (strcmp(req->path, "/file") == 0) {
        tailhttp_send_file(conn, ctx->file_path, "application/octet-stream", NULL);
    } else if (strcmp(req->path, "/plain") == 0) {
        static const char body[] = "PLAIN_HTTP_OK";
        tailhttp_send_bytes(conn, 200, "text/plain", body, sizeof(body) - 1, NULL);
    } else {
        tailhttp_send_error(conn, 404, "Not found", NULL, false);
    }
}

static int connect_loopback(uint16_t port, int timeout_ms) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct timeval tv = { timeout_ms / 1000, (timeout_ms % 1000) * 1000 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    CHECK(inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) == 1);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* Issue one HTTPS request and verify the presented leaf matches expected_sha
 * (when non-NULL). Returns 1 on a complete exchange. */
static int https_request(uint16_t port, const char *req, char *raw, size_t cap,
                         size_t *out_len, const char *expected_sha) {
    *out_len = 0;
    int fd = connect_loopback(port, 5000);
    if (fd < 0) return 0;
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    CHECK(ctx != NULL);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    SSL *ssl = SSL_new(ctx);
    CHECK(ssl != NULL);
    CHECK(SSL_set_fd(ssl, fd) == 1);
    if (SSL_connect(ssl) != 1) {
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        close(fd);
        return 0;
    }
    if (expected_sha) {
        X509 *peer = SSL_get1_peer_certificate(ssl);
        CHECK(peer != NULL);
        unsigned char *der = NULL;
        int der_len = i2d_X509(peer, &der);
        CHECK(der_len > 0 && der != NULL);
        char sha[65];
        CHECK(tailtls_sha256_hex(der, (size_t)der_len, sha));
        CHECK(strcmp(sha, expected_sha) == 0);
        OPENSSL_free(der);
        X509_free(peer);
    }
    size_t len = strlen(req);
    size_t sent = 0;
    while (sent < len) {
        int n = SSL_write(ssl, req + sent, (int)(len - sent));
        if (n <= 0) break;
        sent += (size_t)n;
    }
    size_t total = 0;
    while (total + 1 < cap) {
        int n = SSL_read(ssl, raw + total, (int)(cap - 1 - total));
        if (n > 0) {
            total += (size_t)n;
            continue;
        }
        int err = SSL_get_error(ssl, n);
        if (err == SSL_ERROR_ZERO_RETURN) break;
        if (err == SSL_ERROR_SYSCALL && (n == 0 || errno == 0 || errno == EAGAIN ||
                                         errno == EWOULDBLOCK)) break;
        if (n == 0) break;
        break;
    }
    (void)SSL_shutdown(ssl);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    close(fd);
    raw[total] = '\0';
    *out_len = total;
    return 1;
}

static size_t plain_request(uint16_t port, const char *req, char *raw, size_t cap) {
    int fd = connect_loopback(port, 3000);
    CHECK(fd >= 0);
    size_t len = strlen(req);
    size_t sent = 0;
    while (sent < len) {
        ssize_t w = send(fd, req + sent, len - sent, MSG_NOSIGNAL);
        if (w > 0) {
            sent += (size_t)w;
        } else if (errno == EINTR) {
            continue;
        } else {
            break;
        }
    }
    size_t total = 0;
    while (total + 1 < cap) {
        ssize_t n = recv(fd, raw + total, cap - 1 - total, 0);
        if (n <= 0) break;
        total += (size_t)n;
    }
    close(fd);
    raw[total] = '\0';
    return total;
}

static char *read_file_alloc(const char *path, size_t *len_out) {
    FILE *fp = fopen(path, "rb");
    CHECK(fp != NULL);
    CHECK(fseek(fp, 0, SEEK_END) == 0);
    long n = ftell(fp);
    CHECK(n >= 0);
    CHECK(fseek(fp, 0, SEEK_SET) == 0);
    char *buf = (char *)malloc((size_t)n + 1);
    CHECK(buf != NULL);
    size_t got = fread(buf, 1, (size_t)n, fp);
    CHECK(got == (size_t)n);
    fclose(fp);
    buf[got] = '\0';
    if (len_out) *len_out = got;
    return buf;
}

int main(void) {
    alarm(25);
    char tmpl[] = "/tmp/tr-tailhttp-tls-XXXXXX";
    char *dir = mkdtemp(tmpl);
    CHECK(dir != NULL);
    char tls_dir[PATH_MAX], settings[PATH_MAX];
    int n = snprintf(tls_dir, sizeof(tls_dir), "%s/tls", dir);
    CHECK(n > 0 && (size_t)n < sizeof(tls_dir));
    n = snprintf(settings, sizeof(settings), "%s/settings.json", dir);
    CHECK(n > 0 && (size_t)n < sizeof(settings));
    CHECK(mkdir(tls_dir, 0700) == 0);
    CHECK(chmod(tls_dir, 0700) == 0);
    CHECK(setenv("TAILREMOTE_SETTINGS_PATH", settings, 1) == 0);
    CHECK(setenv("TAILREMOTE_TLS_DIR", tls_dir, 1) == 0);

    const char *dns[] = { "tls-test.local" };
    const char *ips[] = { "127.0.0.1" };
    tailtls_identity_t *id = NULL;
    char err[256] = {0};
    CHECK(tailtls_identity_ensure("tls-test", dns, 1, ips, 1, false,
                                  &id, err, sizeof(err)) == 0);
    CHECK(id != NULL);

    handler_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    char file_tmpl[] = "/tmp/tr-tailhttp-tls-file-XXXXXX";
    int ffd = mkstemp(file_tmpl);
    CHECK(ffd >= 0);
    const size_t file_size = 90000;
    unsigned char *file_data = (unsigned char *)malloc(file_size);
    CHECK(file_data != NULL);
    for (size_t i = 0; i < file_size; ++i) file_data[i] = (unsigned char)(i % 251);
    size_t off = 0;
    while (off < file_size) {
        ssize_t w = write(ffd, file_data + off, file_size - off);
        CHECK(w > 0);
        off += (size_t)w;
    }
    close(ffd);
    snprintf(ctx.file_path, sizeof(ctx.file_path), "%s", file_tmpl);

    /* Non-loopback listeners fail closed without TLS. */
    tailhttp_config_t cfgbad;
    memset(&cfgbad, 0, sizeof(cfgbad));
    cfgbad.bind_addr = "0.0.0.0";
    cfgbad.port = 0;
    cfgbad.on_request = handler;
    cfgbad.userdata = &ctx;
    tailhttp_server_t *bad = tailhttp_create(&cfgbad);
    CHECK(bad != NULL);
    CHECK(tailhttp_start(bad) != 0);
    tailhttp_destroy(bad);

    /* Loopback without TLS still serves plain HTTP. */
    tailhttp_config_t cfgplain;
    memset(&cfgplain, 0, sizeof(cfgplain));
    cfgplain.bind_addr = "127.0.0.1";
    cfgplain.port = 0;
    cfgplain.on_request = handler;
    cfgplain.userdata = &ctx;
    tailhttp_server_t *plain = tailhttp_create(&cfgplain);
    CHECK(plain != NULL);
    CHECK(tailhttp_start(plain) == 0);
    uint16_t plain_port = tailhttp_port(plain);
    CHECK(plain_port > 0);
    char raw[262144];
    static const char plain_req[] = "GET /plain HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    size_t plain_len = plain_request(plain_port, plain_req, raw, sizeof(raw));
    CHECK(plain_len > 0);
    CHECK(strstr(raw, "HTTP/1.1 200 OK") != NULL);
    CHECK(strstr(raw, "PLAIN_HTTP_OK") != NULL);
    tailhttp_stop(plain);
    tailhttp_destroy(plain);

    /* TLS identity loader rejects mismatched cert/key pairs and accepts PEM. */
    tailhttp_tls_t *file_tls = tailhttp_tls_create(id->cert_path, id->key_path);
    CHECK(file_tls != NULL);
    tailhttp_tls_free(file_tls);
    tailhttp_tls_t *pem_tls = tailhttp_tls_create_from_pem(id->cert_pem, NULL);
    CHECK(pem_tls == NULL);
    char *key_pem = read_file_alloc(id->key_path, NULL);
    tailhttp_tls_t *from_pem = tailhttp_tls_create_from_pem(id->cert_pem, key_pem);
    CHECK(from_pem != NULL);
    tailhttp_tls_up_ref(from_pem);
    tailhttp_tls_free(from_pem);
    tailhttp_tls_free(from_pem);

    char alt_tmpl[] = "/tmp/tr-tailhttp-alt-XXXXXX";
    char *alt_dir = mkdtemp(alt_tmpl);
    CHECK(alt_dir != NULL);
    CHECK(setenv("TAILREMOTE_TLS_DIR", alt_dir, 1) == 0);
    tailtls_identity_t *alt = NULL;
    char alt_err[256] = {0};
    const char *alt_dns[] = { "alt-tls.local" };
    CHECK(tailtls_identity_ensure("alt-tls", alt_dns, 1, ips, 1, false,
                                  &alt, alt_err, sizeof(alt_err)) == 0);
    CHECK(alt != NULL);
    CHECK(tailhttp_tls_create(id->cert_path, alt->key_path) == NULL);
    tailtls_identity_free(alt);
    CHECK(setenv("TAILREMOTE_TLS_DIR", tls_dir, 1) == 0);

    /* Non-loopback with TLS serves HTTPS, including static-file fallback. */
    tailhttp_tls_t *tls = tailhttp_tls_create(id->cert_path, id->key_path);
    CHECK(tls != NULL);
    tailhttp_config_t cfgtls;
    memset(&cfgtls, 0, sizeof(cfgtls));
    cfgtls.bind_addr = "0.0.0.0";
    cfgtls.port = 0;
    cfgtls.on_request = handler;
    cfgtls.userdata = &ctx;
    cfgtls.tls = tls;
    tailhttp_server_t *srv = tailhttp_create(&cfgtls);
    CHECK(srv != NULL);
    CHECK(tailhttp_start(srv) == 0);
    uint16_t tls_port = tailhttp_port(srv);
    CHECK(tls_port > 0);

    static const char bytes_req[] = "GET /bytes HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    size_t got = 0;
    CHECK(https_request(tls_port, bytes_req, raw, sizeof(raw), &got, id->sha256));
    CHECK(got > 0);
    CHECK(strstr(raw, "HTTP/1.1 200 OK") != NULL);
    CHECK(strstr(raw, "TLS_BYTES_OK") != NULL);

    static const char file_req[] = "GET /file HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    got = 0;
    CHECK(https_request(tls_port, file_req, raw, sizeof(raw), &got, id->sha256));
    CHECK(got > file_size);
    const char *hdr_end = strstr(raw, "\r\n\r\n");
    CHECK(hdr_end != NULL);
    CHECK((size_t)(got - (size_t)((hdr_end + 4) - raw)) == file_size);
    CHECK(memcmp(hdr_end + 4, file_data, file_size) == 0);

    /* The certificate/key mismatch path was checked above; TLS loads cleanly
     * from PEM as well, and plaintext cannot reach the HTTP parser. */
    char plaintext[4096];
    static const char http_req[] = "GET /bytes HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    int pfd = connect_loopback(tls_port, 2000);
    CHECK(pfd >= 0);
    (void)send(pfd, http_req, sizeof(http_req) - 1, MSG_NOSIGNAL);
    size_t pgot = 0;
    while (pgot + 1 < sizeof(plaintext)) {
        ssize_t r = recv(pfd, plaintext + pgot, sizeof(plaintext) - 1 - pgot, 0);
        if (r <= 0) break;
        pgot += (size_t)r;
    }
    close(pfd);
    plaintext[pgot] = '\0';
    CHECK(strstr(plaintext, "HTTP/1.1 200 OK") == NULL);
    CHECK(strstr(plaintext, "TLS_BYTES_OK") == NULL);

    tailhttp_stop(srv);
    tailhttp_destroy(srv);
    tailhttp_tls_free(tls);
    free(key_pem);
    free(file_data);
    unlink(file_tmpl);
    unlink(id->cert_path);
    unlink(id->key_path);
    char meta[PATH_MAX];
    n = snprintf(meta, sizeof(meta), "%s/meta.json", tls_dir);
    CHECK(n > 0 && (size_t)n < sizeof(meta));
    unlink(meta);
    rmdir(tls_dir);
    unlink(settings);
    rmdir(dir);
    char alt_meta[PATH_MAX], alt_cert[PATH_MAX], alt_key[PATH_MAX];
    n = snprintf(alt_meta, sizeof(alt_meta), "%s/meta.json", alt_dir);
    if (n > 0 && (size_t)n < sizeof(alt_meta)) unlink(alt_meta);
    n = snprintf(alt_cert, sizeof(alt_cert), "%s/cert.pem", alt_dir);
    if (n > 0 && (size_t)n < sizeof(alt_cert)) unlink(alt_cert);
    n = snprintf(alt_key, sizeof(alt_key), "%s/key.pem", alt_dir);
    if (n > 0 && (size_t)n < sizeof(alt_key)) unlink(alt_key);
    rmdir(alt_dir);
    tailtls_identity_free(id);
    printf("test_tailhttp_tls: PASS\n");
    return 0;
}
