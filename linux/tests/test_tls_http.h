#ifndef TAILREMOTE_TEST_TLS_HTTP_H
#define TAILREMOTE_TEST_TLS_HTTP_H

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

/* Same as test_tls_http_exchange_fd, optionally returning the SHA-256 of the
 * leaf certificate presented by the server. */
static int test_tls_http_exchange_fd_cert(int fd, const char *req, char *raw, size_t cap,
                                          size_t *out_len, char out_sha[65]) {
    if (fd < 0 || !req || !raw || cap < 2 || !out_len) return 0;
    *out_len = 0;
    if (out_sha) out_sha[0] = '\0';
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) return 0;
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    SSL *ssl = SSL_new(ctx);
    if (!ssl) {
        SSL_CTX_free(ctx);
        return 0;
    }
    if (SSL_set_fd(ssl, fd) != 1 || SSL_connect(ssl) != 1) {
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return 0;
    }
    if (out_sha) {
        X509 *peer = SSL_get1_peer_certificate(ssl);
        unsigned char md[32];
        unsigned int md_len = 0;
        int ok_cert = peer && X509_digest(peer, EVP_sha256(), md, &md_len) == 1 &&
                      md_len == sizeof(md);
        if (peer) X509_free(peer);
        if (!ok_cert) {
            SSL_free(ssl);
            SSL_CTX_free(ctx);
            return 0;
        }
        static const char hex[] = "0123456789abcdef";
        for (size_t i = 0; i < sizeof(md); ++i) {
            out_sha[i * 2] = hex[md[i] >> 4];
            out_sha[i * 2 + 1] = hex[md[i] & 0x0F];
        }
        out_sha[64] = '\0';
    }
    size_t len = strlen(req);
    size_t sent = 0;
    int ok = 1;
    while (sent < len) {
        int n = SSL_write(ssl, req + sent, (int)(len - sent));
        if (n <= 0) {
            ok = 0;
            break;
        }
        sent += (size_t)n;
    }
    size_t total = 0;
    while (ok && total + 1 < cap) {
        int n = SSL_read(ssl, raw + total, (int)(cap - 1 - total));
        if (n > 0) {
            total += (size_t)n;
            continue;
        }
        int err = SSL_get_error(ssl, n);
        if (err == SSL_ERROR_ZERO_RETURN) break;
        if (err == SSL_ERROR_SYSCALL && (n == 0 || errno == 0)) break;
        if (n == 0) break;
        ok = 0;
        break;
    }
    (void)SSL_shutdown(ssl);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    if (!ok) return 0;
    raw[total] = '\0';
    *out_len = total;
    return 1;
}

/* Perform one HTTP request/response exchange over TLS on an already-connected
 * socket. Returns 1 when the handshake and exchange completed (n may be 0),
 * 0 when TLS setup failed. The caller keeps ownership of fd. */
static int test_tls_http_exchange_fd(int fd, const char *req, char *raw, size_t cap,
                                     size_t *out_len) {
    return test_tls_http_exchange_fd_cert(fd, req, raw, cap, out_len, NULL);
}

#endif
