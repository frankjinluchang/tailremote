#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "tailhttp_request_internal.h"

#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

struct tailhttp_tls {
    SSL_CTX *ctx;
    atomic_int refs;
};

static int64_t tls_monotonic_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
}

static void tls_free_ref(tailhttp_tls_t *tls) {
    if (!tls) return;
    if (atomic_fetch_sub_explicit(&tls->refs, 1, memory_order_acq_rel) == 1) {
        if (tls->ctx) SSL_CTX_free(tls->ctx);
        free(tls);
    }
}

void tailhttp_tls_up_ref(tailhttp_tls_t *tls) {
    if (tls) atomic_fetch_add_explicit(&tls->refs, 1, memory_order_relaxed);
}

void tailhttp_tls_free(tailhttp_tls_t *tls) {
    tls_free_ref(tls);
}

static SSL_CTX *tls_new_ctx(void) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return NULL;
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    (void)SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION);
    (void)SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    return ctx;
}

static tailhttp_tls_t *tls_wrap_ctx(SSL_CTX *ctx) {
    if (!ctx) return NULL;
    tailhttp_tls_t *tls = (tailhttp_tls_t *)calloc(1, sizeof(*tls));
    if (!tls) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    tls->ctx = ctx;
    atomic_init(&tls->refs, 1);
    return tls;
}

tailhttp_tls_t *tailhttp_tls_create(const char *cert_path, const char *key_path) {
    if (!cert_path || !cert_path[0] || !key_path || !key_path[0]) return NULL;
    SSL_CTX *ctx = tls_new_ctx();
    if (!ctx) {
        ERR_clear_error();
        return NULL;
    }
    if (SSL_CTX_use_certificate_chain_file(ctx, cert_path) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, key_path, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1) {
        ERR_clear_error();
        SSL_CTX_free(ctx);
        return NULL;
    }
    return tls_wrap_ctx(ctx);
}

tailhttp_tls_t *tailhttp_tls_create_from_pem(const char *cert_pem, const char *key_pem) {
    if (!cert_pem || !cert_pem[0] || !key_pem || !key_pem[0]) return NULL;
    SSL_CTX *ctx = tls_new_ctx();
    if (!ctx) {
        ERR_clear_error();
        return NULL;
    }
    BIO *cert_bio = BIO_new_mem_buf(cert_pem, -1);
    X509 *cert = cert_bio ? PEM_read_bio_X509(cert_bio, NULL, NULL, NULL) : NULL;
    BIO_free(cert_bio);
    BIO *key_bio = BIO_new_mem_buf(key_pem, -1);
    EVP_PKEY *key = key_bio ? PEM_read_bio_PrivateKey(key_bio, NULL, NULL, NULL) : NULL;
    BIO_free(key_bio);
    if (!cert || !key ||
        SSL_CTX_use_certificate(ctx, cert) != 1 ||
        SSL_CTX_use_PrivateKey(ctx, key) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1) {
        ERR_clear_error();
        if (key) EVP_PKEY_free(key);
        if (cert) X509_free(cert);
        SSL_CTX_free(ctx);
        return NULL;
    }
    EVP_PKEY_free(key);
    X509_free(cert);
    return tls_wrap_ctx(ctx);
}

void *tailhttp_tls_accept(tailhttp_tls_t *tls, int fd) {
    if (!tls || !tls->ctx || fd < 0) return NULL;
    SSL *ssl = SSL_new(tls->ctx);
    if (!ssl) {
        ERR_clear_error();
        return NULL;
    }
    if (SSL_set_fd(ssl, fd) != 1) {
        ERR_clear_error();
        SSL_free(ssl);
        return NULL;
    }
    (void)SSL_set_mode(ssl, SSL_MODE_ENABLE_PARTIAL_WRITE |
                           SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER |
                           SSL_MODE_AUTO_RETRY);
    if (SSL_accept(ssl) != 1) {
        ERR_clear_error();
        SSL_free(ssl);
        return NULL;
    }
    return ssl;
}

void tailhttp_tls_connection_close(void *ssl_ptr) {
    SSL *ssl = (SSL *)ssl_ptr;
    if (!ssl) return;
    (void)SSL_shutdown(ssl);
    ERR_clear_error();
    SSL_free(ssl);
}

static int wait_ready(tailhttp_conn_t *conn, short events, int64_t deadline_ms) {
    for (;;) {
        if (conn->srv && !atomic_load_explicit(&conn->srv->running, memory_order_relaxed)) {
            return -1;
        }
        int64_t now = tls_monotonic_ms();
        int64_t rem = deadline_ms - now;
        if (rem <= 0) return -1;
        int slice = rem > TAILHTTP_POLL_SLICE_MS ? TAILHTTP_POLL_SLICE_MS : (int)rem;
        struct pollfd pfd;
        pfd.fd = conn->fd;
        pfd.events = events;
        pfd.revents = 0;
        int rc = poll(&pfd, 1, slice);
        if (rc < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (rc == 0) continue;
        if (pfd.revents & (POLLERR | POLLNVAL)) return -1;
        if (pfd.revents & (events | POLLHUP)) return 1;
        if (pfd.revents != 0) return 1;
    }
}

ssize_t tailhttp_tls_recv_interruptible(tailhttp_conn_t *conn, void *buf, size_t len, int timeout_ms) {
    if (!conn || !conn->tls_ssl || !buf || len == 0) return -1;
    SSL *ssl = (SSL *)conn->tls_ssl;
    if (timeout_ms < 0) timeout_ms = 0;
    int64_t deadline_ms = tls_monotonic_ms() + timeout_ms;
    short events = POLLIN;
    for (;;) {
        if (conn->srv && !atomic_load_explicit(&conn->srv->running, memory_order_relaxed)) {
            return -1;
        }
        if (!(events == POLLIN && SSL_pending(ssl) > 0)) {
            if (wait_ready(conn, events, deadline_ms) != 1) return -1;
        }
        ERR_clear_error();
        int want = len > (size_t)INT_MAX ? INT_MAX : (int)len;
        int n = SSL_read(ssl, buf, want);
        if (n > 0) return (ssize_t)n;
        int ssl_err = SSL_get_error(ssl, n);
        if (ssl_err == SSL_ERROR_WANT_READ) {
            events = POLLIN;
            continue;
        }
        if (ssl_err == SSL_ERROR_WANT_WRITE) {
            events = POLLOUT;
            continue;
        }
        if (ssl_err == SSL_ERROR_ZERO_RETURN) {
            ERR_clear_error();
            return 0;
        }
        if (ssl_err == SSL_ERROR_SYSCALL && ERR_peek_error() == 0) {
            ERR_clear_error();
            return 0;
        }
        ERR_clear_error();
        return -1;
    }
}

ssize_t tailhttp_tls_send_all(tailhttp_conn_t *conn, const void *buf, size_t len) {
    if (!conn || !conn->tls_ssl || (!buf && len > 0)) return -1;
    SSL *ssl = (SSL *)conn->tls_ssl;
    const uint8_t *p = (const uint8_t *)buf;
    size_t left = len;
    int64_t deadline_ms = tls_monotonic_ms() + 30000;
    while (left > 0) {
        if (conn->srv && !atomic_load_explicit(&conn->srv->running, memory_order_relaxed)) {
            return -1;
        }
        int chunk = left > (size_t)INT_MAX ? INT_MAX : (int)left;
        ERR_clear_error();
        int n = SSL_write(ssl, p, chunk);
        if (n > 0) {
            p += (size_t)n;
            left -= (size_t)n;
            continue;
        }
        int ssl_err = SSL_get_error(ssl, n);
        short events;
        if (ssl_err == SSL_ERROR_WANT_WRITE) {
            events = POLLOUT;
        } else if (ssl_err == SSL_ERROR_WANT_READ) {
            events = POLLIN;
        } else {
            ERR_clear_error();
            return -1;
        }
        if (wait_ready(conn, events, deadline_ms) != 1) {
            ERR_clear_error();
            return -1;
        }
    }
    return (ssize_t)len;
}
