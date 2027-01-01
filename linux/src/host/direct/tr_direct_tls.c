#include "host/tr_host_internal.h"
#include "host/direct/tr_direct_cert_policy.h"
#include "tr_settings.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <openssl/bn.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#define TR_CERT_VALID_SECONDS (397L * 24L * 3600L)

static void build_san(tr_host_t *host, char *san, size_t cap) {
    char os_hostname[128] = {0};
    if (gethostname(os_hostname, sizeof(os_hostname) - 1) == 0) {
        os_hostname[sizeof(os_hostname) - 1] = '\0';
    }
    char local4[TR_HOST_MAX_CANDIDATES][64];
    char local6[TR_HOST_MAX_CANDIDATES][64];
    const char *local4_ptrs[TR_HOST_MAX_CANDIDATES];
    const char *local6_ptrs[TR_HOST_MAX_CANDIDATES];
    size_t n4 = tr_tailscale_local_ipv4s(local4, TR_HOST_MAX_CANDIDATES);
    size_t n6 = tr_host_local_ipv6s(local6, TR_HOST_MAX_CANDIDATES);
    for (size_t i = 0; i < n4; ++i) local4_ptrs[i] = local4[i];
    for (size_t i = 0; i < n6; ++i) local6_ptrs[i] = local6[i];

    tr_host_direct_san_inputs_t in = {0};
    if (host) {
        in.tailnet_ipv4 = host->ts.ipv4;
        in.tailnet_ipv6 = host->ts.ipv6;
        in.tailnet_dns = host->ts.dns;
        in.host_name = host->hostname;
        in.serve_url = host->ts.url;
    }
    in.os_hostname = os_hostname[0] ? os_hostname : NULL;
    in.local_ipv4s = local4_ptrs;
    in.local_ipv4_count = n4;
    in.local_ipv6s = local6_ptrs;
    in.local_ipv6_count = n6;
    (void)tr_host_direct_build_san(&in, san, cap);
}

static bool random_serial(X509 *cert) {
    unsigned char raw[16];
    for (int attempt = 0; attempt < 8; ++attempt) {
        if (RAND_bytes(raw, sizeof(raw)) != 1) return false;
        raw[0] &= 0x7f;
        bool all_zero = true;
        for (size_t i = 0; i < sizeof(raw); ++i) if (raw[i]) { all_zero = false; break; }
        if (all_zero) continue;
        BIGNUM *bn = BN_bin2bn(raw, (int)sizeof(raw), NULL);
        if (!bn) return false;
        ASN1_INTEGER *serial = BN_to_ASN1_INTEGER(bn, NULL);
        BN_free(bn);
        if (!serial) return false;
        bool ok = X509_set_serialNumber(cert, serial) == 1;
        ASN1_INTEGER_free(serial);
        return ok;
    }
    return false;
}

static bool add_extension(X509 *cert, X509V3_CTX *ctx, int nid, const char *value) {
    X509_EXTENSION *ext = X509V3_EXT_conf_nid(NULL, ctx, nid, value);
    if (!ext) return false;
    bool ok = X509_add_ext(cert, ext, -1) == 1;
    X509_EXTENSION_free(ext);
    return ok;
}

static X509 *build_cert(EVP_PKEY *key, const char *san) {
    X509 *cert = X509_new();
    X509_NAME *name = X509_NAME_new();
    if (!cert || !name) {
        X509_free(cert);
        X509_NAME_free(name);
        return NULL;
    }
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, cert, cert, NULL, NULL, 0);
    bool has_san = san && san[0] != '\0';
    bool ok = X509_set_version(cert, 2) &&
        random_serial(cert) &&
        X509_gmtime_adj(X509_getm_notBefore(cert), -3600L) &&
        X509_gmtime_adj(X509_getm_notAfter(cert), TR_CERT_VALID_SECONDS) &&
        X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                   (const unsigned char *)"TailRemote", -1, -1, 0) &&
        X509_set_subject_name(cert, name) && X509_set_issuer_name(cert, name) &&
        X509_set_pubkey(cert, key) &&
        add_extension(cert, &ctx, NID_basic_constraints, "critical,CA:FALSE") &&
        add_extension(cert, &ctx, NID_key_usage, "critical,digitalSignature") &&
        add_extension(cert, &ctx, NID_ext_key_usage, "serverAuth") &&
        (!has_san || add_extension(cert, &ctx, NID_subject_alt_name, san)) &&
        X509_sign(cert, key, EVP_sha256()) > 0;
    X509_NAME_free(name);
    if (!ok) {
        X509_free(cert);
        return NULL;
    }
    return cert;
}

static bool write_identity(const char *path, EVP_PKEY *key, X509 *cert) {
    BIO *pem = BIO_new(BIO_s_mem());
    if (!pem) return false;
    bool ok = PEM_write_bio_PrivateKey(pem, key, NULL, NULL, 0, NULL, NULL) &&
              PEM_write_bio_X509(pem, cert);
    if (ok) {
        char *data = NULL;
        long len = BIO_get_mem_data(pem, &data);
        ok = len > 0 && tr_settings_write_atomic_0600(path, data, (size_t)len);
    }
    BIO_free(pem);
    return ok;
}

static EVP_PKEY *generate_key(void) {
    return EVP_PKEY_Q_keygen(NULL, NULL, "EC", "prime256v1");
}

static bool load_identity(tr_host_t *host, SSL_CTX *ctx, char host_key[44]) {
    char path[PATH_MAX];
    if (!tr_settings_file_path(path, sizeof(path), "direct.pem")) return false;
    int lock = tr_settings_lock_acquire(path);
    if (lock < 0) return false;
    char desired_san[4096];
    build_san(host, desired_san, sizeof(desired_san));
    EVP_PKEY *key = NULL;
    X509 *cert = NULL;
    bool rewritten = false;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd >= 0) {
        struct stat st;
        if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == geteuid()) {
            (void)fchmod(fd, 0600);
            BIO *pem = BIO_new_fd(fd, BIO_NOCLOSE);
            if (pem) {
                key = PEM_read_bio_PrivateKey(pem, NULL, NULL, NULL);
                cert = PEM_read_bio_X509(pem, NULL, NULL, NULL);
                BIO_free(pem);
            }
        }
        close(fd);
    }
    if (!key) {
        EVP_PKEY_free(key);
        key = generate_key();
        if (!key) {
            tr_settings_lock_release(lock);
            return false;
        }
        X509_free(cert);
        cert = NULL;
    }
    if (!cert || tr_direct_cert_needs_renewal(cert, desired_san)) {
        X509 *next = build_cert(key, desired_san);
        if (!next) {
            X509_free(cert);
            EVP_PKEY_free(key);
            tr_settings_lock_release(lock);
            return false;
        }
        X509_free(cert);
        cert = next;
        rewritten = true;
    }
    if (rewritten || access(path, F_OK) != 0) {
        if (!write_identity(path, key, cert)) {
            X509_free(cert);
            EVP_PKEY_free(key);
            tr_settings_lock_release(lock);
            return false;
        }
    }
    tr_settings_lock_release(lock);

    unsigned char *der = NULL, digest[32], encoded[45];
    int len = i2d_PUBKEY(key, &der);
    bool ok = cert && SSL_CTX_use_certificate(ctx, cert) == 1 &&
        SSL_CTX_use_PrivateKey(ctx, key) == 1 && SSL_CTX_check_private_key(ctx) == 1 &&
        len > 0 && EVP_Digest(der, (size_t)len, digest, NULL, EVP_sha256(), NULL) &&
        EVP_EncodeBlock(encoded, digest, sizeof(digest)) == 44;
    if (ok) {
        for (int i = 0; i < 43; ++i)
            host_key[i] = encoded[i] == '+' ? '-' : encoded[i] == '/' ? '_' : (char)encoded[i];
        host_key[43] = '\0';
    }
    OPENSSL_free(der);
    X509_free(cert);
    EVP_PKEY_free(key);
    return ok;
}

bool tr_direct_tls_init(tr_host_t *host) {
    if (!tr_settings_load_or_create_device_id(host->device_id, sizeof(host->device_id))) return false;
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx || !SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) ||
        !SSL_CTX_set_cipher_list(ctx, "ECDHE-ECDSA-AES128-GCM-SHA256") ||
        !load_identity(host, ctx, host->host_key)) {
        SSL_CTX_free(ctx);
        return false;
    }
    host->tls = ctx;
    return true;
}
