#include "host/tr_host_internal.h"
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
#define TR_CERT_RENEW_BEFORE ((30L * 24L + 12L) * 3600L)
#define TR_CERT_MAX_DNS 8
#define TR_CERT_MAX_IP  16

static bool san_has_entry(X509 *cert) {
    GENERAL_NAMES *names = X509_get_ext_d2i(cert, NID_subject_alt_name, NULL, NULL);
    if (!names) return false;
    bool has = sk_GENERAL_NAME_num(names) > 0;
    GENERAL_NAMES_free(names);
    return has;
}

static bool cert_needs_renewal(X509 *cert) {
    if (!cert) return true;
    if (!san_has_entry(cert)) return true;
    int days = 0, secs = 0;
    if (ASN1_TIME_diff(&days, &secs, NULL, X509_get0_notAfter(cert)) != 1) return true;
    if (days < 0) return true;
    if ((int64_t)days * 86400 + secs < TR_CERT_RENEW_BEFORE) return true;
    return false;
}

static void add_dns(char *san, size_t cap, const char **seen, int *nseen, const char *name) {
    if (!name || !name[0] || *nseen >= TR_CERT_MAX_DNS) return;
    for (int i = 0; i < *nseen; ++i) {
        if (strcasecmp(seen[i], name) == 0) return;
    }
    size_t len = strlen(san);
    int n = snprintf(san + len, cap > len ? cap - len : 0, "%sDNS:%s", len ? "," : "", name);
    if (n > 0 && (size_t)n < (cap > len ? cap - len : 0)) {
        seen[(*nseen)++] = name;
    }
}

static void add_ip(char *san, size_t cap, const char **seen, int *nseen, const char *ip) {
    if (!ip || !ip[0] || *nseen >= TR_CERT_MAX_IP) return;
    for (int i = 0; i < *nseen; ++i) {
        if (strcmp(seen[i], ip) == 0) return;
    }
    struct in_addr a4;
    if (inet_pton(AF_INET, ip, &a4) == 1) {
        if ((ntohl(a4.s_addr) & 0xFF000000u) == 0x7F000000u && strcmp(ip, "127.0.0.1") != 0) return;
    } else {
        struct in6_addr a6;
        if (inet_pton(AF_INET6, ip, &a6) != 1) return;
        static const unsigned char lo6[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
        if (memcmp(a6.s6_addr, lo6, 16) != 0) return;
    }
    size_t len = strlen(san);
    int n = snprintf(san + len, cap > len ? cap - len : 0, "%sIP:%s", len ? "," : "", ip);
    if (n > 0 && (size_t)n < (cap > len ? cap - len : 0)) {
        seen[(*nseen)++] = ip;
    }
}

static void build_san(tr_host_t *host, char *san, size_t cap) {
    san[0] = '\0';
    const char *dns_seen[TR_CERT_MAX_DNS];
    const char *ip_seen[TR_CERT_MAX_IP];
    int ndns = 0, nip = 0;
    add_dns(san, cap, dns_seen, &ndns, "localhost");
    char hostname[128] = {0};
    if (gethostname(hostname, sizeof(hostname) - 1) == 0) hostname[sizeof(hostname) - 1] = '\0';
    static char host_name_buf[128];
    static char tailnet_dns_buf[128];
    if (host && host->hostname[0]) add_dns(san, cap, dns_seen, &ndns, host->hostname);
    if (hostname[0]) {
        snprintf(host_name_buf, sizeof(host_name_buf), "%s", hostname);
        add_dns(san, cap, dns_seen, &ndns, host_name_buf);
    }
    if (host && strncmp(host->ts.url, "https://", 8) == 0) {
        const char *auth = host->ts.url + 8;
        const char *end = auth + strcspn(auth, ":/");
        size_t len = (size_t)(end - auth);
        if (len > 0 && len < sizeof(tailnet_dns_buf)) {
            memcpy(tailnet_dns_buf, auth, len);
            tailnet_dns_buf[len] = '\0';
            add_dns(san, cap, dns_seen, &ndns, tailnet_dns_buf);
        }
    }
    add_ip(san, cap, ip_seen, &nip, "127.0.0.1");
    char local[8][64];
    size_t ln = tr_tailscale_local_ipv4s(local, 8);
    for (size_t i = 0; i < ln; ++i) add_ip(san, cap, ip_seen, &nip, local[i]);
    struct ifaddrs *ifs = NULL;
    if (getifaddrs(&ifs) == 0) {
        for (struct ifaddrs *it = ifs; it; it = it->ifa_next) {
            if (!it->ifa_addr || it->ifa_addr->sa_family != AF_INET) continue;
            if (!(it->ifa_flags & IFF_UP) || (it->ifa_flags & IFF_LOOPBACK)) continue;
            const struct sockaddr_in *sin = (const struct sockaddr_in *)it->ifa_addr;
            char ip[64];
            if (inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip))) add_ip(san, cap, ip_seen, &nip, ip);
        }
        freeifaddrs(ifs);
    }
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

static X509 *build_cert(tr_host_t *host, EVP_PKEY *key) {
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
    char san[1024];
    build_san(host, san, sizeof(san));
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
        (san[0] == '\0' || add_extension(cert, &ctx, NID_subject_alt_name, san)) &&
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
    if (!cert || cert_needs_renewal(cert)) {
        X509 *next = build_cert(host, key);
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
