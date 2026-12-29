#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "tailtls.h"

#include "tr_json.h"
#include "tr_settings.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/opensslv.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#define TAILTLS_CERT_MAX    8192
#define TAILTLS_KEY_MAX     8192
#define TAILTLS_META_MAX    4096
#define TAILTLS_MAX_DNS     8
#define TAILTLS_MAX_IPS     16
#define TAILTLS_RENEW_WINDOW (30 * 86400)

/* OpenSSL 4.1 deprecated ASN1_STRING_set() in favour of the explicitly sized
 * ASN1_STRING_set1_data(). Keep the 3.x build warning-free while using the
 * replacement on 4.1+, where it is the only non-deprecated API. */
#if defined(OPENSSL_VERSION_MAJOR) && \
    (OPENSSL_VERSION_MAJOR > 4 || \
     (OPENSSL_VERSION_MAJOR == 4 && OPENSSL_VERSION_MINOR >= 1))
#define TAILTLS_HAVE_ASN1_STRING_SET1_DATA 1
#else
#define TAILTLS_HAVE_ASN1_STRING_SET1_DATA 0
#endif

static int tls_fail(char *err, size_t cap, const char *fmt, ...) {
    if (err && cap > 0) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(err, cap, fmt, ap);
        va_end(ap);
    }
    return -1;
}

/* ------------------------------------------------------------------------- */
/* Deterministic fingerprint helpers                                         */
/* ------------------------------------------------------------------------- */

bool tailtls_sha256_hex(const void *data, size_t len, char out_hex[TAILTLS_SHA256_HEX_LEN + 1]) {
    if (!out_hex || (!data && len > 0)) return false;
    unsigned char digest[32];
    unsigned int digest_len = 0;
    if (EVP_Digest(data, len, digest, &digest_len, EVP_sha256(), NULL) != 1 || digest_len != 32) {
        return false;
    }
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < 32; ++i) {
        out_hex[i * 2] = hex[digest[i] >> 4];
        out_hex[i * 2 + 1] = hex[digest[i] & 0x0F];
    }
    out_hex[64] = '\0';
    return true;
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool tailtls_short_code_from_hex(const char *sha256_hex, char out_code[TAILTLS_SHORT_CODE_LEN + 1]) {
    if (!sha256_hex || !out_code || strlen(sha256_hex) != 64) return false;
    unsigned char first[5];
    for (size_t i = 0; i < sizeof(first); ++i) {
        int hi = hex_nibble(sha256_hex[i * 2]);
        int lo = hex_nibble(sha256_hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        first[i] = (unsigned char)((hi << 4) | lo);
    }
    static const char alphabet[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    uint64_t v = 0;
    for (size_t i = 0; i < sizeof(first); ++i) v = (v << 8) | first[i];
    for (int i = 7; i >= 0; --i) {
        char c = alphabet[(v >> (i * 5)) & 31];
        size_t pos = (size_t)(7 - i);
        out_code[pos < 4 ? pos : pos + 1] = c;
    }
    out_code[4] = '-';
    out_code[9] = '\0';
    return true;
}

bool tailtls_display_from_hex(const char *sha256_hex, char out_display[TAILTLS_DISPLAY_LEN + 1]) {
    if (!sha256_hex || !out_display || strlen(sha256_hex) != 64) return false;
    static const char upper[] = "0123456789ABCDEF";
    for (size_t i = 0; i < 32; ++i) {
        int hi = hex_nibble(sha256_hex[i * 2]);
        int lo = hex_nibble(sha256_hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        out_display[i * 3] = upper[hi & 0x0F];
        out_display[i * 3 + 1] = upper[lo & 0x0F];
        out_display[i * 3 + 2] = (i == 31) ? '\0' : ':';
    }
    out_display[95] = '\0';
    return true;
}

/* ------------------------------------------------------------------------- */
/* SAN collection                                                            */
/* ------------------------------------------------------------------------- */

typedef struct {
    char dns[TAILTLS_MAX_DNS][256];
    size_t dns_count;
    char ip[TAILTLS_MAX_IPS][64];
    size_t ip_count;
} tls_san_set_t;

static bool dns_label_valid(const char *label, size_t len) {
    if (len == 0 || len > 63) return false;
    if (label[0] == '-' || label[len - 1] == '-') return false;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)label[i];
        if (!(isalnum(c) || c == '-')) return false;
    }
    return true;
}

static bool dns_name_valid(const char *name) {
    if (!name || !name[0]) return false;
    size_t len = strlen(name);
    if (len > 253) return false;
    size_t start = 0;
    for (size_t i = 0; i <= len; ++i) {
        if (i == len || name[i] == '.') {
            if (!dns_label_valid(name + start, i - start)) return false;
            start = i + 1;
        }
    }
    return true;
}

/* Lowercase, drop one trailing dot, validate as a DNS hostname. */
static void san_add_dns(tls_san_set_t *san, const char *name) {
    if (!san || !name || !name[0]) return;
    char lower[256];
    size_t n = strlen(name);
    if (n > 0 && name[n - 1] == '.') n--;
    if (n == 0 || n > 253) return;
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = (unsigned char)name[i];
        if (c >= 'A' && c <= 'Z') c = (unsigned char)(c + ('a' - 'A'));
        if (c >= 0x80 || c == '\0') return;
        lower[i] = (char)c;
    }
    lower[n] = '\0';
    if (!dns_name_valid(lower)) return;
    for (size_t i = 0; i < san->dns_count; ++i) {
        if (strcmp(san->dns[i], lower) == 0) return;
    }
    if (san->dns_count >= TAILTLS_MAX_DNS) return;
    snprintf(san->dns[san->dns_count], sizeof(san->dns[0]), "%s", lower);
    san->dns_count++;
}

static void san_add_ip(tls_san_set_t *san, const char *value) {
    if (!san || !value || !value[0]) return;
    struct in_addr addr;
    if (inet_pton(AF_INET, value, &addr) != 1) return;
    char canonical[INET_ADDRSTRLEN];
    if (!inet_ntop(AF_INET, &addr, canonical, sizeof(canonical))) return;
    for (size_t i = 0; i < san->ip_count; ++i) {
        if (strcmp(san->ip[i], canonical) == 0) return;
    }
    if (san->ip_count >= TAILTLS_MAX_IPS) return;
    snprintf(san->ip[san->ip_count], sizeof(san->ip[0]), "%s", canonical);
    san->ip_count++;
}

static bool build_san_set(tls_san_set_t *san,
                          const char *hostname,
                          const char *const *dns_names, size_t dns_count,
                          const char *const *ipv4s, size_t ip_count,
                          char *san_string, size_t san_cap) {
    memset(san, 0, sizeof(*san));
    char osname[256] = {0};
    if (gethostname(osname, sizeof(osname) - 1) != 0) osname[0] = '\0';
    osname[sizeof(osname) - 1] = '\0';

    /* DNS names: localhost, caller hostname, OS hostname, .local forms,
     * then any caller-supplied names (Tailscale MagicDNS). */
    san_add_dns(san, "localhost");
    const char *names[2] = { hostname, osname };
    for (size_t i = 0; i < 2; ++i) {
        if (names[i] && names[i][0]) {
            san_add_dns(san, names[i]);
            char local[260];
            size_t n = strlen(names[i]);
            if (!(n >= 6 && strcasecmp(names[i] + n - 6, ".local") == 0)) {
                int w = snprintf(local, sizeof(local), "%s.local", names[i]);
                if (w > 0 && (size_t)w < sizeof(local)) san_add_dns(san, local);
            }
        }
    }
    for (size_t i = 0; i < dns_count && i < 8; ++i) {
        if (dns_names && dns_names[i]) san_add_dns(san, dns_names[i]);
    }

    san_add_ip(san, "127.0.0.1");
    for (size_t i = 0; i < ip_count; ++i) {
        if (ipv4s && ipv4s[i]) san_add_ip(san, ipv4s[i]);
    }

    if (san->dns_count == 0 || san->ip_count == 0) return false;
    size_t used = 0;
    san_string[0] = '\0';
    for (size_t i = 0; i < san->dns_count; ++i) {
        int w = snprintf(san_string + used, san_cap - used, "%sDNS:%s",
                         used ? "," : "", san->dns[i]);
        if (w <= 0 || (size_t)w >= san_cap - used) return false;
        used += (size_t)w;
    }
    for (size_t i = 0; i < san->ip_count; ++i) {
        int w = snprintf(san_string + used, san_cap - used, ",IP:%s", san->ip[i]);
        if (w <= 0 || (size_t)w >= san_cap - used) return false;
        used += (size_t)w;
    }
    return true;
}

/* ------------------------------------------------------------------------- */
/* Storage helpers                                                           */
/* ------------------------------------------------------------------------- */

static bool read_secure_file(const char *path, size_t max_len,
                             char **out, size_t *out_len,
                             char *reason, size_t reason_cap) {
    if (reason && reason_cap) reason[0] = '\0';
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        if (reason && reason_cap) {
            if (errno == ENOENT) snprintf(reason, reason_cap, "missing");
            else if (errno == ELOOP) snprintf(reason, reason_cap, "symlink");
            else snprintf(reason, reason_cap, "open failed");
        }
        return false;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        close(fd);
        if (reason && reason_cap) snprintf(reason, reason_cap, "stat failed");
        return false;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        if (reason && reason_cap) snprintf(reason, reason_cap, "not a regular file");
        return false;
    }
    if (st.st_uid != geteuid()) {
        close(fd);
        if (reason && reason_cap) snprintf(reason, reason_cap, "wrong owner");
        return false;
    }
    if ((st.st_mode & 0777) != 0600) {
        close(fd);
        if (reason && reason_cap) snprintf(reason, reason_cap, "insecure permissions");
        return false;
    }
    if (st.st_size < 0 || (size_t)st.st_size > max_len) {
        close(fd);
        if (reason && reason_cap) snprintf(reason, reason_cap, "unexpected size");
        return false;
    }
    size_t size = (size_t)st.st_size;
    char *buf = (char *)malloc(size + 1);
    if (!buf) {
        close(fd);
        if (reason && reason_cap) snprintf(reason, reason_cap, "out of memory");
        return false;
    }
    size_t got = 0;
    while (got < size) {
        ssize_t n = read(fd, buf + got, size - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            free(buf);
            close(fd);
            if (reason && reason_cap) snprintf(reason, reason_cap, "read failed");
            return false;
        }
        if (n == 0) break;
        got += (size_t)n;
    }
    close(fd);
    if (got != size) {
        free(buf);
        if (reason && reason_cap) snprintf(reason, reason_cap, "short read");
        return false;
    }
    buf[got] = '\0';
    *out = buf;
    if (out_len) *out_len = got;
    return true;
}

static bool tls_dir_readable(const char *dir, char *reason, size_t reason_cap) {
    struct stat st;
    if (lstat(dir, &st) != 0) {
        if (reason && reason_cap) {
            if (errno == ENOENT) snprintf(reason, reason_cap, "missing");
            else snprintf(reason, reason_cap, "unavailable");
        }
        return false;
    }
    if (!S_ISDIR(st.st_mode)) {
        if (reason && reason_cap) snprintf(reason, reason_cap, "not a directory");
        return false;
    }
    if (st.st_uid != geteuid()) {
        if (reason && reason_cap) snprintf(reason, reason_cap, "wrong owner");
        return false;
    }
    if ((st.st_mode & 0777) != 0700) {
        if (reason && reason_cap) snprintf(reason, reason_cap, "insecure directory permissions");
        return false;
    }
    return true;
}

static bool path_exists(const char *path) {
    struct stat st;
    return lstat(path, &st) == 0;
}

/* ------------------------------------------------------------------------- */
/* X.509 helpers                                                             */
/* ------------------------------------------------------------------------- */

static void clear_openssl_errors(void) {
    ERR_clear_error();
}

static int set_asn1_bytes(ASN1_STRING *str, const unsigned char *bytes, size_t len) {
#if TAILTLS_HAVE_ASN1_STRING_SET1_DATA
    return ASN1_STRING_set1_data(str, bytes, len);
#else
    if (len > INT_MAX) return 0;
    return ASN1_STRING_set(str, bytes, (int)len);
#endif
}

static int add_v3_extension(X509 *cert, int nid, const char *value) {
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, cert, cert, NULL, NULL, 0);
    X509_EXTENSION *ext = X509V3_EXT_nconf_nid(NULL, &ctx, nid, value);
    if (!ext) return 0;
    int ok = X509_add_ext(cert, ext, -1);
    X509_EXTENSION_free(ext);
    return ok;
}

static size_t utf8_truncate(const char *src, char *dst, size_t dst_cap) {
    if (!dst || dst_cap == 0) return 0;
    if (!src) src = "";
    size_t n = strlen(src);
    size_t limit = dst_cap - 1;
    if (n > limit) {
        n = limit;
        while (n > 0 && ((unsigned char)src[n] & 0xC0) == 0x80) n--;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
    return n;
}

static void format_name(const X509_NAME *name, char *out, size_t cap) {
    if (!out || cap == 0) return;
    out[0] = '\0';
    if (!name) return;
    size_t used = 0;
    int count = X509_NAME_entry_count(name);
    for (int i = 0; i < count; ++i) {
        const X509_NAME_ENTRY *entry = X509_NAME_get_entry(name, i);
        if (!entry) continue;
        const ASN1_OBJECT *obj = X509_NAME_ENTRY_get_object(entry);
        int nid = OBJ_obj2nid(obj);
        const char *short_name = (nid != NID_undef) ? OBJ_nid2sn(nid) : NULL;
        char oid[64] = {0};
        if (!short_name || !short_name[0]) {
            if (!OBJ_obj2txt(oid, sizeof(oid), obj, 1)) continue;
            short_name = oid;
        }
        unsigned char *utf8 = NULL;
        int len = ASN1_STRING_to_UTF8(&utf8, X509_NAME_ENTRY_get_data(entry));
        if (len < 0 || !utf8) {
            clear_openssl_errors();
            continue;
        }
        int w = snprintf(out + used, cap - used, "%s%s=%.*s",
                         used ? ", " : "", short_name, len, (const char *)utf8);
        OPENSSL_free(utf8);
        if (w <= 0 || (size_t)w >= cap - used) break;
        used += (size_t)w;
    }
}

static int pem_to_cert(const char *pem, X509 **out) {
    BIO *bio = BIO_new_mem_buf(pem, -1);
    if (!bio) return -1;
    X509 *cert = PEM_read_bio_X509(bio, NULL, NULL, NULL);
    BIO_free(bio);
    if (!cert) {
        clear_openssl_errors();
        return -1;
    }
    *out = cert;
    return 0;
}

static int pem_to_key(const char *pem, EVP_PKEY **out) {
    BIO *bio = BIO_new_mem_buf(pem, -1);
    if (!bio) return -1;
    EVP_PKEY *key = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
    BIO_free(bio);
    if (!key) {
        clear_openssl_errors();
        return -1;
    }
    *out = key;
    return 0;
}

static int fill_identity_from_x509(tailtls_identity_t *id, X509 *cert,
                                   const char *pem, size_t pem_len,
                                   char *err, size_t err_cap) {
    unsigned char *der = NULL;
    int der_len = i2d_X509(cert, &der);
    if (der_len <= 0 || !der) {
        clear_openssl_errors();
        return tls_fail(err, err_cap, "failed to encode certificate");
    }
    if (!tailtls_sha256_hex(der, (size_t)der_len, id->sha256) ||
        !tailtls_short_code_from_hex(id->sha256, id->short_code) ||
        !tailtls_display_from_hex(id->sha256, id->sha256_display)) {
        OPENSSL_free(der);
        return tls_fail(err, err_cap, "failed to fingerprint certificate");
    }
    id->cert_der = (uint8_t *)malloc((size_t)der_len);
    if (!id->cert_der) {
        OPENSSL_free(der);
        return tls_fail(err, err_cap, "out of memory");
    }
    memcpy(id->cert_der, der, (size_t)der_len);
    id->cert_der_len = (size_t)der_len;
    OPENSSL_free(der);

    if (!pem || !pem_len || pem_len >= sizeof(id->cert_pem)) {
        return tls_fail(err, err_cap, "certificate PEM unavailable");
    }
    memcpy(id->cert_pem, pem, pem_len);
    id->cert_pem[pem_len] = '\0';
    id->cert_pem_len = pem_len;

    struct tm tm;
    memset(&tm, 0, sizeof(tm));
    if (ASN1_TIME_to_tm(X509_get0_notAfter(cert), &tm) != 1) {
        clear_openssl_errors();
        return tls_fail(err, err_cap, "certificate has no usable validity");
    }
    time_t not_after = timegm(&tm);
    if (not_after == (time_t)-1) return tls_fail(err, err_cap, "certificate validity out of range");
    id->not_after_epoch = not_after;
    if (!strftime(id->not_after, sizeof(id->not_after), "%Y-%m-%dT%H:%M:%SZ", gmtime(&not_after))) {
        return tls_fail(err, err_cap, "failed to format certificate validity");
    }
    format_name(X509_get_subject_name(cert), id->subject, sizeof(id->subject));
    format_name(X509_get_issuer_name(cert), id->issuer, sizeof(id->issuer));
    id->self_signed =
        X509_NAME_cmp(X509_get_subject_name(cert), X509_get_issuer_name(cert)) == 0 &&
        X509_verify(cert, X509_get0_pubkey(cert)) == 1;
    if (!id->self_signed) clear_openssl_errors();
    return 0;
}

static int generate_identity(const char *hostname, const char *san_string,
                             const char *device_id, const char *san_hash,
                             const char *cert_pem_path, const char *key_pem_path,
                             const char *meta_path, bool replaced_existing,
                             const unsigned char *serial_override,
                             tailtls_identity_t **out,
                             char *err, size_t err_cap) {
    EVP_PKEY *pkey = NULL;
    X509 *cert = NULL;
    X509_NAME *subject = NULL;
    char *pem = NULL;
    char *key_pem = NULL;
    int rc = -1;

    pkey = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    if (!pkey) {
        clear_openssl_errors();
        return tls_fail(err, err_cap, "failed to generate P-256 key");
    }
    cert = X509_new_ex(NULL, NULL);
    if (!cert) {
        clear_openssl_errors();
        tls_fail(err, err_cap, "failed to allocate certificate");
        goto done;
    }
    if (X509_set_version(cert, 2) != 1) goto ossl_error;

    unsigned char serial_bytes[16];
    if (serial_override) {
        memcpy(serial_bytes, serial_override, sizeof(serial_bytes));
    } else if (RAND_bytes(serial_bytes, (int)sizeof(serial_bytes)) != 1) {
        goto ossl_error;
    }
    tailtls_normalize_serial_bytes(serial_bytes);
    ASN1_INTEGER *serial = ASN1_INTEGER_new();
    if (!serial) goto ossl_error;
    if (!set_asn1_bytes(serial, serial_bytes, sizeof(serial_bytes)) ||
        X509_set_serialNumber(cert, serial) != 1) {
        ASN1_INTEGER_free(serial);
        goto ossl_error;
    }
    ASN1_INTEGER_free(serial);

    if (X509_gmtime_adj(X509_getm_notBefore(cert), -3600L) == NULL ||
        X509_gmtime_adj(X509_getm_notAfter(cert), 397L * 86400L) == NULL) {
        goto ossl_error;
    }

    subject = X509_NAME_new();
    if (!subject) goto ossl_error;
    if (X509_NAME_add_entry_by_txt(subject, "O", MBSTRING_UTF8,
                                   (const unsigned char *)"TailRemote", -1, -1, 0) != 1) {
        goto ossl_error;
    }
    char base_host[256];
    if (hostname && hostname[0]) {
        utf8_truncate(hostname, base_host, sizeof(base_host));
    } else {
        if (gethostname(base_host, sizeof(base_host)) != 0 || !base_host[0]) {
            utf8_truncate("linux-host", base_host, sizeof(base_host));
        }
        base_host[sizeof(base_host) - 1] = '\0';
    }
    char cn[65];
    utf8_truncate("TailRemote ", cn, sizeof(cn));
    size_t prefix_len = strlen(cn);
    utf8_truncate(base_host, cn + prefix_len, sizeof(cn) - prefix_len);
    if (X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_UTF8,
                                   (const unsigned char *)cn, -1, -1, 0) != 1) {
        goto ossl_error;
    }
    if (X509_set_subject_name(cert, subject) != 1 ||
        X509_set_issuer_name(cert, subject) != 1) {
        goto ossl_error;
    }
    if (X509_set_pubkey(cert, pkey) != 1) goto ossl_error;

    if (!add_v3_extension(cert, NID_basic_constraints, "critical,CA:FALSE") ||
        !add_v3_extension(cert, NID_key_usage, "critical,digitalSignature") ||
        !add_v3_extension(cert, NID_ext_key_usage, "serverAuth") ||
        !add_v3_extension(cert, NID_subject_alt_name, san_string)) {
        goto ossl_error;
    }

    if (X509_sign(cert, pkey, EVP_sha256()) <= 0) goto ossl_error;

    size_t pem_len = 0;
    BIO *cert_bio = BIO_new(BIO_s_mem());
    if (!cert_bio || PEM_write_bio_X509(cert_bio, cert) != 1) {
        BIO_free(cert_bio);
        goto ossl_error;
    }
    char *cert_mem = NULL;
    long cert_mem_len = BIO_get_mem_data(cert_bio, &cert_mem);
    if (cert_mem_len <= 0 || !cert_mem) {
        BIO_free(cert_bio);
        goto ossl_error;
    }
    pem = (char *)malloc((size_t)cert_mem_len + 1);
    if (!pem) {
        BIO_free(cert_bio);
        tls_fail(err, err_cap, "out of memory");
        goto done;
    }
    memcpy(pem, cert_mem, (size_t)cert_mem_len);
    pem[cert_mem_len] = '\0';
    pem_len = (size_t)cert_mem_len;
    BIO_free(cert_bio);

    BIO *key_bio = BIO_new(BIO_s_mem());
    if (!key_bio || PEM_write_bio_PrivateKey(key_bio, pkey, NULL, NULL, 0, NULL, NULL) != 1) {
        BIO_free(key_bio);
        goto ossl_error;
    }
    char *key_mem = NULL;
    long key_mem_len = BIO_get_mem_data(key_bio, &key_mem);
    if (key_mem_len <= 0 || !key_mem) {
        BIO_free(key_bio);
        goto ossl_error;
    }
    key_pem = (char *)malloc((size_t)key_mem_len + 1);
    if (!key_pem) {
        BIO_free(key_bio);
        free(pem);
        tls_fail(err, err_cap, "out of memory");
        goto done;
    }
    memcpy(key_pem, key_mem, (size_t)key_mem_len);
    key_pem[key_mem_len] = '\0';
    BIO_free(key_bio);

    char meta[1024];
    int meta_len = 0;
    /* Compute the fingerprint from the encoded certificate before writing. */
    tailtls_identity_t *identity = (tailtls_identity_t *)calloc(1, sizeof(*identity));
    if (!identity) {
        free(pem);
        free(key_pem);
        tls_fail(err, err_cap, "out of memory");
        goto done;
    }
    if (fill_identity_from_x509(identity, cert, pem, pem_len, err, err_cap) != 0) {
        tailtls_identity_free(identity);
        free(pem);
        free(key_pem);
        goto done;
    }
    free(pem);
    meta_len = snprintf(meta, sizeof(meta),
                        "{\"device_id\":\"%s\",\"san_hash\":\"%s\","
                        "\"sha256\":\"%s\",\"not_after\":\"%s\"}\n",
                        device_id, san_hash, identity->sha256, identity->not_after);
    if (meta_len <= 0 || (size_t)meta_len >= sizeof(meta)) {
        tailtls_identity_free(identity);
        free(key_pem);
        tls_fail(err, err_cap, "metadata too large");
        goto done;
    }

    if (!tr_settings_write_atomic_0600(key_pem_path, key_pem, (size_t)key_mem_len)) {
        tailtls_identity_free(identity);
        free(key_pem);
        tls_fail(err, err_cap, "failed to store private key");
        goto done;
    }
    free(key_pem);
    key_pem = NULL;
    if (!tr_settings_write_atomic_0600(cert_pem_path, identity->cert_pem,
                                       identity->cert_pem_len)) {
        tailtls_identity_free(identity);
        tls_fail(err, err_cap, "failed to store certificate");
        goto done;
    }
    if (!tr_settings_write_atomic_0600(meta_path, meta, (size_t)meta_len)) {
        tailtls_identity_free(identity);
        tls_fail(err, err_cap, "failed to store certificate metadata");
        goto done;
    }

    snprintf(identity->cert_path, sizeof(identity->cert_path), "%s", cert_pem_path);
    snprintf(identity->key_path, sizeof(identity->key_path), "%s", key_pem_path);
    identity->replaced_existing = replaced_existing;
    *out = identity;
    rc = 0;
    goto done;

ossl_error:
    clear_openssl_errors();
    free(pem);
    free(key_pem);
    tls_fail(err, err_cap, "OpenSSL certificate generation failed");
done:
    if (subject) X509_NAME_free(subject);
    if (pkey) EVP_PKEY_free(pkey);
    if (cert) X509_free(cert);
    return rc;
}

static int load_identity(const char *cert_pem_path, const char *key_pem_path,
                         const char *meta_path, const char *device_id,
                         const char *san_hash, const char *expected_sha,
                         char *reason, size_t reason_cap,
                         tailtls_identity_t **out,
                         char *err, size_t err_cap) {
    char *cert_pem = NULL;
    char *key_pem = NULL;
    char *meta_buf = NULL;
    size_t cert_len = 0;
    size_t key_len = 0;
    X509 *cert = NULL;
    EVP_PKEY *key = NULL;
    tr_jv_t *meta = NULL;
    tailtls_identity_t *identity = NULL;
    int rc = -1;

    if (!read_secure_file(cert_pem_path, TAILTLS_CERT_MAX, &cert_pem, &cert_len,
                          reason, reason_cap)) goto done;
    if (!read_secure_file(key_pem_path, TAILTLS_KEY_MAX, &key_pem, &key_len,
                          reason, reason_cap)) goto done;
    if (!read_secure_file(meta_path, TAILTLS_META_MAX, &meta_buf, NULL,
                          reason, reason_cap)) goto done;

    if (pem_to_cert(cert_pem, &cert) != 0) {
        snprintf(reason, reason_cap, "unreadable certificate");
        goto done;
    }
    if (pem_to_key(key_pem, &key) != 0) {
        snprintf(reason, reason_cap, "unreadable private key");
        goto done;
    }
    if (X509_check_private_key(cert, key) != 1) {
        clear_openssl_errors();
        snprintf(reason, reason_cap, "certificate/key mismatch");
        goto done;
    }

    meta = tr_json_parse(meta_buf, strlen(meta_buf));
    if (!meta || meta->type != TR_JV_OBJECT) {
        snprintf(reason, reason_cap, "unreadable metadata");
        goto done;
    }
    const char *m_device = tr_jv_str(tr_jv_get(meta, "device_id"), "");
    const char *m_san = tr_jv_str(tr_jv_get(meta, "san_hash"), "");
    const char *m_sha = tr_jv_str(tr_jv_get(meta, "sha256"), "");
    if (!m_device[0] || strcmp(m_device, device_id) != 0) {
        snprintf(reason, reason_cap, "device ID mismatch");
        goto done;
    }
    if (!m_san[0] || strcmp(m_san, san_hash) != 0) {
        snprintf(reason, reason_cap, "SAN set changed");
        goto done;
    }
    if (!m_sha[0] || (expected_sha && strcmp(m_sha, expected_sha) != 0)) {
        snprintf(reason, reason_cap, "fingerprint metadata mismatch");
        goto done;
    }

    identity = (tailtls_identity_t *)calloc(1, sizeof(*identity));
    if (!identity) {
        snprintf(reason, reason_cap, "out of memory");
        goto done;
    }
    if (fill_identity_from_x509(identity, cert, cert_pem, cert_len, err, err_cap) != 0) {
        tailtls_identity_free(identity);
        identity = NULL;
        snprintf(reason, reason_cap, "invalid certificate");
        goto done;
    }
    if (strcmp(identity->sha256, m_sha) != 0) {
        tailtls_identity_free(identity);
        identity = NULL;
        snprintf(reason, reason_cap, "fingerprint metadata mismatch");
        goto done;
    }
    if (expected_sha && strcmp(identity->sha256, expected_sha) != 0) {
        tailtls_identity_free(identity);
        identity = NULL;
        snprintf(reason, reason_cap, "unexpected certificate identity");
        goto done;
    }
    if (!identity->self_signed) {
        tailtls_identity_free(identity);
        identity = NULL;
        snprintf(reason, reason_cap, "certificate is not self-signed");
        goto done;
    }
    time_t now = time(NULL);
    if (now == (time_t)-1 || identity->not_after_epoch <= now + TAILTLS_RENEW_WINDOW) {
        tailtls_identity_free(identity);
        identity = NULL;
        snprintf(reason, reason_cap, "certificate expiring");
        goto done;
    }
    snprintf(identity->cert_path, sizeof(identity->cert_path), "%s", cert_pem_path);
    snprintf(identity->key_path, sizeof(identity->key_path), "%s", key_pem_path);
    identity->replaced_existing = false;
    *out = identity;
    identity = NULL;
    rc = 0;
    goto done;

done:
    tr_json_free(meta);
    if (key) EVP_PKEY_free(key);
    if (cert) X509_free(cert);
    free(cert_pem);
    free(key_pem);
    free(meta_buf);
    if (identity) tailtls_identity_free(identity);
    return rc;
}

static int identity_ensure_impl(const char *hostname,
                                const char *const *dns_names, size_t dns_count,
                                const char *const *ipv4s, size_t ip_count,
                                bool force_rotate,
                                const unsigned char *serial_override,
                                tailtls_identity_t **out,
                                char *err, size_t err_cap) {
    if (err && err_cap) err[0] = '\0';
    if (!out) return tls_fail(err, err_cap, "invalid output pointer");
    *out = NULL;

    char dir[PATH_MAX];
    if (!tr_settings_tls_dir(dir, sizeof(dir))) {
        return tls_fail(err, err_cap, "certificate directory unavailable");
    }
    char cert_path[PATH_MAX], key_path[PATH_MAX], meta_path[PATH_MAX];
    if (snprintf(cert_path, sizeof(cert_path), "%s/cert.pem", dir) >= (int)sizeof(cert_path) ||
        snprintf(key_path, sizeof(key_path), "%s/key.pem", dir) >= (int)sizeof(key_path) ||
        snprintf(meta_path, sizeof(meta_path), "%s/meta.json", dir) >= (int)sizeof(meta_path)) {
        return tls_fail(err, err_cap, "certificate path too long");
    }

    tls_san_set_t san;
    char san_string[4096];
    if (!build_san_set(&san, hostname, dns_names, dns_count, ipv4s, ip_count,
                       san_string, sizeof(san_string))) {
        return tls_fail(err, err_cap, "could not build certificate SAN list");
    }
    char san_hash[65];
    if (!tailtls_sha256_hex(san_string, strlen(san_string), san_hash)) {
        return tls_fail(err, err_cap, "failed to hash certificate SAN list");
    }

    char device_id[64];
    if (!tr_settings_load_or_create_device_id(device_id, sizeof(device_id))) {
        return tls_fail(err, err_cap, "host device ID unavailable");
    }

    bool existed = path_exists(cert_path) || path_exists(key_path) ||
                   path_exists(meta_path) || path_exists(dir);

    if (!force_rotate) {
        char reason[128] = {0};
        char dir_reason[128] = {0};
        if (tls_dir_readable(dir, dir_reason, sizeof(dir_reason))) {
            tailtls_identity_t *loaded = NULL;
            char load_err[192] = {0};
            if (load_identity(cert_path, key_path, meta_path, device_id,
                              san_hash, NULL, reason, sizeof(reason),
                              &loaded, load_err, sizeof(load_err)) == 0) {
                *out = loaded;
                return 0;
            }
            if (reason[0] && strcmp(reason, "missing") != 0) {
                fprintf(stderr, "tailtls: regenerating certificate identity (%s)\n",
                        reason[0] ? reason : load_err);
            }
        } else if (dir_reason[0] && strcmp(dir_reason, "missing") != 0) {
            fprintf(stderr, "tailtls: regenerating certificate identity (%s)\n", dir_reason);
        }
    } else if (existed) {
        fprintf(stderr, "tailtls: rotating certificate identity (requested)\n");
    }

    return generate_identity(hostname, san_string, device_id, san_hash,
                             cert_path, key_path, meta_path, existed,
                             serial_override, out, err, err_cap);
}

int tailtls_identity_ensure(const char *hostname,
                            const char *const *dns_names, size_t dns_count,
                            const char *const *ipv4s, size_t ip_count,
                            bool force_rotate,
                            tailtls_identity_t **out,
                            char *err, size_t err_cap) {
    return identity_ensure_impl(hostname, dns_names, dns_count, ipv4s, ip_count,
                                force_rotate, NULL, out, err, err_cap);
}

#ifdef TAILTLS_TEST_HOOKS
int tailtls_identity_ensure_with_serial(const char *hostname,
                                        const char *const *dns_names, size_t dns_count,
                                        const char *const *ipv4s, size_t ip_count,
                                        bool force_rotate,
                                        const unsigned char serial_bytes[16],
                                        tailtls_identity_t **out,
                                        char *err, size_t err_cap) {
    if (!serial_bytes) return tls_fail(err, err_cap, "missing serial bytes");
    return identity_ensure_impl(hostname, dns_names, dns_count, ipv4s, ip_count,
                                force_rotate, serial_bytes, out, err, err_cap);
}
#endif

void tailtls_identity_free(tailtls_identity_t *identity) {
    if (!identity) return;
    free(identity->cert_der);
    free(identity);
}

void tailtls_normalize_serial_bytes(unsigned char serial[16]) {
    if (!serial) return;
    /* a leading zero byte makes the DER INTEGER non-minimal, and a high bit
     * would make it negative; both cause strict X.509 decoders to reject the
     * generated certificate when it is reloaded from disk. */
    serial[0] &= 0x7f;
    if (serial[0] == 0) serial[0] = 1;
}
