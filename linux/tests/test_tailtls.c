#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "tailtls/tailtls.h"
#include "tr_json.h"
#include "tr_settings.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            exit(1);                                                             \
        }                                                                        \
    } while (0)

#if defined(OPENSSL_VERSION_MAJOR) && \
    (OPENSSL_VERSION_MAJOR > 4 || \
     (OPENSSL_VERSION_MAJOR == 4 && OPENSSL_VERSION_MINOR >= 1))
#define TEST_HAVE_OPENSSL_41_API 1
#else
#define TEST_HAVE_OPENSSL_41_API 0
#endif

static size_t asn1_string_len(const ASN1_STRING *s) {
    if (!s) return 0;
#if TEST_HAVE_OPENSSL_41_API
    return ASN1_STRING_get_length(s);
#else
    int len = ASN1_STRING_length(s);
    return len > 0 ? (size_t)len : 0;
#endif
}

static bool cert_san_contains_dns(const X509 *cert, const char *want) {
    GENERAL_NAMES *names =
        (GENERAL_NAMES *)X509_get_ext_d2i(cert, NID_subject_alt_name, NULL, NULL);
    if (!names) return false;
    bool found = false;
    int count = sk_GENERAL_NAME_num(names);
    for (int i = 0; i < count && !found; ++i) {
        const GENERAL_NAME *name = sk_GENERAL_NAME_value(names, i);
        if (!name || name->type != GEN_DNS || !name->d.dNSName) continue;
        unsigned char *utf8 = NULL;
        int len = ASN1_STRING_to_UTF8(&utf8, name->d.dNSName);
        if (len >= 0 && utf8) {
            found = (size_t)len == strlen(want) && memcmp(utf8, want, (size_t)len) == 0;
        }
        OPENSSL_free(utf8);
    }
    GENERAL_NAMES_free(names);
    return found;
}

static bool cert_san_contains_ipv4(const X509 *cert, const char *want) {
    unsigned char expected[4];
    if (!cert || !want || inet_pton(AF_INET, want, expected) != 1) return false;
    GENERAL_NAMES *names =
        (GENERAL_NAMES *)X509_get_ext_d2i(cert, NID_subject_alt_name, NULL, NULL);
    if (!names) return false;
    bool found = false;
    int count = sk_GENERAL_NAME_num(names);
    for (int i = 0; i < count && !found; ++i) {
        const GENERAL_NAME *name = sk_GENERAL_NAME_value(names, i);
        if (!name || name->type != GEN_IPADD || !name->d.iPAddress) continue;
        const unsigned char *data = ASN1_STRING_get0_data(name->d.iPAddress);
        if (data && asn1_string_len(name->d.iPAddress) == sizeof(expected) &&
            memcmp(data, expected, sizeof(expected)) == 0) {
            found = true;
        }
    }
    GENERAL_NAMES_free(names);
    return found;
}

static const char kFixtureDerB64[] =
    "MIICEzCCAbqgAwIBAgIUe7cTjlOFzdtfXvfUGi8eatkM/sQwCgYIKoZIzj0EAwIwNjETMBEGA1UECgwK"
    "VGFpbFJlbW90ZTEfMB0GA1UEAwwWVGFpbFJlbW90ZSB2ZWN0b3ItaG9zdDAeFw0yNjEyMjkwNjIyNDda"
    "Fw0yODAxMzAwNjIyNDdaMDYxEzARBgNVBAoMClRhaWxSZW1vdGUxHzAdBgNVBAMMFlRhaWxSZW1vdGUg"
    "dmVjdG9yLWhvc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARcAmNi+8Pr2rzXlpAmGpdbMgwcRQ/t"
    "/Y//7Q4XyHwAmg6ud49fihyMZFOXHmok/6zLCZOvFCRNmNsslK6nN0dSo4GlMIGiMB0GA1UdDgQWBBTv"
    "ui+n8K1tf/otZgSPD1AXWqYgnTAfBgNVHSMEGDAWgBTvui+n8K1tf/otZgSPD1AXWqYgnTAMBgNVHRMB"
    "Af8EAjAAMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATAtBgNVHREEJjAkgglsb2Nh"
    "bGhvc3SCC3ZlY3Rvci1ob3N0hwR/AAABhwTAAAIKMAoGCCqGSM49BAMCA0cAMEQCICqTzD6CT0OsdSlh"
    "Muyol12EENiaak7lK0emtm6oCLj3AiA934frtUwJnIKWOx2EV1QtzUVbR8eRcgxrlwKizZZaGQ==";

static int b64_val(int c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static size_t b64_decode(const char *in, unsigned char *out, size_t cap) {
    size_t n = 0;
    int acc = 0, bits = 0;
    for (const char *p = in; *p; ++p) {
        if (*p == '=') break;
        int v = b64_val((unsigned char)*p);
        if (v < 0) continue;
        acc = (acc << 6) | v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            CHECK(n < cap);
            out[n++] = (unsigned char)((acc >> bits) & 0xFF);
            acc &= (1 << bits) - 1;
        }
    }
    return n;
}

static void write_file_0600(const char *path, const void *data, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    CHECK(fd >= 0);
    CHECK(fchmod(fd, 0600) == 0);
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, (const char *)data + off, len - off);
        CHECK(w > 0);
        off += (size_t)w;
    }
    CHECK(close(fd) == 0);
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

static tailtls_identity_t *ensure_ok(const char *hostname,
                                     const char *const *dns, size_t dns_n,
                                     const char *const *ips, size_t ip_n,
                                     bool force) {
    char err[256] = {0};
    tailtls_identity_t *id = NULL;
    CHECK(tailtls_identity_ensure(hostname, dns, dns_n, ips, ip_n, force,
                                  &id, err, sizeof(err)) == 0);
    CHECK(id != NULL);
    return id;
}

static void check_profile(const tailtls_identity_t *id) {
    const unsigned char *p = id->cert_der;
    X509 *cert = d2i_X509(NULL, &p, (long)id->cert_der_len);
    CHECK(cert != NULL);
    CHECK(X509_get_version(cert) == 2);
    CHECK(X509_get_signature_nid(cert) == NID_ecdsa_with_SHA256);

    EVP_PKEY *pkey = X509_get_pubkey(cert);
    CHECK(pkey != NULL);
    CHECK(EVP_PKEY_base_id(pkey) == EVP_PKEY_EC);
    CHECK(EVP_PKEY_get_bits(pkey) == 256);
    CHECK(EVP_PKEY_is_a(pkey, "EC"));
    {
        char group[64] = {0};
        size_t group_len = 0;
        CHECK(EVP_PKEY_get_utf8_string_param(pkey, OSSL_PKEY_PARAM_GROUP_NAME,
                                             group, sizeof(group), &group_len) == 1);
        CHECK(strcmp(group, "prime256v1") == 0);
    }

    CHECK(id->self_signed);
    CHECK(strstr(id->subject, "O=TailRemote") != NULL);
    CHECK(strstr(id->subject, "CN=TailRemote vector-host") != NULL);
    CHECK(strcmp(id->subject, id->issuer) == 0);

    struct tm tm;
    time_t now = time(NULL);
    memset(&tm, 0, sizeof(tm));
    CHECK(ASN1_TIME_to_tm(X509_get0_notBefore(cert), &tm) == 1);
    time_t not_before = timegm(&tm);
    memset(&tm, 0, sizeof(tm));
    CHECK(ASN1_TIME_to_tm(X509_get0_notAfter(cert), &tm) == 1);
    time_t not_after = timegm(&tm);
    CHECK(not_before <= now);
    CHECK(not_after - now >= 396 * 86400);
    CHECK(not_after - now <= 398 * 86400);

    int idx = X509_get_ext_by_NID(cert, NID_basic_constraints, -1);
    CHECK(idx >= 0);
    const X509_EXTENSION *ext = X509_get_ext(cert, idx);
    CHECK(ext != NULL && X509_EXTENSION_get_critical(ext) == 1);
    BASIC_CONSTRAINTS *bc = (BASIC_CONSTRAINTS *)X509_get_ext_d2i(cert, NID_basic_constraints, NULL, NULL);
    CHECK(bc != NULL && bc->ca == 0);
    BASIC_CONSTRAINTS_free(bc);

    idx = X509_get_ext_by_NID(cert, NID_key_usage, -1);
    CHECK(idx >= 0);
    ext = X509_get_ext(cert, idx);
    CHECK(ext != NULL && X509_EXTENSION_get_critical(ext) == 1);
    ASN1_BIT_STRING *ku = (ASN1_BIT_STRING *)X509_get_ext_d2i(cert, NID_key_usage, NULL, NULL);
    CHECK(ku != NULL && ASN1_BIT_STRING_get_bit(ku, 0) == 1);
    ASN1_BIT_STRING_free(ku);

    EXTENDED_KEY_USAGE *eku = (EXTENDED_KEY_USAGE *)X509_get_ext_d2i(cert, NID_ext_key_usage, NULL, NULL);
    CHECK(eku != NULL && sk_ASN1_OBJECT_num(eku) >= 1);
    CHECK(OBJ_obj2nid(sk_ASN1_OBJECT_value(eku, 0)) == NID_server_auth);
    EXTENDED_KEY_USAGE_free(eku);

    CHECK(cert_san_contains_dns(cert, "localhost"));
    CHECK(cert_san_contains_dns(cert, "vector-host"));
    CHECK(cert_san_contains_dns(cert, "vector-host.local"));
    CHECK(cert_san_contains_dns(cert, "ts-host.ts.net"));
    CHECK(!cert_san_contains_dns(cert, "unrelated.example"));
    CHECK(cert_san_contains_ipv4(cert, "127.0.0.1"));
    CHECK(cert_san_contains_ipv4(cert, "192.0.2.10"));
    CHECK(cert_san_contains_ipv4(cert, "10.0.0.5"));

    EVP_PKEY_free(pkey);
    X509_free(cert);
}

static void check_storage(const char *tls_dir, const tailtls_identity_t *id) {
    struct stat st;
    CHECK(stat(tls_dir, &st) == 0 && S_ISDIR(st.st_mode));
    CHECK((st.st_mode & 0777) == 0700);
    CHECK(st.st_uid == geteuid());
    CHECK(lstat(id->cert_path, &st) == 0 && S_ISREG(st.st_mode));
    CHECK((st.st_mode & 0777) == 0600);
    CHECK(lstat(id->key_path, &st) == 0 && S_ISREG(st.st_mode));
    CHECK((st.st_mode & 0777) == 0600);
    char meta[PATH_MAX];
    int n = snprintf(meta, sizeof(meta), "%s/meta.json", tls_dir);
    CHECK(n > 0 && (size_t)n < sizeof(meta));
    CHECK(lstat(meta, &st) == 0 && S_ISREG(st.st_mode));
    CHECK((st.st_mode & 0777) == 0600);
    FILE *fp = fopen(id->cert_path, "rb");
    CHECK(fp != NULL);
    X509 *disk_cert = PEM_read_X509(fp, NULL, NULL, NULL);
    fclose(fp);
    CHECK(disk_cert != NULL);
    X509_free(disk_cert);
}

/* Minimal DER walker used to inspect the serial INTEGER exactly as encoded in
 * Certificate ::= SEQUENCE { tbsCertificate SEQUENCE { [0] version?, serialNumber ... } }. */
static bool der_next(const unsigned char **pos, const unsigned char *end,
                     unsigned char *tag, const unsigned char **content,
                     size_t *content_len) {
    const unsigned char *p = *pos;
    if (!p || !end || !tag || !content || !content_len || end - p < 2) return false;
    unsigned char t = *p++;
    unsigned char first = *p++;
    size_t len = first;
    if (first & 0x80) {
        size_t n = first & 0x7f;
        if (n == 0 || n > 4 || (size_t)(end - p) < n) return false;
        len = 0;
        for (size_t i = 0; i < n; ++i) len = (len << 8) | (size_t)*p++;
    }
    if ((size_t)(end - p) < len) return false;
    *tag = t;
    *content = p;
    *content_len = len;
    *pos = p + len;
    return true;
}

static void check_cert_serial_body(const tailtls_identity_t *id,
                                   const unsigned char expected[16]) {
    CHECK(id != NULL && id->cert_der != NULL && id->cert_der_len > 0);
    const unsigned char *pos = id->cert_der;
    const unsigned char *end = id->cert_der + id->cert_der_len;
    unsigned char tag = 0;
    const unsigned char *content = NULL;
    size_t content_len = 0;
    CHECK(der_next(&pos, end, &tag, &content, &content_len));
    CHECK(tag == 0x30);
    const unsigned char *cert_end = content + content_len;
    const unsigned char *tbs_pos = content;
    CHECK(der_next(&tbs_pos, cert_end, &tag, &content, &content_len));
    CHECK(tag == 0x30);
    const unsigned char *tbs_end = content + content_len;
    const unsigned char *field_pos = content;
    CHECK(der_next(&field_pos, tbs_end, &tag, &content, &content_len));
    if (tag == 0xa0) {
        CHECK(der_next(&field_pos, tbs_end, &tag, &content, &content_len));
    }
    CHECK(tag == 0x02);
    CHECK(content_len == 16);
    CHECK(content[0] >= 0x01 && content[0] <= 0x7f);
    if (expected) CHECK(memcmp(content, expected, 16) == 0);
}

/* Re-sign the same key/subject/SANs with a short lifetime so the 30-day renewal
 * path can be exercised deterministically, and point metadata at its digest. */
static void install_expiring_cert(const char *tls_dir, const tailtls_identity_t *id) {
    char cert_path[PATH_MAX], key_path[PATH_MAX], meta_path[PATH_MAX];
    int n = snprintf(cert_path, sizeof(cert_path), "%s/cert.pem", tls_dir);
    CHECK(n > 0 && (size_t)n < sizeof(cert_path));
    n = snprintf(key_path, sizeof(key_path), "%s/key.pem", tls_dir);
    CHECK(n > 0 && (size_t)n < sizeof(key_path));
    n = snprintf(meta_path, sizeof(meta_path), "%s/meta.json", tls_dir);
    CHECK(n > 0 && (size_t)n < sizeof(meta_path));

    X509 *old = NULL;
    {
        const unsigned char *p = id->cert_der;
        old = d2i_X509(NULL, &p, (long)id->cert_der_len);
        CHECK(old != NULL);
    }
    FILE *kfp = fopen(key_path, "rb");
    CHECK(kfp != NULL);
    EVP_PKEY *key = PEM_read_PrivateKey(kfp, NULL, NULL, NULL);
    fclose(kfp);
    CHECK(key != NULL);

    X509 *cert = X509_new_ex(NULL, NULL);
    CHECK(cert != NULL);
    CHECK(X509_set_version(cert, 2) == 1);
    CHECK(ASN1_INTEGER_set(X509_get_serialNumber(cert), 424242) == 1);
    CHECK(X509_gmtime_adj(X509_getm_notBefore(cert), -3600L) != NULL);
    CHECK(X509_gmtime_adj(X509_getm_notAfter(cert), 86400L) != NULL);
    CHECK(X509_set_subject_name(cert, X509_get_subject_name(old)) == 1);
    CHECK(X509_set_issuer_name(cert, X509_get_issuer_name(old)) == 1);
    CHECK(X509_set_pubkey(cert, key) == 1);
    for (int i = 0; i < X509_get_ext_count(old); ++i) {
        X509_EXTENSION *dup = X509_EXTENSION_dup(X509_get_ext(old, i));
        CHECK(dup != NULL);
        CHECK(X509_add_ext(cert, dup, -1) == 1);
        X509_EXTENSION_free(dup);
    }
    CHECK(X509_sign(cert, key, EVP_sha256()) > 0);

    BIO *bio = BIO_new(BIO_s_mem());
    CHECK(bio != NULL);
    CHECK(PEM_write_bio_X509(bio, cert) == 1);
    char *pem = NULL;
    long pem_len = BIO_get_mem_data(bio, &pem);
    CHECK(pem && pem_len > 0);
    write_file_0600(cert_path, pem, (size_t)pem_len);

    unsigned char *der = NULL;
    int der_len = i2d_X509(cert, &der);
    CHECK(der_len > 0 && der != NULL);
    char new_sha[65], new_display[96], new_code[10];
    CHECK(tailtls_sha256_hex(der, (size_t)der_len, new_sha));
    CHECK(tailtls_display_from_hex(new_sha, new_display));
    CHECK(tailtls_short_code_from_hex(new_sha, new_code));

    char *meta = read_file_alloc(meta_path, NULL);
    char *field = strstr(meta, "\"sha256\":\"");
    CHECK(field != NULL);
    field += strlen("\"sha256\":\"");
    CHECK(strlen(field) >= 64);
    memcpy(field, new_sha, 64);
    write_file_0600(meta_path, meta, strlen(meta));
    free(meta);

    OPENSSL_free(der);
    BIO_free(bio);
    X509_free(cert);
    EVP_PKEY_free(key);
    X509_free(old);
}

int main(void) {
    alarm(30);

    /* Deterministic fingerprint and short-code vectors. */
    char hex[65], code[10], display[96];
    CHECK(tailtls_sha256_hex("", 0, hex));
    CHECK(strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0);
    CHECK(tailtls_short_code_from_hex(hex, code));
    CHECK(strcmp(code, "WERC-8GMR") == 0);
    CHECK(tailtls_display_from_hex(hex, display));
    CHECK(strlen(display) == 95);
    CHECK(strncmp(display, "E3:B0:C4:42", 11) == 0);

    CHECK(tailtls_sha256_hex("TailRemote TLS", 14, hex));
    CHECK(tailtls_short_code_from_hex(hex, code));
    CHECK(strcmp(code, "EPNS-WXM8") == 0);
    CHECK(tailtls_sha256_hex("tailremote.example", 18, hex));
    CHECK(tailtls_short_code_from_hex(hex, code));
    CHECK(strcmp(code, "NBPJ-4CYA") == 0);
    CHECK(!tailtls_short_code_from_hex("not-a-digest", code));
    CHECK(!tailtls_display_from_hex("zzzz", display));

    unsigned char fixture_der[2048];
    size_t fixture_len = b64_decode(kFixtureDerB64, fixture_der, sizeof(fixture_der));
    CHECK(fixture_len > 100);
    CHECK(tailtls_sha256_hex(fixture_der, fixture_len, hex));
    CHECK(strcmp(hex, "3f1fd4b34fbcead61565bd9c67fffc84da3476e9d7dcc9b6688ce100cd8e9b41") == 0);
    CHECK(tailtls_short_code_from_hex(hex, code));
    CHECK(strcmp(code, "7WFX-9CTF") == 0);
    CHECK(tailtls_display_from_hex(hex, display));
    CHECK(strlen(display) == 95);
    CHECK(strncmp(display, "3F:1F:", 5) == 0);
    CHECK(strcmp(display + 90, "9B:41") == 0);

    /* Serial normalization: a leading zero (or high bit) must never survive
     * into the DER INTEGER body, or strict X.509 decoders reject the cert. */
    {
        unsigned char serial[16];
        memset(serial, 0, sizeof(serial));
        serial[1] = 0x19;
        serial[15] = 0xbe;
        tailtls_normalize_serial_bytes(serial);
        CHECK(serial[0] == 0x01);
        CHECK(serial[1] == 0x19);
        CHECK(serial[15] == 0xbe);

        ASN1_INTEGER *ai = ASN1_INTEGER_new();
        CHECK(ai != NULL);
#if TEST_HAVE_OPENSSL_41_API
        CHECK(ASN1_STRING_set1_data(ai, serial, sizeof(serial)) == 1);
#else
        CHECK(ASN1_STRING_set(ai, serial, (int)sizeof(serial)) == 1);
#endif
        unsigned char *serial_der = NULL;
        int serial_der_len = i2d_ASN1_INTEGER(ai, &serial_der);
        CHECK(serial_der_len == 18);
        CHECK(serial_der != NULL);
        CHECK(serial_der[0] == 0x02 && serial_der[1] == 16 && serial_der[2] == 0x01);
        OPENSSL_free(serial_der);
        ASN1_INTEGER_free(ai);

        memset(serial, 0x80, sizeof(serial));
        tailtls_normalize_serial_bytes(serial);
        CHECK(serial[0] == 0x01);
        memset(serial, 0xff, sizeof(serial));
        tailtls_normalize_serial_bytes(serial);
        CHECK(serial[0] == 0x7f);
        tailtls_normalize_serial_bytes(NULL);
    }

    char tmpl[] = "/tmp/tr-tailtls-test-XXXXXX";
    char *dir = mkdtemp(tmpl);
    CHECK(dir != NULL);
    char settings[PATH_MAX], tls_dir[PATH_MAX];
    int n = snprintf(settings, sizeof(settings), "%s/settings.json", dir);
    CHECK(n > 0 && (size_t)n < sizeof(settings));
    n = snprintf(tls_dir, sizeof(tls_dir), "%s/tls", dir);
    CHECK(n > 0 && (size_t)n < sizeof(tls_dir));
    CHECK(setenv("TAILREMOTE_SETTINGS_PATH", settings, 1) == 0);
    CHECK(unsetenv("TAILREMOTE_TLS_DIR") == 0);

    const char *dns1[] = { "ts-host.ts.net" };
    const char *ips1[] = { "192.0.2.10", "10.0.0.5" };
    tailtls_identity_t *id = ensure_ok("vector-host", dns1, 1, ips1, 2, false);
    CHECK(id->cert_pem_len > 0);
    {
        char expected_cert[PATH_MAX];
        int w = snprintf(expected_cert, sizeof(expected_cert), "%s/cert.pem", tls_dir);
        CHECK(w > 0 && (size_t)w < sizeof(expected_cert));
        CHECK(strcmp(id->cert_path, expected_cert) == 0);
    }
    check_profile(id);
    check_storage(tls_dir, id);
    check_cert_serial_body(id, NULL);

    char sha1[65];
    snprintf(sha1, sizeof(sha1), "%s", id->sha256);

    /* A second call with the same identity reuses the stored certificate. */
    tailtls_identity_t *same = ensure_ok("vector-host", dns1, 1, ips1, 2, false);
    CHECK(strcmp(same->sha256, sha1) == 0);
    CHECK(!same->replaced_existing);
    tailtls_identity_free(same);

    /* Changing the advertised SAN set rotates the certificate. */
    const char *dns2[] = { "ts-host.ts.net", "second.ts.net" };
    tailtls_identity_t *san_changed = ensure_ok("vector-host", dns2, 2, ips1, 2, false);
    char sha2[65], sha3[65];
    snprintf(sha2, sizeof(sha2), "%s", san_changed->sha256);
    CHECK(strcmp(sha2, sha1) != 0);
    CHECK(san_changed->replaced_existing);
    tailtls_identity_free(san_changed);
    tailtls_identity_t *san_repeat = ensure_ok("vector-host", dns2, 2, ips1, 2, false);
    CHECK(strcmp(san_repeat->sha256, sha2) == 0);
    CHECK(!san_repeat->replaced_existing);
    tailtls_identity_free(san_repeat);

    /* Explicit rotation requests always mint a new identity. */
    tailtls_identity_t *forced = ensure_ok("vector-host", dns2, 2, ips1, 2, true);
    CHECK(strcmp(forced->sha256, sha2) != 0);
    CHECK(forced->replaced_existing);
    snprintf(sha3, sizeof(sha3), "%s", forced->sha256);
    tailtls_identity_free(forced);

    /* Device ID binding: metadata naming another device forces rotation. */
    char meta_path[PATH_MAX];
    n = snprintf(meta_path, sizeof(meta_path), "%s/meta.json", tls_dir);
    CHECK(n > 0 && (size_t)n < sizeof(meta_path));
    {
        char *meta = read_file_alloc(meta_path, NULL);
        char *field = strstr(meta, "\"device_id\":\"");
        CHECK(field != NULL);
        field += strlen("\"device_id\":\"");
        CHECK(strlen(field) >= 32);
        memset(field, 'c', 32);
        write_file_0600(meta_path, meta, strlen(meta));
        free(meta);
    }
    tailtls_identity_t *dev_changed = ensure_ok("vector-host", dns2, 2, ips1, 2, false);
    CHECK(strcmp(dev_changed->sha256, sha3) != 0);
    CHECK(dev_changed->replaced_existing);
    char sha4[65];
    snprintf(sha4, sizeof(sha4), "%s", dev_changed->sha256);
    tailtls_identity_free(dev_changed);

    /* Insecure file modes are rejected and repaired by regeneration. */
    {
        char key_path[PATH_MAX];
        n = snprintf(key_path, sizeof(key_path), "%s/key.pem", tls_dir);
        CHECK(n > 0 && (size_t)n < sizeof(key_path));
        CHECK(chmod(key_path, 0644) == 0);
        tailtls_identity_t *perm_fixed = ensure_ok("vector-host", dns2, 2, ips1, 2, false);
        CHECK(strcmp(perm_fixed->sha256, sha4) != 0);
        CHECK(perm_fixed->replaced_existing);
        snprintf(sha4, sizeof(sha4), "%s", perm_fixed->sha256);
        tailtls_identity_free(perm_fixed);
        CHECK(chmod(tls_dir, 0755) == 0);
        tailtls_identity_t *dir_fixed = ensure_ok("vector-host", dns2, 2, ips1, 2, false);
        CHECK(strcmp(dir_fixed->sha256, sha4) != 0);
        CHECK(dir_fixed->replaced_existing);
        snprintf(sha4, sizeof(sha4), "%s", dir_fixed->sha256);
        check_storage(tls_dir, dir_fixed);
        tailtls_identity_free(dir_fixed);
    }

    /* A key from another certificate no longer matches; regenerate. */
    {
        char alt_tmpl[] = "/tmp/tr-tailtls-alt-XXXXXX";
        char *alt = mkdtemp(alt_tmpl);
        CHECK(alt != NULL);
        CHECK(setenv("TAILREMOTE_TLS_DIR", alt, 1) == 0);
        const char *alt_dns[] = { "alt-host.example" };
        const char *alt_ips[] = { "192.0.2.20" };
        tailtls_identity_t *alt_id = ensure_ok("alt-host", alt_dns, 1, alt_ips, 1, false);
        char alt_key[PATH_MAX];
        n = snprintf(alt_key, sizeof(alt_key), "%s/key.pem", alt);
        CHECK(n > 0 && (size_t)n < sizeof(alt_key));
        size_t alt_key_len = 0;
        char *alt_key_pem = read_file_alloc(alt_key, &alt_key_len);
        char key_path[PATH_MAX];
        n = snprintf(key_path, sizeof(key_path), "%s/key.pem", tls_dir);
        CHECK(n > 0 && (size_t)n < sizeof(key_path));
        write_file_0600(key_path, alt_key_pem, alt_key_len);
        free(alt_key_pem);
        tailtls_identity_free(alt_id);
        CHECK(unsetenv("TAILREMOTE_TLS_DIR") == 0);

        tailtls_identity_t *mismatch = ensure_ok("vector-host", dns2, 2, ips1, 2, false);
        CHECK(strcmp(mismatch->sha256, sha4) != 0);
        CHECK(mismatch->replaced_existing);
        snprintf(sha4, sizeof(sha4), "%s", mismatch->sha256);
        tailtls_identity_free(mismatch);

        char alt_cleanup[PATH_MAX];
        n = snprintf(alt_cleanup, sizeof(alt_cleanup), "%s/key.pem", alt);
        if (n > 0 && (size_t)n < sizeof(alt_cleanup)) unlink(alt_cleanup);
        n = snprintf(alt_cleanup, sizeof(alt_cleanup), "%s/cert.pem", alt);
        if (n > 0 && (size_t)n < sizeof(alt_cleanup)) unlink(alt_cleanup);
        n = snprintf(alt_cleanup, sizeof(alt_cleanup), "%s/meta.json", alt);
        if (n > 0 && (size_t)n < sizeof(alt_cleanup)) unlink(alt_cleanup);
        rmdir(alt);
    }

    /* A certificate inside the 30-day renewal window is replaced. */
    {
        tailtls_identity_t *current = ensure_ok("vector-host", dns2, 2, ips1, 2, false);
        install_expiring_cert(tls_dir, current);
        tailtls_identity_free(current);
        tailtls_identity_t *renewed = ensure_ok("vector-host", dns2, 2, ips1, 2, false);
        CHECK(strcmp(renewed->sha256, sha4) != 0);
        CHECK(renewed->replaced_existing);
        CHECK(renewed->not_after_epoch > time(NULL) + 30 * 86400);
        tailtls_identity_free(renewed);
    }

    /* Deterministic seam: force a serial whose first byte needs normalization,
     * then inspect the generated certificate's actual DER INTEGER. Removing
     * normalization from generate_identity fails this deterministically. */
    {
        unsigned char raw_serial[16];
        unsigned char expected_serial[16];
        memset(raw_serial, 0, sizeof(raw_serial));
        raw_serial[1] = 0x19;
        raw_serial[15] = 0xbe;
        memcpy(expected_serial, raw_serial, sizeof(expected_serial));
        expected_serial[0] = 0x01;

        char serial_tmpl[] = "/tmp/tr-tailtls-serial-XXXXXX";
        char *serial_dir = mkdtemp(serial_tmpl);
        CHECK(serial_dir != NULL);
        CHECK(setenv("TAILREMOTE_TLS_DIR", serial_dir, 1) == 0);
        const char *sdns[] = { "serial-host" };
        tailtls_identity_t *serial_id = NULL;
        char serial_err[192] = {0};
        CHECK(tailtls_identity_ensure_with_serial("serial-host", sdns, 1, ips1, 2, false,
                                                  raw_serial, &serial_id,
                                                  serial_err, sizeof(serial_err)) == 0);
        CHECK(serial_id != NULL);
        check_cert_serial_body(serial_id, expected_serial);
        tailtls_identity_free(serial_id);
        CHECK(unsetenv("TAILREMOTE_TLS_DIR") == 0);

        char serial_clean[PATH_MAX];
        const char *serial_names[] = { "cert.pem", "key.pem", "meta.json" };
        for (size_t i = 0; i < sizeof(serial_names) / sizeof(serial_names[0]); ++i) {
            n = snprintf(serial_clean, sizeof(serial_clean), "%s/%s", serial_dir,
                         serial_names[i]);
            if (n > 0 && (size_t)n < sizeof(serial_clean)) unlink(serial_clean);
        }
        rmdir(serial_dir);
    }

    /* Cleanup. */
    char clean[PATH_MAX];
    const char *names[] = { "cert.pem", "key.pem", "meta.json" };
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
        n = snprintf(clean, sizeof(clean), "%s/%s", tls_dir, names[i]);
        if (n > 0 && (size_t)n < sizeof(clean)) unlink(clean);
    }
    rmdir(tls_dir);
    unlink(settings);
    rmdir(dir);
    tailtls_identity_free(id);
    printf("test_tailtls: PASS\n");
    return 0;
}
