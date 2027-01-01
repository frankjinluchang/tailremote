#include "host/direct/tr_direct_cert_policy.h"

#undef NDEBUG
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <openssl/evp.h>
#include <openssl/x509v3.h>

#define VALID_SECONDS (397L * 24L * 3600L)

static X509 *make_cert(EVP_PKEY *key, const char *san, long not_after_seconds) {
    static long serial = 1;
    X509 *cert = X509_new();
    X509_NAME *name = X509_NAME_new();
    assert(cert && name);
    assert(X509_set_version(cert, 2) == 1);
    ASN1_INTEGER_set(X509_get_serialNumber(cert), serial++);
    assert(X509_gmtime_adj(X509_getm_notBefore(cert), -3600L));
    assert(X509_gmtime_adj(X509_getm_notAfter(cert), not_after_seconds));
    assert(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                      (const unsigned char *)"TailRemote", -1, -1, 0) == 1);
    assert(X509_set_subject_name(cert, name) == 1);
    assert(X509_set_issuer_name(cert, name) == 1);
    assert(X509_set_pubkey(cert, key) == 1);
    if (san && san[0]) {
        X509V3_CTX ctx;
        X509V3_set_ctx_nodb(&ctx);
        X509V3_set_ctx(&ctx, cert, cert, NULL, NULL, 0);
        X509_EXTENSION *ext = X509V3_EXT_conf_nid(NULL, &ctx, NID_subject_alt_name, san);
        assert(ext);
        assert(X509_add_ext(cert, ext, -1) == 1);
        X509_EXTENSION_free(ext);
    }
    assert(X509_sign(cert, key, EVP_sha256()) > 0);
    X509_NAME_free(name);
    return cert;
}

int main(void) {
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "prime256v1");
    assert(key);

    X509 *cert = make_cert(key, "DNS:localhost,IP:127.0.0.1", VALID_SECONDS);
    assert(tr_direct_cert_san_matches(cert, "DNS:localhost,IP:127.0.0.1"));
    assert(!tr_direct_cert_needs_renewal(cert, "DNS:localhost,IP:127.0.0.1"));

    /* SAN order does not matter; DNS comparison is case-insensitive. */
    assert(tr_direct_cert_san_matches(cert, "IP:127.0.0.1,DNS:localhost"));
    assert(tr_direct_cert_san_matches(cert, "DNS:LOCALHOST,IP:127.0.0.1"));
    assert(!tr_direct_cert_needs_renewal(cert, "IP:127.0.0.1,DNS:LOCALHOST"));
    X509_free(cert);

    /* A new desired SAN (tailnet IP/name added or LAN address changed) renews. */
    cert = make_cert(key, "DNS:localhost,IP:127.0.0.1", VALID_SECONDS);
    const char *added = "DNS:localhost,DNS:desk.tailnet.ts.net,IP:127.0.0.1,"
                        "IP:100.64.0.1,IP:fd7a:115c:a1e0::1";
    assert(!tr_direct_cert_san_matches(cert, added));
    assert(tr_direct_cert_needs_renewal(cert, added));
    X509_free(cert);

    /* A removed stale SAN also renews (set equality, not just inclusion). */
    cert = make_cert(key, "DNS:localhost,DNS:old.tailnet.ts.net,IP:127.0.0.1",
                     VALID_SECONDS);
    assert(!tr_direct_cert_san_matches(cert, "DNS:localhost,IP:127.0.0.1"));
    assert(tr_direct_cert_needs_renewal(cert, "DNS:localhost,IP:127.0.0.1"));
    assert(!tr_direct_cert_san_matches(
        cert, "DNS:localhost,DNS:old.tailnet.ts.net,IP:127.0.0.1,IP:192.168.1.5"));
    X509_free(cert);

    /* IPv6 SANs compare by address bytes, not textual spelling. */
    cert = make_cert(key, "DNS:localhost,IP:fd7a:115c:a1e0::1", VALID_SECONDS);
    assert(tr_direct_cert_san_matches(
        cert, "DNS:localhost,IP:fd7a:115c:a1e0:0:0:0:0:1"));
    assert(tr_direct_cert_san_matches(
        cert, "IP:FD7A:115C:A1E0::1,DNS:localhost"));
    assert(!tr_direct_cert_san_matches(
        cert, "DNS:localhost,IP:fd7a:115c:a1e0::2"));
    assert(tr_direct_cert_needs_renewal(
        cert, "DNS:localhost,IP:fd7a:115c:a1e0::2"));
    X509_free(cert);

    /* Missing SAN always renews; a malformed desired set fails closed. */
    cert = make_cert(key, NULL, VALID_SECONDS);
    assert(tr_direct_cert_needs_renewal(cert, "DNS:localhost,IP:127.0.0.1"));
    assert(!tr_direct_cert_san_matches(cert, "DNS:localhost,IP:127.0.0.1"));
    X509_free(cert);

    cert = make_cert(key, "DNS:localhost,IP:127.0.0.1", VALID_SECONDS);
    assert(tr_direct_cert_needs_renewal(cert, "DNS:localhost,IP:not-an-ip"));
    assert(tr_direct_cert_needs_renewal(cert, ""));
    X509_free(cert);

    /* Expiry window: <= 30d12h remaining renews, a healthy cert does not. */
    cert = make_cert(key, "DNS:localhost,IP:127.0.0.1", 24L * 3600L);
    assert(tr_direct_cert_needs_renewal(cert, "DNS:localhost,IP:127.0.0.1"));
    X509_free(cert);
    cert = make_cert(key, "DNS:localhost,IP:127.0.0.1", 60L * 24L * 3600L);
    assert(!tr_direct_cert_needs_renewal(cert, "DNS:localhost,IP:127.0.0.1"));
    X509_free(cert);

    EVP_PKEY_free(key);
    return 0;
}
