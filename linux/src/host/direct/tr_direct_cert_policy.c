#include "tr_direct_cert_policy.h"

#include <arpa/inet.h>
#include <limits.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>

#include <openssl/opensslv.h>
#include <openssl/x509v3.h>

#define TR_DIRECT_CERT_RENEW_BEFORE ((30L * 24L + 12L) * 3600L)
#define TR_DIRECT_CERT_MAX_SAN_ENTRIES 32

typedef struct {
    bool is_dns;
    char text[256];
    unsigned char addr[16];
    size_t addr_len;
} desired_san_entry_t;

static int parse_desired_san(const char *desired, desired_san_entry_t *out, int max_out) {
    if (!desired) return 0;
    int count = 0;
    const char *p = desired;
    while (*p) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        const char *comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        while (len > 0 && (p[len - 1] == ' ' || p[len - 1] == '\t')) len--;
        if (len == 0 || count >= max_out) return -1;
        desired_san_entry_t *entry = &out[count];
        memset(entry, 0, sizeof(*entry));
        if (len > 4 && strncasecmp(p, "DNS:", 4) == 0) {
            size_t n = len - 4;
            if (n >= sizeof(entry->text)) return -1;
            memcpy(entry->text, p + 4, n);
            entry->text[n] = '\0';
            entry->is_dns = true;
        } else if (len > 3 && strncasecmp(p, "IP:", 3) == 0) {
            size_t n = len - 3;
            char ip[64];
            if (n >= sizeof(ip)) return -1;
            memcpy(ip, p + 3, n);
            ip[n] = '\0';
            struct in_addr a4;
            struct in6_addr a6;
            if (inet_pton(AF_INET, ip, &a4) == 1) {
                memcpy(entry->addr, &a4, sizeof(a4));
                entry->addr_len = sizeof(a4);
            } else if (inet_pton(AF_INET6, ip, &a6) == 1) {
                memcpy(entry->addr, &a6, sizeof(a6));
                entry->addr_len = sizeof(a6);
            } else {
                return -1;
            }
        } else {
            return -1;
        }
        count++;
        if (!comma) break;
        p = comma + 1;
    }
    return count;
}

/* ASN1_STRING_length() is deprecated in OpenSSL 4.1 in favor of
 * ASN1_STRING_get_length(), which returns size_t. Keep the 3.x path for the
 * OpenSSL 3.0+ compatibility baseline. */
static size_t san_string_length(const ASN1_STRING *value) {
#if OPENSSL_VERSION_PREREQ(4, 1)
    return ASN1_STRING_get_length(value);
#else
    int len = ASN1_STRING_length(value);
    return len > 0 ? (size_t)len : 0;
#endif
}

static bool dns_matches(const desired_san_entry_t *desired, int desired_count,
                        const unsigned char *data, size_t len) {
    if (!data) return false;
    for (int i = 0; i < desired_count; ++i) {
        if (!desired[i].is_dns) continue;
        size_t want = strlen(desired[i].text);
        if (want == len && strncasecmp(desired[i].text, (const char *)data, want) == 0) {
            return true;
        }
    }
    return false;
}

static bool ip_matches(const desired_san_entry_t *desired, int desired_count,
                       const unsigned char *data, size_t len) {
    if (!data || len == 0) return false;
    for (int i = 0; i < desired_count; ++i) {
        if (desired[i].is_dns) continue;
        if (desired[i].addr_len == len &&
            memcmp(desired[i].addr, data, len) == 0) {
            return true;
        }
    }
    return false;
}

bool tr_direct_cert_san_matches(X509 *cert, const char *desired_san) {
    desired_san_entry_t desired[TR_DIRECT_CERT_MAX_SAN_ENTRIES];
    int desired_count = parse_desired_san(desired_san, desired, TR_DIRECT_CERT_MAX_SAN_ENTRIES);
    if (desired_count < 0) return false;

    GENERAL_NAMES *names = cert ? X509_get_ext_d2i(cert, NID_subject_alt_name, NULL, NULL) : NULL;
    int cert_count = names ? sk_GENERAL_NAME_num(names) : 0;

    bool ok = true;
    for (int i = 0; i < cert_count && ok; ++i) {
        GENERAL_NAME *gn = sk_GENERAL_NAME_value(names, i);
        if (gn->type == GEN_DNS) {
            const ASN1_STRING *value = gn->d.dNSName;
            ok = dns_matches(desired, desired_count,
                             ASN1_STRING_get0_data(value), san_string_length(value));
        } else if (gn->type == GEN_IPADD) {
            const ASN1_STRING *value = gn->d.iPAddress;
            ok = ip_matches(desired, desired_count,
                            ASN1_STRING_get0_data(value), san_string_length(value));
        } else {
            ok = false;
        }
    }
    for (int i = 0; i < desired_count && ok; ++i) {
        bool found = false;
        for (int j = 0; j < cert_count && !found; ++j) {
            GENERAL_NAME *gn = sk_GENERAL_NAME_value(names, j);
            if (desired[i].is_dns && gn->type == GEN_DNS) {
                const ASN1_STRING *value = gn->d.dNSName;
                size_t len = san_string_length(value);
                size_t want = strlen(desired[i].text);
                found = want == len &&
                        strncasecmp(desired[i].text,
                                    (const char *)ASN1_STRING_get0_data(value), want) == 0;
            } else if (!desired[i].is_dns && gn->type == GEN_IPADD) {
                const ASN1_STRING *value = gn->d.iPAddress;
                size_t len = san_string_length(value);
                found = desired[i].addr_len == len &&
                        memcmp(desired[i].addr, ASN1_STRING_get0_data(value), len) == 0;
            }
        }
        ok = found;
    }
    GENERAL_NAMES_free(names);
    return ok;
}

static bool cert_has_san(X509 *cert) {
    GENERAL_NAMES *names = X509_get_ext_d2i(cert, NID_subject_alt_name, NULL, NULL);
    if (!names) return false;
    bool has = sk_GENERAL_NAME_num(names) > 0;
    GENERAL_NAMES_free(names);
    return has;
}

bool tr_direct_cert_needs_renewal(X509 *cert, const char *desired_san) {
    if (!cert) return true;
    if (!cert_has_san(cert)) return true;
    int days = 0, secs = 0;
    if (ASN1_TIME_diff(&days, &secs, NULL, X509_get0_notAfter(cert)) != 1) return true;
    if (days < 0) return true;
    if ((int64_t)days * 86400 + secs < TR_DIRECT_CERT_RENEW_BEFORE) return true;
    if (!tr_direct_cert_san_matches(cert, desired_san)) return true;
    return false;
}
