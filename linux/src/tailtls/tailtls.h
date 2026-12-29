#pragma once

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TAILTLS_SHA256_HEX_LEN   64
#define TAILTLS_SHORT_CODE_LEN   9
#define TAILTLS_DISPLAY_LEN      95

typedef struct {
    char sha256[TAILTLS_SHA256_HEX_LEN + 1];
    char sha256_display[TAILTLS_DISPLAY_LEN + 1];
    char short_code[TAILTLS_SHORT_CODE_LEN + 1];
    char not_after[32];              /* ISO-8601 UTC: YYYY-MM-DDTHH:MM:SSZ */
    time_t not_after_epoch;
    char subject[256];
    char issuer[256];
    char cert_path[PATH_MAX];
    char key_path[PATH_MAX];
    char cert_pem[8192];
    size_t cert_pem_len;
    uint8_t *cert_der;
    size_t cert_der_len;
    bool self_signed;
    bool replaced_existing;          /* true when a previously stored identity was replaced */
} tailtls_identity_t;

/* Deterministic fingerprint helpers (test vectors in tmp/tls-design.md §6.2). */
bool tailtls_sha256_hex(const void *data, size_t len, char out_hex[TAILTLS_SHA256_HEX_LEN + 1]);
bool tailtls_short_code_from_hex(const char *sha256_hex, char out_code[TAILTLS_SHORT_CODE_LEN + 1]);
bool tailtls_display_from_hex(const char *sha256_hex, char out_display[TAILTLS_DISPLAY_LEN + 1]);

/* Normalize 16 random bytes into a positive, nonzero, DER-minimal INTEGER
 * body suitable for an X.509 serial number. */
void tailtls_normalize_serial_bytes(unsigned char serial[16]);

/* Load the host certificate identity from <config>/tls, generating or rotating
 * it when missing, unreadable, mismatched, bound to another device ID, when
 * the advertised SAN set changed, when fewer than 30 days remain, or when
 * force_rotate is true. dns_names/ipv4s are extra advertised names beyond
 * localhost and the OS hostname. Returns 0 on success. */
int tailtls_identity_ensure(const char *hostname,
                            const char *const *dns_names, size_t dns_count,
                            const char *const *ipv4s, size_t ip_count,
                            bool force_rotate,
                            tailtls_identity_t **out,
                            char *err, size_t err_cap);
#ifdef TAILTLS_TEST_HOOKS
/* Deterministic test seam: supply the 16 random serial bytes instead of
 * drawing them from the OS CSPRNG, before normalization. */
int tailtls_identity_ensure_with_serial(const char *hostname,
                                        const char *const *dns_names, size_t dns_count,
                                        const char *const *ipv4s, size_t ip_count,
                                        bool force_rotate,
                                        const unsigned char serial_bytes[16],
                                        tailtls_identity_t **out,
                                        char *err, size_t err_cap);
#endif
void tailtls_identity_free(tailtls_identity_t *identity);

#ifdef __cplusplus
}
#endif
