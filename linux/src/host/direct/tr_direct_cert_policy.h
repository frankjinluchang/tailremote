#pragma once

#include <stdbool.h>
#include <openssl/x509.h>

#ifdef __cplusplus
extern "C" {
#endif

/* True when the certificate's DNS/IP SAN set equals the desired SAN string
 * produced by tr_host_direct_build_san() ("DNS:...,IP:..."). Order and DNS
 * case do not matter; IP addresses are compared by address bytes. */
bool tr_direct_cert_san_matches(X509 *cert, const char *desired_san);

/* True when the Direct leaf must be rebuilt: missing certificate, missing SAN,
 * inside the renewal window, or a different desired SAN set. The private key
 * is not part of this decision, so callers retain the key on renewal. */
bool tr_direct_cert_needs_renewal(X509 *cert, const char *desired_san);

#ifdef __cplusplus
}
#endif
