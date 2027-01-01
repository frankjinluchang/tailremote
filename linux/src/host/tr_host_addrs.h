#pragma once

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TR_HOST_MAX_CANDIDATES 8
#define TR_HOST_MAX_CERT_DNS  8
#define TR_HOST_MAX_CERT_IP   16

/* Collect eligible non-loopback local IPv6 addresses (up, non-link-local). */
size_t tr_host_local_ipv6s(char out[][64], size_t max_out);

/* Build the host ICE candidate list used in the SDP answer.
 * Tailnet IPv4/IPv6 come first (as Tailscale Serve always did), followed by
 * the LAN IPv4 and IPv6 addresses when allow_lan is set. Entries are
 * deduplicated by address. Without LAN access no loopback fallback is added. */
size_t tr_host_select_offer_ips(const char *tailnet_ipv4, const char *tailnet_ipv6,
                                bool allow_lan,
                                const char *const *local_ipv4s, size_t local_ipv4_count,
                                const char *const *local_ipv6s, size_t local_ipv6_count,
                                char out[][64], size_t max_out);

/* Build the IPv4-only Direct URL address list: tailnet IPv4 first, then LAN
 * IPv4 addresses, deduplicated. The Direct TLS listener is IPv4-only. */
size_t tr_host_select_direct_ipv4s(const char *tailnet_ipv4,
                                   const char *const *local_ipv4s, size_t local_ipv4_count,
                                   char out[][64], size_t max_out);

typedef struct {
    const char *tailnet_ipv4;
    const char *tailnet_ipv6;
    const char *tailnet_dns;
    const char *host_name;
    const char *os_hostname;
    const char *serve_url;
    const char *const *local_ipv4s;
    size_t local_ipv4_count;
    const char *const *local_ipv6s;
    size_t local_ipv6_count;
} tr_host_direct_san_inputs_t;

/* Build the OpenSSL subjectAltName string for the Direct certificate.
 * DNS: localhost, tailnet MagicDNS name, host names, and the Serve URL host.
 * IP: 127.0.0.1, tailnet IPv4/IPv6, then LAN IPv4/IPv6. Link-local IPv6 is
 * excluded. Entries are deduplicated and capped. Returns length written. */
size_t tr_host_direct_build_san(const tr_host_direct_san_inputs_t *in,
                                char *san, size_t cap);

#ifdef __cplusplus
}
#endif
