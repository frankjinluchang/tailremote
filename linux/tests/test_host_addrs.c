#include "host/tr_host_addrs.h"

#undef NDEBUG
#include <arpa/inet.h>
#include <assert.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>

static bool contains_ip(char out[][64], size_t count, const char *ip) {
    for (size_t i = 0; i < count; ++i) {
        if (strcmp(out[i], ip) == 0) return true;
    }
    return false;
}

static void test_offer_candidates_are_tailnet_first_and_deduped(void) {
    /* Direct used to receive only the LAN-first interface list (IPv4 only).
     * It now shares Serve's tailnet-first list and also carries LAN IPv6. */
    const char *local_v4[] = {
        "192.168.1.5",
        "100.64.0.1",
        "172.17.0.1",
        "100.64.0.1",
    };
    const char *local_v6[] = {
        "fd00::5",
        "fe80::1",
        "fd7a:115c:a1e0::1",
        "fd7a:115c:a1e0:0:0:0:0:1",
    };
    char direct[TR_HOST_MAX_CANDIDATES][64];
    size_t direct_count = tr_host_select_offer_ips(
        "100.64.0.1", "fd7a:115c:a1e0::1", true,
        local_v4, 4, local_v6, 4,
        direct, TR_HOST_MAX_CANDIDATES);
    assert(direct_count == 5);
    assert(strcmp(direct[0], "100.64.0.1") == 0);
    assert(strcmp(direct[1], "fd7a:115c:a1e0::1") == 0);
    assert(strcmp(direct[2], "192.168.1.5") == 0);
    assert(strcmp(direct[3], "172.17.0.1") == 0);
    assert(strcmp(direct[4], "fd00::5") == 0);
    assert(!contains_ip(direct, direct_count, "fe80::1"));

    char serve[TR_HOST_MAX_CANDIDATES][64];
    size_t serve_count = tr_host_select_offer_ips(
        "100.64.0.1", "fd7a:115c:a1e0::1", true,
        local_v4, 4, local_v6, 4,
        serve, TR_HOST_MAX_CANDIDATES);
    assert(serve_count == direct_count);
    for (size_t i = 0; i < direct_count; ++i) {
        assert(strcmp(serve[i], direct[i]) == 0);
    }
}

static void test_offer_candidates_fallbacks_and_caps(void) {
    const char *local_v4[] = { "192.168.1.5", "172.17.0.1" };
    char out[TR_HOST_MAX_CANDIDATES][64];

    /* Direct/LAN-only host without Tailscale still advertises LAN IPv4. */
    size_t n = tr_host_select_offer_ips(NULL, NULL, true, local_v4, 2, NULL, 0,
                                        out, TR_HOST_MAX_CANDIDATES);
    assert(n == 2);
    assert(strcmp(out[0], "192.168.1.5") == 0);
    assert(strcmp(out[1], "172.17.0.1") == 0);

    /* No Tailscale and no LAN interfaces falls back to loopback. */
    n = tr_host_select_offer_ips(NULL, NULL, true, NULL, 0, NULL, 0,
                                 out, TR_HOST_MAX_CANDIDATES);
    assert(n == 1);
    assert(strcmp(out[0], "127.0.0.1") == 0);

    /* Serve without LAN access keeps tailnet-only semantics (no LAN noise). */
    n = tr_host_select_offer_ips("100.64.0.1", "fd7a:115c:a1e0::1", false,
                                 local_v4, 2, NULL, 0, out, TR_HOST_MAX_CANDIDATES);
    assert(n == 2);
    assert(strcmp(out[0], "100.64.0.1") == 0);
    assert(strcmp(out[1], "fd7a:115c:a1e0::1") == 0);

    /* Serve without LAN access and without Tailscale has no candidates. */
    n = tr_host_select_offer_ips(NULL, NULL, false, local_v4, 2, NULL, 0,
                                 out, TR_HOST_MAX_CANDIDATES);
    assert(n == 0);

    /* Output cap never drops the tailnet candidates first. */
    n = tr_host_select_offer_ips("100.64.0.1", "fd7a:115c:a1e0::1", true,
                                 local_v4, 2, NULL, 0, out, 2);
    assert(n == 2);
    assert(strcmp(out[0], "100.64.0.1") == 0);
    assert(strcmp(out[1], "fd7a:115c:a1e0::1") == 0);
}

static void test_direct_url_addresses(void) {
    const char *local_v4[] = { "192.168.1.5", "100.64.0.1", "172.17.0.1" };
    char out[TR_HOST_MAX_CANDIDATES][64];
    size_t n = tr_host_select_direct_ipv4s("100.64.0.1", local_v4, 3,
                                           out, TR_HOST_MAX_CANDIDATES);
    assert(n == 3);
    assert(strcmp(out[0], "100.64.0.1") == 0);
    assert(strcmp(out[1], "192.168.1.5") == 0);
    assert(strcmp(out[2], "172.17.0.1") == 0);

    /* The Direct listener is IPv4-only: never advertise an IPv6 URL host. */
    n = tr_host_select_direct_ipv4s("fd7a:115c:a1e0::1", local_v4, 3,
                                    out, TR_HOST_MAX_CANDIDATES);
    assert(n == 3);
    for (size_t i = 0; i < n; ++i) {
        assert(strchr(out[i], ':') == NULL);
    }
}

static void test_direct_san_contents_and_order(void) {
    const char *local_v4[] = { "192.168.1.5", "100.64.0.1" };
    const char *local_v6[] = { "fd00::5", "fe80::1", "fd7a:115c:a1e0::1", "::1" };
    tr_host_direct_san_inputs_t in = {
        .tailnet_ipv4 = "100.64.0.1",
        .tailnet_ipv6 = "fd7a:115c:a1e0::1",
        .tailnet_dns = "desk.tailnet.ts.net",
        .host_name = "desk",
        .os_hostname = "Desk-OS",
        .serve_url = "https://desk.ts.net:7443",
        .local_ipv4s = local_v4,
        .local_ipv4_count = 2,
        .local_ipv6s = local_v6,
        .local_ipv6_count = 4,
    };
    char san[4096];
    size_t len = tr_host_direct_build_san(&in, san, sizeof(san));
    const char *expected =
        "DNS:localhost,DNS:desk.tailnet.ts.net,DNS:desk,DNS:Desk-OS,DNS:desk.ts.net,"
        "IP:127.0.0.1,IP:100.64.0.1,IP:fd7a:115c:a1e0::1,IP:192.168.1.5,"
        "IP:fd00::5,IP:::1";
    assert(strcmp(san, expected) == 0);
    assert(len == strlen(expected));

    /* DNS dedupe is case-insensitive and IPv6 dedupe is by address bytes. */
    in.tailnet_dns = "Desk.Tailnet.TS.net";
    in.host_name = "DESK";
    in.local_ipv6s = (const char *const[]){ "fd00::5", "FD7A:115c:a1e0:0:0:0:0:1" };
    in.local_ipv6_count = 2;
    (void)tr_host_direct_build_san(&in, san, sizeof(san));
    const char *deduped =
        "DNS:localhost,DNS:Desk.Tailnet.TS.net,DNS:DESK,DNS:Desk-OS,DNS:desk.ts.net,"
        "IP:127.0.0.1,IP:100.64.0.1,IP:fd7a:115c:a1e0::1,IP:192.168.1.5,"
        "IP:fd00::5";
    assert(strcmp(san, deduped) == 0);

    tr_host_direct_san_inputs_t empty = {0};
    (void)tr_host_direct_build_san(&empty, san, sizeof(san));
    assert(strcmp(san, "DNS:localhost,IP:127.0.0.1") == 0);
}

static void test_local_ipv6s_are_eligible(void) {
    char out[TR_HOST_MAX_CANDIDATES][64];
    size_t n = tr_host_local_ipv6s(out, TR_HOST_MAX_CANDIDATES);
    for (size_t i = 0; i < n; ++i) {
        struct in6_addr a6;
        assert(inet_pton(AF_INET6, out[i], &a6) == 1);
        assert(!IN6_IS_ADDR_LOOPBACK(&a6));
        assert(!IN6_IS_ADDR_LINKLOCAL(&a6));
        assert(!IN6_IS_ADDR_UNSPECIFIED(&a6));
        assert(!IN6_IS_ADDR_MULTICAST(&a6));
        for (size_t j = 0; j < i; ++j) {
            assert(strcmp(out[i], out[j]) != 0);
        }
    }
}

int main(void) {
    test_offer_candidates_are_tailnet_first_and_deduped();
    test_offer_candidates_fallbacks_and_caps();
    test_direct_url_addresses();
    test_direct_san_contents_and_order();
    test_local_ipv6s_are_eligible();
    return 0;
}
