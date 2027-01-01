#include "tr_host_addrs.h"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

static bool is_ipv4(const char *ip) {
    struct in_addr a4;
    return ip && inet_pton(AF_INET, ip, &a4) == 1;
}

static bool ip_eligible(const char *ip) {
    if (!ip || !ip[0]) return false;
    struct in_addr a4;
    if (inet_pton(AF_INET, ip, &a4) == 1) {
        uint32_t host = ntohl(a4.s_addr);
        if (host == 0) return false;
        if ((host & 0xff000000u) == 0x7f000000u && host != 0x7f000001u) return false;
        if ((host & 0xf0000000u) == 0xe0000000u) return false;
        return true;
    }
    struct in6_addr a6;
    if (inet_pton(AF_INET6, ip, &a6) == 1) {
        if (IN6_IS_ADDR_UNSPECIFIED(&a6) || IN6_IS_ADDR_MULTICAST(&a6)) return false;
        if (IN6_IS_ADDR_LOOPBACK(&a6)) return true;
        if (IN6_IS_ADDR_LINKLOCAL(&a6)) return false;
        return true;
    }
    return false;
}

static bool same_ip(const char *a, const char *b) {
    if (!a || !b) return false;
    struct in_addr a4, b4;
    if (inet_pton(AF_INET, a, &a4) == 1 && inet_pton(AF_INET, b, &b4) == 1) {
        return memcmp(&a4, &b4, sizeof(a4)) == 0;
    }
    struct in6_addr a6, b6;
    if (inet_pton(AF_INET6, a, &a6) == 1 && inet_pton(AF_INET6, b, &b6) == 1) {
        return memcmp(&a6, &b6, sizeof(a6)) == 0;
    }
    return strcasecmp(a, b) == 0;
}

static bool add_unique(char out[][64], size_t max_out, size_t *count, const char *ip) {
    if (!count || *count >= max_out || !ip_eligible(ip)) return false;
    for (size_t i = 0; i < *count; ++i) {
        if (same_ip(out[i], ip)) return false;
    }
    snprintf(out[*count], 64, "%s", ip);
    (*count)++;
    return true;
}

size_t tr_host_local_ipv6s(char out[][64], size_t max_out) {
    if (!out || max_out == 0) return 0;
    struct ifaddrs *ifaddr = NULL;
    if (getifaddrs(&ifaddr) != 0 || !ifaddr) return 0;

    size_t count = 0;
    for (struct ifaddrs *ifa = ifaddr; ifa && count < max_out; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET6) continue;
        if ((ifa->ifa_flags & IFF_UP) == 0 || (ifa->ifa_flags & IFF_LOOPBACK) != 0) continue;
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)ifa->ifa_addr;
        char ip[64];
        if (!inet_ntop(AF_INET6, &sin6->sin6_addr, ip, sizeof(ip))) continue;
        (void)add_unique(out, max_out, &count, ip);
    }
    freeifaddrs(ifaddr);
    return count;
}

size_t tr_host_select_offer_ips(const char *tailnet_ipv4, const char *tailnet_ipv6,
                                bool allow_lan,
                                const char *const *local_ipv4s, size_t local_ipv4_count,
                                const char *const *local_ipv6s, size_t local_ipv6_count,
                                char out[][64], size_t max_out) {
    if (!out || max_out == 0) return 0;
    size_t count = 0;
    (void)add_unique(out, max_out, &count, tailnet_ipv4);
    (void)add_unique(out, max_out, &count, tailnet_ipv6);
    if (allow_lan) {
        for (size_t i = 0; i < local_ipv4_count; ++i) {
            (void)add_unique(out, max_out, &count, local_ipv4s ? local_ipv4s[i] : NULL);
        }
        for (size_t i = 0; i < local_ipv6_count; ++i) {
            (void)add_unique(out, max_out, &count, local_ipv6s ? local_ipv6s[i] : NULL);
        }
        if (count == 0) (void)add_unique(out, max_out, &count, "127.0.0.1");
    }
    return count;
}

size_t tr_host_select_direct_ipv4s(const char *tailnet_ipv4,
                                   const char *const *local_ipv4s, size_t local_ipv4_count,
                                   char out[][64], size_t max_out) {
    if (!out || max_out == 0) return 0;
    size_t count = 0;
    if (is_ipv4(tailnet_ipv4)) (void)add_unique(out, max_out, &count, tailnet_ipv4);
    for (size_t i = 0; i < local_ipv4_count; ++i) {
        const char *ip = local_ipv4s ? local_ipv4s[i] : NULL;
        if (is_ipv4(ip)) (void)add_unique(out, max_out, &count, ip);
    }
    return count;
}

static void san_add_dns(char *san, size_t cap, const char **seen, int *nseen,
                        const char *name) {
    if (!name || !name[0] || *nseen >= TR_HOST_MAX_CERT_DNS) return;
    for (int i = 0; i < *nseen; ++i) {
        if (strcasecmp(seen[i], name) == 0) return;
    }
    size_t len = strlen(san);
    if (len >= cap) return;
    int n = snprintf(san + len, cap - len, "%sDNS:%s", len ? "," : "", name);
    if (n > 0 && (size_t)n < cap - len) {
        seen[(*nseen)++] = name;
    }
}

static void san_add_ip(char *san, size_t cap, const char **seen, int *nseen,
                       const char *ip) {
    if (!ip || !ip[0] || *nseen >= TR_HOST_MAX_CERT_IP || !ip_eligible(ip)) return;
    for (int i = 0; i < *nseen; ++i) {
        if (same_ip(seen[i], ip)) return;
    }
    size_t len = strlen(san);
    if (len >= cap) return;
    int n = snprintf(san + len, cap - len, "%sIP:%s", len ? "," : "", ip);
    if (n > 0 && (size_t)n < cap - len) {
        seen[(*nseen)++] = ip;
    }
}

size_t tr_host_direct_build_san(const tr_host_direct_san_inputs_t *in,
                                char *san, size_t cap) {
    if (!san || cap == 0) return 0;
    san[0] = '\0';
    tr_host_direct_san_inputs_t empty = {0};
    if (!in) in = &empty;

    const char *dns_seen[TR_HOST_MAX_CERT_DNS];
    const char *ip_seen[TR_HOST_MAX_CERT_IP];
    int ndns = 0, nip = 0;

    san_add_dns(san, cap, dns_seen, &ndns, "localhost");
    san_add_dns(san, cap, dns_seen, &ndns, in->tailnet_dns);
    san_add_dns(san, cap, dns_seen, &ndns, in->host_name);
    san_add_dns(san, cap, dns_seen, &ndns, in->os_hostname);
    if (in->serve_url && strncmp(in->serve_url, "https://", 8) == 0) {
        const char *auth = in->serve_url + 8;
        const char *end = auth + strcspn(auth, ":/");
        size_t len = (size_t)(end - auth);
        char serve_host[256];
        if (len > 0 && len < sizeof(serve_host)) {
            memcpy(serve_host, auth, len);
            serve_host[len] = '\0';
            san_add_dns(san, cap, dns_seen, &ndns, serve_host);
        }
    }

    san_add_ip(san, cap, ip_seen, &nip, "127.0.0.1");
    san_add_ip(san, cap, ip_seen, &nip, in->tailnet_ipv4);
    san_add_ip(san, cap, ip_seen, &nip, in->tailnet_ipv6);
    for (size_t i = 0; i < in->local_ipv4_count; ++i) {
        san_add_ip(san, cap, ip_seen, &nip, in->local_ipv4s ? in->local_ipv4s[i] : NULL);
    }
    for (size_t i = 0; i < in->local_ipv6_count; ++i) {
        san_add_ip(san, cap, ip_seen, &nip, in->local_ipv6s ? in->local_ipv6s[i] : NULL);
    }
    return strlen(san);
}
