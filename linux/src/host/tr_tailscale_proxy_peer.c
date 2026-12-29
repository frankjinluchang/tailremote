#include "tr_tailscale_proxy_peer.h"

#include <arpa/inet.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static bool is_v6_loopback_words(const uint32_t w[4], const uint32_t lo6[4], const uint32_t lo4m[4]) {
    return memcmp(w, lo6, 16) == 0 || memcmp(w, lo4m, 16) == 0;
}

bool tr_proc_net_tcp_find_loopback_owner_uid(const char *proc_path, bool ipv6,
                                             uint16_t local_port, uint16_t remote_port,
                                             uint32_t *uid_out) {
    if (!proc_path || !proc_path[0] || local_port == 0 || remote_port == 0 || !uid_out) {
        return false;
    }

    FILE *fp = fopen(proc_path, "r");
    if (!fp) return false;

    uint32_t lo4 = 0;
    struct in_addr a4;
    if (inet_pton(AF_INET, "127.0.0.1", &a4) == 1) {
        lo4 = a4.s_addr;
    }

    uint32_t lo6[4] = {0};
    uint32_t lo4m[4] = {0};
    struct in6_addr a6;
    if (inet_pton(AF_INET6, "::1", &a6) == 1) {
        memcpy(lo6, &a6, 16);
    }
    if (inet_pton(AF_INET6, "::ffff:127.0.0.1", &a6) == 1) {
        memcpy(lo4m, &a6, 16);
    }

    char line[512];
    bool first = true;
    bool found = false;
    while (fgets(line, sizeof(line), fp) != NULL) {
        if (first) {
            first = false;
            continue;
        }
        if (!ipv6) {
            unsigned int laddr = 0, lport = 0, raddr = 0, rport = 0, state = 0, uid = 0;
            if (sscanf(line,
                       " %*u: %8x:%4x %8x:%4x %2x %*8x:%*8x %*2x:%*8x %*8x %u",
                       &laddr, &lport, &raddr, &rport, &state, &uid) == 6) {
                if (state == 0x01u &&
                    (uint32_t)laddr == lo4 && (uint32_t)raddr == lo4 &&
                    lport == (unsigned int)local_port &&
                    rport == (unsigned int)remote_port) {
                    *uid_out = (uint32_t)uid;
                    found = true;
                    break;
                }
            }
        } else {
            uint32_t la[4] = {0}, ra[4] = {0};
            unsigned int lport = 0, rport = 0, state = 0, uid = 0;
            if (sscanf(line,
                       " %*u: %8x%8x%8x%8x:%4x %8x%8x%8x%8x:%4x %2x %*8x:%*8x %*2x:%*8x %*8x %u",
                       &la[0], &la[1], &la[2], &la[3], &lport,
                       &ra[0], &ra[1], &ra[2], &ra[3], &rport, &state, &uid) == 12) {
                if (state == 0x01u &&
                    is_v6_loopback_words(la, lo6, lo4m) &&
                    is_v6_loopback_words(ra, lo6, lo4m) &&
                    lport == (unsigned int)local_port &&
                    rport == (unsigned int)remote_port) {
                    *uid_out = (uint32_t)uid;
                    found = true;
                    break;
                }
            }
        }
    }

    fclose(fp);
    return found;
}

bool tr_proc_net_tcp_find_loopback_uid(const char *proc_path, bool ipv6,
                                       uint16_t client_port, uint16_t server_port,
                                       uint32_t *uid_out) {
    return tr_proc_net_tcp_find_loopback_owner_uid(proc_path, ipv6, client_port, server_port,
                                                   uid_out);
}

#ifdef TAILREMOTE_PROXY_PEER_TEST_HOOKS
static char g_proc_tcp4_override[PATH_MAX];
static char g_proc_tcp6_override[PATH_MAX];

void tr_proxy_peer_test_set_proc_paths(const char *tcp4_path, const char *tcp6_path) {
    g_proc_tcp4_override[0] = '\0';
    g_proc_tcp6_override[0] = '\0';
    if (tcp4_path && tcp4_path[0]) snprintf(g_proc_tcp4_override, sizeof(g_proc_tcp4_override), "%s", tcp4_path);
    if (tcp6_path && tcp6_path[0]) snprintf(g_proc_tcp6_override, sizeof(g_proc_tcp6_override), "%s", tcp6_path);
}
#endif

static bool loopback_ip(const char *ip) {
    return ip && (strcmp(ip, "127.0.0.1") == 0 || strcmp(ip, "::1") == 0 ||
                  strcmp(ip, "::ffff:127.0.0.1") == 0);
}

bool tr_loopback_socket_owner_uid(const char *ip, uint16_t local_port,
                                  uint16_t remote_port, uint32_t *uid_out) {
    if (!loopback_ip(ip) || local_port == 0 || remote_port == 0 || !uid_out) return false;
    bool ipv6 = strcmp(ip, "127.0.0.1") != 0;
    const char *path = ipv6 ? "/proc/net/tcp6" : "/proc/net/tcp";
#ifdef TAILREMOTE_PROXY_PEER_TEST_HOOKS
    if (ipv6 && g_proc_tcp6_override[0]) path = g_proc_tcp6_override;
    if (!ipv6 && g_proc_tcp4_override[0]) path = g_proc_tcp4_override;
#endif
    return tr_proc_net_tcp_find_loopback_owner_uid(path, ipv6, local_port, remote_port, uid_out);
}

bool tr_loopback_socket_is_owned_by_uid(const char *ip, uint16_t local_port,
                                        uint16_t remote_port, uint32_t expected_uid) {
    uint32_t uid = 0;
    if (!tr_loopback_socket_owner_uid(ip, local_port, remote_port, &uid)) return false;
    return uid == expected_uid;
}

bool tr_loopback_socket_is_owned_by_current_user(const char *ip, uint16_t local_port,
                                                 uint16_t remote_port) {
    return tr_loopback_socket_is_owned_by_uid(ip, local_port, remote_port, (uint32_t)geteuid());
}

bool tr_loopback_peer_same_user(const char *peer_ip, uint16_t peer_port,
                                uint16_t server_port) {
    if (!peer_ip || peer_port == 0 || server_port == 0) return false;
    /* The peer's socket entry is local=peer_port, remote=server_port. */
    return tr_loopback_socket_is_owned_by_current_user(peer_ip, peer_port, server_port);
}

bool tr_loopback_connected_server_same_user(int fd) {
    if (fd < 0) return false;

    struct sockaddr_storage local_ss;
    struct sockaddr_storage peer_ss;
    socklen_t local_len = sizeof(local_ss);
    socklen_t peer_len = sizeof(peer_ss);
    memset(&local_ss, 0, sizeof(local_ss));
    memset(&peer_ss, 0, sizeof(peer_ss));
    if (getsockname(fd, (struct sockaddr *)&local_ss, &local_len) != 0 ||
        getpeername(fd, (struct sockaddr *)&peer_ss, &peer_len) != 0) {
        return false;
    }

    char local_ip[64] = {0};
    char peer_ip[64] = {0};
    uint16_t client_port = 0;
    uint16_t server_port = 0;
    if (local_ss.ss_family == AF_INET && peer_ss.ss_family == AF_INET) {
        const struct sockaddr_in *local4 = (const struct sockaddr_in *)&local_ss;
        const struct sockaddr_in *peer4 = (const struct sockaddr_in *)&peer_ss;
        if (!inet_ntop(AF_INET, &local4->sin_addr, local_ip, sizeof(local_ip)) ||
            !inet_ntop(AF_INET, &peer4->sin_addr, peer_ip, sizeof(peer_ip))) {
            return false;
        }
        client_port = ntohs(local4->sin_port);
        server_port = ntohs(peer4->sin_port);
    } else if (local_ss.ss_family == AF_INET6 && peer_ss.ss_family == AF_INET6) {
        const struct sockaddr_in6 *local6 = (const struct sockaddr_in6 *)&local_ss;
        const struct sockaddr_in6 *peer6 = (const struct sockaddr_in6 *)&peer_ss;
        if (!inet_ntop(AF_INET6, &local6->sin6_addr, local_ip, sizeof(local_ip)) ||
            !inet_ntop(AF_INET6, &peer6->sin6_addr, peer_ip, sizeof(peer_ip))) {
            return false;
        }
        client_port = ntohs(local6->sin6_port);
        server_port = ntohs(peer6->sin6_port);
    } else {
        return false;
    }

    if (!loopback_ip(local_ip) || !loopback_ip(peer_ip) ||
        client_port == 0 || server_port == 0) {
        return false;
    }

    /* The accepted server socket may become visible in /proc a few moments
     * after the client's connect() completes. Poll briefly; never send the
     * caller's request until ownership is proven. */
    uint32_t expected = (uint32_t)geteuid();
    for (int attempt = 0; attempt < 26; ++attempt) {
        uint32_t owner = 0;
        if (tr_loopback_socket_owner_uid(peer_ip, server_port, client_port, &owner)) {
            return owner == expected;
        }
        if (attempt == 25) break;
        struct timespec delay = { .tv_sec = 0, .tv_nsec = 10000000L };
        nanosleep(&delay, NULL);
    }
    return false;
}

bool tr_tailscale_is_trusted_loopback_proxy(const char *peer_ip, uint16_t peer_port,
                                            uint16_t server_port) {
    if (!peer_ip || peer_port == 0 || server_port == 0) return false;
    /* Trusted Tailscale Serve proxy sockets are owned by root (UID 0). */
    return tr_loopback_socket_is_owned_by_uid(peer_ip, peer_port, server_port, 0);
}
