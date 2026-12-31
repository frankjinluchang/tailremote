#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    TR_PROC_LOOPBACK_NONE = 0,
    TR_PROC_LOOPBACK_V4 = 1,
    TR_PROC_LOOPBACK_V6 = 2,
    TR_PROC_LOOPBACK_V6_MAPPED = 3,
} tr_proc_loopback_kind_t;

typedef struct {
    tr_proc_loopback_kind_t loopback_kind;
    uint16_t local_port;
    uint16_t remote_port;
    uint8_t state;
    uint32_t uid;
} tr_proc_tcp_row_t;

bool tr_proc_net_tcp_parse_line(const char *line, size_t len, bool ipv6,
                                tr_proc_tcp_row_t *row_out);

bool tr_proc_net_tcp_scan_buf(const char *buf, size_t len, bool ipv6,
                              tr_proc_loopback_kind_t required_kind,
                              uint16_t client_port, uint16_t server_port,
                              uint32_t *uid_out);

bool tr_proc_net_tcp_find_loopback_uid(const char *proc_path, bool ipv6,
                                       uint16_t client_port, uint16_t server_port,
                                       uint32_t *uid_out);

/* Find an established loopback TCP socket whose local endpoint is local_port
 * and whose peer is remote_port. The returned UID owns that socket side. */
bool tr_proc_net_tcp_find_loopback_owner_uid(const char *proc_path, bool ipv6,
                                             uint16_t local_port, uint16_t remote_port,
                                             uint32_t *uid_out);

/* Owner UID of the established loopback socket at ip:local_port whose peer is
 * ip:remote_port. ip must be one of 127.0.0.1, ::1 or ::ffff:127.0.0.1. */
bool tr_loopback_socket_owner_uid(const char *ip, uint16_t local_port,
                                  uint16_t remote_port, uint32_t *uid_out);

bool tr_loopback_socket_is_owned_by_uid(const char *ip, uint16_t local_port,
                                        uint16_t remote_port, uint32_t expected_uid);

bool tr_loopback_socket_is_owned_by_current_user(const char *ip, uint16_t local_port,
                                                 uint16_t remote_port);

/* Client-side guard: after connect() on a loopback socket, verify the accepted
 * server-side socket is owned by geteuid(). Returns false when the listener is
 * missing from /proc, owned by another UID, or not loopback-to-loopback. The
 * caller must close the socket and not send credentials/requests. */
bool tr_loopback_connected_server_same_user(int fd);

/* Server-side guard: the peer at (peer_ip, peer_port) connected to our
 * server_port with a socket owned by geteuid(). */
bool tr_loopback_peer_same_user(const char *peer_ip, uint16_t peer_port,
                                uint16_t server_port);

bool tr_tailscale_is_trusted_loopback_proxy(const char *peer_ip, uint16_t peer_port,
                                            uint16_t server_port);

#ifdef TAILREMOTE_PROXY_PEER_TEST_HOOKS
/* Test-only: redirect the high-level lookups to fixture files. Passing NULL
 * restores /proc/net/tcp and /proc/net/tcp6. Never compiled into production. */
void tr_proxy_peer_test_set_proc_paths(const char *tcp4_path, const char *tcp6_path);
#endif
