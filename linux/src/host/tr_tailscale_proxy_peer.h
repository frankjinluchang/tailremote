#pragma once

#include <stdbool.h>
#include <stdint.h>

/* Find an established loopback TCP socket in /proc/net/tcp[6] whose local
 * endpoint is local_port and whose peer is remote_port. The returned UID is
 * the owner of that socket (the side represented by the entry).
 *
 * The legacy helper below looks up the client side of a connection
 * (local=client_port, remote=server_port), which is what trusted-proxy checks
 * need. Client-side local-server verification instead looks up the accepted
 * server side (local=server_port, remote=client_port). */
bool tr_proc_net_tcp_find_loopback_owner_uid(const char *proc_path, bool ipv6,
                                             uint16_t local_port, uint16_t remote_port,
                                             uint32_t *uid_out);

bool tr_proc_net_tcp_find_loopback_uid(const char *proc_path, bool ipv6,
                                       uint16_t client_port, uint16_t server_port,
                                       uint32_t *uid_out);

/* Owner UID of the established loopback socket at ip:local_port whose peer is
 * ip:remote_port. ip must be one of 127.0.0.1, ::1 or ::ffff:127.0.0.1. */
bool tr_loopback_socket_owner_uid(const char *ip, uint16_t local_port,
                                  uint16_t remote_port, uint32_t *uid_out);

bool tr_loopback_socket_is_owned_by_uid(const char *ip, uint16_t local_port,
                                        uint16_t remote_port, uint32_t expected_uid);

bool tr_loopback_socket_is_owned_by_current_user(const char *ip, uint16_t local_port,
                                                 uint16_t remote_port);

/* Client-side guard: establish a loopback TCP connection, then verify that the
 * accepted server-side socket is owned by geteuid(). Call this after connect()
 * succeeds and before reading/writing any local-key credential. Returns false
 * when the listener is missing from /proc, owned by another UID, or not a
 * loopback-to-loopback connection. The caller must close the socket and not
 * send a request. */
bool tr_loopback_connected_server_same_user(int fd);

/* Server-side guard: verify that the peer at (peer_ip, peer_port) connected to
 * our server_port with a socket owned by geteuid(). */
bool tr_loopback_peer_same_user(const char *peer_ip, uint16_t peer_port,
                                uint16_t server_port);

bool tr_tailscale_is_trusted_loopback_proxy(const char *peer_ip, uint16_t peer_port,
                                            uint16_t server_port);

#ifdef TAILREMOTE_PROXY_PEER_TEST_HOOKS
/* Test-only: redirect the high-level lookups to fixture files. Passing NULL
 * restores /proc/net/tcp and /proc/net/tcp6. Never compiled into production. */
void tr_proxy_peer_test_set_proc_paths(const char *tcp4_path, const char *tcp6_path);
#endif
