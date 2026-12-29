#include "host/tr_tailscale_proxy_peer.h"

#undef NDEBUG
#include <arpa/inet.h>
#include <assert.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void write_fixture(const char *path, const char *content) {
    FILE *fp = fopen(path, "w");
    assert(fp != NULL);
    fputs(content, fp);
    fclose(fp);
}

static void make_fixture_path(char path[]) {
    int fd = mkstemp(path);
    assert(fd >= 0);
    close(fd);
}

static void write_fixture_connection(const char *path, uint16_t local_port,
                                     uint16_t remote_port, uint32_t uid) {
    char content[512];
    snprintf(content, sizeof(content),
             "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
             "   0: 0100007F:%04X 0100007F:%04X 01 00000000:00000000 00:00000000 00000000 %5u        0 12345\n",
             (unsigned)local_port, (unsigned)remote_port, (unsigned)uid);
    write_fixture(path, content);
}

static void test_ipv4_proc_net_tcp(void) {
    char path[] = "/tmp/tr_proc_tcp_XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    close(fd);

    const char *fixture =
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        "   0: 0100007F:E5A0 0100007F:1D12 01 00000000:00000000 00:00000000 00000000     0        0 12345 1 00000000 100 0 0 10 0\n"
        "   1: 0100007F:E5A1 0100007F:1D12 01 00000000:00000000 00:00000000 00000000  1000        0 12346 1 00000000 100 0 0 10 0\n"
        "   2: 08FB5F64:E5A2 0100007F:1D12 01 00000000:00000000 00:00000000 00000000     0        0 12347 1 00000000 100 0 0 10 0\n"
        "   3: 0100007F:E5A3 0100007F:1D12 05 00000000:00000000 00:00000000 00000000     0        0 12348 1 00000000 100 0 0 10 0\n"
        "   4: 0100007F:E5A4 0100007F:1D12 06 00000000:00000000 00:00000000 00000000     0        0 12349 1 00000000 100 0 0 10 0\n";
    write_fixture(path, fixture);

    uint32_t uid = 9999;
    assert(tr_proc_net_tcp_find_loopback_uid(path, false, 0xE5A0, 0x1D12, &uid));
    assert(uid == 0);

    uid = 0;
    assert(tr_proc_net_tcp_find_loopback_uid(path, false, 0xE5A1, 0x1D12, &uid));
    assert(uid == 1000);

    assert(!tr_proc_net_tcp_find_loopback_uid(path, false, 0xE5A2, 0x1D12, &uid));
    assert(!tr_proc_net_tcp_find_loopback_uid(path, false, 0xE5A3, 0x1D12, &uid));
    assert(!tr_proc_net_tcp_find_loopback_uid(path, false, 0xE5A4, 0x1D12, &uid));
    assert(!tr_proc_net_tcp_find_loopback_uid(path, false, 0x1D12, 0xE5A0, &uid));
    assert(!tr_proc_net_tcp_find_loopback_uid(path, false, 0xFFFF, 0x1D12, &uid));

    unlink(path);
}

static void test_ipv6_proc_net_tcp6(void) {
    char path[] = "/tmp/tr_proc_tcp6_XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    close(fd);

    const char *fixture =
        "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        "   0: 00000000000000000000000001000000:C001 00000000000000000000000001000000:1D12 01 00000000:00000000 00:00000000 00000000     0        0 55555\n"
        "   1: 0000000000000000FFFF00000100007F:C002 0000000000000000FFFF00000100007F:1D12 01 00000000:00000000 00:00000000 00000000  1000        0 55556\n"
        "   2: 5C117AFD0000E0A10000000009FB2895:C003 00000000000000000000000001000000:1D12 01 00000000:00000000 00:00000000 00000000     0        0 55557\n"
        "   3: 00000000000000000000000001000000:C004 00000000000000000000000001000000:1D12 05 00000000:00000000 00:00000000 00000000     0        0 55558\n"
        "   4: 00000000000000000000000001000000:C005 00000000000000000000000001000000:1D12 06 00000000:00000000 00:00000000 00000000     0        0 55559\n";
    write_fixture(path, fixture);

    uint32_t uid = 9999;
    assert(tr_proc_net_tcp_find_loopback_uid(path, true, 0xC001, 0x1D12, &uid));
    assert(uid == 0);

    uid = 0;
    assert(tr_proc_net_tcp_find_loopback_uid(path, true, 0xC002, 0x1D12, &uid));
    assert(uid == 1000);

    assert(!tr_proc_net_tcp_find_loopback_uid(path, true, 0xC003, 0x1D12, &uid));
    assert(!tr_proc_net_tcp_find_loopback_uid(path, true, 0xC004, 0x1D12, &uid));
    assert(!tr_proc_net_tcp_find_loopback_uid(path, true, 0xC005, 0x1D12, &uid));

    unlink(path);
}

static void test_rejects_invalid_inputs(void) {
    assert(!tr_tailscale_is_trusted_loopback_proxy(NULL, 12345, 7442));
    assert(!tr_tailscale_is_trusted_loopback_proxy("192.168.1.5", 12345, 7442));
    assert(!tr_tailscale_is_trusted_loopback_proxy("127.0.0.1", 0, 7442));
    assert(!tr_tailscale_is_trusted_loopback_proxy("127.0.0.1", 12345, 0));
    assert(!tr_loopback_socket_is_owned_by_current_user(NULL, 12345, 7442));
    assert(!tr_loopback_socket_is_owned_by_current_user("127.0.0.1", 0, 7442));
    assert(!tr_loopback_socket_is_owned_by_current_user("127.0.0.1", 12345, 0));
    assert(!tr_loopback_peer_same_user(NULL, 12345, 7442));
    assert(!tr_loopback_connected_server_same_user(-1));
}

static void test_server_direction_lookup(void) {
    char path[] = "/tmp/tr_proc_tcp_XXXXXX";
    make_fixture_path(path);
    write_fixture_connection(path, 0x1D12, 0xE5A0, 1000);

    uint32_t uid = 0;
    assert(tr_proc_net_tcp_find_loopback_owner_uid(path, false, 0x1D12, 0xE5A0, &uid));
    assert(uid == 1000);
    assert(!tr_proc_net_tcp_find_loopback_owner_uid(path, false, 0xE5A0, 0x1D12, &uid));
    assert(tr_proc_net_tcp_find_loopback_uid(path, false, 0x1D12, 0xE5A0, &uid));
    assert(!tr_proc_net_tcp_find_loopback_uid(path, false, 0xE5A0, 0x1D12, &uid));
    unlink(path);
}

static void test_high_level_uid_policy_with_fixture(void) {
    char path[] = "/tmp/tr_proc_tcp_XXXXXX";
    make_fixture_path(path);
    uint32_t fake = (uint32_t)geteuid() ^ 1u;
    write_fixture_connection(path, 0xE5A0, 0x1D12, fake);
    tr_proxy_peer_test_set_proc_paths(path, NULL);

    uint32_t uid = 0;
    assert(tr_loopback_socket_owner_uid("127.0.0.1", 0xE5A0, 0x1D12, &uid));
    assert(uid == fake);
    assert(tr_loopback_socket_is_owned_by_uid("127.0.0.1", 0xE5A0, 0x1D12, fake));
    assert(!tr_loopback_socket_is_owned_by_current_user("127.0.0.1", 0xE5A0, 0x1D12));
    assert(!tr_loopback_peer_same_user("127.0.0.1", 0xE5A0, 0x1D12));
    assert(!tr_tailscale_is_trusted_loopback_proxy("127.0.0.1", 0xE5A0, 0x1D12));

    /* A root-owned peer socket remains the only trusted-proxy case. */
    write_fixture_connection(path, 0xE5A0, 0x1D12, 0);
    assert(tr_tailscale_is_trusted_loopback_proxy("127.0.0.1", 0xE5A0, 0x1D12));

    tr_proxy_peer_test_set_proc_paths(NULL, NULL);
    unlink(path);
}

static void test_real_loopback_socket_ownership(void) {
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    assert(srv >= 0);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    assert(bind(srv, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    assert(listen(srv, 4) == 0);
    socklen_t alen = sizeof(addr);
    assert(getsockname(srv, (struct sockaddr *)&addr, &alen) == 0);

    int cli = socket(AF_INET, SOCK_STREAM, 0);
    assert(cli >= 0);
    assert(connect(cli, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    int acc = accept(srv, NULL, NULL);
    assert(acc >= 0);

    struct sockaddr_in local_addr;
    socklen_t llen = sizeof(local_addr);
    assert(getsockname(cli, (struct sockaddr *)&local_addr, &llen) == 0);
    uint16_t client_port = ntohs(local_addr.sin_port);
    uint16_t server_port = ntohs(addr.sin_port);
    assert(client_port != 0 && server_port != 0);

    /* Real socket entries: the client-side fd verifies the accepted server
     * socket, and the server-side peer check verifies the client socket. */
    assert(tr_loopback_connected_server_same_user(cli));
    assert(tr_loopback_socket_is_owned_by_current_user("127.0.0.1", server_port, client_port));
    assert(tr_loopback_socket_is_owned_by_current_user("127.0.0.1", client_port, server_port));
    assert(tr_loopback_peer_same_user("127.0.0.1", client_port, server_port));
    bool trusted = tr_tailscale_is_trusted_loopback_proxy("127.0.0.1", client_port, server_port);
    assert(trusted == (geteuid() == 0));

    /* Inject a mismatched owner for the accepted server-side entry. The client
     * verifier must reject it; restoring /proc accepts the same connection. */
    char path[] = "/tmp/tr_proc_tcp_XXXXXX";
    make_fixture_path(path);
    write_fixture_connection(path, server_port, client_port, (uint32_t)geteuid() ^ 1u);
    tr_proxy_peer_test_set_proc_paths(path, NULL);
    assert(!tr_loopback_connected_server_same_user(cli));
    tr_proxy_peer_test_set_proc_paths(NULL, NULL);
    assert(tr_loopback_connected_server_same_user(cli));

    unlink(path);
    close(acc);
    close(cli);
    close(srv);
}

static void test_missing_or_unreadable_proc_fails_closed(void) {
    /* A missing /proc entry must never be treated as a verified same-user
     * socket. */
    char missing[] = "/tmp/tr_proc_missing_XXXXXX";
    int fd = mkstemp(missing);
    assert(fd >= 0);
    close(fd);
    assert(unlink(missing) == 0);

    tr_proxy_peer_test_set_proc_paths(missing, NULL);
    uint32_t uid = 0;
    assert(!tr_loopback_socket_owner_uid("127.0.0.1", 0xE5A0, 0x1D12, &uid));
    assert(!tr_loopback_peer_same_user("127.0.0.1", 0xE5A0, 0x1D12));
    assert(!tr_tailscale_is_trusted_loopback_proxy("127.0.0.1", 0xE5A0, 0x1D12));

    /* An unreadable path (a directory cannot be parsed as /proc/net/tcp)
     * also fails closed. */
    char dir[] = "/tmp/tr_proc_dir_XXXXXX";
    char *made = mkdtemp(dir);
    assert(made != NULL);
    tr_proxy_peer_test_set_proc_paths(dir, NULL);
    assert(!tr_loopback_socket_owner_uid("127.0.0.1", 0xE5A0, 0x1D12, &uid));
    assert(!tr_loopback_peer_same_user("127.0.0.1", 0xE5A0, 0x1D12));
    assert(!tr_tailscale_is_trusted_loopback_proxy("127.0.0.1", 0xE5A0, 0x1D12));

    tr_proxy_peer_test_set_proc_paths(NULL, NULL);
    assert(rmdir(dir) == 0);
}

int main(void) {
    test_ipv4_proc_net_tcp();
    test_ipv6_proc_net_tcp6();
    test_server_direction_lookup();
    test_high_level_uid_policy_with_fixture();
    test_real_loopback_socket_ownership();
    test_missing_or_unreadable_proc_fails_closed();
    test_rejects_invalid_inputs();
    printf("test_tailscale_proxy_peer: PASS\n");
    return 0;
}
