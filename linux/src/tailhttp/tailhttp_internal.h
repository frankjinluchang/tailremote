#pragma once

#include "tailhttp.h"

#include <pthread.h>
#include <stdatomic.h>
#include <sys/types.h>

struct tailhttp_conn {
    int fd;
    char peer_ip[64];
    uint16_t peer_port;
    uint8_t *rx_buf;
    size_t rx_len;
    size_t rx_pos;
    size_t rx_cap;
    int64_t content_length;
    bool chunked;
    bool response_sent;
    bool keep_alive;
    bool body_complete;
    bool send_failed;
    bool is_head;
    bool tls;
    void *tls_ssl;
    tailhttp_server_t *srv;
};

struct tailhttp_server {
    char bind_addr[64];
    uint16_t port;
    int listen_fd;
    int wake_pipe[2];
    tailhttp_handler_cb on_request;
    tailhttp_is_streaming_cb is_streaming;
    void *userdata;
    pthread_t accept_thread;
    bool started;
    tailhttp_tls_t *tls;
    atomic_bool running;
    atomic_int active_conns;
};

void *tailhttp_tls_accept(tailhttp_tls_t *tls, int fd);
void tailhttp_tls_connection_close(void *ssl);
ssize_t tailhttp_tls_recv_interruptible(tailhttp_conn_t *conn, void *buf, size_t len, int timeout_ms);
ssize_t tailhttp_tls_send_all(tailhttp_conn_t *conn, const void *buf, size_t len);
