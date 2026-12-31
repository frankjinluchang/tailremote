#pragma once

#include "tailhttp.h"

#include <pthread.h>
#include <stdatomic.h>

struct tailhttp_conn {
    int fd;
    SSL *ssl;
    char peer_ip[64];
    uint16_t peer_port;
    uid_t peer_uid;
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
    tailhttp_server_t *srv;
};

struct tailhttp_server {
    SSL_CTX *tls;
    char bind_addr[64];
    uint16_t port;
    bool unix_mode;
    char unix_path[108];
    dev_t unix_dev;
    ino_t unix_ino;
    bool unix_bound;
    bool unix_identity_known;
    tailhttp_channel_t channel;
    int listen_fd;
    int wake_pipe[2];
    tailhttp_handler_cb on_request;
    tailhttp_is_streaming_cb is_streaming;
    void *userdata;
    pthread_t accept_thread;
    bool started;
    atomic_bool running;
    atomic_int active_conns;
};
