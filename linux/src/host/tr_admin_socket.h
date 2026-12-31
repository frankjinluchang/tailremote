#pragma once

#include "tailhttp/tailhttp.h"
#include "tr_settings.h"

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    bool active;
    int lock_fd;
    char socket_path[TR_ADMIN_SOCKET_SUN_PATH_MAX];
    char lock_path[PATH_MAX];
} tr_admin_socket_t;

/* Starts the admin-only AF_UNIX listener. The host must bind its public TCP
 * listener first so `port` is the final bound port. On failure returns -1,
 * writes an actionable message to `err`, leaves no socket behind, and never
 * falls back to TCP admin. */
int tr_admin_socket_start(tr_admin_socket_t *adm, uint16_t port,
                          tailhttp_handler_cb on_request,
                          tailhttp_is_streaming_cb is_streaming,
                          void *userdata,
                          tailhttp_server_t **http_out,
                          char *err, size_t err_cap);

/* Stops the listener, removes the socket only when the path still names the
 * socket this host created, then releases the startup lock. */
void tr_admin_socket_stop(tr_admin_socket_t *adm, tailhttp_server_t **http);
