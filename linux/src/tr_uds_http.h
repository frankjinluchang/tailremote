#pragma once

#include <stddef.h>
#include <stdint.h>

typedef enum {
    TR_UDS_HTTP_OK = 0,
    TR_UDS_HTTP_NOT_RUNNING,
    TR_UDS_HTTP_PERMISSION_DENIED,
    TR_UDS_HTTP_TIMEOUT,
    TR_UDS_HTTP_TOO_LARGE,
    TR_UDS_HTTP_ERROR,
} tr_uds_http_err_t;

/* Sends one HTTP/1.1 request over the per-user AF_UNIX admin socket for
 * `port` (or TAILREMOTE_ADMIN_SOCKET when set). No key, Origin, loopback
 * Host authority, or proxy headers are sent. On TR_UDS_HTTP_OK the caller
 * owns *body_out (even for non-2xx HTTP statuses) and must wipe/free it. */
tr_uds_http_err_t tr_uds_http_request(uint16_t port, const char *method, const char *path,
                                      const char *json_body, int timeout_ms,
                                      int *http_status_out, char **body_out,
                                      size_t *body_len_out);
