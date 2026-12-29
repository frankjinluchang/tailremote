#pragma once

#include <stdbool.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint16_t port;              /* HTTP listen port (0 = ephemeral, default 7442) */
    uint16_t https_port;        /* Tailscale serve HTTPS port (default 7443) */
    const char *web_dir;        /* Path to static web/ assets */
    bool headless;              /* Ensure a headless Hyprland output if no display exists */
    bool direct_mode;           /* Headless: HTTPS on 0.0.0.0 with approval gate + loopback admin listener */
    bool no_serve;              /* Skip running `tailscale serve` automatically */
    bool allow_local_offer;     /* Allow /api/offer from 127.0.0.1 (for local testing) */
} tr_host_config_t;

typedef struct tr_host tr_host_t;

typedef struct {
    bool ready;
    bool rotated;
    char sha256[65];
    char sha256_display[96];
    char short_code[10];
    char not_after[32];
    char cert_path[PATH_MAX];
    char key_path[PATH_MAX];
} tr_host_tls_info_t;

tr_host_t *tr_host_create(const tr_host_config_t *cfg);
int tr_host_start(tr_host_t *host);
void tr_host_stop(tr_host_t *host);
void tr_host_destroy(tr_host_t *host);

uint16_t tr_host_http_port(const tr_host_t *host);
/* Local loopback admin channel port: the ephemeral admin listener in
 * --direct mode, or the main loopback HTTP port in normal mode. */
uint16_t tr_host_admin_port(const tr_host_t *host);
const char *tr_host_url(const tr_host_t *host);
void tr_host_tls_info(const tr_host_t *host, tr_host_tls_info_t *out);

#ifdef __cplusplus
}
#endif
