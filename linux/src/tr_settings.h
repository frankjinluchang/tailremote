#pragma once

#include "tr_json.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TR_DIRECT_DEFAULT_PORT 7444
#define TR_ADMIN_SOCKET_SUN_PATH_MAX 108

typedef struct {
    bool enabled;
    bool has_enabled;
    uint16_t port;
} tr_direct_settings_t;

bool tr_settings_config_dir(char *out, size_t cap);
bool tr_settings_path(char *out, size_t cap);
bool tr_settings_file_path(char *out, size_t cap, const char *name);
bool tr_settings_verify_parent_dir(const char *path);
bool tr_settings_local_admin_port_path(char *out, size_t cap);
bool tr_settings_admin_socket_path(uint16_t port, char *out, size_t cap);
bool tr_settings_validate_admin_socket_override(const char *path, char *err, size_t err_cap);
bool tr_settings_ensure_admin_config_dir(char *out, size_t cap);
bool tr_settings_remove_legacy_local_key(void);
bool tr_settings_write_local_admin_port(uint16_t port);
bool tr_settings_read_local_admin_port(uint16_t *port_out);
void tr_settings_remove_local_admin_port(uint16_t expected_port);
int tr_settings_lock_acquire(const char *path);
void tr_settings_lock_release(int lock_fd);
bool tr_settings_write_atomic_0600(const char *path, const char *data, size_t len);

bool tr_settings_is_valid_direct_port(int port, uint16_t host_port);
bool tr_settings_parse_direct_port_jv(const tr_jv_t *v, uint16_t host_port, uint16_t *port_out);

void tr_settings_load_direct(tr_direct_settings_t *out);
bool tr_settings_resolve_direct_enabled(const tr_direct_settings_t *cfg, bool tailscale_installed);
bool tr_settings_save_direct(const tr_direct_settings_t *cfg);

bool tr_settings_load_share_tab_is_direct(void);
bool tr_settings_save_share_tab_is_direct(bool is_direct);

/* Host-global cursor preference. Missing or malformed values default to on. */
bool tr_settings_load_embedded_cursor(void);
bool tr_settings_save_embedded_cursor(bool enabled);

/* Host mouse/trackpad wheel direction. "natural" inverts the wheel axes
 * before injection; "traditional" passes them through unchanged. */
typedef enum {
    TR_SCROLL_DIRECTION_NATURAL = 0,
    TR_SCROLL_DIRECTION_TRADITIONAL = 1,
} tr_scroll_direction_t;

const char *tr_settings_scroll_direction_name(tr_scroll_direction_t direction);
bool tr_settings_scroll_direction_parse(const char *value, tr_scroll_direction_t *out);
tr_scroll_direction_t tr_settings_load_scroll_direction(void);
bool tr_settings_save_scroll_direction(tr_scroll_direction_t direction);

bool tr_settings_is_valid_device_id(const char *s);
bool tr_settings_load_or_create_device_id(char *out, size_t cap);

#ifdef __cplusplus
}
#endif
