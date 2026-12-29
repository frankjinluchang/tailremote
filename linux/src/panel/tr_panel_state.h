#pragma once

#include "MiniQr.h"
#include "tr_panel.h"
#include "tr_settings.h"
#include "tr_tailscale.h"
#include "wol/tr_wol.h"

#include <limits.h>

#ifndef TAILREMOTE_VERSION
#define TAILREMOTE_VERSION "2.0.0"
#endif

typedef enum {
    TR_TAB_TAILSCALE = 0,
    TR_TAB_DIRECT = 1,
    TR_TAB_ACCESS = 2,
} tr_share_tab_t;

#define TR_PANEL_ACCESS_MAX_PENDING 32
#define TR_PANEL_ACCESS_MAX_DEVICES 64

typedef enum {
    TR_ACCESS_ACT_NONE = 0,
    TR_ACCESS_ACT_APPROVE = 1,
    TR_ACCESS_ACT_DENY = 2,
    TR_ACCESS_ACT_REVOKE = 3,
    TR_ACCESS_ACT_ENROLL_START = 4,
    TR_ACCESS_ACT_ENROLL_CANCEL = 5,
} tr_access_action_t;

/* Synthetic access_busy_id used while a same-host Serve enrollment action
 * is in flight. It never collides with hex pending/device ids. */
#define TR_PANEL_SELF_ENROLL_BUSY_ID "self-enroll"

typedef struct {
    char id[128];
    char login[128];
    char name[128];
    char peer[128];
    char ip[64];
    char user_agent[256];
    char code[16];
    int64_t created_at;
    int64_t expires_at;
} tr_panel_access_pending_t;

typedef struct {
    char id[128];
    char login[128];
    char name[128];
    char peer[128];
    char ip[64];
    char user_agent[256];
    int64_t created_at;
    int64_t last_seen;
    int active_sessions;
    bool unattended;
} tr_panel_access_device_t;

typedef struct {
    char id[128];
    char hostname[128];
    char dns[256];
    char ipv4[64];
    char ipv6[64];
    char url[300];
    char relay[64];
    tr_lan_iface_t wol_lans[TR_WOL_MAX_PEER_LANS];
    size_t wol_lan_count;
    bool online;
    bool viewing;
    bool incoming;
    bool is_relayed;
    bool is_peer_relay;
    bool can_wake;
    bool is_desktop;
    int latency_ms; /* < 0 if unknown */
    int probe_misses;
    int64_t last_seen_epoch;

    /* Transient UI states matching macOS / Windows Hub */
    int64_t connecting_until_ms;
    int64_t waking_until_ms;
    int64_t copied_until_ms;
    char pending_wake_feedback[96];
    bool pending_wake_is_err;
    char wake_feedback[96];
    bool wake_feedback_is_err;
    int64_t wake_feedback_until_ms;
} tr_panel_peer_t;

typedef struct {
    char hostname[128];
    char url[300];
    char version[64];
    char network_error[192];
    bool host_running;
    uint16_t host_port;
    int active_sessions;
    int display_count;
    bool launch_at_login;
    /* Host-global embedded cursor preference (GET /api/status field
     * "embeddedCursor", updated via local-only POST /api/embedded-cursor).
     * No local persistence: the host owns the setting. */
    bool embedded_cursor;
    bool embedded_cursor_known;
    bool embedded_cursor_busy;
    char embedded_cursor_error[160];
    /* Host-global mouse scroll direction (GET /api/status field
     * "scrollDirection", updated via local-only POST /api/scroll-direction).
     * Defaults to natural; no local persistence. */
    tr_scroll_direction_t scroll_direction;
    bool scroll_direction_known;
    bool scroll_direction_busy;
    char scroll_direction_error[160];
    bool server_decorations;
    int shadow_pad;

    /* Share tab & Direct Network (LAN / VPN) */
    tr_share_tab_t share_tab;
    bool direct_enabled;
    /* Direct Network browser access is approval-only; the Hub shares the
     * base HTTPS URL plus the non-secret certificate fingerprint. */
    bool direct_approval;
    uint16_t direct_port;
    char direct_addrs[8][64];
    size_t direct_addr_count;
    size_t direct_addr_index;
    char direct_url[300];
    uint8_t direct_qr_buf[MINIQR_BUF_LEN];
    bool direct_qr_valid;
    char direct_qr_url[300];
    /* Self-signed Direct Network certificate metadata (from status direct.tls
     * or the top-level tls object for older/synthetic status payloads). */
    bool direct_tls_ready;
    char direct_tls_sha256[65];
    char direct_tls_sha256_display[96];
    char direct_tls_short_code[10];
    char direct_tls_not_after[64];
    char direct_tls_cert_path[PATH_MAX];
    bool direct_tls_rotated;
    int64_t direct_copied_until_ms;
    char direct_error[128];
    bool port_editing;
    char port_buf[8];
    bool port_err;

    /* Device approval (Access tab) */
    bool access_enabled;
    bool access_loaded;
    char access_error[160];
    tr_panel_access_pending_t access_pending[TR_PANEL_ACCESS_MAX_PENDING];
    size_t access_pending_count;
    tr_panel_access_device_t access_devices[TR_PANEL_ACCESS_MAX_DEVICES];
    size_t access_device_count;
    char access_busy_id[128];
    tr_access_action_t access_busy_kind;
    int64_t access_busy_until_ms;
    bool access_self_enroll_active;
    int64_t access_self_enroll_expires_at;

    /* Cached AI CLI detection for One-Click Fix with AI */
    bool has_ai_cli;
    char ai_cli_name[32];

    tr_panel_peer_t peers[TR_DISCOVERY_MAX_PEERS];
    size_t peer_count;
    bool peers_scanning;
    char incoming_ips[16][64];
    size_t incoming_ip_count;

    uint8_t qr_buf[MINIQR_BUF_LEN];
    bool qr_valid;
    char qr_url[300];

    /* In-app update notification */
    bool update_available;
    bool update_sheet_open;
    char update_latest[64];
    char update_notes[512];
    char update_release_url[320];
    char update_pkg_url[320];
    char update_sha256[65];

    int64_t copied_until_ms;
    char toast_text[128];
    int64_t toast_until_ms;
} tr_panel_state_t;

int64_t tr_panel_monotonic_ms(void);
void tr_panel_update_direct_url_and_qr(tr_panel_state_t *st);
bool tr_panel_autostart_is_enabled(void);
bool tr_panel_autostart_set_enabled(bool enable);
bool tr_panel_sync_peer_incoming_flags(tr_panel_state_t *st);
bool tr_panel_local_http_request(uint16_t port, const char *method, const char *path,
                                 const char *json_body, int timeout_ms,
                                 char *resp_buf, size_t resp_cap,
                                 const char **body_out, size_t *body_len_out,
                                 int *http_status_out);
bool tr_panel_post_local_direct(uint16_t port, const char *json_body, tr_panel_state_t *st,
                                char *err_out, size_t err_cap);
const char *tr_panel_access_display_label(const char *name, const char *login,
                                          const char *peer, const char *ip);
void tr_panel_init_state_defaults(tr_panel_state_t *st);
void tr_panel_refresh_live_state(tr_panel_state_t *st, uint16_t host_port, bool fuzz_mode);
bool tr_panel_merge_live_state(tr_panel_state_t *dst, const tr_panel_state_t *src);
void tr_panel_populate_preview_state(tr_panel_state_t *st);
void tr_panel_apply_preview_update_sheet(tr_panel_state_t *st, bool force_open);
