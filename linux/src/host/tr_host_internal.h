#pragma once

#include "tr_host.h"
#include "tr_admin_socket.h"
#include "direct/tr_direct.h"
#include "tr_settings.h"
#include "tr_capture_fit.h"
#include "../../../shared/video_budget.h"
#include "../../../shared/wire_frames.h"
#include "tr_vdisp_state.h"
#include "tr_update.h"
#include "tr_audio.h"
#include "tr_capture.h"
#include "capture/tr_portal_session.h"
#include "tr_encoder.h"
#include "tailhttp/tailhttp.h"
#include "tr_input.h"
#include "input/tr_stylus_uinput.h"
#include "tr_json.h"
#include "tr_omarchy.h"
#include "tr_tailscale.h"
#include "tr_host_addrs.h"
#include "mdns/tr_mdns.h"
#include "transfer/tr_transfer.h"
#include "tailrtc.h"

#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>

#define TR_MAX_SESSIONS              8
#define TR_MAX_DISPLAYS              16
#define TR_MAX_AUTH_TRACK            64
#define TR_CONTROL_TOKEN_HEX_LEN     64
#define TR_CONTROL_STATE_MAX         1024
#define TR_CONTROL_DENIED_MAX        256
#define TR_MAX_UNLOCK_TRACK          16

/* Per-session control-text outbox. State messages coalesce to the newest
 * epoch; one control send may be in flight at a time (send_mu). */
typedef struct {
    pthread_mutex_t out_mu;
    pthread_mutex_t send_mu;
    char pending_state[TR_CONTROL_STATE_MAX];
    size_t pending_state_len;
    uint64_t pending_state_epoch;
    uint64_t pending_state_seq;
    char pending_denied[TR_CONTROL_DENIED_MAX];
    size_t pending_denied_len;
    uint64_t pending_denied_seq;
    uint64_t next_seq;
    uint64_t last_state_epoch;
    bool has_pending_state;
    bool has_pending_denied;
    bool closed;
} tr_control_channel_t;

typedef struct {
    bool active;
    uint64_t id;
    char owner[64];
    char client_id[65];
    bool invalidated;
    bool replaced;
} pending_offer_t;

typedef struct {
    tr_auth_transport_t transport;
    char ip[64];
    int fails;
    uint64_t window_start_ms;
} auth_fail_entry_t;

typedef struct tr_session {
    struct tr_focus_worker *focus;
    bool in_use;
    char id[40];
    char owner[64];
    char client_id[65];
    char peer_ip[64];
    bool authenticated;
    char client_ip[64];
    bool embedded_cursor;
    bool tailscale_only;
    char display_id[64];
    char host_ips[8][64];
    size_t host_ip_count;
    bool direct;
    int fps;
    tr_video_budget_t budget;
    uint32_t max_bitrate_bps;
    bool show_cursor;
    bool clipboard_ready;
    atomic_bool clipboard_reset;
    uint64_t clipboard_revision;
    atomic_uchar cursor_shape;
    bool audio_enabled;
    tr_codec_t codec;
    bool hdr_requested;
    bool hdr;
    tr_capture_limits_t capture_limits;
    uint32_t max_capture_width;
    uint32_t max_capture_height;
    int enc_fps;

    struct tr_host *host;
    tailrtc_t *rtc;
    tr_capture_t *cap;
    tr_encoder_t *enc;
    uint64_t last_content_us;
    tr_audio_t *audio;
    tr_input_t *input;
    tr_wire_seq_t pointer_seq;

    pthread_mutex_t media_mu;
    pthread_mutex_t capture_mu;
    pthread_cond_t capture_idle;
    unsigned captures_draining;
    pthread_t startup_thread;
    bool startup_started;
    bool startup_done;
    atomic_bool startup_failed;
    atomic_bool force_idr;
    atomic_bool connected;
    atomic_bool pacer_active;
    atomic_bool tearing_down;
    atomic_bool capture_dmabuf;
    atomic_bool codec_mismatch;
    atomic_uint_least32_t pending_bitrate_bps;
    atomic_bool pending_bitrate_dirty;
    atomic_uint_fast64_t frames_encoded;
    atomic_uint_fast64_t disconnected_ms;
    uint64_t created_ms;
    double total_encode_sec;
    uint32_t frame_width;
    uint32_t frame_height;
    uint32_t target_bitrate_bps;
    char backend[64];
    char last_error[128];
    bool codec_renegotiate_sent;
    tr_stylus_uinput_t stylus;

    /* Control arbitration / token binding (tr_host_control.c). */
    char token[TR_CONTROL_TOKEN_HEX_LEN + 1];
    char control_label[129];
    atomic_int refs;
    atomic_bool ctrl_closing;
    tr_control_channel_t ctrl_out;
    bool ctrl_hello_seen;
    uint64_t ctrl_last_hello_ms;
    bool ctrl_switch_seen;
    uint64_t ctrl_last_switch_ms;
    bool ctrl_denied_seen;
    uint64_t ctrl_last_denied_ms;
    bool ctrl_wake_seen;
    uint64_t ctrl_last_wake_ms;
} tr_session_t;

typedef struct {
    pthread_mutex_t mu;
    uint64_t epoch;
    tr_session_t *holder;
    char holder_id[40];
    char holder_owner[64];
    char holder_label[129];
    uint64_t holder_since_ms;
    tr_session_t *live[TR_MAX_SESSIONS];
    size_t live_count;
    bool broadcast_pending;
    uint64_t input_dropped_not_controller;
    uint64_t control_takeovers;
    uint64_t control_releases;
    uint64_t gated_denials[6];
    uint64_t reload_required_denials;
    uint64_t invalid_control_frames;
    uint64_t rate_limited;
    uint64_t unlock_pre_session_attempts;
    uint64_t unlock_pre_session_successes;
    uint64_t unlock_pre_session_denials;
    uint64_t unlock_pre_session_limited;
} tr_control_arbiter_t;

typedef struct {
    bool active;
    char grant[33];
    unsigned failures;
    uint64_t window_ms;
} unlock_fail_entry_t;

static inline void tr_host_set_capture_locked(tr_session_t *s, tr_capture_t *cap) {
    pthread_mutex_lock(&s->capture_mu);
    s->cap = cap;
    pthread_mutex_unlock(&s->capture_mu);
}

struct tr_host_lock;
void tr_host_lock_start(tr_host_t *host);
void tr_host_lock_stop(tr_host_t *host);
void tr_host_handle_unlock(tr_host_t *host, tailhttp_conn_t *conn, const tailhttp_req_t *req,
                           bool pre_session);

struct tr_host {
    struct tr_host_lock *lock_watch;
    bool session_locked;
    bool can_unlock;
    unsigned unlock_failures;
    uint64_t unlock_window_ms;
    bool unlock_busy;
    unlock_fail_entry_t unlock_fails[TR_MAX_UNLOCK_TRACK];
    /* Test harness overrides for PAM/logind unlock; NULL uses the real path. */
    int (*unlock_verify)(char *password, size_t len);
    bool (*unlock_apply)(tr_host_t *host);
    tr_host_config_t cfg;
    bool tailvision;
    char web_dir[PATH_MAX];
    char hostname[128];
    const char *device_type;
    SSL_CTX *tls;
    char device_id[64];
    char host_key[44];
    struct tr_grant *grants;
    tr_auth_pending_t pending[TR_AUTH_MAX_PENDING];
    tr_auth_denied_t denied[TR_AUTH_MAX_DENIED];
    tr_auth_rate_t queue_rates[TR_AUTH_MAX_RATE];
    bool prompt_available;
    bool prompt_locked;
    bool session_inactive;
    bool embedded_cursor;
    tr_scroll_direction_t scroll_direction;
    char url[320];
    tr_vdisp_state_t vdisp;
    bool serve_started;
    bool serve_owned;

    tailhttp_server_t *http;
    tailhttp_server_t *admin_http;
    tr_admin_socket_t admin_socket;
    char startup_error[256];
    tailhttp_server_t *direct_http;
    tr_mdns_t *direct_mdns;
    uint16_t direct_port;
    bool direct_want_enabled;
    char direct_error[192];
    tr_transfer_t *transfer;
    tr_input_t *input;
    tr_ts_status_t ts;
    void *peer_cache;
    tr_omarchy_theme_t omarchy;
    tr_sleep_inhibit_t sleep_inhibit;
    tr_update_info_t update;
    uint64_t update_checked_ms;
    bool update_refresh_requested;
    bool update_install_requested;
    bool update_check_in_flight;
    char update_error[128];
    bool update_launching;
    uint64_t update_launch_ms;
    char notified_update_version[64];

    pthread_mutex_t mu;
    pthread_mutex_t direct_ctrl_mu;
    pthread_mutex_t vdisp_mu;
    pthread_mutex_t sleep_inhibit_mu;
    bool stopping;
    uint64_t direct_auth_gen;
    int pending_offers;
    uint64_t next_pending_offer_id;
    pending_offer_t pending_offers_list[TR_MAX_SESSIONS];
    tr_session_t *sessions[TR_MAX_SESSIONS];
    auth_fail_entry_t auth_fails[TR_MAX_AUTH_TRACK];
    tr_control_arbiter_t control;
    char last_session_error[256];

    pthread_t reaper_thread;
    bool reaper_started;
    pthread_mutex_t reaper_mu;
    pthread_cond_t reaper_cv;
    bool reaper_stop;
    bool reaper_wake;
    atomic_bool update_stop;
};

/* tr_host.c */
uint64_t tr_host_now_ms(void);
void tr_host_format_direct_share_url(const char *ip, uint16_t port, const char *token,
                                     char *out, size_t cap);
bool tr_host_refresh_tailscale_state(tr_host_t *host, bool force_query);
void tr_host_refresh_idle_inhibit_locked(tr_host_t *host);
void tr_host_sync_sleep_inhibit(tr_host_t *host);
bool tr_host_detach_session_locked(tr_host_t *host, tr_session_t *s);
void tr_host_wake_reaper(tr_host_t *host);
bool tr_host_update_idle_state_locked(tr_host_t *host);
void tr_host_reap_stale_sessions(tr_host_t *host);
void tr_host_reap_and_unlock(tr_host_t *host);

/* tr_host_http.c */
void tr_host_get_owner(const tr_host_t *host, const tailhttp_req_t *req, bool is_direct_req,
                       char *out, size_t cap);
bool tr_host_is_local_request(const tr_host_t *host, const tailhttp_req_t *req, bool is_direct_req);
bool tr_host_auth_client_ip(const tr_host_t *host, const tailhttp_req_t *req, bool is_direct_req,
                            char *out, size_t cap);
tailhttp_server_t *tr_host_start_direct_listener(tr_host_t *host, uint16_t port);
void tr_host_sync_direct_mdns(tr_host_t *host);
int tr_host_start_http(tr_host_t *host);
int tr_host_start_admin(tr_host_t *host);
void tr_host_stop_admin(tr_host_t *host);

/* tr_host_status.c */
void tr_host_write_display_json(tr_jb_t *jb, const tr_display_t *d, bool hdr, tr_capture_backend_t backend, bool reconnect);
void tr_host_request_update_refresh(tr_host_t *host);
void tr_host_handle_status(tr_host_t *host, tailhttp_conn_t *conn,
                           const tailhttp_req_t *req, bool is_direct_req);
void tr_host_write_direct_urls_json(tr_jb_t *jb, const char *tailnet_ipv4,
                                    const char *const *local_ipv4s, size_t local_ipv4_count,
                                    uint16_t port);
void tr_host_handle_update_install(tr_host_t *host, tailhttp_conn_t *conn);
void tr_host_handle_index_html(tr_host_t *host, tailhttp_conn_t *conn, const tailhttp_req_t *req,
                               bool is_direct_req, bool inline_status, const char *extra_headers);
void tr_host_handle_device(tr_host_t *host, tailhttp_conn_t *conn,
                           const tailhttp_req_t *req, bool is_direct_req);
void tr_host_handle_wake(tr_host_t *host, tailhttp_conn_t *conn,
                         const tailhttp_req_t *req, bool is_direct_req, bool local);

/* tr_host_peers.c */
void tr_host_peers_cancel(tr_host_t *host);
void tr_host_peers_stop(tr_host_t *host);
void tr_host_handle_peers(tr_host_t *host, tailhttp_conn_t *conn, const tailhttp_req_t *req);

/* tr_host_media.c */
void tr_host_media_on_datachannel_open(tr_session_t *s, const char *label);
void tr_host_media_on_datachannel_message(tr_session_t *s, const uint8_t *data, size_t len);
tailrtc_t *tr_host_create_rtc(tr_session_t *s);
tr_capture_t *tr_host_create_capture(tr_session_t *s);
void tr_host_start_audio(tr_session_t *s);
void *tr_host_start_media(void *userdata);
void tr_host_teardown_session_resources(tr_session_t *s);

/* tr_host_offer.c */
void tr_host_handle_offer(tr_host_t *host, tailhttp_conn_t *conn, const tailhttp_req_t *req,
                          bool is_direct_req, uint64_t offer_direct_gen);

/* tr_host_sessions.c */
bool tr_host_parse_valid_fps(const tr_jv_t *v, int *out);
bool tr_host_parse_budget(const tr_jv_t *body, bool enabled, tr_video_budget_t *budget);
void tr_host_update_limit(tr_session_t *s, uint32_t width, uint32_t height);
void tr_host_handle_session_routes(tr_host_t *host, tailhttp_conn_t *conn,
                                   const tailhttp_req_t *req, bool is_direct_req);
void tr_host_handle_displays(tr_host_t *host, tailhttp_conn_t *conn, const tailhttp_req_t *req, bool is_direct_req);

/* tr_host_transfer.c */
void tr_host_handle_drop_target(tr_host_t *host, tailhttp_conn_t *conn, const tailhttp_req_t *req);
void tr_host_handle_clipboard(tr_host_t *host, tailhttp_conn_t *conn, const tailhttp_req_t *req);
void tr_host_handle_upload(tr_host_t *host, tailhttp_conn_t *conn, const tailhttp_req_t *req);

void tr_host_media_cursor_shape(tr_session_t *s, uint8_t shape);

void tr_host_focus_start(tr_session_t *s);
void tr_host_focus_request(tr_session_t *s);
void tr_host_focus_stop(tr_session_t *s);
void tr_host_focus_destroy(tr_session_t *s);

/* tr_host_control.c: per-host input-control arbiter, tokens, gates, labels. */
typedef enum {
    TR_CONTROL_ACTION_UNLOCK = 0,
    TR_CONTROL_ACTION_WAKE,
    TR_CONTROL_ACTION_CLIPBOARD,
    TR_CONTROL_ACTION_UPLOAD,
    TR_CONTROL_ACTION_DROP_TARGET,
    TR_CONTROL_ACTION_DISPLAY,
    TR_CONTROL_ACTION_COUNT
} tr_control_action_t;

void tr_control_arbiter_init(tr_control_arbiter_t *a);
void tr_control_arbiter_reset(tr_control_arbiter_t *a);
void tr_control_arbiter_destroy(tr_control_arbiter_t *a);
void tr_control_channel_init(tr_control_channel_t *c);
void tr_control_channel_close(tr_control_channel_t *c);
void tr_control_channel_destroy(tr_control_channel_t *c);
bool tr_control_generate_token(char out[TR_CONTROL_TOKEN_HEX_LEN + 1]);
void tr_control_sanitize_label(const char *raw, char out[129]);

void tr_control_session_detached_locked(tr_host_t *host, tr_session_t *s);
void tr_control_session_begin_teardown(tr_session_t *s);
void tr_control_on_connected(tr_session_t *s);
void tr_control_on_disconnected(tr_session_t *s);
tr_session_t *tr_session_ref(tr_session_t *s);
void tr_session_unref(tr_session_t *s);

bool tr_control_input_begin(tr_session_t *s);
void tr_control_input_end(tr_session_t *s);
bool tr_control_handle_control_text(tr_session_t *s, const uint8_t *data, size_t len);

bool tr_host_control_unlock_pre_session(tr_host_t *host);
void tr_control_unlock_audit_attempt(tr_host_t *host);
void tr_control_unlock_audit_result(tr_host_t *host, int status);
void tr_host_write_unlock_audit_json(tr_jb_t *jb, tr_host_t *host);
bool tr_host_control_display_session_ok(tr_host_t *host, tailhttp_conn_t *conn,
                                        const tailhttp_req_t *req, bool is_direct_req,
                                        const tr_jv_t *body);
bool tr_host_control_gate(tr_host_t *host, tailhttp_conn_t *conn, const tailhttp_req_t *req,
                          bool is_direct_req, bool require_holder, const char *path_sid,
                          tr_control_action_t action, bool wake_rate_limit);
void tr_host_write_input_control_json(tr_jb_t *jb, tr_host_t *host);
