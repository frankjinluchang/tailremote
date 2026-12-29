#include "tr_panel_peer_actions.h"
#include "host/tr_update.h"
#include "host/tr_host_access.h"
#include <time.h>
#include "util/tr_hypr.h"
enum {
    TR_CLIP_OP_NONE = 0,
    TR_CLIP_OP_SHARE_URL = 1,
    TR_CLIP_OP_DIRECT_URL = 2,
    TR_CLIP_OP_PEER_URL = 3,
    TR_CLIP_OP_AI_COPY = 4,
    TR_CLIP_OP_AI_TERM = 5,
    TR_CLIP_OP_TLS = 6,
    TR_CLIP_TIMEOUT_MS = 2000,
};

void tr_panel_show_toast(tr_wl_panel_t *p, const char *msg, int64_t duration_ms) {
    snprintf(p->state.toast_text, sizeof(p->state.toast_text), "%s", msg);
    p->state.toast_until_ms = tr_panel_monotonic_ms() + duration_ms;
    p->dirty = true;
}

static void panel_finalize_ai_fix(tr_wl_panel_t *p) {
    if (!p->pending_ai_fix.active ||
        !p->pending_ai_fix.copy_done ||
        !p->pending_ai_fix.term_done) {
        return;
    }
    p->pending_ai_fix.active = false;
    if (p->pending_ai_fix.term_ok) {
        char toast[96];
        snprintf(toast, sizeof(toast), "Opened %s to troubleshoot",
                 p->pending_ai_fix.cli[0] ? p->pending_ai_fix.cli : "AI CLI");
        tr_panel_show_toast(p, toast, 2400);
    } else if (p->pending_ai_fix.copy_ok) {
        tr_panel_show_toast(p, "Copied prompt for AI", 2400);
    } else {
        tr_panel_show_toast(p, "Clipboard copy failed", 2400);
    }
}

static void panel_track_clip_copy(tr_wl_panel_t *p, pid_t pid, int kind,
                                  uint32_t gen, const char *peer_id) {
    if (!p || pid <= 0) return;
    int slot = -1;
    for (int i = 0; i < 4; ++i) {
        if (p->pending_clips[i].pid <= 0) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        for (int i = 0; i < 4; ++i) {
            if (gen != 0 && p->pending_clips[i].gen == gen) continue;
            if (slot < 0 || p->pending_clips[i].deadline_ms < p->pending_clips[slot].deadline_ms) {
                slot = i;
            }
        }
        if (slot < 0) slot = 0;
        int evicted_kind = p->pending_clips[slot].kind;
        uint32_t evicted_gen = p->pending_clips[slot].gen;
        int st = 0;
        (void)kill(p->pending_clips[slot].pid, SIGKILL);
        while (waitpid(p->pending_clips[slot].pid, &st, 0) < 0 && errno == EINTR) {}
        p->pending_clips[slot].pid = 0;
        if (p->pending_ai_fix.active && evicted_gen == p->pending_ai_fix.gen) {
            if (evicted_kind == TR_CLIP_OP_AI_COPY) {
                p->pending_ai_fix.copy_done = true;
                p->pending_ai_fix.copy_ok = false;
                panel_finalize_ai_fix(p);
            } else if (evicted_kind == TR_CLIP_OP_AI_TERM) {
                p->pending_ai_fix.term_done = true;
                p->pending_ai_fix.term_ok = false;
                panel_finalize_ai_fix(p);
            }
        }
    }
    p->pending_clips[slot].pid = pid;
    p->pending_clips[slot].kind = kind;
    p->pending_clips[slot].gen = gen;
    if (peer_id && peer_id[0]) {
        snprintf(p->pending_clips[slot].peer_id, sizeof(p->pending_clips[slot].peer_id), "%s", peer_id);
    } else {
        p->pending_clips[slot].peer_id[0] = '\0';
    }
    p->pending_clips[slot].deadline_ms = tr_panel_monotonic_ms() + TR_CLIP_TIMEOUT_MS;
}

static void panel_apply_clip_result(tr_wl_panel_t *p, int kind, uint32_t gen,
                                    const char *peer_id, bool ok, int64_t now) {
    if (kind == TR_CLIP_OP_AI_COPY || kind == TR_CLIP_OP_AI_TERM) {
        if (!p->pending_ai_fix.active || p->pending_ai_fix.gen != gen) return;
        if (kind == TR_CLIP_OP_AI_COPY) {
            p->pending_ai_fix.copy_done = true;
            p->pending_ai_fix.copy_ok = ok;
        } else {
            p->pending_ai_fix.term_done = true;
            p->pending_ai_fix.term_ok = ok;
        }
        panel_finalize_ai_fix(p);
        return;
    }
    if (!ok) {
        tr_panel_show_toast(p, "Clipboard copy failed", 2200);
        return;
    }
    if (kind == TR_CLIP_OP_SHARE_URL) {
        p->state.copied_until_ms = now + 1600;
        p->dirty = true;
    } else if (kind == TR_CLIP_OP_DIRECT_URL) {
        p->state.direct_copied_until_ms = now + 1600;
        p->dirty = true;
    } else if (kind == TR_CLIP_OP_PEER_URL) {
        if (peer_id && peer_id[0]) {
            for (size_t i = 0; i < p->state.peer_count; ++i) {
                if (strcmp(p->state.peers[i].id, peer_id) == 0) {
                    p->state.peers[i].copied_until_ms = now + 1600;
                    p->dirty = true;
                    break;
                }
            }
        }
    }
}

void tr_panel_poll_pending_clips(tr_wl_panel_t *p, int64_t now, bool *any_pending) {
    for (int i = 0; i < 4; ++i) {
        pid_t pid = p->pending_clips[i].pid;
        if (pid <= 0) continue;

        int st = 0;
        pid_t r = waitpid(pid, &st, WNOHANG);
        if (r == 0) {
            if (now >= p->pending_clips[i].deadline_ms) {
                (void)kill(pid, SIGKILL);
                while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
                int kind = p->pending_clips[i].kind;
                uint32_t gen = p->pending_clips[i].gen;
                char peer_id[128];
                snprintf(peer_id, sizeof(peer_id), "%s", p->pending_clips[i].peer_id);
                p->pending_clips[i].pid = -1;
                p->pending_clips[i].kind = TR_CLIP_OP_NONE;
                p->pending_clips[i].peer_id[0] = '\0';
                panel_apply_clip_result(p, kind, gen, peer_id, false, now);
            } else if (any_pending) {
                *any_pending = true;
            }
            continue;
        }
        if (r < 0 && errno == EINTR) {
            if (any_pending) *any_pending = true;
            continue;
        }

        bool ok = (r == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
        int kind = p->pending_clips[i].kind;
        uint32_t gen = p->pending_clips[i].gen;
        char peer_id[128];
        snprintf(peer_id, sizeof(peer_id), "%s", p->pending_clips[i].peer_id);
        p->pending_clips[i].pid = -1;
        p->pending_clips[i].kind = TR_CLIP_OP_NONE;
        p->pending_clips[i].peer_id[0] = '\0';
        panel_apply_clip_result(p, kind, gen, peer_id, ok, now);
    }
}

void tr_panel_cleanup_pending_clips(tr_wl_panel_t *p) {
    for (int i = 0; i < 4; ++i) {
        pid_t pid = p->pending_clips[i].pid;
        if (pid <= 0) continue;
        int st = 0;
        pid_t r = waitpid(pid, &st, WNOHANG);
        if (r == 0) {
            (void)kill(pid, SIGKILL);
            while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
        }
        p->pending_clips[i].pid = -1;
        p->pending_clips[i].kind = TR_CLIP_OP_NONE;
    }
}

static void action_ai_fix(tr_wl_panel_t *p) {
    const char *platform_label = p->theme.detected ? "Linux/Omarchy"
                               : tr_hypr_detect()  ? "Linux/Hyprland"
                                                   : "Linux/Wayland";
    const char *ts_status = p->state.network_error[0] ? p->state.network_error
                          : p->state.url[0]           ? p->state.url
                                                      : "not connected";
    char prompt[1024];
    snprintf(prompt, sizeof(prompt),
             "Help me troubleshoot TailRemote on %s (host: %s). "
             "Status: Tailscale=%s; tailremote host=%s%s%s. "
             "Please help get Tailscale (tailscale up / serve), hardware video encoding "
             "(NVENC / VA-API), and Wayland screen capture working cleanly.",
             platform_label,
             p->state.hostname[0] ? p->state.hostname : "linux-host",
             ts_status,
             p->state.host_running ? "reachable" : "not reachable",
             p->state.direct_error[0] ? "; directError=" : "",
             p->state.direct_error[0] ? p->state.direct_error : "");

    char cli[32] = { 0 };
    pid_t copy_pid = -1;
    pid_t helper_pid = -1;
    (void)tr_omarchy_launch_ai_fix_async(prompt, cli, sizeof(cli), &copy_pid, &helper_pid);
    if (copy_pid <= 0 && helper_pid <= 0) {
        tr_panel_show_toast(p, "Install wl-clipboard to copy", 2400);
        return;
    }

    uint32_t gen = p->pending_ai_fix.gen + 1;
    p->pending_ai_fix.active = true;
    p->pending_ai_fix.gen = gen;
    p->pending_ai_fix.copy_done = (copy_pid <= 0);
    p->pending_ai_fix.copy_ok = false;
    p->pending_ai_fix.term_done = (helper_pid <= 0);
    p->pending_ai_fix.term_ok = false;
    snprintf(p->pending_ai_fix.cli, sizeof(p->pending_ai_fix.cli), "%s", cli);

    if (copy_pid > 0) {
        panel_track_clip_copy(p, copy_pid, TR_CLIP_OP_AI_COPY, gen, NULL);
    }
    if (helper_pid > 0) {
        panel_track_clip_copy(p, helper_pid, TR_CLIP_OP_AI_TERM, gen, NULL);
    }
}

void tr_panel_action_copy_url(tr_wl_panel_t *p) {
    if (!p->state.url[0]) {
        tr_panel_show_toast(p, "No Share URL available", 1800);
        return;
    }
    pid_t pid = tr_omarchy_copy_text_spawn(p->state.url);
    if (pid > 0) {
        panel_track_clip_copy(p, pid, TR_CLIP_OP_SHARE_URL, 0, NULL);
    } else {
        tr_panel_show_toast(p, "Install wl-clipboard to copy", 2200);
    }
}

void tr_panel_action_copy_direct_url(tr_wl_panel_t *p) {
    if (!p->state.direct_url[0]) {
        tr_panel_show_toast(p, "No Direct Network URL available", 1800);
        return;
    }
    pid_t pid = tr_omarchy_copy_text_spawn(p->state.direct_url);
    if (pid > 0) {
        panel_track_clip_copy(p, pid, TR_CLIP_OP_DIRECT_URL, 0, NULL);
    } else {
        tr_panel_show_toast(p, "Install wl-clipboard to copy", 2200);
    }
}

static void action_copy_tls_value(tr_wl_panel_t *p, const char *value,
                                  const char *copied_msg, const char *missing_msg) {
    if (!value || !value[0]) {
        tr_panel_show_toast(p, missing_msg, 1800);
        return;
    }
    pid_t pid = tr_omarchy_copy_text_spawn(value);
    if (pid > 0) {
        panel_track_clip_copy(p, pid, TR_CLIP_OP_TLS, 0, NULL);
        tr_panel_show_toast(p, copied_msg, 1800);
    } else {
        tr_panel_show_toast(p, "Install wl-clipboard to copy", 2200);
    }
}

static void action_copy_direct_tls_sha(tr_wl_panel_t *p) {
    action_copy_tls_value(p, p->state.direct_tls_sha256_display,
                          "Copied SHA-256 fingerprint", "No certificate fingerprint available");
}

static void action_copy_direct_tls_code(tr_wl_panel_t *p) {
    action_copy_tls_value(p, p->state.direct_tls_short_code,
                          "Copied compare code", "No compare code available");
}

static void action_copy_direct_tls_path(tr_wl_panel_t *p) {
    action_copy_tls_value(p, p->state.direct_tls_cert_path,
                          "Copied certificate path", "No certificate path available");
}

void tr_panel_relayout(tr_wl_panel_t *p) {
    tr_panel_sync_size_limits(p);
    p->state.shadow_pad = tr_panel_compute_shadow_pad(p->compositor_sized,
                                                      p->state.server_decorations,
                                                      p->is_hypr_session);
    if (p->width != p->layout.width || p->height != p->layout.height)
        p->scroll_dragging = false;
    tr_panel_compute_layout(&p->gfx, p->width, p->height, &p->state, &p->layout);
    double max_sc = tr_panel_max_content_scroll(&p->layout);
    if (p->scroll_y > max_sc) p->scroll_y = max_sc;
    if (max_sc <= 0.0 || p->state.update_sheet_open) p->scroll_dragging = false;
    p->hovered = tr_panel_hit_test(&p->layout, &p->state, p->scroll_y, p->ptr_x, p->ptr_y);
    p->dirty = true;
}

static void action_toggle_direct(tr_wl_panel_t *p) {
    if (!p->state.host_running || p->state.host_port == 0) {
        tr_panel_show_toast(p, "Start TailRemote host to enable Direct Network", 2200);
        return;
    }
    p->state.port_editing = false;
    bool next = !p->state.direct_enabled;
    const char *payload = next ? "{\"enabled\":true}" : "{\"enabled\":false}";
    char err[128] = {0};
    if (!tr_panel_post_local_direct(p->state.host_port, payload, &p->state, err, sizeof(err))) {
        tr_panel_show_toast(p, err[0] ? err : "Failed to update Direct Network listener", 2200);
        return;
    }
    if (p->state.direct_enabled && p->state.direct_addr_count == 0) {
        p->state.direct_addr_count = tr_tailscale_local_ipv4s(p->state.direct_addrs, 8);
    }
    tr_panel_invalidate_refresh(p);
    tr_panel_update_direct_url_and_qr(&p->state);
    tr_panel_relayout(p);
}

static void action_start_port_edit(tr_wl_panel_t *p) {
    p->state.port_editing = true;
    p->state.port_err = false;
    snprintf(p->state.port_buf, sizeof(p->state.port_buf), "%u",
             (unsigned)(p->state.direct_port ? p->state.direct_port : TR_DIRECT_DEFAULT_PORT));
    p->dirty = true;
}

void tr_panel_action_commit_port_edit(tr_wl_panel_t *p) {
    if (!p->state.port_editing) return;
    char *end = NULL;
    long val = strtol(p->state.port_buf, &end, 10);
    if (!p->state.port_buf[0] || !end || *end != '\0' ||
        !tr_settings_is_valid_direct_port((int)val, p->state.host_port)) {
        p->state.port_err = true;
        tr_panel_show_toast(p, "Port must be 1024-65535 (not 7443/17581)", 2400);
        return;
    }
    uint16_t cur = p->state.direct_port ? p->state.direct_port : TR_DIRECT_DEFAULT_PORT;
    if ((uint16_t)val == cur) {
        p->state.port_editing = false;
        p->state.port_err = false;
        p->dirty = true;
        return;
    }
    if (p->cfg.fuzz_steps > 0) {
        p->state.direct_port = (uint16_t)val;
        p->state.port_editing = false;
        p->state.port_err = false;
        tr_panel_update_direct_url_and_qr(&p->state);
        p->dirty = true;
        return;
    }
    if (!p->state.host_running || p->state.host_port == 0) {
        tr_panel_show_toast(p, "TailRemote host is not running", 2000);
        return;
    }
    char payload[48];
    snprintf(payload, sizeof(payload), "{\"port\":%ld}", val);
    char err[128] = {0};
    if (!tr_panel_post_local_direct(p->state.host_port, payload, &p->state, err, sizeof(err))) {
        p->state.port_err = true;
        tr_panel_show_toast(p, err[0] ? err : "Failed to update Direct Network port", 2400);
        return;
    }
    p->state.port_editing = false;
    p->state.port_err = false;
    tr_panel_invalidate_refresh(p);
    tr_panel_update_direct_url_and_qr(&p->state);
    tr_panel_show_toast(p, "Direct Network port updated", 1800);
}

static void action_cycle_direct_addr(tr_wl_panel_t *p) {
    if (p->state.direct_addr_count <= 1) return;
    p->state.direct_addr_index = (p->state.direct_addr_index + 1) % p->state.direct_addr_count;
    tr_panel_update_direct_url_and_qr(&p->state);
    p->dirty = true;
}

typedef struct {
    tr_wl_panel_t *panel;
    bool enable;
} tr_autostart_job_t;

static void *autostart_toggle_worker(void *arg) {
    tr_autostart_job_t *job = (tr_autostart_job_t *)arg;
    tr_wl_panel_t *p = job->panel;
    bool ok = tr_panel_autostart_set_enabled(job->enable);

    if (p->autostart_mu_init) {
        pthread_mutex_lock(&p->autostart_mu);
        p->autostart_ok = ok;
        p->autostart_done = true;
        pthread_mutex_unlock(&p->autostart_mu);
    }
    if (p->wake_evfd >= 0) {
        uint64_t one = 1;
        ssize_t wr = write(p->wake_evfd, &one, sizeof(one));
        (void)wr;
    }
    free(job);
    return NULL;
}

void tr_panel_poll_autostart_result(tr_wl_panel_t *p) {
    if (!p || !p->autostart_thread_active || !p->autostart_mu_init) return;
    bool done = false;
    bool target = false;
    bool ok = false;
    pthread_mutex_lock(&p->autostart_mu);
    if (p->autostart_done) {
        done = true;
        target = p->autostart_target;
        ok = p->autostart_ok;
        p->autostart_done = false;
    }
    pthread_mutex_unlock(&p->autostart_mu);
    if (!done) return;

    pthread_join(p->autostart_thread, NULL);
    p->autostart_thread_active = false;
    if (ok) {
        p->state.launch_at_login = target;
        tr_panel_invalidate_refresh(p);
        p->dirty = true;
    } else {
        p->state.launch_at_login = !target;
        tr_panel_show_toast(p, "Could not update autostart entry", 2000);
        p->dirty = true;
    }
}

void tr_panel_cleanup_autostart(tr_wl_panel_t *p) {
    if (!p) return;
    if (p->autostart_thread_active) {
        pthread_join(p->autostart_thread, NULL);
        p->autostart_thread_active = false;
    }
    if (p->autostart_mu_init) {
        pthread_mutex_destroy(&p->autostart_mu);
        p->autostart_mu_init = false;
    }
}

static void action_toggle_launch_at_login(tr_wl_panel_t *p) {
    bool next = !p->state.launch_at_login;
    if (p->cfg.fuzz_steps > 0) {
        p->state.launch_at_login = next;
        p->dirty = true;
        return;
    }
    if (p->autostart_thread_active || !p->autostart_mu_init) return;

    tr_autostart_job_t *job = (tr_autostart_job_t *)calloc(1, sizeof(*job));
    if (!job) {
        tr_panel_show_toast(p, "Could not update autostart entry", 2000);
        return;
    }
    job->panel = p;
    job->enable = next;

    pthread_mutex_lock(&p->autostart_mu);
    p->autostart_done = false;
    p->autostart_target = next;
    p->autostart_ok = false;
    pthread_mutex_unlock(&p->autostart_mu);

    if (pthread_create(&p->autostart_thread, NULL, autostart_toggle_worker, job) != 0) {
        free(job);
        tr_panel_show_toast(p, "Could not update autostart entry", 2000);
        return;
    }
    p->autostart_thread_active = true;
    p->state.launch_at_login = next;
    tr_panel_invalidate_refresh(p);
    p->dirty = true;
}

typedef struct {
    tr_wl_panel_t *panel;
    uint16_t host_port;
    bool enable;
} tr_embedded_cursor_job_t;

static void *embedded_cursor_toggle_worker(void *arg) {
    tr_embedded_cursor_job_t *job = (tr_embedded_cursor_job_t *)arg;
    tr_wl_panel_t *p = job->panel;
    char body[48];
    snprintf(body, sizeof(body), "{\"enabled\":%s}", job->enable ? "true" : "false");

    char resp[4096];
    const char *rbody = NULL;
    size_t rlen = 0;
    int status = 0;
    bool ok = tr_panel_local_http_request(job->host_port, "POST", "/api/embedded-cursor",
                                          body, 2500, resp, sizeof(resp),
                                          &rbody, &rlen, &status);
    bool result_ok = false;
    bool result_enabled = job->enable;
    char err[160] = {0};
    tr_jv_t *root = (ok && rbody && rlen > 0) ? tr_json_parse(rbody, rlen) : NULL;
    if (ok && status == 200) {
        const tr_jv_t *en = tr_jv_is_obj(root) ? tr_jv_get(root, "enabled") : NULL;
        const tr_jv_t *okv = tr_jv_is_obj(root) ? tr_jv_get(root, "ok") : NULL;
        if (tr_jv_is_bool(en) && (!okv || tr_jv_bool(okv, true))) {
            result_ok = true;
            result_enabled = tr_jv_bool(en, job->enable);
        } else {
            snprintf(err, sizeof(err), "Host returned an invalid response");
        }
    } else if (ok) {
        const char *emsg = tr_jv_is_obj(root) ? tr_jv_str(tr_jv_get(root, "error"), NULL) : NULL;
        if (emsg && emsg[0]) {
            snprintf(err, sizeof(err), "%s", emsg);
        } else if (status == 401) {
            snprintf(err, sizeof(err), "Host rejected the local key");
        } else if (status == 403) {
            snprintf(err, sizeof(err), "Host rejected the request");
        } else if (status == 404) {
            snprintf(err, sizeof(err), "This host does not support embedded cursor settings");
        } else if (status >= 500) {
            snprintf(err, sizeof(err), "Failed to update embedded cursor setting");
        } else {
            snprintf(err, sizeof(err), "Host rejected the embedded cursor setting");
        }
    } else {
        snprintf(err, sizeof(err), "Could not reach the TailRemote host");
    }
    tr_json_free(root);

    if (p->embedded_cursor_mu_init) {
        pthread_mutex_lock(&p->embedded_cursor_mu);
        p->embedded_cursor_result_ok = result_ok;
        p->embedded_cursor_result_enabled = result_enabled;
        snprintf(p->embedded_cursor_result_error, sizeof(p->embedded_cursor_result_error),
                 "%s", err);
        p->embedded_cursor_done = true;
        pthread_mutex_unlock(&p->embedded_cursor_mu);
    }
    if (p->wake_evfd >= 0) {
        uint64_t one = 1;
        ssize_t wr = write(p->wake_evfd, &one, sizeof(one));
        (void)wr;
    }
    free(job);
    return NULL;
}

void tr_panel_poll_embedded_cursor_result(tr_wl_panel_t *p) {
    if (!p || !p->embedded_cursor_thread_active || !p->embedded_cursor_mu_init) return;
    bool done = false;
    bool ok = false;
    bool enabled = false;
    char err[160] = {0};
    pthread_mutex_lock(&p->embedded_cursor_mu);
    if (p->embedded_cursor_done) {
        done = true;
        ok = p->embedded_cursor_result_ok;
        enabled = p->embedded_cursor_result_enabled;
        snprintf(err, sizeof(err), "%s", p->embedded_cursor_result_error);
        p->embedded_cursor_done = false;
    }
    pthread_mutex_unlock(&p->embedded_cursor_mu);
    if (!done) return;

    pthread_join(p->embedded_cursor_thread, NULL);
    p->embedded_cursor_thread_active = false;
    p->state.embedded_cursor_busy = false;
    if (ok) {
        p->state.embedded_cursor = enabled;
        p->state.embedded_cursor_known = true;
        p->state.embedded_cursor_error[0] = '\0';
        tr_panel_invalidate_refresh(p);
        if (p->cfg.fuzz_steps == 0 && !p->refresh_thread_active) {
            tr_panel_start_refresh_async(p);
        }
    } else {
        snprintf(p->state.embedded_cursor_error, sizeof(p->state.embedded_cursor_error),
                 "%s", err[0] ? err : "Failed to update embedded cursor setting");
        tr_panel_show_toast(p, err[0] ? err : "Could not update embedded cursor setting", 2400);
    }
    p->dirty = true;
}

void tr_panel_cleanup_embedded_cursor(tr_wl_panel_t *p) {
    if (!p) return;
    if (p->embedded_cursor_thread_active) {
        pthread_join(p->embedded_cursor_thread, NULL);
        p->embedded_cursor_thread_active = false;
    }
    if (p->embedded_cursor_mu_init) {
        pthread_mutex_destroy(&p->embedded_cursor_mu);
        p->embedded_cursor_mu_init = false;
    }
    p->embedded_cursor_done = false;
    p->state.embedded_cursor_busy = false;
}

static void action_toggle_embedded_cursor(tr_wl_panel_t *p) {
    if (!p || p->state.embedded_cursor_busy) return;
    bool next = !p->state.embedded_cursor;
    if (p->cfg.fuzz_steps > 0) {
        p->state.embedded_cursor = next;
        p->state.embedded_cursor_known = true;
        p->state.embedded_cursor_error[0] = '\0';
        p->dirty = true;
        return;
    }
    if (!p->state.host_running || p->state.host_port == 0) {
        tr_panel_show_toast(p, "Start TailRemote host to change this setting", 2200);
        return;
    }
    if (!p->embedded_cursor_mu_init || p->embedded_cursor_thread_active) return;

    tr_embedded_cursor_job_t *job = (tr_embedded_cursor_job_t *)calloc(1, sizeof(*job));
    if (!job) {
        tr_panel_show_toast(p, "Could not update embedded cursor setting", 2400);
        return;
    }
    job->panel = p;
    job->host_port = p->state.host_port;
    job->enable = next;

    pthread_mutex_lock(&p->embedded_cursor_mu);
    p->embedded_cursor_done = false;
    p->embedded_cursor_result_ok = false;
    p->embedded_cursor_result_enabled = next;
    p->embedded_cursor_result_error[0] = '\0';
    pthread_mutex_unlock(&p->embedded_cursor_mu);

    if (pthread_create(&p->embedded_cursor_thread, NULL, embedded_cursor_toggle_worker, job) != 0) {
        free(job);
        tr_panel_show_toast(p, "Could not update embedded cursor setting", 2400);
        return;
    }
    p->embedded_cursor_thread_active = true;
    p->state.embedded_cursor_busy = true;
    p->state.embedded_cursor_error[0] = '\0';
    p->dirty = true;
}

static const char *scroll_direction_name(tr_scroll_direction_t direction) {
    return direction == TR_SCROLL_DIRECTION_TRADITIONAL ? "traditional" : "natural";
}

static bool scroll_direction_parse(const char *value, tr_scroll_direction_t *out) {
    if (!value || !value[0]) return false;
    if (strcmp(value, "natural") == 0) {
        if (out) *out = TR_SCROLL_DIRECTION_NATURAL;
        return true;
    }
    if (strcmp(value, "traditional") == 0) {
        if (out) *out = TR_SCROLL_DIRECTION_TRADITIONAL;
        return true;
    }
    return false;
}

typedef struct {
    tr_wl_panel_t *panel;
    uint16_t host_port;
    tr_scroll_direction_t direction;
} tr_scroll_direction_job_t;

static void *scroll_direction_worker(void *arg) {
    tr_scroll_direction_job_t *job = (tr_scroll_direction_job_t *)arg;
    tr_wl_panel_t *p = job->panel;
    char body[64];
    snprintf(body, sizeof(body), "{\"direction\":\"%s\"}", scroll_direction_name(job->direction));

    char resp[4096];
    const char *rbody = NULL;
    size_t rlen = 0;
    int status = 0;
    bool ok = tr_panel_local_http_request(job->host_port, "POST", "/api/scroll-direction",
                                          body, 2500, resp, sizeof(resp),
                                          &rbody, &rlen, &status);
    bool result_ok = false;
    tr_scroll_direction_t result_direction = job->direction;
    char err[160] = {0};
    tr_jv_t *root = (ok && rbody && rlen > 0) ? tr_json_parse(rbody, rlen) : NULL;
    if (ok && status == 200) {
        const tr_jv_t *dirv = tr_jv_is_obj(root) ? tr_jv_get(root, "direction") : NULL;
        const tr_jv_t *okv = tr_jv_is_obj(root) ? tr_jv_get(root, "ok") : NULL;
        const char *dirs = tr_jv_str(dirv, NULL);
        tr_scroll_direction_t parsed = TR_SCROLL_DIRECTION_NATURAL;
        if (scroll_direction_parse(dirs, &parsed) && (!okv || tr_jv_bool(okv, true))) {
            result_ok = true;
            result_direction = parsed;
        } else {
            snprintf(err, sizeof(err), "Host returned an invalid response");
        }
    } else if (ok) {
        const char *emsg = tr_jv_is_obj(root) ? tr_jv_str(tr_jv_get(root, "error"), NULL) : NULL;
        if (emsg && emsg[0]) {
            snprintf(err, sizeof(err), "%s", emsg);
        } else if (status == 401) {
            snprintf(err, sizeof(err), "Host rejected the local key");
        } else if (status == 403) {
            snprintf(err, sizeof(err), "Host rejected the request");
        } else if (status == 404) {
            snprintf(err, sizeof(err), "This host does not support scroll direction settings");
        } else if (status >= 500) {
            snprintf(err, sizeof(err), "Failed to update scroll direction setting");
        } else {
            snprintf(err, sizeof(err), "Host rejected the scroll direction setting");
        }
    } else {
        snprintf(err, sizeof(err), "Could not reach the TailRemote host");
    }
    tr_json_free(root);

    if (p->scroll_direction_mu_init) {
        pthread_mutex_lock(&p->scroll_direction_mu);
        p->scroll_direction_result_ok = result_ok;
        p->scroll_direction_result = result_direction;
        snprintf(p->scroll_direction_result_error, sizeof(p->scroll_direction_result_error),
                 "%s", err);
        p->scroll_direction_done = true;
        pthread_mutex_unlock(&p->scroll_direction_mu);
    }
    if (p->wake_evfd >= 0) {
        uint64_t one = 1;
        ssize_t wr = write(p->wake_evfd, &one, sizeof(one));
        (void)wr;
    }
    free(job);
    return NULL;
}

void tr_panel_poll_scroll_direction_result(tr_wl_panel_t *p) {
    if (!p || !p->scroll_direction_thread_active || !p->scroll_direction_mu_init) return;
    bool done = false;
    bool ok = false;
    tr_scroll_direction_t direction = TR_SCROLL_DIRECTION_NATURAL;
    char err[160] = {0};
    pthread_mutex_lock(&p->scroll_direction_mu);
    if (p->scroll_direction_done) {
        done = true;
        ok = p->scroll_direction_result_ok;
        direction = p->scroll_direction_result;
        snprintf(err, sizeof(err), "%s", p->scroll_direction_result_error);
        p->scroll_direction_done = false;
    }
    pthread_mutex_unlock(&p->scroll_direction_mu);
    if (!done) return;

    pthread_join(p->scroll_direction_thread, NULL);
    p->scroll_direction_thread_active = false;
    p->state.scroll_direction_busy = false;
    if (ok) {
        p->state.scroll_direction = direction;
        p->state.scroll_direction_known = true;
        p->state.scroll_direction_error[0] = '\0';
        tr_panel_invalidate_refresh(p);
        if (p->cfg.fuzz_steps == 0 && !p->refresh_thread_active) {
            tr_panel_start_refresh_async(p);
        }
    } else {
        snprintf(p->state.scroll_direction_error, sizeof(p->state.scroll_direction_error),
                 "%s", err[0] ? err : "Failed to update scroll direction setting");
        tr_panel_show_toast(p, err[0] ? err : "Could not update scroll direction setting", 2400);
    }
    p->dirty = true;
}

void tr_panel_cleanup_scroll_direction(tr_wl_panel_t *p) {
    if (!p) return;
    if (p->scroll_direction_thread_active) {
        pthread_join(p->scroll_direction_thread, NULL);
        p->scroll_direction_thread_active = false;
    }
    if (p->scroll_direction_mu_init) {
        pthread_mutex_destroy(&p->scroll_direction_mu);
        p->scroll_direction_mu_init = false;
    }
    p->scroll_direction_done = false;
    p->state.scroll_direction_busy = false;
}

static void action_set_scroll_direction(tr_wl_panel_t *p, tr_scroll_direction_t direction) {
    if (!p || p->state.scroll_direction_busy) return;
    if (p->state.scroll_direction_known && p->state.scroll_direction == direction) return;
    if (p->cfg.fuzz_steps > 0) {
        p->state.scroll_direction = direction;
        p->state.scroll_direction_known = true;
        p->state.scroll_direction_error[0] = '\0';
        p->dirty = true;
        return;
    }
    if (!p->state.host_running || p->state.host_port == 0) {
        tr_panel_show_toast(p, "Start TailRemote host to change this setting", 2200);
        return;
    }
    if (!p->scroll_direction_mu_init || p->scroll_direction_thread_active) return;

    tr_scroll_direction_job_t *job = (tr_scroll_direction_job_t *)calloc(1, sizeof(*job));
    if (!job) {
        tr_panel_show_toast(p, "Could not update scroll direction setting", 2400);
        return;
    }
    job->panel = p;
    job->host_port = p->state.host_port;
    job->direction = direction;

    pthread_mutex_lock(&p->scroll_direction_mu);
    p->scroll_direction_done = false;
    p->scroll_direction_result_ok = false;
    p->scroll_direction_result = direction;
    p->scroll_direction_result_error[0] = '\0';
    pthread_mutex_unlock(&p->scroll_direction_mu);

    if (pthread_create(&p->scroll_direction_thread, NULL, scroll_direction_worker, job) != 0) {
        free(job);
        tr_panel_show_toast(p, "Could not update scroll direction setting", 2400);
        return;
    }
    p->scroll_direction_thread_active = true;
    p->state.scroll_direction_busy = true;
    p->state.scroll_direction_error[0] = '\0';
    p->dirty = true;
}

typedef struct {
    tr_wl_panel_t *panel;
    tr_update_info_t info;
    uint64_t checked_ms;
    bool show_sheet;
} tr_update_launch_job_t;

static void *update_launch_worker(void *arg) {
    tr_update_launch_job_t *job = (tr_update_launch_job_t *)arg;
    tr_wl_panel_t *p = job->panel;

    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t now = (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
    tr_update_refresh_if_stale(TAILREMOTE_VERSION, NULL, &job->info, &job->checked_ms, now, 60000);
    char toast[96] = { 0 };
    if (!job->show_sheet) {
        if (!job->info.available) {
            snprintf(toast, sizeof(toast), "No update available");
        } else if (tr_update_launch_terminal(job->info.latest, job->info.pkg_url, job->info.sha256)) {
            snprintf(toast, sizeof(toast), "Opening terminal to update...");
        } else {
            char cmd[1024];
            if (!tr_update_format_command(job->info.latest, job->info.pkg_url, job->info.sha256, cmd, sizeof(cmd))) {
                snprintf(toast, sizeof(toast), "No update command available");
            } else if (tr_omarchy_copy_text(cmd)) {
                snprintf(toast, sizeof(toast), "Copied update command");
            } else {
                snprintf(toast, sizeof(toast), "Install wl-clipboard to copy");
            }
        }
    }

    if (p->update_mu_init) {
        pthread_mutex_lock(&p->update_mu);
        snprintf(p->update_toast, sizeof(p->update_toast), "%s", toast);
        p->update_show_sheet = job->show_sheet;
        p->update_checked_ms = job->checked_ms;
        p->update_result = job->info;
        p->update_done = true;
        pthread_mutex_unlock(&p->update_mu);
    }
    if (p->wake_evfd >= 0) {
        uint64_t one = 1;
        ssize_t wr = write(p->wake_evfd, &one, sizeof(one));
        (void)wr;
    }
    free(job);
    return NULL;
}

void tr_panel_poll_update_result(tr_wl_panel_t *p) {
    if (!p || !p->update_thread_active || !p->update_mu_init) return;
    bool done = false;
    char toast[96] = { 0 };
    pthread_mutex_lock(&p->update_mu);
    if (p->update_done) {
        done = true;
        p->state.update_available = p->update_result.available;
        snprintf(p->state.update_latest, sizeof(p->state.update_latest), "%s", p->update_result.latest);
        snprintf(p->state.update_notes, sizeof(p->state.update_notes), "%s", p->update_result.notes);
        snprintf(p->state.update_release_url, sizeof(p->state.update_release_url), "%s", p->update_result.release_url);
        snprintf(p->state.update_pkg_url, sizeof(p->state.update_pkg_url), "%s", p->update_result.pkg_url);
        snprintf(p->state.update_sha256, sizeof(p->state.update_sha256), "%s", p->update_result.sha256);
        if (p->update_show_sheet) p->state.update_sheet_open = p->state.update_available;
        tr_panel_relayout(p);
        p->dirty = true;
        snprintf(toast, sizeof(toast), "%s", p->update_toast);
        p->update_done = false;
        p->update_toast[0] = '\0';
    }
    pthread_mutex_unlock(&p->update_mu);
    if (!done) return;

    pthread_join(p->update_thread, NULL);
    p->update_thread_active = false;
    if (toast[0]) {
        tr_panel_show_toast(p, toast, 2000);
    }
}

void tr_panel_cleanup_update(tr_wl_panel_t *p) {
    if (!p) return;
    if (p->update_thread_active) {
        pthread_join(p->update_thread, NULL);
        p->update_thread_active = false;
    }
    if (p->update_mu_init) {
        pthread_mutex_destroy(&p->update_mu);
        p->update_mu_init = false;
    }
}

static void action_run_update(tr_wl_panel_t *p, bool show_sheet) {
    if (!p->state.update_available || !p->state.update_latest[0]) return;
    if (p->update_thread_active || !p->update_mu_init) return;

    tr_update_launch_job_t *job = (tr_update_launch_job_t *)calloc(1, sizeof(*job));
    if (!job) return;
    job->panel = p;
    job->info.available = p->state.update_available;
    job->checked_ms = p->update_checked_ms;
    job->show_sheet = show_sheet;
    snprintf(job->info.latest, sizeof(job->info.latest), "%s", p->state.update_latest);
    snprintf(job->info.notes, sizeof(job->info.notes), "%s", p->state.update_notes);
    snprintf(job->info.release_url, sizeof(job->info.release_url), "%s", p->state.update_release_url);
    snprintf(job->info.pkg_url, sizeof(job->info.pkg_url), "%s", p->state.update_pkg_url);
    snprintf(job->info.sha256, sizeof(job->info.sha256), "%s", p->state.update_sha256);

    if (p->update_checked_ms && tr_update_semver_is_newer(p->update_result.latest, job->info.latest))
        job->info = p->update_result;
    pthread_mutex_lock(&p->update_mu);
    p->update_done = false;
    p->update_toast[0] = '\0';
    pthread_mutex_unlock(&p->update_mu);

    if (pthread_create(&p->update_thread, NULL, update_launch_worker, job) == 0) {
        p->update_thread_active = true;
    } else {
        free(job);
        tr_panel_show_toast(p, "Failed to launch update", 2000);
    }
}

typedef struct {
    tr_wl_panel_t *panel;
    uint16_t host_port;
    tr_access_action_t kind;
    char id[128];
    char label[96];
} tr_access_job_t;

static void access_url_encode(const char *in, char *out, size_t cap) {
    static const char hex[] = "0123456789ABCDEF";
    size_t o = 0;
    if (!out || cap == 0) return;
    for (const unsigned char *s = (const unsigned char *)(in ? in : ""); *s && o + 4 < cap; ++s) {
        unsigned char c = *s;
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~') {
            out[o++] = (char)c;
        } else {
            out[o++] = '%';
            out[o++] = hex[c >> 4];
            out[o++] = hex[c & 15];
        }
    }
    out[o] = '\0';
}

/* Validate the secret-free loopback enrollment URL returned by the host.
 * Only http://127.0.0.1:<port>/enroll is ever opened: no userinfo, query,
 * fragment, or alternate path is accepted. */
static bool access_enroll_url_valid(const char *url) {
    static const char prefix[] = "http://127.0.0.1:";
    if (!url || strncmp(url, prefix, sizeof(prefix) - 1) != 0) return false;
    const char *p = url + sizeof(prefix) - 1;
    unsigned long port = 0;
    int digits = 0;
    while (*p >= '0' && *p <= '9') {
        if (++digits > 5) return false;
        port = port * 10UL + (unsigned long)(*p - '0');
        if (port > 65535UL) return false;
        p++;
    }
    return digits > 0 && port > 0 && strcmp(p, TR_HOST_ACCESS_ENROLL_PAGE_PATH) == 0;
}

static void *access_worker_main(void *arg) {
    tr_access_job_t *job = (tr_access_job_t *)arg;
    tr_wl_panel_t *p = job->panel;
    bool enroll = job->kind == TR_ACCESS_ACT_ENROLL_START ||
                  job->kind == TR_ACCESS_ACT_ENROLL_CANCEL;

    char path[640];
    if (enroll) {
        snprintf(path, sizeof(path), "%s",
                 job->kind == TR_ACCESS_ACT_ENROLL_START
                     ? TR_HOST_ACCESS_SELF_ENROLL_START_PATH
                     : TR_HOST_ACCESS_SELF_ENROLL_CANCEL_PATH);
    } else {
        char enc[512];
        access_url_encode(job->id, enc, sizeof(enc));
        const char *prefix = job->kind == TR_ACCESS_ACT_REVOKE
                                 ? "/api/access/devices/" : "/api/access/pending/";
        const char *action = job->kind == TR_ACCESS_ACT_APPROVE ? "approve"
                           : job->kind == TR_ACCESS_ACT_DENY    ? "deny"
                                                                : "revoke";
        snprintf(path, sizeof(path), "%s%s/%s", prefix, enc, action);
    }

    char resp_buf[4096];
    const char *rbody = NULL;
    size_t rlen = 0;
    int rstatus = 0;
    bool ok = tr_panel_local_http_request(job->host_port, "POST", path, "{}", 3000,
                                          resp_buf, sizeof(resp_buf), &rbody, &rlen, &rstatus);
    tr_jv_t *root = (ok && rbody && rlen > 0) ? tr_json_parse(rbody, rlen) : NULL;
    int sessions = 0;
    char err[160] = {0};
    char url[300] = {0};
    int64_t expires_at = 0;
    bool success = false;
    if (ok && rstatus == 200) {
        success = true;
        if (enroll) {
            if (job->kind == TR_ACCESS_ACT_ENROLL_START) {
                const char *u = tr_jv_is_obj(root)
                                    ? tr_jv_str(tr_jv_get(root, "url"), "") : "";
                expires_at = tr_jv_is_obj(root)
                                 ? tr_jv_i64(tr_jv_get(root, "expiresAt"), 0) : 0;
                if (expires_at < 0) expires_at = 0;
                if (access_enroll_url_valid(u)) {
                    snprintf(url, sizeof(url), "%s", u);
                } else {
                    success = false;
                    snprintf(err, sizeof(err), "%s",
                             "Host returned an invalid enrollment URL");
                }
            }
        } else if (tr_jv_is_obj(root)) {
            sessions = (int)tr_jv_i64(tr_jv_get(root, "sessionsClosed"), 0);
            if (sessions < 0) sessions = 0;
        }
    } else {
        const char *e = tr_jv_is_obj(root) ? tr_jv_str(tr_jv_get(root, "error"), NULL) : NULL;
        if (e && e[0]) {
            snprintf(err, sizeof(err), "%s", e);
        } else if (!ok) {
            snprintf(err, sizeof(err), "%s", "Could not reach TailRemote host");
        } else if (enroll) {
            if (rstatus == 409) {
                snprintf(err, sizeof(err), "%s", "Enrollment is unavailable");
            } else if (rstatus == 403) {
                snprintf(err, sizeof(err), "%s", "Host rejected the action");
            } else if (rstatus == 401) {
                snprintf(err, sizeof(err), "%s", "Host rejected the local key");
            } else {
                snprintf(err, sizeof(err), "%s", "Browser enrollment failed");
            }
        } else if (rstatus == 404) {
            snprintf(err, sizeof(err), "%s", "Request is no longer available");
        } else if (rstatus == 409) {
            snprintf(err, sizeof(err), "%s", "Request was already handled");
        } else if (rstatus == 403) {
            snprintf(err, sizeof(err), "%s", "Host rejected the action");
        } else if (rstatus == 401) {
            snprintf(err, sizeof(err), "%s", "Host rejected the local key");
        } else {
            snprintf(err, sizeof(err), "%s", "Device request failed");
        }
        rstatus = ok ? rstatus : 0;
    }
    tr_json_free(root);
    if (!success) {
        if (!err[0]) {
            snprintf(err, sizeof(err), "%s",
                     enroll ? "Browser enrollment failed" : "Device request failed");
        }
        if (rstatus == 200 || !ok) rstatus = 0;
    }

    if (p->access_mu_init) {
        pthread_mutex_lock(&p->access_mu);
        p->access_result_kind = job->kind;
        p->access_result_status = rstatus;
        p->access_result_sessions = sessions;
        snprintf(p->access_result_id, sizeof(p->access_result_id), "%s", job->id);
        snprintf(p->access_result_label, sizeof(p->access_result_label), "%s", job->label);
        snprintf(p->access_result_error, sizeof(p->access_result_error), "%s", err);
        p->access_result_url[0] = '\0';
        p->access_result_expires_at = 0;
        if (success && enroll && job->kind == TR_ACCESS_ACT_ENROLL_START) {
            snprintf(p->access_result_url, sizeof(p->access_result_url), "%s", url);
            p->access_result_expires_at = expires_at;
        }
        p->access_done = true;
        pthread_mutex_unlock(&p->access_mu);
    }
    if (p->wake_evfd >= 0) {
        uint64_t one = 1;
        ssize_t wr = write(p->wake_evfd, &one, sizeof(one));
        (void)wr;
    }
    free(job);
    return NULL;
}

void tr_panel_poll_access_result(tr_wl_panel_t *p, int64_t now) {
    (void)now;
    if (!p || !p->access_thread_active || !p->access_mu_init) return;

    bool done = false;
    tr_access_action_t kind = TR_ACCESS_ACT_NONE;
    int status = 0;
    int sessions = 0;
    char id[128] = {0};
    char label[96] = {0};
    char err[160] = {0};
    char url[300] = {0};
    int64_t expires = 0;
    pthread_mutex_lock(&p->access_mu);
    if (p->access_done) {
        done = true;
        kind = p->access_result_kind;
        status = p->access_result_status;
        sessions = p->access_result_sessions;
        snprintf(id, sizeof(id), "%s", p->access_result_id);
        snprintf(label, sizeof(label), "%s", p->access_result_label);
        snprintf(err, sizeof(err), "%s", p->access_result_error);
        snprintf(url, sizeof(url), "%s", p->access_result_url);
        expires = p->access_result_expires_at;
        p->access_done = false;
    }
    pthread_mutex_unlock(&p->access_mu);
    if (!done) return;

    pthread_join(p->access_thread, NULL);
    p->access_thread_active = false;
    if (p->state.access_busy_id[0] && strcmp(p->state.access_busy_id, id) == 0) {
        p->state.access_busy_id[0] = '\0';
        p->state.access_busy_kind = TR_ACCESS_ACT_NONE;
        p->state.access_busy_until_ms = 0;
    }

    char toast[160];
    toast[0] = '\0';
    if (status == 200 && kind == TR_ACCESS_ACT_ENROLL_START) {
        if (access_enroll_url_valid(url)) {
            tr_panel_open_default_browser(url);
            p->state.access_self_enroll_active = true;
            p->state.access_self_enroll_expires_at = expires;
            tr_panel_show_toast(p, "Opened this browser for enrollment", 2400);
        } else {
            tr_panel_show_toast(p, "Host returned an invalid enrollment URL", 2600);
        }
    } else if (status == 200 && kind == TR_ACCESS_ACT_ENROLL_CANCEL) {
        p->state.access_self_enroll_active = false;
        p->state.access_self_enroll_expires_at = 0;
        tr_panel_show_toast(p, "Canceled browser enrollment", 2200);
    } else if (status == 200) {
        const char *who = label[0] ? label : "device";
        if (kind == TR_ACCESS_ACT_APPROVE) {
            snprintf(toast, sizeof(toast), "Approved %s", who);
        } else if (kind == TR_ACCESS_ACT_DENY) {
            snprintf(toast, sizeof(toast), "Denied %s", who);
        } else if (kind == TR_ACCESS_ACT_REVOKE) {
            if (sessions == 1) snprintf(toast, sizeof(toast), "Revoked %s (1 session closed)", who);
            else if (sessions > 1) snprintf(toast, sizeof(toast), "Revoked %s (%d sessions closed)", who, sessions);
            else snprintf(toast, sizeof(toast), "Revoked %s", who);
        } else {
            snprintf(toast, sizeof(toast), "Device updated");
        }
        tr_panel_show_toast(p, toast, 2200);
    } else {
        tr_panel_show_toast(p, err[0] ? err : "Device request failed", 2400);
    }
    tr_panel_invalidate_refresh(p);
    if (p->cfg.fuzz_steps == 0 && !p->refresh_thread_active) {
        tr_panel_start_refresh_async(p);
    }
    p->dirty = true;
}

void tr_panel_cleanup_access(tr_wl_panel_t *p) {
    if (!p) return;
    if (p->access_thread_active) {
        pthread_join(p->access_thread, NULL);
        p->access_thread_active = false;
    }
    if (p->access_mu_init) {
        pthread_mutex_destroy(&p->access_mu);
        p->access_mu_init = false;
    }
    p->access_done = false;
}

static void access_remove_pending_at(tr_panel_state_t *st, size_t idx) {
    if (!st || idx >= st->access_pending_count) return;
    if (idx + 1 < st->access_pending_count) {
        memmove(&st->access_pending[idx], &st->access_pending[idx + 1],
                (st->access_pending_count - idx - 1) * sizeof(st->access_pending[0]));
    }
    memset(&st->access_pending[st->access_pending_count - 1], 0,
           sizeof(st->access_pending[0]));
    st->access_pending_count--;
}

static void access_remove_device_at(tr_panel_state_t *st, size_t idx) {
    if (!st || idx >= st->access_device_count) return;
    if (idx + 1 < st->access_device_count) {
        memmove(&st->access_devices[idx], &st->access_devices[idx + 1],
                (st->access_device_count - idx - 1) * sizeof(st->access_devices[0]));
    }
    memset(&st->access_devices[st->access_device_count - 1], 0,
           sizeof(st->access_devices[0]));
    st->access_device_count--;
}

static void action_access_click(tr_wl_panel_t *p, tr_access_action_t kind, int index) {
    if (!p || !p->state.access_enabled) return;
    if (p->state.access_busy_id[0]) return;
    if (index < 0) return;

    char id[128] = {0};
    char label[96] = {0};
    int sessions = 0;
    if (kind == TR_ACCESS_ACT_APPROVE || kind == TR_ACCESS_ACT_DENY) {
        if ((size_t)index >= p->state.access_pending_count) return;
        const tr_panel_access_pending_t *rec = &p->state.access_pending[index];
        snprintf(id, sizeof(id), "%s", rec->id);
        snprintf(label, sizeof(label), "%s",
                 tr_panel_access_display_label(rec->name, rec->login, rec->peer, rec->ip));
    } else if (kind == TR_ACCESS_ACT_REVOKE) {
        if ((size_t)index >= p->state.access_device_count) return;
        const tr_panel_access_device_t *rec = &p->state.access_devices[index];
        snprintf(id, sizeof(id), "%s", rec->id);
        snprintf(label, sizeof(label), "%s",
                 tr_panel_access_display_label(rec->name, rec->login, rec->peer, rec->ip));
        sessions = rec->active_sessions;
    } else {
        return;
    }
    if (!id[0]) return;

    if (!p->state.host_running) {
        tr_panel_show_toast(p, "TailRemote host is not running", 2000);
        return;
    }

    if (p->cfg.fuzz_steps > 0) {
        char toast[160];
        toast[0] = '\0';
        if (kind == TR_ACCESS_ACT_APPROVE) {
            tr_panel_access_pending_t rec = p->state.access_pending[index];
            access_remove_pending_at(&p->state, (size_t)index);
            if (p->state.access_device_count < TR_PANEL_ACCESS_MAX_DEVICES) {
                tr_panel_access_device_t dev;
                memset(&dev, 0, sizeof(dev));
                snprintf(dev.id, sizeof(dev.id), "%s", rec.id);
                snprintf(dev.login, sizeof(dev.login), "%s", rec.login);
                snprintf(dev.name, sizeof(dev.name), "%s", rec.name);
                snprintf(dev.peer, sizeof(dev.peer), "%s", rec.peer);
                snprintf(dev.ip, sizeof(dev.ip), "%s", rec.ip);
                snprintf(dev.user_agent, sizeof(dev.user_agent), "%s", rec.user_agent);
                dev.created_at = rec.created_at;
                dev.last_seen = (int64_t)time(NULL);
                dev.active_sessions = 0;
                p->state.access_devices[p->state.access_device_count++] = dev;
            }
            snprintf(toast, sizeof(toast), "Approved %s", label[0] ? label : "device");
        } else if (kind == TR_ACCESS_ACT_DENY) {
            access_remove_pending_at(&p->state, (size_t)index);
            snprintf(toast, sizeof(toast), "Denied %s", label[0] ? label : "device");
        } else {
            access_remove_device_at(&p->state, (size_t)index);
            if (sessions == 1) snprintf(toast, sizeof(toast), "Revoked %s (1 session closed)", label[0] ? label : "device");
            else if (sessions > 1) snprintf(toast, sizeof(toast), "Revoked %s (%d sessions closed)", label[0] ? label : "device", sessions);
            else snprintf(toast, sizeof(toast), "Revoked %s", label[0] ? label : "device");
        }
        tr_panel_show_toast(p, toast, 2000);
        tr_panel_relayout(p);
        p->dirty = true;
        return;
    }

    if (!p->access_mu_init || p->access_thread_active) return;
    tr_access_job_t *job = (tr_access_job_t *)calloc(1, sizeof(*job));
    if (!job) {
        tr_panel_show_toast(p, "Out of memory", 2000);
        return;
    }
    job->panel = p;
    job->host_port = p->state.host_port;
    job->kind = kind;
    snprintf(job->id, sizeof(job->id), "%s", id);
    snprintf(job->label, sizeof(job->label), "%s", label);

    snprintf(p->state.access_busy_id, sizeof(p->state.access_busy_id), "%s", id);
    p->state.access_busy_kind = kind;
    p->state.access_busy_until_ms = tr_panel_monotonic_ms() + 6000;
    pthread_mutex_lock(&p->access_mu);
    p->access_done = false;
    pthread_mutex_unlock(&p->access_mu);

    if (pthread_create(&p->access_thread, NULL, access_worker_main, job) == 0) {
        p->access_thread_active = true;
        p->dirty = true;
    } else {
        free(job);
        p->state.access_busy_id[0] = '\0';
        p->state.access_busy_kind = TR_ACCESS_ACT_NONE;
        p->state.access_busy_until_ms = 0;
        p->dirty = true;
        tr_panel_show_toast(p, "Could not start device request", 2000);
    }
}

/* Start or cancel same-host Tailscale Serve enrollment from the "This Browser"
 * card. The host returns a secret-free loopback URL that is opened in the
 * default browser; the verifier never passes through the panel, argv, or a
 * URL. */
static void action_access_self_enroll(tr_wl_panel_t *p) {
    if (!p || !p->state.access_enabled) return;
    if (p->state.access_busy_id[0]) return;
    if (!p->state.host_running) {
        tr_panel_show_toast(p, "TailRemote host is not running", 2000);
        return;
    }
    bool active = p->state.access_self_enroll_active;
    bool serve_ok = p->state.url[0] && strncmp(p->state.url, "https://", 8) == 0;
    if (!active && !serve_ok) {
        tr_panel_show_toast(p, "Tailscale Serve is not available on this host", 2400);
        return;
    }

    if (p->cfg.fuzz_steps > 0) {
        if (active) {
            p->state.access_self_enroll_active = false;
            p->state.access_self_enroll_expires_at = 0;
            tr_panel_show_toast(p, "Canceled browser enrollment", 2000);
        } else {
            p->state.access_self_enroll_active = true;
            p->state.access_self_enroll_expires_at = (int64_t)time(NULL) + 120;
            tr_panel_show_toast(p, "Opened this browser for enrollment", 2000);
        }
        tr_panel_relayout(p);
        p->dirty = true;
        return;
    }

    if (!p->access_mu_init || p->access_thread_active) return;
    tr_access_job_t *job = (tr_access_job_t *)calloc(1, sizeof(*job));
    if (!job) {
        tr_panel_show_toast(p, "Out of memory", 2000);
        return;
    }
    tr_access_action_t kind = active ? TR_ACCESS_ACT_ENROLL_CANCEL
                                     : TR_ACCESS_ACT_ENROLL_START;
    job->panel = p;
    job->host_port = p->state.host_port;
    job->kind = kind;
    snprintf(job->id, sizeof(job->id), "%s", TR_PANEL_SELF_ENROLL_BUSY_ID);
    snprintf(job->label, sizeof(job->label), "%s", "this browser");

    snprintf(p->state.access_busy_id, sizeof(p->state.access_busy_id), "%s",
             TR_PANEL_SELF_ENROLL_BUSY_ID);
    p->state.access_busy_kind = kind;
    p->state.access_busy_until_ms = tr_panel_monotonic_ms() + 6000;
    pthread_mutex_lock(&p->access_mu);
    p->access_done = false;
    pthread_mutex_unlock(&p->access_mu);

    if (pthread_create(&p->access_thread, NULL, access_worker_main, job) == 0) {
        p->access_thread_active = true;
        p->dirty = true;
    } else {
        free(job);
        p->state.access_busy_id[0] = '\0';
        p->state.access_busy_kind = TR_ACCESS_ACT_NONE;
        p->state.access_busy_until_ms = 0;
        p->dirty = true;
        tr_panel_show_toast(p, "Could not start browser enrollment", 2000);
    }
}

static void action_peer_copy_url(tr_wl_panel_t *p, int idx) {
    if (idx < 0 || (size_t)idx >= p->state.peer_count) return;
    tr_panel_peer_t *peer = &p->state.peers[idx];
    if (!peer->url[0]) return;
    pid_t pid = tr_omarchy_copy_text_spawn(peer->url);
    if (pid > 0) {
        panel_track_clip_copy(p, pid, TR_CLIP_OP_PEER_URL, 0, peer->id);
    } else {
        tr_panel_show_toast(p, "Install wl-clipboard to copy", 2200);
    }
}

void tr_panel_handle_click(tr_wl_panel_t *p, tr_hit_t hit) {
    if (p->state.port_editing && hit.kind != TR_HIT_DIRECT_PORT) {
        p->state.port_editing = false;
        p->state.port_err = false;
        p->dirty = true;
    }
    switch (hit.kind) {
    case TR_HIT_CLOSE_BTN:
        p->running = false;
        break;
    case TR_HIT_TAB_TAILSCALE:
        if (p->state.share_tab != TR_TAB_TAILSCALE) {
            p->state.share_tab = TR_TAB_TAILSCALE;
            if (p->cfg.fuzz_steps == 0) (void)tr_settings_save_share_tab_is_direct(false);
            tr_panel_relayout(p);
        }
        break;
    case TR_HIT_TAB_DIRECT:
        if (p->state.share_tab != TR_TAB_DIRECT) {
            p->state.share_tab = TR_TAB_DIRECT;
            if (p->cfg.fuzz_steps == 0) (void)tr_settings_save_share_tab_is_direct(true);
            tr_panel_relayout(p);
        }
        break;
    case TR_HIT_TAB_ACCESS:
        if (p->state.access_enabled && p->state.share_tab != TR_TAB_ACCESS) {
            /* Access tab selection is intentionally not persisted (shareTab is Tailscale/Direct only). */
            p->state.share_tab = TR_TAB_ACCESS;
            if (p->cfg.fuzz_steps == 0) {
                tr_panel_invalidate_refresh(p);
                if (!p->refresh_thread_active) tr_panel_start_refresh_async(p);
            }
            tr_panel_relayout(p);
        }
        break;
    case TR_HIT_COPY_BTN:
    case TR_HIT_QR_BADGE:
        tr_panel_action_copy_url(p);
        break;
    case TR_HIT_GET_TAILSCALE:
        tr_panel_open_default_browser("https://tailscale.com/download/linux");
        break;
    case TR_HIT_AI_FIX:
        action_ai_fix(p);
        break;
    case TR_HIT_DIRECT_TOGGLE:
        action_toggle_direct(p);
        break;
    case TR_HIT_DIRECT_PORT:
        action_start_port_edit(p);
        break;
    case TR_HIT_DIRECT_ADDR:
        action_cycle_direct_addr(p);
        break;
    case TR_HIT_DIRECT_COPY:
    case TR_HIT_DIRECT_QR:
        tr_panel_action_copy_direct_url(p);
        break;
    case TR_HIT_DIRECT_TLS_SHA:
        action_copy_direct_tls_sha(p);
        break;
    case TR_HIT_DIRECT_TLS_CODE:
        action_copy_direct_tls_code(p);
        break;
    case TR_HIT_DIRECT_TLS_PATH:
        action_copy_direct_tls_path(p);
        break;
    case TR_HIT_FOOTER_UPDATE:
        if (p->state.update_available && p->state.update_latest[0]) {
            action_run_update(p, true);
        }
        break;
    case TR_HIT_UPDATE_SHEET_NOW:
        p->state.update_sheet_open = false;
        tr_panel_relayout(p);
        action_run_update(p, false);
        break;
    case TR_HIT_UPDATE_SHEET_LATER:
    case TR_HIT_UPDATE_SHEET_BACKDROP:
        if (p->state.update_sheet_open) {
            p->state.update_sheet_open = false;
            tr_panel_relayout(p);
        }
        break;
    case TR_HIT_FOOTER_VERSION: {
        char msg[96];
        snprintf(msg, sizeof(msg), "TailRemote v%s — Up to date",
                 p->state.version[0] ? p->state.version : TAILREMOTE_VERSION);
        tr_panel_show_toast(p, msg, 1800);
        break;
    }
    case TR_HIT_LAUNCH_LOGIN:
        action_toggle_launch_at_login(p);
        break;
    case TR_HIT_EMBEDDED_CURSOR:
        action_toggle_embedded_cursor(p);
        break;
    case TR_HIT_SCROLL_NATURAL:
        action_set_scroll_direction(p, TR_SCROLL_DIRECTION_NATURAL);
        break;
    case TR_HIT_SCROLL_TRADITIONAL:
        action_set_scroll_direction(p, TR_SCROLL_DIRECTION_TRADITIONAL);
        break;
    case TR_HIT_PEER_NAME:
        action_peer_copy_url(p, hit.peer_index);
        break;
    case TR_HIT_PEER_ACTION:
    case TR_HIT_PEER_ROW:
        tr_panel_action_peer_click(p, hit.peer_index);
        break;
    case TR_HIT_ACCESS_APPROVE:
        action_access_click(p, TR_ACCESS_ACT_APPROVE, hit.peer_index);
        break;
    case TR_HIT_ACCESS_DENY:
        action_access_click(p, TR_ACCESS_ACT_DENY, hit.peer_index);
        break;
    case TR_HIT_ACCESS_REVOKE:
        action_access_click(p, TR_ACCESS_ACT_REVOKE, hit.peer_index);
        break;
    case TR_HIT_ACCESS_SELF_ENROLL:
        action_access_self_enroll(p);
        break;
    default:
        break;
    }
}
