#include "tr_panel_view.h"

#include <math.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static void format_cert_not_after_local(const char *iso, char *out, size_t cap) {
    if (!out || cap == 0) return;
    out[0] = '\0';
    if (!iso || !iso[0]) {
        snprintf(out, cap, "unknown");
        return;
    }
    struct tm parsed;
    memset(&parsed, 0, sizeof(parsed));
    if (!strptime(iso, "%Y-%m-%dT%H:%M:%SZ", &parsed)) {
        snprintf(out, cap, "%s", iso);
        return;
    }
    time_t t = timegm(&parsed);
    struct tm local;
    if (!localtime_r(&t, &local) ||
        strftime(out, cap, "%Y-%m-%d %H:%M %Z", &local) == 0) {
        snprintf(out, cap, "%s", iso);
    }
}

static const char *friendly_ts_subtitle(const tr_panel_state_t *st) {
    const char *e = st->network_error;
    if (e[0]) {
        if (strstr(e, "NeedsLogin") || strstr(e, "login")) return "Tailscale needs sign-in";
        if (tr_panel_tailscale_action(st) == TR_HIT_GET_TAILSCALE) return "Tailscale isn't installed.";
        if (strstr(e, "not running") || strstr(e, "stopped") || strstr(e, "Stopped"))
            return "Tailscale isn't running";
        return "Tailscale needs attention";
    }
    return st->url[0] ? "Scan QR or copy link to connect" : "Tailscale isn't connected";
}

enum {
    TR_ACCESS_BTN_PRIMARY = 0,
    TR_ACCESS_BTN_SECONDARY = 1,
    TR_ACCESS_BTN_DANGER = 2,
};

static void access_format_ago(int64_t now_epoch, int64_t then_epoch, char *out, size_t cap) {
    if (!out || cap == 0) return;
    out[0] = '\0';
    if (then_epoch <= 0) return;
    int64_t elapsed = now_epoch > then_epoch ? now_epoch - then_epoch : 0;
    if (elapsed < 60) {
        snprintf(out, cap, "just now");
    } else if (elapsed < 3600) {
        snprintf(out, cap, "%lldm ago", (long long)(elapsed / 60));
    } else if (elapsed < 86400) {
        snprintf(out, cap, "%lldh ago", (long long)(elapsed / 3600));
    } else {
        snprintf(out, cap, "%lldd ago", (long long)(elapsed / 86400));
    }
}

static void access_format_expires(int64_t now_epoch, int64_t expires_epoch, char *out, size_t cap) {
    if (!out || cap == 0) return;
    out[0] = '\0';
    if (expires_epoch <= 0) return;
    int64_t remaining = expires_epoch - now_epoch;
    if (remaining <= 0) {
        snprintf(out, cap, "Expired");
    } else if (remaining < 60) {
        snprintf(out, cap, "Expires in %llds", (long long)remaining);
    } else if (remaining < 3600) {
        snprintf(out, cap, "Expires in %lldm", (long long)((remaining + 59) / 60));
    } else if (remaining < 86400) {
        snprintf(out, cap, "Expires in %lldh", (long long)((remaining + 3599) / 3600));
    } else {
        snprintf(out, cap, "Expires in %lldd", (long long)(remaining / 86400));
    }
}

static void access_meta_append(char *buf, size_t cap, const char *piece) {
    if (!buf || cap == 0 || !piece || !piece[0]) return;
    size_t len = strlen(buf);
    if (len + 4 >= cap) return;
    snprintf(buf + len, cap - len, "%s%s", len > 0 ? " · " : "", piece);
}

static void access_draw_btn(const tr_gfx_t *g, cairo_t *cr, tr_rect_t r, const char *label,
                            int style, bool disabled, bool hot, bool pressed,
                            const tr_text_style_t *f_btn, const tr_palette_t *pal) {
    if (style == TR_ACCESS_BTN_SECONDARY) {
        tr_panel_draw_secondary_btn(g, cr, r, label, disabled, hot, pressed, f_btn, pal);
        return;
    }
    tr_rgba_t bg, bd, fg;
    if (disabled) {
        bg = pal->surface_alt;
        bd = pal->border;
        fg = pal->fg_secondary;
    } else if (style == TR_ACCESS_BTN_PRIMARY) {
        bg = pressed ? pal->accent_press : (hot ? pal->accent_hover : pal->accent);
        bd = tr_panel_rgba_make(0.0, 0.0, 0.0, 0.0);
        fg = pal->accent_fg;
    } else {
        tr_rgba_t dcol = pal->destructive;
        double a = pressed ? (pal->is_light ? 0.26 : 0.30)
                   : hot   ? (pal->is_light ? 0.20 : 0.24)
                           : (pal->is_light ? 0.12 : 0.14);
        bg = tr_panel_rgba_with_alpha(dcol, a);
        bd = tr_panel_rgba_with_alpha(dcol, 0.30);
        fg = dcol;
    }
    tr_panel_fill_stroke_rounded_rect(g, cr, r.x, r.y, r.w, r.h, 8.0, bg, bd, 1.0);
    tr_panel_draw_text_box(g, cr, label, r.x, r.y, r.w, r.h, f_btn, fg);
}

static double access_draw_section_title(const tr_gfx_t *g, cairo_t *cr, double x, double y,
                                        const char *title, const char *badge, bool alert,
                                        const tr_palette_t *pal) {
    const tr_text_style_t f_section = { "Inter, Sans", 12.0, TR_PANGO_WEIGHT_SEMIBOLD, TR_PANGO_ALIGN_LEFT, TR_PANGO_ELLIPSIZE_END };
    const tr_text_style_t f_badge = { "Inter, Sans", 10.5, TR_PANGO_WEIGHT_SEMIBOLD, TR_PANGO_ALIGN_CENTER, TR_PANGO_ELLIPSIZE_END };
    double tw = 0.0, th = 0.0;
    tr_panel_measure_text(g, cr, title, &f_section, 200.0, &tw, &th);
    tr_panel_draw_text_box(g, cr, title, x, y, tw + 4.0, 20.0, &f_section, pal->fg_secondary);
    double end = x + tw;
    if (badge && badge[0]) {
        double bw = 0.0, bh = 0.0;
        tr_panel_measure_text(g, cr, badge, &f_badge, 140.0, &bw, &bh);
        double pill_w = bw + 14.0;
        if (pill_w < 26.0) pill_w = 26.0;
        double pill_h = 18.0;
        double px = x + tw + 8.0;
        double py = y + 1.0;
        tr_panel_fill_stroke_rounded_rect(g, cr, px, py, pill_w, pill_h, 9.0,
                                          alert ? pal->warning_bg : pal->surface_alt,
                                          alert ? pal->warning_border : pal->border, 1.0);
        tr_panel_draw_text_box(g, cr, badge, px, py, pill_w, pill_h, &f_badge,
                               alert ? pal->warning : pal->fg_secondary);
        end = px + pill_w;
    }
    return end;
}

static void access_draw_status_text(const tr_gfx_t *g, cairo_t *cr, double x, double y,
                                    double max_x, const char *text, tr_rgba_t col) {
    if (!text || !text[0] || max_x - x < 30.0) return;
    const tr_text_style_t f_status = { "Inter, Sans", 11.5, TR_PANGO_WEIGHT_NORMAL, TR_PANGO_ALIGN_LEFT, TR_PANGO_ELLIPSIZE_END };
    tr_panel_draw_text_box(g, cr, text, x, y, max_x - x, 20.0, &f_status, col);
}

static void access_draw_pending_rows(const tr_gfx_t *g, cairo_t *cr, const tr_layout_t *l,
                                     const tr_palette_t *pal, const tr_panel_state_t *st,
                                     double scroll_y, tr_hit_t hovered, tr_hit_t pressed,
                                     int64_t now_epoch) {
    const tr_text_style_t f_peer = { "Inter, Sans", 13.5, TR_PANGO_WEIGHT_SEMIBOLD, TR_PANGO_ALIGN_LEFT, TR_PANGO_ELLIPSIZE_END };
    const tr_text_style_t f_sub = { "Inter, Sans", 11.5, TR_PANGO_WEIGHT_NORMAL, TR_PANGO_ALIGN_LEFT, TR_PANGO_ELLIPSIZE_END };
    const tr_text_style_t f_pbtn = { "Inter, Sans", 11.5, TR_PANGO_WEIGHT_SEMIBOLD, TR_PANGO_ALIGN_CENTER, TR_PANGO_ELLIPSIZE_END };
    const tr_text_style_t f_code_label = { "Inter, Sans", 10.5, TR_PANGO_WEIGHT_NORMAL, TR_PANGO_ALIGN_LEFT, TR_PANGO_ELLIPSIZE_END };
    const tr_text_style_t f_code = { "JetBrains Mono, Monospace", 12.0, TR_PANGO_WEIGHT_SEMIBOLD, TR_PANGO_ALIGN_CENTER, TR_PANGO_ELLIPSIZE_END };
    size_t n = st->access_pending_count <= TR_PANEL_ACCESS_MAX_PENDING
                   ? st->access_pending_count : TR_PANEL_ACCESS_MAX_PENDING;
    bool any_busy = st->access_busy_id[0] != '\0';
    bool ready = st->host_running && st->access_enabled && !any_busy;

    for (size_t i = 0; i < n; ++i) {
        const tr_panel_access_pending_t *rec = &st->access_pending[i];
        tr_rect_t row = tr_panel_access_pending_row_rect(l, i, 0.0);
        if (row.y + row.h - scroll_y < l->body_viewport.y || row.y - scroll_y > l->host_options.y) continue;

        bool row_hot = ((hovered.kind == TR_HIT_ACCESS_APPROVE || hovered.kind == TR_HIT_ACCESS_DENY) &&
                        hovered.peer_index == (int)i);
        if (row_hot) {
            tr_panel_set_color(g, cr, pal->hover);
            g->rectangle(cr, row.x, row.y, row.w, row.h);
            g->fill(cr);
        }
        if (i > 0) {
            tr_panel_draw_hline(g, cr, row.x + 60.0, row.x + row.w - ((double)TR_CARD_PAD - 1.0),
                                row.y + 0.5, pal->divider);
        }

        double tile_x = row.x + ((double)TR_CARD_PAD - 1.0);
        double tile_y = row.y + (row.h - 34.0) * 0.5;
        tr_panel_fill_stroke_rounded_rect(g, cr, tile_x, tile_y, 34.0, 34.0, 9.0,
                                          pal->warning_bg, tr_panel_rgba_make(0.0, 0.0, 0.0, 0.0), 0.0);
        tr_panel_draw_icon_device(g, cr, tile_x + 17.0, tile_y + 17.0, true, pal->warning);

        tr_rect_t ap = tr_panel_access_approve_btn_rect(&row);
        tr_rect_t dn = tr_panel_access_deny_btn_rect(&row);
        double text_x = row.x + 60.0;
        double text_w = ap.x - text_x - 12.0;
        if (text_w < 40.0) text_w = 40.0;

        const char *label = tr_panel_access_display_label(rec->name, rec->login, rec->peer, rec->ip);
        tr_panel_draw_text_box(g, cr, label, text_x, row.y + 7.0, text_w, 19.0, &f_peer, pal->fg);

        /* Pairing code shown prominently before Approve/Deny so the host can
         * compare it with the browser waiting page.  Older hosts may omit the
         * code; keep the row readable with a muted placeholder in that case. */
        const char *pairing_code = rec->code[0] ? rec->code : "\xE2\x80\x94";
        bool code_known = rec->code[0] != '\0';
        double code_y = row.y + 26.0;
        double code_label_w = 0.0, code_label_h = 0.0;
        double code_w = 0.0, code_h = 0.0;
        tr_panel_measure_text(g, cr, pairing_code, &f_code, 80.0, &code_w, &code_h);
        double code_pill_w = code_w + 14.0;
        if (code_pill_w < 32.0) code_pill_w = 32.0;
        double code_gap = 6.0;
        double code_label_max = text_w - code_gap - code_pill_w;
        if (code_label_max > 140.0) code_label_max = 140.0;
        if (code_label_max < 20.0) code_label_max = 20.0;
        tr_panel_measure_text(g, cr, "Pairing code:", &f_code_label, code_label_max,
                              &code_label_w, &code_label_h);
        tr_panel_draw_text_box(g, cr, "Pairing code:", text_x, code_y, code_label_max, 18.0,
                               &f_code_label, pal->fg_secondary);
        double code_pill_x = text_x + code_label_w + code_gap;
        if (code_pill_x + code_pill_w > text_x + text_w) {
            code_pill_x = text_x + text_w - code_pill_w;
        }
        tr_panel_fill_stroke_rounded_rect(g, cr, code_pill_x, code_y, code_pill_w, 18.0, 6.0,
                                          code_known ? pal->warning_bg : pal->surface_alt,
                                          code_known ? pal->warning_border : pal->border, 1.0);
        tr_panel_draw_text_box(g, cr, pairing_code, code_pill_x, code_y, code_pill_w, 18.0,
                               &f_code, code_known ? pal->warning : pal->fg_muted);

        char line2[320];
        bool peer_shown = false;
        bool ip_shown = false;
        if (rec->user_agent[0]) {
            snprintf(line2, sizeof(line2), "%s", rec->user_agent);
        } else if (rec->peer[0] && strcmp(label, rec->peer) != 0) {
            snprintf(line2, sizeof(line2), "%s", rec->peer);
            peer_shown = true;
        } else if (rec->ip[0] && strcmp(label, rec->ip) != 0) {
            snprintf(line2, sizeof(line2), "%s", rec->ip);
            ip_shown = true;
        } else {
            snprintf(line2, sizeof(line2), "Awaiting approval");
        }
        tr_panel_draw_text_box(g, cr, line2, text_x, row.y + 44.0, text_w, 15.0, &f_sub, pal->fg_secondary);

        char meta[512];
        meta[0] = '\0';
        char ago[48];
        access_format_ago(now_epoch, rec->created_at, ago, sizeof(ago));
        if (ago[0]) {
            char requested[80];
            snprintf(requested, sizeof(requested), "Requested %s", ago);
            access_meta_append(meta, sizeof(meta), requested);
        }
        char exp[48];
        access_format_expires(now_epoch, rec->expires_at, exp, sizeof(exp));
        if (exp[0]) access_meta_append(meta, sizeof(meta), exp);
        if (!peer_shown && rec->peer[0] && strcmp(label, rec->peer) != 0)
            access_meta_append(meta, sizeof(meta), rec->peer);
        if (!ip_shown && rec->ip[0] && strcmp(label, rec->ip) != 0)
            access_meta_append(meta, sizeof(meta), rec->ip);
        tr_panel_draw_text_box(g, cr, meta, text_x, row.y + 59.0, text_w, 15.0, &f_sub, pal->fg_muted);

        bool busy_here = any_busy && strcmp(st->access_busy_id, rec->id) == 0;
        bool approving = busy_here && st->access_busy_kind == TR_ACCESS_ACT_APPROVE;
        bool denying = busy_here && st->access_busy_kind == TR_ACCESS_ACT_DENY;
        bool ap_hot = ready && hovered.kind == TR_HIT_ACCESS_APPROVE && hovered.peer_index == (int)i;
        bool ap_prs = ready && pressed.kind == TR_HIT_ACCESS_APPROVE && pressed.peer_index == (int)i;
        bool dn_hot = ready && hovered.kind == TR_HIT_ACCESS_DENY && hovered.peer_index == (int)i;
        bool dn_prs = ready && pressed.kind == TR_HIT_ACCESS_DENY && pressed.peer_index == (int)i;
        access_draw_btn(g, cr, ap, approving ? "Approving" : "Approve", TR_ACCESS_BTN_PRIMARY,
                        !ready, ap_hot, ap_prs, &f_pbtn, pal);
        access_draw_btn(g, cr, dn, denying ? "Denying" : "Deny", TR_ACCESS_BTN_SECONDARY,
                        !ready, dn_hot, dn_prs, &f_pbtn, pal);
    }
}

static void access_draw_device_rows(const tr_gfx_t *g, cairo_t *cr, const tr_layout_t *l,
                                    const tr_palette_t *pal, const tr_panel_state_t *st,
                                    double scroll_y, tr_hit_t hovered, tr_hit_t pressed,
                                    int64_t now_epoch) {
    const tr_text_style_t f_peer = { "Inter, Sans", 13.5, TR_PANGO_WEIGHT_SEMIBOLD, TR_PANGO_ALIGN_LEFT, TR_PANGO_ELLIPSIZE_END };
    const tr_text_style_t f_sub = { "Inter, Sans", 11.5, TR_PANGO_WEIGHT_NORMAL, TR_PANGO_ALIGN_LEFT, TR_PANGO_ELLIPSIZE_END };
    const tr_text_style_t f_pbtn = { "Inter, Sans", 11.5, TR_PANGO_WEIGHT_SEMIBOLD, TR_PANGO_ALIGN_CENTER, TR_PANGO_ELLIPSIZE_END };
    size_t n = st->access_device_count <= TR_PANEL_ACCESS_MAX_DEVICES
                   ? st->access_device_count : TR_PANEL_ACCESS_MAX_DEVICES;
    bool any_busy = st->access_busy_id[0] != '\0';
    bool ready = st->host_running && st->access_enabled && !any_busy;

    for (size_t i = 0; i < n; ++i) {
        const tr_panel_access_device_t *rec = &st->access_devices[i];
        tr_rect_t row = tr_panel_access_device_row_rect(l, i, 0.0);
        if (row.y + row.h - scroll_y < l->body_viewport.y || row.y - scroll_y > l->host_options.y) continue;

        bool row_hot = (hovered.kind == TR_HIT_ACCESS_REVOKE && hovered.peer_index == (int)i);
        if (row_hot) {
            tr_panel_set_color(g, cr, pal->hover);
            g->rectangle(cr, row.x, row.y, row.w, row.h);
            g->fill(cr);
        }
        if (i > 0) {
            tr_panel_draw_hline(g, cr, row.x + 60.0, row.x + row.w - ((double)TR_CARD_PAD - 1.0),
                                row.y + 0.5, pal->divider);
        }

        double tile_x = row.x + ((double)TR_CARD_PAD - 1.0);
        double tile_y = row.y + (row.h - 34.0) * 0.5;
        tr_panel_fill_stroke_rounded_rect(g, cr, tile_x, tile_y, 34.0, 34.0, 9.0,
                                          pal->accent_bg, tr_panel_rgba_make(0.0, 0.0, 0.0, 0.0), 0.0);
        tr_panel_draw_icon_device(g, cr, tile_x + 17.0, tile_y + 17.0, true, pal->accent_icon);

        tr_rect_t rv = tr_panel_access_revoke_btn_rect(&row);
        double text_x = row.x + 60.0;
        double text_w = rv.x - text_x - 12.0;
        if (text_w < 40.0) text_w = 40.0;

        const char *label = tr_panel_access_display_label(rec->name, rec->login, rec->peer, rec->ip);
        tr_panel_draw_text_box(g, cr, label, text_x, row.y + 9.0, text_w, 21.0, &f_peer, pal->fg);

        char line2[320];
        bool peer_shown = false;
        bool ip_shown = false;
        if (rec->user_agent[0]) {
            snprintf(line2, sizeof(line2), "%s", rec->user_agent);
        } else if (rec->peer[0] && strcmp(label, rec->peer) != 0) {
            snprintf(line2, sizeof(line2), "%s", rec->peer);
            peer_shown = true;
        } else if (rec->ip[0] && strcmp(label, rec->ip) != 0) {
            snprintf(line2, sizeof(line2), "%s", rec->ip);
            ip_shown = true;
        } else if (rec->unattended) {
            snprintf(line2, sizeof(line2), "Unattended device");
        } else {
            snprintf(line2, sizeof(line2), "Approved device");
        }
        tr_panel_draw_text_box(g, cr, line2, text_x, row.y + 27.0, text_w, 16.0, &f_sub, pal->fg_secondary);

        char meta[512];
        meta[0] = '\0';
        char sessions[64];
        if (rec->active_sessions <= 0) {
            snprintf(sessions, sizeof(sessions), "No active sessions");
        } else if (rec->active_sessions == 1) {
            snprintf(sessions, sizeof(sessions), "1 active session");
        } else {
            snprintf(sessions, sizeof(sessions), "%d active sessions", rec->active_sessions);
        }
        access_meta_append(meta, sizeof(meta), sessions);
        if (rec->last_seen > 0) {
            char ago[48];
            access_format_ago(now_epoch, rec->last_seen, ago, sizeof(ago));
            char seen[80];
            snprintf(seen, sizeof(seen), "Last seen %s", ago);
            access_meta_append(meta, sizeof(meta), seen);
        }
        if (!peer_shown && rec->peer[0] && strcmp(label, rec->peer) != 0)
            access_meta_append(meta, sizeof(meta), rec->peer);
        if (!ip_shown && rec->ip[0] && strcmp(label, rec->ip) != 0)
            access_meta_append(meta, sizeof(meta), rec->ip);
        tr_panel_draw_text_box(g, cr, meta, text_x, row.y + 43.0, text_w, 16.0, &f_sub, pal->fg_muted);

        bool busy_here = any_busy && strcmp(st->access_busy_id, rec->id) == 0;
        bool revoking = busy_here && st->access_busy_kind == TR_ACCESS_ACT_REVOKE;
        bool rv_hot = ready && hovered.kind == TR_HIT_ACCESS_REVOKE && hovered.peer_index == (int)i;
        bool rv_prs = ready && pressed.kind == TR_HIT_ACCESS_REVOKE && pressed.peer_index == (int)i;
        access_draw_btn(g, cr, rv, revoking ? "Revoking" : "Revoke", TR_ACCESS_BTN_DANGER,
                        !ready, rv_hot, rv_prs, &f_pbtn, pal);
    }
}

static void access_draw_pending_card(const tr_gfx_t *g, cairo_t *cr, const tr_layout_t *l,
                                     const tr_palette_t *pal, const tr_panel_state_t *st,
                                     double scroll_y, tr_hit_t hovered, tr_hit_t pressed,
                                     int64_t now_epoch) {
    tr_rect_t card = l->access_pending_card;
    tr_panel_draw_card(g, cr, card, pal);
    g->save(cr);
    tr_panel_path_rounded_rect(g, cr, card.x + 1.0, card.y + (double)TR_ACCESS_PAD_Y,
                               card.w - 2.0, card.h - 2.0 * (double)TR_ACCESS_PAD_Y,
                               (double)TR_CARD_RADIUS - 3.0);
    g->clip(cr);
    size_t n = st->access_pending_count <= TR_PANEL_ACCESS_MAX_PENDING
                   ? st->access_pending_count : TR_PANEL_ACCESS_MAX_PENDING;
    if (n == 0) {
        const tr_text_style_t f_empty = { "Inter, Sans", 12.0, TR_PANGO_WEIGHT_NORMAL, TR_PANGO_ALIGN_CENTER, TR_PANGO_ELLIPSIZE_END };
        const char *msg = st->access_error[0] ? st->access_error : "No pending requests";
        tr_panel_draw_text_box(g, cr, msg, card.x + 16.0, card.y + card.h * 0.5 - 12.0,
                               card.w - 32.0, 24.0, &f_empty,
                               st->access_error[0] ? pal->warning : pal->fg_muted);
    } else {
        access_draw_pending_rows(g, cr, l, pal, st, scroll_y, hovered, pressed, now_epoch);
    }
    g->restore(cr);
}

static void access_draw_devices_card(const tr_gfx_t *g, cairo_t *cr, const tr_layout_t *l,
                                     const tr_palette_t *pal, const tr_panel_state_t *st,
                                     double scroll_y, tr_hit_t hovered, tr_hit_t pressed,
                                     int64_t now_epoch) {
    tr_rect_t card = l->access_devices_card;
    tr_panel_draw_card(g, cr, card, pal);
    g->save(cr);
    tr_panel_path_rounded_rect(g, cr, card.x + 1.0, card.y + (double)TR_ACCESS_PAD_Y,
                               card.w - 2.0, card.h - 2.0 * (double)TR_ACCESS_PAD_Y,
                               (double)TR_CARD_RADIUS - 3.0);
    g->clip(cr);
    size_t n = st->access_device_count <= TR_PANEL_ACCESS_MAX_DEVICES
                   ? st->access_device_count : TR_PANEL_ACCESS_MAX_DEVICES;
    if (n == 0) {
        const tr_text_style_t f_empty = { "Inter, Sans", 12.0, TR_PANGO_WEIGHT_NORMAL, TR_PANGO_ALIGN_CENTER, TR_PANGO_ELLIPSIZE_END };
        tr_panel_draw_text_box(g, cr, "No approved devices yet",
                               card.x + 16.0, card.y + card.h * 0.5 - 12.0,
                               card.w - 32.0, 24.0, &f_empty, pal->fg_muted);
    } else {
        access_draw_device_rows(g, cr, l, pal, st, scroll_y, hovered, pressed, now_epoch);
    }
    g->restore(cr);
}

static void access_draw_browser_card(const tr_gfx_t *g, cairo_t *cr, const tr_layout_t *l,
                                     const tr_palette_t *pal, const tr_panel_state_t *st,
                                     tr_hit_t hovered, tr_hit_t pressed, int64_t now_epoch) {
    const tr_text_style_t f_peer = { "Inter, Sans", 13.5, TR_PANGO_WEIGHT_SEMIBOLD, TR_PANGO_ALIGN_LEFT, TR_PANGO_ELLIPSIZE_END };
    const tr_text_style_t f_sub = { "Inter, Sans", 11.5, TR_PANGO_WEIGHT_NORMAL, TR_PANGO_ALIGN_LEFT, TR_PANGO_ELLIPSIZE_END };
    const tr_text_style_t f_pbtn = { "Inter, Sans", 11.5, TR_PANGO_WEIGHT_SEMIBOLD, TR_PANGO_ALIGN_CENTER, TR_PANGO_ELLIPSIZE_END };
    tr_rect_t card = l->access_browser_card;
    tr_rect_t btn = l->access_self_enroll_btn;
    tr_panel_draw_card(g, cr, card, pal);

    bool active = st->access_self_enroll_active;
    bool serve_ok = st->url[0] && strncmp(st->url, "https://", 8) == 0;
    bool enroll_busy = st->access_busy_id[0] &&
                       strcmp(st->access_busy_id, TR_PANEL_SELF_ENROLL_BUSY_ID) == 0;
    bool starting = enroll_busy && st->access_busy_kind == TR_ACCESS_ACT_ENROLL_START;
    bool canceling = enroll_busy && st->access_busy_kind == TR_ACCESS_ACT_ENROLL_CANCEL;
    bool expired = active && st->access_self_enroll_expires_at > 0 &&
                   st->access_self_enroll_expires_at <= now_epoch;
    bool ready = tr_panel_access_self_enroll_ready(st);

    double tile_x = card.x + ((double)TR_CARD_PAD - 1.0);
    double tile_y = card.y + (card.h - 34.0) * 0.5;
    tr_panel_fill_stroke_rounded_rect(g, cr, tile_x, tile_y, 34.0, 34.0, 9.0,
                                      pal->accent_bg, tr_panel_rgba_make(0.0, 0.0, 0.0, 0.0), 0.0);
    tr_panel_draw_icon_device(g, cr, tile_x + 17.0, tile_y + 17.0, true, pal->accent_icon);

    double text_x = card.x + 60.0;
    double text_w = btn.x - text_x - 12.0;
    if (text_w < 40.0) text_w = 40.0;
    const char *title;
    if (starting) title = "Starting enrollment";
    else if (active && expired) title = "Enrollment expired";
    else if (active) title = "Enrollment in progress";
    else if (!serve_ok) title = "Serve unavailable";
    else title = "Enroll this browser";
    tr_panel_draw_text_box(g, cr, title, text_x, card.y + 9.0, text_w, 21.0, &f_peer, pal->fg);

    char exp[48] = "";
    if (active) access_format_expires(now_epoch, st->access_self_enroll_expires_at,
                                      exp, sizeof(exp));
    char sub[192];
    if (starting) snprintf(sub, sizeof(sub), "Waiting for the TailRemote host...");
    else if (canceling) snprintf(sub, sizeof(sub), "Canceling browser enrollment...");
    else if (active) snprintf(sub, sizeof(sub), "%s", exp[0] ? exp : "Waiting for the browser");
    else if (!serve_ok) snprintf(sub, sizeof(sub), "Tailscale Serve is not available here");
    else snprintf(sub, sizeof(sub), "For the same user on this host only");
    tr_panel_draw_text_box(g, cr, sub, text_x, card.y + 27.0, text_w, 16.0, &f_sub,
                           pal->fg_secondary);

    const char *meta;
    if (active) meta = "Finish in the browser opened from this Hub";
    else if (!serve_ok) meta = "Connect Tailscale on this host first";
    else meta = "Link expires in 2 minutes; no secrets in the URL";
    tr_panel_draw_text_box(g, cr, meta, text_x, card.y + 43.0, text_w, 16.0, &f_sub,
                           pal->fg_muted);

    const char *btn_label;
    if (starting) btn_label = "Starting";
    else if (canceling) btn_label = "Canceling";
    else if (active) btn_label = "Cancel";
    else if (!serve_ok) btn_label = "Unavailable";
    else btn_label = "Use this browser";
    bool btn_hot = ready && hovered.kind == TR_HIT_ACCESS_SELF_ENROLL;
    bool btn_prs = ready && pressed.kind == TR_HIT_ACCESS_SELF_ENROLL;
    access_draw_btn(g, cr, btn, btn_label,
                    active ? TR_ACCESS_BTN_SECONDARY : TR_ACCESS_BTN_PRIMARY,
                    !ready, btn_hot, btn_prs, &f_pbtn, pal);
}

static void render_access_body(const tr_gfx_t *g, cairo_t *cr, const tr_layout_t *l,
                               const tr_palette_t *pal, const tr_panel_state_t *st,
                               double scroll_y, tr_hit_t hovered, tr_hit_t pressed,
                               int64_t now_epoch) {
    size_t pn = st->access_pending_count <= TR_PANEL_ACCESS_MAX_PENDING
                    ? st->access_pending_count : TR_PANEL_ACCESS_MAX_PENDING;
    size_t dn = st->access_device_count <= TR_PANEL_ACCESS_MAX_DEVICES
                    ? st->access_device_count : TR_PANEL_ACCESS_MAX_DEVICES;
    double title_x = l->content_x + (double)TR_OUTER_MARGIN + 2.0;
    double right_x = l->content_x + l->content_w - (double)TR_OUTER_MARGIN;

    char pending_badge[32];
    if (pn == 1) snprintf(pending_badge, sizeof(pending_badge), "1 pending");
    else snprintf(pending_badge, sizeof(pending_badge), "%zu pending", pn);
    double end = access_draw_section_title(g, cr, title_x, l->access_pending_title_y,
                                            "Access Requests", pending_badge, pn > 0, pal);
    char status[192];
    status[0] = '\0';
    tr_rgba_t status_col = pal->warning;
    if (!st->host_running) {
        snprintf(status, sizeof(status), "Host not running");
    } else if (st->access_error[0]) {
        snprintf(status, sizeof(status), "%s", st->access_error);
    } else if (st->access_busy_id[0]) {
        snprintf(status, sizeof(status), "Updating...");
        status_col = pal->fg_secondary;
    }
    access_draw_status_text(g, cr, end + 10.0, l->access_pending_title_y, right_x, status, status_col);
    access_draw_pending_card(g, cr, l, pal, st, scroll_y, hovered, pressed, now_epoch);

    char devices_badge[32];
    if (dn == 1) snprintf(devices_badge, sizeof(devices_badge), "1 device");
    else snprintf(devices_badge, sizeof(devices_badge), "%zu devices", dn);
    (void)access_draw_section_title(g, cr, title_x, l->access_devices_title_y,
                                    "Approved Devices", devices_badge, false, pal);
    access_draw_devices_card(g, cr, l, pal, st, scroll_y, hovered, pressed, now_epoch);

    (void)access_draw_section_title(g, cr, title_x, l->access_browser_title_y,
                                    "This Browser",
                                    st->access_self_enroll_active ? "enrolling" : NULL,
                                    st->access_self_enroll_active, pal);
    access_draw_browser_card(g, cr, l, pal, st, hovered, pressed, now_epoch);
}

void tr_panel_render(const tr_gfx_t *g, cairo_t *cr, double scale_x, double scale_y,
                     tr_layout_t *l, const tr_palette_t *pal,
                     const tr_panel_state_t *st, double scroll_y,
                     tr_hit_t hovered, tr_hit_t pressed, tr_hit_t focused,
                     int64_t now_ms, int64_t now_epoch) {
    const tr_text_style_t f_tab_sel = { "Inter, Sans", 11.5, TR_PANGO_WEIGHT_SEMIBOLD, TR_PANGO_ALIGN_LEFT, TR_PANGO_ELLIPSIZE_END };
    const tr_text_style_t f_tab     = { "Inter, Sans", 11.5, TR_PANGO_WEIGHT_MEDIUM, TR_PANGO_ALIGN_LEFT, TR_PANGO_ELLIPSIZE_END };
    const tr_text_style_t f_section = { "Inter, Sans", 12.0, TR_PANGO_WEIGHT_SEMIBOLD, TR_PANGO_ALIGN_LEFT, TR_PANGO_ELLIPSIZE_END };
    const tr_text_style_t f_host    = { "Inter, Sans", 15.0, TR_PANGO_WEIGHT_SEMIBOLD, TR_PANGO_ALIGN_LEFT, TR_PANGO_ELLIPSIZE_END };
    const tr_text_style_t f_hint    = { "Inter, Sans", 12.0, TR_PANGO_WEIGHT_NORMAL, TR_PANGO_ALIGN_LEFT, TR_PANGO_ELLIPSIZE_END };
    const tr_text_style_t f_mono    = { "JetBrains Mono, Monospace", 11.5, TR_PANGO_WEIGHT_MEDIUM, TR_PANGO_ALIGN_LEFT, TR_PANGO_ELLIPSIZE_MIDDLE };
    const tr_text_style_t f_port    = { "JetBrains Mono, Monospace", 10.5, TR_PANGO_WEIGHT_MEDIUM, TR_PANGO_ALIGN_CENTER, TR_PANGO_ELLIPSIZE_END };
    const tr_text_style_t f_btn     = { "Inter, Sans", 12.5, TR_PANGO_WEIGHT_SEMIBOLD, TR_PANGO_ALIGN_LEFT, TR_PANGO_ELLIPSIZE_END };
    const tr_text_style_t f_pill    = { "Inter, Sans", 11.5, TR_PANGO_WEIGHT_SEMIBOLD, TR_PANGO_ALIGN_LEFT, TR_PANGO_ELLIPSIZE_END };
    const tr_text_style_t f_peer    = { "Inter, Sans", 13.5, TR_PANGO_WEIGHT_SEMIBOLD, TR_PANGO_ALIGN_LEFT, TR_PANGO_ELLIPSIZE_END };
    const tr_text_style_t f_sub     = { "Inter, Sans", 11.5, TR_PANGO_WEIGHT_NORMAL, TR_PANGO_ALIGN_LEFT, TR_PANGO_ELLIPSIZE_END };
    const tr_text_style_t f_pbtn    = { "Inter, Sans", 11.5, TR_PANGO_WEIGHT_SEMIBOLD, TR_PANGO_ALIGN_CENTER, TR_PANGO_ELLIPSIZE_END };
    const tr_text_style_t f_ver     = { "JetBrains Mono, Monospace", 11.0, TR_PANGO_WEIGHT_MEDIUM, TR_PANGO_ALIGN_LEFT, TR_PANGO_ELLIPSIZE_END };
    const tr_text_style_t f_footer  = { "Inter, Sans", 12.0, TR_PANGO_WEIGHT_NORMAL, TR_PANGO_ALIGN_LEFT, TR_PANGO_ELLIPSIZE_END };

    g->save(cr);
    g->scale(cr, scale_x, scale_y);

    int shadow_pad = st ? st->shadow_pad : 0;
    if (shadow_pad > 0) {
        tr_panel_draw_window_shadow(g, cr, (double)shadow_pad, (double)shadow_pad,
                                    (double)l->width, (double)l->height,
                                    (double)TR_CARD_RADIUS, pal);
        g->translate(cr, (double)shadow_pad, (double)shadow_pad);
        g->save(cr);
        tr_panel_path_rounded_rect(g, cr, 0.0, 0.0, (double)l->width, (double)l->height,
                                   (double)TR_CARD_RADIUS);
        g->clip(cr);
    }

    /* 1. Window background */
    tr_panel_set_color(g, cr, pal->bg);
    g->rectangle(cr, 0, 0, (double)l->width, (double)l->height);
    g->fill(cr);

    /* 2. Header bar: Left status pill | Center [Tailscale | LAN / VPN] tabs | Right close button */
    bool ts_active = (st->url[0] != '\0' && st->network_error[0] == '\0');
    bool dn_active = st->direct_enabled;
    bool online = ts_active || dn_active;
    bool has_display = (st->host_running || st->display_count > 0);
    bool is_ready = online && has_display;

    char status_txt[48];
    if (!online) {
        snprintf(status_txt, sizeof(status_txt), "Offline");
    } else if (!has_display) {
        snprintf(status_txt, sizeof(status_txt), "No Display");
    } else if (st->active_sessions > 0) {
        snprintf(status_txt, sizeof(status_txt), "%d connected", st->active_sessions);
    } else {
        snprintf(status_txt, sizeof(status_txt), "Ready");
    }

    double st_tw = 0.0, st_th = 0.0;
    tr_panel_measure_text(g, cr, status_txt, &f_pill, 110.0, &st_tw, &st_th);
    double max_pill_w = l->seg_track.x - (l->content_x + (double)TR_OUTER_MARGIN) - 10.0;
    double pill_w = st_tw + 28.0;
    if (pill_w < 68.0) pill_w = 68.0;
    if (pill_w > max_pill_w) pill_w = max_pill_w;
    double pill_h = 24.0;
    double pill_x = l->content_x + (double)TR_OUTER_MARGIN;
    double pill_y = l->content_y + 11.0;

    tr_rgba_t pill_bg = is_ready ? pal->emerald_bg : pal->warning_bg;
    tr_rgba_t pill_bd = is_ready ? pal->emerald_border : pal->warning_border;
    tr_rgba_t pill_fg = is_ready ? pal->emerald_fg : pal->warning;
    tr_rgba_t dot_col = is_ready ? pal->emerald : pal->warning;

    tr_panel_fill_stroke_rounded_rect(g, cr, pill_x, pill_y, pill_w, pill_h, pill_h * 0.5,
                                      pill_bg, pill_bd, 1.0);
    tr_panel_draw_circle_dot(g, cr, pill_x + 11.5, pill_y + pill_h * 0.5, 3.2, dot_col);
    tr_panel_draw_text_box(g, cr, status_txt, pill_x + 19.0, pill_y, pill_w - 24.0, pill_h,
                           &f_pill, pill_fg);

    /* Centered Segmented Tab Control: Tailscale | LAN / VPN | Access */
    tr_panel_draw_seg_control_bg(g, cr, l->seg_track, pal);
    int tab_count = (l->tab_access.w > 0.0) ? 3 : 2;
    for (int t = 0; t < tab_count; ++t) {
        bool is_ts = (t == 0);
        bool is_dn = (t == 1);
        bool is_acc = (t == 2);
        bool selected = is_ts ? (st->share_tab == TR_TAB_TAILSCALE)
                      : is_dn ? (st->share_tab == TR_TAB_DIRECT)
                              : (st->share_tab == TR_TAB_ACCESS);
        bool active = is_ts ? ts_active : is_dn ? dn_active : (st->access_enabled && st->host_running);
        tr_rect_t tr = is_ts ? l->tab_tailscale : is_dn ? l->tab_direct : l->tab_access;
        tr_hit_kind_t hk = is_ts ? TR_HIT_TAB_TAILSCALE : is_dn ? TR_HIT_TAB_DIRECT : TR_HIT_TAB_ACCESS;
        bool hot = (hovered.kind == hk);

        if (selected) {
            tr_panel_draw_seg_active_pill(g, cr, tr, pal);
        } else if (hot) {
            tr_panel_fill_stroke_rounded_rect(g, cr, tr.x, tr.y, tr.w, tr.h, 6.0,
                                              tr_panel_rgba_with_alpha(pal->fg, 0.05), tr_panel_rgba_make(0, 0, 0, 0), 0.0);
        }

        const char *tlabel = is_ts ? "Tailscale" : is_dn ? "LAN / VPN" : "Access";
        const tr_text_style_t *tf = selected ? &f_tab_sel : &f_tab;
        double ltw = 0.0, lth = 0.0;
        tr_rgba_t dot_col = (is_acc && st->access_pending_count > 0) ? pal->warning
                          : active ? pal->emerald
                                   : tr_panel_rgba_with_alpha(pal->fg, 0.28);
        if (l->tab_access.w > 0.0) {
            /* Compact 3-tab header: labels are measured to fit; a short bar below the
             * label carries the per-tab active state without consuming label width. */
            tr_panel_measure_text(g, cr, tlabel, tf, tr.w - 6.0, &ltw, &lth);
            double sx = tr.x + (tr.w - ltw) * 0.5;
            tr_rgba_t lbl_col = selected ? pal->fg
                              : (is_acc && st->access_pending_count > 0) ? pal->warning
                                                                        : pal->fg_secondary;
            tr_panel_draw_text_box(g, cr, tlabel, sx, tr.y - 1.0, ltw + 2.0, tr.h, tf, lbl_col);
            double bar_w = 10.0;
            double bar_h = 2.0;
            double bx = tr.x + (tr.w - bar_w) * 0.5;
            double by = tr.y + tr.h - bar_h - 1.0;
            tr_panel_fill_stroke_rounded_rect(g, cr, bx, by, bar_w, bar_h, 1.0,
                                              dot_col, tr_panel_rgba_make(0.0, 0.0, 0.0, 0.0), 0.0);
        } else {
            double dot_d = 6.0;
            double gap = 5.0;
            tr_panel_measure_text(g, cr, tlabel, tf, tr.w - 16.0, &ltw, &lth);
            double content_w = dot_d + gap + ltw;
            double sx = tr.x + (tr.w - content_w) * 0.5;
            if (sx < tr.x + 5.0) sx = tr.x + 5.0;
            tr_panel_draw_circle_dot(g, cr, sx + dot_d * 0.5, tr.y + tr.h * 0.5, dot_d * 0.5,
                                     dot_col);
            tr_panel_draw_text_box(g, cr, tlabel, sx + dot_d + gap, tr.y, ltw + 2.0, tr.h,
                                   tf, selected ? pal->fg : pal->fg_secondary);
        }
    }

    /* Header right: Close button */
    if (!st->server_decorations && l->close_btn.w > 0.0) {
        bool close_hot = (hovered.kind == TR_HIT_CLOSE_BTN);
        bool close_prs = (pressed.kind == TR_HIT_CLOSE_BTN);
        if (close_hot || close_prs) {
            tr_panel_fill_stroke_rounded_rect(g, cr, l->close_btn.x, l->close_btn.y,
                                              l->close_btn.w, l->close_btn.h, 13.0,
                                              close_prs ? pal->press : pal->hover,
                                              tr_panel_rgba_make(0, 0, 0, 0), 0.0);
        }
        tr_panel_draw_icon_close(g, cr, l->close_btn.x + l->close_btn.w * 0.5,
                                 l->close_btn.y + l->close_btn.h * 0.5,
                                 (close_hot || close_prs) ? pal->fg : pal->fg_muted);
    }

    g->save(cr);
    g->rectangle(cr, l->body_viewport.x, l->body_viewport.y,
                 l->body_viewport.w, l->body_viewport.h);
    g->clip(cr);
    g->translate(cr, 0.0, -scroll_y);

    if (st->share_tab == TR_TAB_ACCESS) {
        render_access_body(g, cr, l, pal, st, scroll_y, hovered, pressed, now_epoch);
    } else {
    /* 3. Share section header */
    tr_panel_draw_text_box(g, cr, "Share This Device", l->content_x + (double)TR_OUTER_MARGIN + 2.0, l->share_title_y,
                           220.0, 20.0, &f_section, pal->fg_secondary);

    /* 4. Share Card */
    tr_panel_draw_card(g, cr, l->share_card, pal);

    if (st->share_tab == TR_TAB_TAILSCALE) {
        /* 40x40 accent-tinted device icon badge */
        double badge_x = l->share_card.x + (double)TR_CARD_PAD;
        double badge_y = l->share_card.y + (double)TR_CARD_PAD;
        tr_panel_fill_stroke_rounded_rect(g, cr, badge_x, badge_y, 40.0, 40.0, 10.0,
                                          pal->accent_bg, tr_panel_rgba_make(0, 0, 0, 0), 0.0);
        tr_panel_draw_icon_device(g, cr, badge_x + 20.0, badge_y + 20.0, true, pal->accent_icon);

        bool ts_ready = (st->url[0] != '\0' && st->network_error[0] == '\0');
        tr_hit_kind_t btn_hit = tr_panel_tailscale_action(st);
        double text_x = badge_x + 52.0;
        double text_w = st->qr_valid
            ? (l->qr_badge.x - text_x - 14.0)
            : (l->share_card.x + l->share_card.w - (double)TR_CARD_PAD - text_x);
        tr_panel_draw_text_box(g, cr, st->hostname, text_x, l->share_card.y + 15.0,
                               text_w, 22.0, &f_host, pal->fg);

        const char *hint_txt = friendly_ts_subtitle(st);
        tr_rgba_t hint_col = ts_ready ? pal->fg_secondary : pal->warning;
        if (btn_hit == TR_HIT_GET_TAILSCALE) {
            const char *link_txt = "Get Tailscale";
            double prefix_w = l->ts_link_prefix_w > 0.0 ? l->ts_link_prefix_w : (l->copy_btn.x - text_x - 4.0);
            double link_h = l->ts_link_text_h > 0.0 ? l->ts_link_text_h : 15.0;
            tr_panel_draw_text_box(g, cr, hint_txt, text_x, l->share_card.y + 37.0,
                                   prefix_w + 2.0, 18.0, &f_hint, hint_col);
            bool link_hot = (hovered.kind == TR_HIT_GET_TAILSCALE);
            bool link_prs = (pressed.kind == TR_HIT_GET_TAILSCALE);
            tr_rgba_t link_col = link_prs ? pal->accent_press
                               : link_hot ? pal->accent_hover
                                          : pal->accent_icon;
            tr_panel_draw_text_box(g, cr, link_txt, l->copy_btn.x, l->copy_btn.y,
                                   l->copy_btn.w, l->copy_btn.h, &f_hint, link_col);
            if (link_hot || link_prs) {
                double ul_y = floor(l->copy_btn.y + (l->copy_btn.h + link_h) * 0.5) - 0.5;
                tr_panel_draw_hline(g, cr, l->copy_btn.x, l->copy_btn.x + l->copy_btn.w - 2.0, ul_y, link_col);
            }
        } else {
            tr_panel_draw_text_box(g, cr, hint_txt, text_x, l->share_card.y + 37.0,
                                   text_w, 18.0, &f_hint, hint_col);
            tr_panel_draw_share_action_btn(g, cr, l->copy_btn, &f_btn, pal, ts_ready,
                                           ts_ready && (now_ms < st->copied_until_ms),
                                           st->has_ai_cli, hovered.kind == btn_hit, pressed.kind == btn_hit);
        }

        /* QR Code Badge */
        if (st->qr_valid) {
            tr_panel_draw_qr_badge(g, cr, l->qr_badge, st->qr_buf, st->qr_valid,
                                   hovered.kind == TR_HIT_QR_BADGE, pal);
        }
    } else {
        /* Direct Network (LAN / VPN) Share Card */
        double badge_x = l->share_card.x + (double)TR_CARD_PAD;
        double badge_y = l->share_card.y + (double)TR_CARD_PAD;
        tr_panel_fill_stroke_rounded_rect(g, cr, badge_x, badge_y, 40.0, 40.0, 10.0,
                                          st->direct_enabled ? pal->accent_bg : tr_panel_rgba_with_alpha(pal->fg, 0.06),
                                          tr_panel_rgba_make(0, 0, 0, 0), 0.0);
        tr_panel_draw_icon_network(g, cr, badge_x + 20.0, badge_y + 20.0,
                                   st->direct_enabled ? pal->accent_icon : pal->fg_muted);

        double text_x = badge_x + 52.0;
        double title_tw = 0.0, title_th = 0.0;
        tr_panel_measure_text(g, cr, "Direct Network", &f_host, 180.0, &title_tw, &title_th);
        tr_panel_draw_text_box(g, cr, "Direct Network", text_x, l->share_card.y + 15.0,
                               title_tw + 4.0, 22.0, &f_host, pal->fg);

        {
            char port_txt[20];
            if (st->port_editing) {
                snprintf(port_txt, sizeof(port_txt), ":%s|", st->port_buf);
            } else {
                snprintf(port_txt, sizeof(port_txt), ":%u",
                         (unsigned)(st->direct_port ? st->direct_port : TR_DIRECT_DEFAULT_PORT));
            }
            double ptw = 0.0, pth = 0.0;
            tr_panel_measure_text(g, cr, port_txt, &f_port, 72.0, &ptw, &pth);
            double pw = ptw + 14.0;
            if (st->port_editing && pw < 62.0) pw = 62.0;
            double px = text_x + title_tw + 8.0;
            double py = l->share_card.y + 16.0;
            double max_pw = l->direct_toggle.x - px - 8.0;
            if (max_pw > 36.0 && pw > max_pw) pw = max_pw;
            l->direct_port_pill = (tr_rect_t){ px, py, pw, 20.0 };

            bool port_hot = (hovered.kind == TR_HIT_DIRECT_PORT);
            tr_rgba_t pbg = st->port_editing ? pal->bg
                          : port_hot         ? pal->hover
                                             : pal->seg_track;
            tr_rgba_t pbd = st->port_editing ? (st->port_err ? pal->warning : pal->accent)
                          : port_hot         ? pal->border_strong
                                             : pal->border;
            tr_rgba_t pfg = st->port_editing ? pal->fg
                          : port_hot         ? pal->fg
                                             : pal->fg_secondary;
            tr_panel_fill_stroke_rounded_rect(g, cr, px, py, pw, 20.0, 10.0,
                                              pbg, pbd, st->port_editing ? 1.5 : 1.0);
            tr_panel_draw_text_box(g, cr, port_txt, px, py, pw, 20.0, &f_port, pfg);
        }

        const char *dsub = st->direct_error[0] ? "Direct Network needs attention"
            : st->direct_enabled
            ? "Accessible on your local network or VPN"
            : "Share over LAN or VPN without Tailscale";
        double sub_w = l->direct_toggle.x - text_x - 12.0;
        tr_panel_draw_text_box(g, cr, dsub, text_x, l->share_card.y + 37.0,
                               sub_w, 18.0, &f_hint, st->direct_error[0] ? pal->warning : pal->fg_secondary);

        tr_panel_draw_toggle_switch(g, cr, l->direct_toggle, st->direct_enabled,
                                    hovered.kind == TR_HIT_DIRECT_TOGGLE, pal);

        if (st->direct_enabled) {
            /* Crisp 1px hairline divider */
            tr_panel_draw_hline(g, cr, l->share_card.x + (double)TR_CARD_PAD,
                                l->share_card.x + l->share_card.w - (double)TR_CARD_PAD,
                                l->share_card.y + 66.5, pal->divider);

            /* Interface selector pill */
            if (st->direct_addr_count > 0) {
                bool addr_hot = (st->direct_addr_count > 1 && hovered.kind == TR_HIT_DIRECT_ADDR);
                tr_panel_fill_stroke_rounded_rect(g, cr, l->direct_addr.x, l->direct_addr.y,
                                                  l->direct_addr.w, l->direct_addr.h, 8.0,
                                                  addr_hot ? pal->hover : tr_panel_rgba_with_alpha(pal->fg, 0.05),
                                                  addr_hot ? pal->border_strong : pal->border, 1.0);
                const char *ip = st->direct_addrs[st->direct_addr_index];
                tr_panel_draw_text_box(g, cr, ip, l->direct_addr.x + 10.0, l->direct_addr.y,
                                       l->direct_addr.w - 28.0, l->direct_addr.h, &f_mono, pal->fg);
                if (st->direct_addr_count > 1) {
                    tr_panel_draw_icon_chevron_down(g, cr, l->direct_addr.x + l->direct_addr.w - 13.0,
                                                    l->direct_addr.y + l->direct_addr.h * 0.5, pal->fg_secondary);
                }
            } else {
                tr_panel_draw_text_box(g, cr, "No active network connection",
                                       l->direct_addr.x, l->direct_addr.y,
                                       l->direct_addr.w, l->direct_addr.h, &f_hint, pal->fg_muted);
            }

            /* Direct Copy Link button (or Fix with AI when Direct Network has an error / no URL) */
            bool has_durl = (st->direct_url[0] != '\0' && st->direct_error[0] == '\0');
            tr_hit_kind_t dhit = has_durl ? TR_HIT_DIRECT_COPY : TR_HIT_AI_FIX;
            tr_panel_draw_share_action_btn(g, cr, l->direct_copy, &f_btn, pal, has_durl,
                                           has_durl && (now_ms < st->direct_copied_until_ms),
                                           st->has_ai_cli, hovered.kind == dhit, pressed.kind == dhit);

            /* Direct QR Code Badge */
            if (st->direct_qr_valid) {
                tr_panel_draw_qr_badge(g, cr, l->direct_qr, st->direct_qr_buf, st->direct_qr_valid,
                                       hovered.kind == TR_HIT_DIRECT_QR, pal);
            }
        }
    }

    /* Direct Network certificate (self-signed TLS) card */
    if (l->direct_tls_card.h > 0.0) {
        const tr_rect_t card = l->direct_tls_card;
        tr_panel_draw_card(g, cr, card, pal);
        double tx = l->direct_tls_sha.x + 4.0;
        double tw = l->direct_tls_sha.w - 8.0;
        tr_panel_draw_text_box(g, cr, "Connection security",
                               card.x + (double)TR_CARD_PAD,
                               card.y + 11.0, card.w - 2.0 * (double)TR_CARD_PAD,
                               18.0, &f_section, pal->fg_secondary);
        tr_panel_draw_text_box(g, cr,
                               "Self-signed certificate (not issued by a public CA)",
                               card.x + (double)TR_CARD_PAD, card.y + 29.0,
                               card.w - 2.0 * (double)TR_CARD_PAD, 16.0,
                               &f_hint, pal->fg_secondary);

        bool sha_hot = (hovered.kind == TR_HIT_DIRECT_TLS_SHA);
        tr_panel_fill_stroke_rounded_rect(g, cr, l->direct_tls_sha.x,
                                          l->direct_tls_sha.y,
                                          l->direct_tls_sha.w,
                                          l->direct_tls_sha.h, 6.0,
                                          sha_hot ? pal->hover
                                                  : tr_panel_rgba_with_alpha(pal->fg, 0.05),
                                          sha_hot ? pal->border_strong : pal->border, 1.0);
        tr_panel_draw_text_box(g, cr, "SHA-256", tx, card.y + 47.0, tw, 14.0,
                               &f_hint, pal->fg_muted);
        {
            char line1[80];
            char line2[80];
            const char *display = st->direct_tls_sha256_display;
            const char *second = "";
            size_t split = strlen(display);
            if (split > 48) {
                size_t at = 48;
                while (at > 0 && display[at] != ':') at--;
                if (display[at] == ':') {
                    size_t first_len = at < sizeof(line1) - 1 ? at : sizeof(line1) - 1;
                    memcpy(line1, display, first_len);
                    line1[first_len] = '\0';
                    second = display + at + 1;
                    split = 0;
                }
            }
            if (split > 0) {
                snprintf(line1, sizeof(line1), "%s", display);
                line2[0] = '\0';
            } else {
                snprintf(line2, sizeof(line2), "%s", second);
            }
            tr_panel_draw_text_box(g, cr, line1, tx, card.y + 61.0, tw, 14.0,
                                   &f_mono, pal->fg);
            if (line2[0]) {
                tr_panel_draw_text_box(g, cr, line2, tx, card.y + 75.0, tw, 14.0,
                                       &f_mono, pal->fg);
            }
        }

        bool code_hot = (hovered.kind == TR_HIT_DIRECT_TLS_CODE);
        tr_panel_fill_stroke_rounded_rect(g, cr, l->direct_tls_code.x,
                                          l->direct_tls_code.y,
                                          l->direct_tls_code.w,
                                          l->direct_tls_code.h, 6.0,
                                          code_hot ? pal->hover
                                                   : tr_panel_rgba_with_alpha(pal->fg, 0.05),
                                          code_hot ? pal->border_strong : pal->border, 1.0);
        char code_line[128];
        snprintf(code_line, sizeof(code_line), "Compare code: %s",
                 st->direct_tls_short_code[0] ? st->direct_tls_short_code : "unavailable");
        tr_panel_draw_text_box(g, cr, code_line, tx, l->direct_tls_code.y, tw,
                               l->direct_tls_code.h, &f_mono, pal->fg);

        char cert_when[64];
        format_cert_not_after_local(st->direct_tls_not_after, cert_when, sizeof(cert_when));
        char valid_line[128];
        snprintf(valid_line, sizeof(valid_line), "Valid until: %s",
                 cert_when);
        tr_panel_draw_text_box(g, cr, valid_line,
                               card.x + (double)TR_CARD_PAD, card.y + 114.0,
                               card.w - 2.0 * (double)TR_CARD_PAD, 16.0,
                               &f_hint, pal->fg_secondary);

        bool path_hot = (hovered.kind == TR_HIT_DIRECT_TLS_PATH);
        tr_panel_fill_stroke_rounded_rect(g, cr, l->direct_tls_path.x,
                                          l->direct_tls_path.y,
                                          l->direct_tls_path.w,
                                          l->direct_tls_path.h, 6.0,
                                          path_hot ? pal->hover
                                                   : tr_panel_rgba_with_alpha(pal->fg, 0.05),
                                          path_hot ? pal->border_strong : pal->border, 1.0);
        char path_line[PATH_MAX + 64];
        snprintf(path_line, sizeof(path_line), "Certificate: %s",
                 st->direct_tls_cert_path[0] ? st->direct_tls_cert_path : "unavailable");
        tr_panel_draw_text_box(g, cr, path_line, tx, l->direct_tls_path.y,
                               tw, l->direct_tls_path.h, &f_mono, pal->fg);

        tr_panel_draw_text_box(g, cr,
                               "Click a value to copy. Trust: install cert.pem in each device's trust store.",
                               card.x + (double)TR_CARD_PAD, card.y + 152.0,
                               card.w - 2.0 * (double)TR_CARD_PAD, 16.0,
                               &f_hint, pal->fg_muted);
        if (st->direct_tls_rotated) {
            tr_panel_draw_text_box(g, cr,
                                   "Certificate changed — devices must trust the new certificate.",
                                   card.x + (double)TR_CARD_PAD, card.y + 170.0,
                                   card.w - 2.0 * (double)TR_CARD_PAD, 16.0,
                                   &f_hint, pal->warning);
        }
    }

    /* 5. My Devices section header */
    tr_panel_draw_text_box(g, cr, "My Devices", l->content_x + (double)TR_OUTER_MARGIN + 2.0, l->peers_title_y,
                           180.0, 20.0, &f_section, pal->fg_secondary);

    /* 6. Peers Card */
    tr_panel_draw_card(g, cr, l->peers_card, pal);

    g->save(cr);
    tr_panel_path_rounded_rect(g, cr, l->peers_card.x + 1.0, l->peers_card.y + (double)TR_PEERS_PAD_Y,
                               l->peers_card.w - 2.0, l->peers_card.h - 2.0 * (double)TR_PEERS_PAD_Y,
                               (double)TR_CARD_RADIUS - 3.0);
    g->clip(cr);

    if (st->peer_count == 0) {
        tr_text_style_t f_empty = f_hint;
        f_empty.align = TR_PANGO_ALIGN_CENTER;
        tr_panel_draw_text_box(g, cr,
                               st->peers_scanning ? "Scanning devices..." : "No TailRemote devices found",
                               l->peers_card.x + 16.0, l->peers_card.y + l->peers_card.h * 0.5 - 12.0,
                               l->peers_card.w - 32.0, 24.0, &f_empty, pal->fg_muted);
    } else {
        for (size_t i = 0; i < st->peer_count; ++i) {
            const tr_panel_peer_t *peer = &st->peers[i];
            tr_rect_t row = tr_panel_peer_row_rect(l, i, 0.0);
            if (row.y + row.h - scroll_y < l->body_viewport.y ||
                row.y - scroll_y > l->host_options.y) {
                continue;
            }

            bool row_hot = ((hovered.kind == TR_HIT_PEER_ROW ||
                             hovered.kind == TR_HIT_PEER_NAME ||
                             hovered.kind == TR_HIT_PEER_ACTION) &&
                            hovered.peer_index == (int)i);
            if (row_hot) {
                tr_panel_set_color(g, cr, pal->hover);
                g->rectangle(cr, row.x, row.y, row.w, row.h);
                g->fill(cr);
            }

            if (i > 0) {
                tr_panel_draw_hline(g, cr, row.x + 60.0,
                                    row.x + row.w - ((double)TR_CARD_PAD - 1.0),
                                    row.y + 0.5, pal->divider);
            }

            /* 34x34 device icon tile */
            double tile_x = row.x + ((double)TR_CARD_PAD - 1.0);
            double tile_y = row.y + (row.h - 34.0) * 0.5;
            tr_panel_fill_stroke_rounded_rect(g, cr, tile_x, tile_y, 34.0, 34.0, 9.0,
                                              peer->online ? pal->accent_bg : tr_panel_rgba_with_alpha(pal->fg, 0.05),
                                              tr_panel_rgba_make(0, 0, 0, 0), 0.0);
            tr_panel_draw_icon_device(g, cr, tile_x + 17.0, tile_y + 17.0, peer->is_desktop,
                                      peer->online ? pal->accent_icon : pal->fg_muted);

            bool has_action = peer->online || peer->can_wake;
            tr_rect_t btn = tr_panel_peer_action_btn_rect(&row);
            bool btn_hot = (has_action && hovered.kind == TR_HIT_PEER_ACTION && hovered.peer_index == (int)i);
            bool btn_prs = (has_action && pressed.kind == TR_HIT_PEER_ACTION && pressed.peer_index == (int)i);

            double text_x = row.x + 60.0;
            double text_w = has_action
                ? (btn.x - text_x - 12.0)
                : ((row.x + row.w - ((double)TR_CARD_PAD - 1.0)) - text_x);
            tr_panel_draw_text_box(g, cr, peer->hostname, text_x, row.y + 9.0, text_w, 21.0,
                                   &f_peer, peer->online ? pal->fg : pal->fg_secondary);

            bool peer_copied = (now_ms < peer->copied_until_ms);
            bool has_wake_fb = (!peer->online && peer->wake_feedback[0] && now_ms < peer->wake_feedback_until_ms);

            if (peer_copied) {
                tr_panel_draw_dot_label(g, cr, text_x, row.y + 29.0, text_w,
                                        pal->emerald, pal->emerald_fg, "Copied", &f_sub);
            } else if (has_wake_fb) {
                tr_rgba_t fb_col = peer->wake_feedback_is_err ? pal->warning : pal->emerald_fg;
                tr_panel_draw_dot_label(g, cr, text_x, row.y + 29.0, text_w,
                                        fb_col, fb_col, peer->wake_feedback, &f_sub);
            } else if (peer->incoming) {
                tr_panel_draw_dot_label(g, cr, text_x, row.y + 29.0, text_w,
                                        pal->accent, pal->accent_icon, "Controlling this PC", &f_sub);
            } else if (peer->online) {
                int bars = 3;
                if (peer->latency_ms >= 0) {
                    bars = (peer->latency_ms < 60) ? 3 : (peer->latency_ms < 150 ? 2 : 1);
                } else if (peer->is_relayed) {
                    bars = 2;
                }
                tr_rgba_t bar_col = peer->is_relayed ? pal->warning : pal->emerald;
                tr_panel_draw_signal_bars(g, cr, text_x, row.y + 42.5, bars,
                                          bar_col, tr_panel_rgba_with_alpha(pal->fg, 0.18));

                char sub[96];
                if (peer->latency_ms >= 0 && peer->is_relayed && peer->relay[0]) {
                    snprintf(sub, sizeof(sub), "%d ms · DERP (%s)", peer->latency_ms, peer->relay);
                } else if (peer->latency_ms >= 0 && peer->is_peer_relay) {
                    snprintf(sub, sizeof(sub), "%d ms · Peer relay", peer->latency_ms);
                } else if (peer->latency_ms >= 0) {
                    snprintf(sub, sizeof(sub), "%d ms", peer->latency_ms);
                } else if (peer->is_relayed && peer->relay[0]) {
                    snprintf(sub, sizeof(sub), "DERP (%s)", peer->relay);
                } else if (peer->is_peer_relay) {
                    snprintf(sub, sizeof(sub), "Peer relay");
                } else {
                    snprintf(sub, sizeof(sub), "Online");
                }
                double sub_x = text_x + 15.0;
                double sub_avail = text_w - 15.0;
                if (peer->is_relayed) {
                    double stw = 0.0, sth = 0.0;
                    double max_sw = sub_avail - 16.0;
                    if (max_sw < 30.0) max_sw = 30.0;
                    tr_panel_measure_text(g, cr, sub, &f_sub, max_sw, &stw, &sth);
                    tr_panel_draw_text_box(g, cr, sub, sub_x, row.y + 29.0, max_sw, 18.0, &f_sub, pal->warning);
                    tr_panel_draw_icon_question_circle(g, cr, sub_x + stw + 9.0, row.y + 38.0, pal->warning);
                } else {
                    tr_panel_draw_text_box(g, cr, sub, sub_x, row.y + 29.0, sub_avail, 18.0,
                                           &f_sub, pal->fg_secondary);
                }
            } else {
                char off_sub[64];
                if (peer->last_seen_epoch > 0) {
                    int64_t elapsed = now_epoch > peer->last_seen_epoch ? (now_epoch - peer->last_seen_epoch) : 0;
                    if (elapsed < 60) {
                        snprintf(off_sub, sizeof(off_sub), "Offline · just now");
                    } else if (elapsed < 3600) {
                        snprintf(off_sub, sizeof(off_sub), "Offline · %lldm ago", (long long)(elapsed / 60));
                    } else if (elapsed < 86400) {
                        snprintf(off_sub, sizeof(off_sub), "Offline · %lldh ago", (long long)(elapsed / 3600));
                    } else {
                        snprintf(off_sub, sizeof(off_sub), "Offline · %lldd ago", (long long)(elapsed / 86400));
                    }
                } else {
                    snprintf(off_sub, sizeof(off_sub), "Offline");
                }
                tr_panel_draw_dot_label(g, cr, text_x, row.y + 29.0, text_w,
                                        pal->fg_muted, pal->fg_muted, off_sub, &f_sub);
            }

            if (peer->online) {
                bool connecting = (now_ms < peer->connecting_until_ms);
                const char *plabel = connecting ? "Connecting..." : (peer->viewing ? "Show" : "Connect");
                tr_panel_draw_secondary_btn(g, cr, btn, plabel, connecting, btn_hot, btn_prs, &f_pbtn, pal);
            } else if (peer->can_wake) {
                bool waking = (now_ms < peer->waking_until_ms);
                tr_panel_draw_secondary_btn(g, cr, btn, waking ? "Waking..." : "Wake",
                                            waking, btn_hot, btn_prs, &f_pbtn, pal);
            }
        }

    }
    g->restore(cr);
    }
    g->restore(cr);

    tr_rect_t track, thumb;
    if (tr_panel_scrollbar(l, scroll_y, &track, &thumb)) {
        tr_panel_path_rounded_rect(g, cr, track.x, track.y, track.w, track.h, 1.75);
        tr_panel_set_color(g, cr, tr_panel_rgba_with_alpha(pal->fg, 0.06));
        g->fill(cr);
        tr_panel_path_rounded_rect(g, cr, thumb.x, thumb.y, thumb.w, thumb.h, 1.75);
        tr_panel_set_color(g, cr, tr_panel_rgba_with_alpha(pal->fg, 0.24));
        g->fill(cr);
    }

    /* 7. Shared Host Options strip (above the footer): host-global preferences
     * that may grow to multiple rows (e.g. mouse scroll direction). */
    tr_panel_draw_hline(g, cr, l->content_x + (double)TR_OUTER_MARGIN,
                        l->content_x + l->content_w - (double)TR_OUTER_MARGIN,
                        l->host_options.y + 0.5,
                        tr_panel_rgba_with_alpha(pal->fg, pal->is_light ? 0.08 : 0.06));
    {
        bool cursor_disabled = !st->host_running || st->embedded_cursor_busy;
        bool cursor_hot = (hovered.kind == TR_HIT_EMBEDDED_CURSOR) && !cursor_disabled;
        bool cursor_prs = (pressed.kind == TR_HIT_EMBEDDED_CURSOR) && !cursor_disabled;
        double cursor_row_y = l->host_options.y + (double)TR_HOST_OPTIONS_PAD_Y;

        if (cursor_hot || cursor_prs) {
            tr_panel_fill_stroke_rounded_rect(g, cr, l->embed_cursor_hit.x, l->embed_cursor_hit.y,
                                              l->embed_cursor_hit.w, l->embed_cursor_hit.h, 8.0,
                                              cursor_prs ? pal->press : pal->hover,
                                              tr_panel_rgba_make(0, 0, 0, 0), 0.0);
        }

        tr_palette_t cursor_pal = *pal;
        if (cursor_disabled) {
            cursor_pal.accent = tr_panel_rgba_with_alpha(pal->fg, 0.18);
            cursor_pal.accent_hover = cursor_pal.accent;
            cursor_pal.accent_fg = pal->fg_secondary;
        }
        tr_panel_draw_checkbox(g, cr, l->embed_cursor_box, st->embedded_cursor,
                               cursor_hot, &cursor_pal);

        const tr_text_style_t f_note = { "Inter, Sans", 10.0, TR_PANGO_WEIGHT_NORMAL,
                                         TR_PANGO_ALIGN_LEFT, TR_PANGO_ELLIPSIZE_END };
        const tr_text_style_t f_status = { "Inter, Sans", 10.0, TR_PANGO_WEIGHT_MEDIUM,
                                           TR_PANGO_ALIGN_RIGHT, TR_PANGO_ELLIPSIZE_END };
        double label_w = 0.0, label_h = 0.0;
        tr_panel_measure_text(g, cr, "Embed host cursor", &f_footer, 220.0, &label_w, &label_h);
        double label_x = l->embed_cursor_box.x + l->embed_cursor_box.w + 8.0;
        double right_edge = l->content_x + l->content_w - (double)TR_OUTER_MARGIN;

        const char *status = NULL;
        tr_rgba_t status_col = pal->fg_secondary;
        if (st->embedded_cursor_busy) {
            status = "Saving…";
            status_col = pal->fg_secondary;
        } else if (st->embedded_cursor_error[0]) {
            status = "Update failed";
            status_col = pal->warning;
        }
        double status_w = 0.0, status_h = 0.0;
        if (status) {
            tr_panel_measure_text(g, cr, status, &f_status, 160.0, &status_w, &status_h);
        }
        double status_x = status ? right_edge - status_w - 2.0 : right_edge;
        double note_x = label_x + label_w + 12.0;
        double note_w = (status ? status_x - 10.0 : right_edge) - note_x;
        if (note_w < 24.0) note_w = 24.0;

        tr_rgba_t label_col = cursor_disabled ? pal->fg_muted
                             : (cursor_hot || cursor_prs) ? pal->fg : pal->fg_secondary;
        tr_panel_draw_text_box(g, cr, "Embed host cursor", label_x, cursor_row_y,
                               label_w + 2.0, (double)TR_HOST_OPTIONS_ROW_H, &f_footer, label_col);
        tr_panel_draw_text_box(g, cr, "Applies to new sessions", note_x, cursor_row_y,
                               note_w, (double)TR_HOST_OPTIONS_ROW_H, &f_note, pal->fg_muted);
        if (status) {
            tr_panel_draw_text_box(g, cr, status, status_x, cursor_row_y,
                                   status_w + 2.0, (double)TR_HOST_OPTIONS_ROW_H,
                                   &f_status, status_col);
        }
    }

    /* Second row: mouse scroll direction (Natural | Traditional). */
    tr_panel_draw_hline(g, cr, l->content_x + (double)TR_OUTER_MARGIN,
                        l->content_x + l->content_w - (double)TR_OUTER_MARGIN,
                        l->host_options.y + (double)TR_HOST_OPTIONS_PAD_Y +
                            (double)TR_HOST_OPTIONS_ROW_H + 0.5,
                        tr_panel_rgba_with_alpha(pal->fg, pal->is_light ? 0.06 : 0.045));
    {
        bool scroll_disabled = !st->host_running || st->scroll_direction_busy;
        bool natural_selected = st->scroll_direction != TR_SCROLL_DIRECTION_TRADITIONAL;
        bool traditional_selected = !natural_selected;
        double scroll_row_y = l->host_options.y + (double)TR_HOST_OPTIONS_PAD_Y +
                              (double)TR_HOST_OPTIONS_ROW_H;
        double block_x = l->content_x + (double)TR_OUTER_MARGIN;
        double block_w = l->scroll_dir_track.x - 10.0 - block_x;
        if (block_w < 40.0) block_w = 40.0;
        double note_w = l->content_x + l->content_w - (double)TR_OUTER_MARGIN - block_x;
        const tr_text_style_t f_scroll_label = { "Inter, Sans", 11.5, TR_PANGO_WEIGHT_SEMIBOLD,
                                                 TR_PANGO_ALIGN_LEFT, TR_PANGO_ELLIPSIZE_END };
        const tr_text_style_t f_scroll_note = { "Inter, Sans", 10.0, TR_PANGO_WEIGHT_NORMAL,
                                                TR_PANGO_ALIGN_LEFT, TR_PANGO_ELLIPSIZE_END };
        const tr_text_style_t f_scroll_btn = { "Inter, Sans", 11.0, TR_PANGO_WEIGHT_SEMIBOLD,
                                               TR_PANGO_ALIGN_CENTER, TR_PANGO_ELLIPSIZE_END };

        tr_panel_draw_text_box(g, cr, "Mouse scroll direction", block_x, scroll_row_y + 2.0,
                               block_w, 17.0, &f_scroll_label,
                               scroll_disabled ? pal->fg_muted : pal->fg_secondary);

        const char *scroll_note = "Applies immediately · Touch gestures unchanged";
        tr_rgba_t scroll_note_col = pal->fg_muted;
        if (st->scroll_direction_busy) {
            scroll_note = "Saving…";
            scroll_note_col = pal->fg_secondary;
        } else if (st->scroll_direction_error[0]) {
            scroll_note = "Update failed";
            scroll_note_col = pal->warning;
        }
        tr_panel_draw_text_box(g, cr, scroll_note, block_x, scroll_row_y + 29.0,
                               note_w, 14.0, &f_scroll_note, scroll_note_col);

        tr_panel_draw_seg_control_bg(g, cr, l->scroll_dir_track, pal);
        if (natural_selected) {
            tr_panel_draw_seg_active_pill(g, cr, l->scroll_dir_natural, pal);
        } else {
            tr_panel_draw_seg_active_pill(g, cr, l->scroll_dir_traditional, pal);
        }
        struct {
            tr_rect_t rect;
            const char *label;
            tr_hit_kind_t kind;
            bool selected;
        } options[2] = {
            { l->scroll_dir_natural, "Natural", TR_HIT_SCROLL_NATURAL, natural_selected },
            { l->scroll_dir_traditional, "Traditional", TR_HIT_SCROLL_TRADITIONAL, traditional_selected },
        };
        for (int i = 0; i < 2; ++i) {
            bool hot = hovered.kind == options[i].kind && !scroll_disabled;
            bool prs = pressed.kind == options[i].kind && !scroll_disabled;
            if (!options[i].selected && (hot || prs)) {
                tr_panel_fill_stroke_rounded_rect(g, cr, options[i].rect.x, options[i].rect.y,
                                                  options[i].rect.w, options[i].rect.h, 6.0,
                                                  prs ? pal->press : pal->hover,
                                                  tr_panel_rgba_make(0, 0, 0, 0), 0.0);
            }
            tr_rgba_t label_col = scroll_disabled ? pal->fg_muted
                                  : options[i].selected ? pal->fg
                                  : (hot || prs) ? pal->fg : pal->fg_secondary;
            tr_panel_draw_text_box(g, cr, options[i].label, options[i].rect.x,
                                   options[i].rect.y, options[i].rect.w, options[i].rect.h,
                                   &f_scroll_btn, label_col);
        }
    }

    /* 8. Refined Subtle Footer Bar: Left muted version | Right Launch at Login */
    tr_panel_draw_hline(g, cr, l->content_x + (double)TR_OUTER_MARGIN,
                        l->content_x + l->content_w - (double)TR_OUTER_MARGIN,
                        l->footer.y + 0.5, tr_panel_rgba_with_alpha(pal->fg, pal->is_light ? 0.08 : 0.06));

    {
        bool login_hot = (hovered.kind == TR_HIT_LAUNCH_LOGIN);
        double login_tw = 0.0, login_th = 0.0;
        tr_panel_measure_text(g, cr, "Launch at Login", &f_footer, 200.0, &login_tw, &login_th);
        double right_edge = l->content_x + l->content_w - (double)TR_OUTER_MARGIN;
        double label_x = right_edge - login_tw;
        l->launch_login_box.x = floor(label_x - 8.0 - l->launch_login_box.w);
        l->launch_login_hit.x = l->launch_login_box.x;
        l->launch_login_hit.w = right_edge - l->launch_login_hit.x;
        tr_panel_draw_checkbox(g, cr, l->launch_login_box, st->launch_at_login, login_hot, pal);
        tr_panel_draw_text_box(g, cr, "Launch at Login",
                               label_x, l->footer.y,
                               login_tw + 2.0, l->footer.h,
                               &f_footer, login_hot ? pal->fg : pal->fg_secondary);

        if (st->update_available && st->update_latest[0]) {
            bool upd_hot = (hovered.kind == TR_HIT_FOOTER_UPDATE);
            bool upd_prs = (pressed.kind == TR_HIT_FOOTER_UPDATE);
            char ulabel[72];
            snprintf(ulabel, sizeof(ulabel), "v%s", st->update_latest);
            double utw = 0.0, uth = 0.0;
            double max_uw = l->launch_login_box.x - (l->content_x + (double)TR_OUTER_MARGIN) - 12.0;
            if (max_uw < 64.0) max_uw = 64.0;
            tr_panel_measure_text(g, cr, ulabel, &f_pill, max_uw - 30.0, &utw, &uth);
            double up_w = utw + 30.0;
            if (up_w > max_uw) up_w = max_uw;
            double up_h = 24.0;
            double up_x = l->content_x + (double)TR_OUTER_MARGIN;
            double up_y = l->footer.y + ((double)TR_FOOTER_H - up_h) * 0.5;
            l->footer_version = (tr_rect_t){ up_x, up_y, up_w, up_h };

            double bg_a = upd_prs ? (pal->is_light ? 0.20 : 0.26)
                        : upd_hot ? (pal->is_light ? 0.14 : 0.20)
                                  : (pal->is_light ? 0.08 : 0.12);
            double bd_a = upd_hot || upd_prs ? 0.44 : 0.24;
            tr_panel_fill_stroke_rounded_rect(g, cr, up_x, up_y, up_w, up_h, up_h * 0.5,
                                              tr_panel_rgba_with_alpha(pal->accent, bg_a),
                                              tr_panel_rgba_with_alpha(pal->accent, bd_a), 1.0);
            tr_rgba_t badge_col = upd_prs ? pal->accent_press
                                : upd_hot ? pal->accent_hover
                                          : pal->accent;
            tr_panel_draw_icon_update_arrow(g, cr, up_x + 11.5, up_y + up_h * 0.5, 7.0,
                                            badge_col, pal->accent_fg);
            tr_panel_draw_text_box(g, cr, ulabel, up_x + 22.0, up_y, up_w - 28.0, up_h,
                                   &f_pill, pal->fg);
        } else {
            bool ver_hot = (hovered.kind == TR_HIT_FOOTER_VERSION);
            bool ver_prs = (pressed.kind == TR_HIT_FOOTER_VERSION);
            if (ver_hot || ver_prs) {
                tr_panel_fill_stroke_rounded_rect(g, cr, l->footer_version.x, l->footer_version.y,
                                                  l->footer_version.w, l->footer_version.h, 6.0,
                                                  ver_prs ? pal->press : pal->hover,
                                                  tr_panel_rgba_make(0, 0, 0, 0), 0.0);
            }
            char ver_str[72];
            snprintf(ver_str, sizeof(ver_str), "v%s", st->version[0] ? st->version : TAILREMOTE_VERSION);
            tr_panel_draw_text_box(g, cr, ver_str, l->content_x + (double)TR_OUTER_MARGIN, l->footer_version.y,
                                   l->footer_version.w, l->footer_version.h,
                                   &f_ver, ver_hot ? pal->fg_secondary : pal->fg_muted);
        }
    }

    /* 9. Subtle toast overlay if active */
    if (st->toast_text[0] && now_ms < st->toast_until_ms) {
        double tw = 0.0, th = 0.0;
        tr_panel_measure_text(g, cr, st->toast_text, &f_pill, 280.0, &tw, &th);
        double box_w = tw + 24.0;
        double box_h = 28.0;
        double box_x = l->content_x + (l->content_w - box_w) * 0.5;
        double box_y = l->host_options.y - box_h - 10.0;
        tr_panel_fill_stroke_rounded_rect(g, cr, box_x, box_y, box_w, box_h, 14.0,
                                          pal->fg, tr_panel_rgba_make(0, 0, 0, 0), 0.0);
        tr_text_style_t f_toast = f_pill;
        f_toast.align = TR_PANGO_ALIGN_CENTER;
        tr_panel_draw_text_box(g, cr, st->toast_text, box_x, box_y, box_w, box_h, &f_toast, pal->bg);
    }

    /* 10. In-panel Update Available modal sheet */
    if (st->update_sheet_open) {
        tr_panel_draw_update_sheet(g, cr, l, pal, st, hovered, pressed);
    }

    if (focused.kind != TR_HIT_NONE) {
        tr_hit_t hit;
        tr_rect_t rect;
        bool body;
        for (int i = 0; tr_panel_focus_target(l, st, i, &hit, &rect, &body); ++i) {
            if (hit.kind != focused.kind || hit.peer_index != focused.peer_index) continue;
            g->save(cr);
            if (body) {
                g->rectangle(cr, l->body_viewport.x, l->body_viewport.y,
                             l->body_viewport.w, l->body_viewport.h);
                g->clip(cr);
                rect.y -= scroll_y;
            }
            tr_panel_path_rounded_rect(g, cr, rect.x - 2.0, rect.y - 2.0,
                                       rect.w + 4.0, rect.h + 4.0, 6.0);
            tr_panel_set_color(g, cr, pal->accent);
            g->set_line_width(cr, 2.0);
            g->stroke(cr);
            g->restore(cr);
            break;
        }
    }

    if (shadow_pad > 0) {
        g->restore(cr);
        tr_rgba_t frame_col = pal->is_light
                                  ? tr_panel_rgba_with_alpha(pal->fg, 0.13)
                                  : tr_panel_rgba_make(1.0, 1.0, 1.0, 0.12);
        tr_panel_path_rounded_rect(g, cr, 0.5, 0.5, (double)l->width - 1.0, (double)l->height - 1.0,
                                   (double)TR_CARD_RADIUS - 0.5);
        tr_panel_set_color(g, cr, frame_col);
        g->set_line_width(cr, 1.0);
        g->stroke(cr);
        if (!pal->is_light) {
            tr_panel_draw_top_specular(g, cr, 0.0, 0.0, (double)l->width, (double)l->height,
                                       (double)TR_CARD_RADIUS, tr_panel_rgba_make(1.0, 1.0, 1.0, 0.08));
        }
    } else {
        /* Crisp 1px outer frame hairline */
        tr_panel_set_color(g, cr, tr_panel_rgba_with_alpha(pal->fg, pal->is_light ? 0.14 : 0.12));
        g->set_line_width(cr, 1.0);
        g->rectangle(cr, 0.5, 0.5, (double)l->width - 1.0, (double)l->height - 1.0);
        g->stroke(cr);
    }

    g->restore(cr);
}
