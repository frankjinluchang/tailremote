#include "PanelState.h"
#include "AccessLimits.h"
#include <algorithm>
#include <cwchar>
#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace panel_ui {
namespace {

constexpr int kAccessContentTop = 88;
constexpr int kAccessViewportBottom = 70;
constexpr int kAccessRowHeight = 50;
constexpr int kAccessRowPitch = 54;
constexpr int kAccessHeaderHeight = 24;
constexpr int kAccessEmptyHeight = 28;
constexpr int kAccessHintHeight = 19;

struct AccessRowDef {
    int kind = 0; // 0 = pending, 1 = device, 2 = blocked source
    int index = -1;
    int topDip = 0;
};

struct AccessContentLayout {
    std::vector<AccessRowDef> rows;
    int pendingHeaderDip = 0;
    int pendingEmptyDip = -1;
    int devicesHeaderDip = 0;
    int devicesEmptyDip = -1;
    int deniedHeaderDip = 0;
    int deniedHintDip = 0;
    int deniedStoredHintDip = 0;
    int deniedEmptyDip = -1;
    int totalHeightDip = 0;
};

AccessContentLayout buildAccessContent(const AccessSnapshot &snapshot) {
    AccessContentLayout out;
    int y = 0;
    out.pendingHeaderDip = y;
    y += kAccessHeaderHeight;
    if (snapshot.pending.empty()) {
        out.pendingEmptyDip = y;
        y += kAccessEmptyHeight;
    } else {
        for (int i = 0; i < int(snapshot.pending.size()); ++i) {
            out.rows.push_back({0, i, y});
            y += kAccessRowPitch;
        }
    }
    y += 12;
    out.devicesHeaderDip = y;
    y += kAccessHeaderHeight;
    if (snapshot.devices.empty()) {
        out.devicesEmptyDip = y;
        y += kAccessEmptyHeight;
    } else {
        for (int i = 0; i < int(snapshot.devices.size()); ++i) {
            out.rows.push_back({1, i, y});
            y += kAccessRowPitch;
        }
    }
    y += 10;
    out.deniedHeaderDip = y;
    y += kAccessHeaderHeight;
    out.deniedHintDip = y;
    y += kAccessHintHeight;
    out.deniedStoredHintDip = y;
    y += kAccessHintHeight;
    if (snapshot.denied.empty()) {
        out.deniedEmptyDip = y;
        y += kAccessEmptyHeight;
    } else {
        for (int i = 0; i < int(snapshot.denied.size()); ++i) {
            out.rows.push_back({2, i, y});
            y += kAccessRowPitch;
        }
    }
    y += 10;
    out.totalHeightDip = y;
    return out;
}

int accessClientHeightDip(HWND w) {
    RECT cr{};
    GetClientRect(w, &cr);
    if (theme.dpi <= 0 || theme.textScale <= 0)
        return 0;
    return MulDiv(cr.bottom, 9600, theme.dpi * theme.textScale);
}

int accessViewportHeightDip(HWND w) {
    return std::max(0, accessClientHeightDip(w) - kAccessContentTop - kAccessViewportBottom);
}

void clampAccessScroll(HWND w) {
    int maxScroll = 0;
    if (w && IsWindow(w))
        maxScroll = std::max(0, buildAccessContent(dialogs.access).totalHeightDip - accessViewportHeightDip(w));
    dialogs.accessScroll = std::clamp(dialogs.accessScroll, 0, maxScroll);
}

bool accessPendingSelected() {
    return dialogs.accessSelectedKind == 0 && dialogs.accessSelected >= 0 &&
           dialogs.accessSelected < int(dialogs.access.pending.size());
}

bool accessDeviceSelected() {
    return dialogs.accessSelectedKind == 1 && dialogs.accessSelected >= 0 &&
           dialogs.accessSelected < int(dialogs.access.devices.size());
}

bool accessDeniedSelected() {
    return dialogs.accessSelectedKind == 2 && dialogs.accessSelected >= 0 &&
           dialogs.accessSelected < int(dialogs.access.denied.size());
}

bool accessAtDeviceLimit() {
    return panel::accessAtDeviceLimit(dialogs.access.devices.size(), dialogs.access.maxDevices);
}

bool accessRowPixelRect(HWND w, int topDip, RECT &out) {
    RECT cr{};
    GetClientRect(w, &cr);
    const int top = px(kAccessContentTop + topDip - dialogs.accessScroll);
    const int bottom = px(kAccessContentTop + topDip + kAccessRowHeight - dialogs.accessScroll);
    out = {px(16), top, cr.right - px(16), bottom};
    return out.right > out.left && out.bottom > out.top;
}

bool accessRowHit(HWND w, POINT pt, int &kind, int &index) {
    RECT cr{};
    GetClientRect(w, &cr);
    const int viewTop = px(kAccessContentTop);
    const int viewBottom = cr.bottom - px(kAccessViewportBottom);
    if (pt.y < viewTop || pt.y >= viewBottom)
        return false;
    if (!dialogs.accessLoaded || !dialogs.access.enabled)
        return false;
    const auto content = buildAccessContent(dialogs.access);
    for (const auto &row : content.rows) {
        RECT rr{};
        if (accessRowPixelRect(w, row.topDip, rr) && PtInRect(&rr, pt)) {
            kind = row.kind;
            index = row.index;
            return true;
        }
    }
    return false;
}

std::wstring pickIdentity(const std::wstring &name, const std::wstring &login,
                          const std::wstring &peer, const std::wstring &ip) {
    if (!name.empty()) return name;
    if (!login.empty()) return login;
    if (!peer.empty()) return peer;
    if (!ip.empty()) return ip;
    return T(tv::i18n::Key::AccessUnknownDevice);
}

void appendPart(std::wstring &out, const std::wstring &part) {
    if (part.empty()) return;
    if (!out.empty()) out += L" \u00B7 ";
    out += part;
}

std::wstring pendingDetailText(const AccessPending &p) {
    std::wstring who;
    if (!p.name.empty()) appendPart(who, p.name);
    if (!p.login.empty() && p.login != p.name) appendPart(who, p.login);
    if (!p.platform.empty()) appendPart(who, p.platform);
    if (!p.transport.empty()) appendPart(who, p.transport);
    if (!p.ip.empty()) appendPart(who, p.ip);
    return who;
}

std::wstring deviceDetailText(const AccessDevice &d, const std::wstring &title) {
    std::wstring out;
    if (d.unattended) appendPart(out, T(tv::i18n::Key::AccessUnattended));
    if (!d.platform.empty() && d.platform != title) appendPart(out, d.platform);
    if (!d.transport.empty()) appendPart(out, d.transport);
    if (!d.login.empty() && d.login != title) appendPart(out, d.login);
    if (!d.ip.empty() && d.ip != title) appendPart(out, d.ip);
    if (d.activeSessions > 0) {
        appendPart(out, std::to_wstring(d.activeSessions) + L" " + T(tv::i18n::Key::AccessSessions));
    }
    return out;
}

void layoutAccessButtons(HWND w, int clientW, int clientH, int dpi) {
    if (!w) return;
    auto dpx = [dpi](int n) { return MulDiv(n, dpi * theme.textScale, 9600); };
    const int btnH = dpx(32), pad = dpx(18), gap = dpx(8);
    const int closeW = dpx(78), refreshW = dpx(92), actionW = dpx(96);
    const int y = clientH - pad - btnH;
    int x = clientW - pad;
    auto place = [&](HWND h, int width) {
        if (!h) return;
        x -= width;
        MoveWindow(h, x, y, width, btnH, TRUE);
        x -= gap;
    };
    place(accessCloseBtn, closeW);
    place(accessRefreshBtn, refreshW);
    if (accessDeviceSelected()) {
        place(accessRevokeBtn, actionW);
    } else if (accessPendingSelected()) {
        place(accessApproveBtn, actionW);
        place(accessDenyBtn, actionW);
    } else if (accessDeniedSelected()) {
        place(accessRemoveBtn, actionW);
    }
}

void syncAccessButtons(HWND w) {
    if (!w || !IsWindow(w)) return;
    RECT cr{};
    GetClientRect(w, &cr);
    const bool pendingSel = accessPendingSelected();
    const bool deviceSel = accessDeviceSelected();
    const bool deniedSel = accessDeniedSelected();
    const bool canAct = !dialogs.accessBusy && !dialogs.accessError && dialogs.accessLoaded && dialogs.access.enabled;
    const bool atCap = accessAtDeviceLimit();
    auto sync = [&](HWND h, bool show, bool enable) {
        if (!h) return;
        ShowWindow(h, show ? SW_SHOWNA : SW_HIDE);
        EnableWindow(h, enable ? TRUE : FALSE);
    };
    sync(accessApproveBtn, pendingSel, pendingSel && canAct && !atCap);
    sync(accessDenyBtn, pendingSel, pendingSel && canAct);
    sync(accessRevokeBtn, deviceSel, deviceSel && canAct);
    sync(accessRemoveBtn, deniedSel, deniedSel && canAct);
    sync(accessRefreshBtn, true, !dialogs.accessBusy);
    sync(accessCloseBtn, true, !dialogs.accessActing);
    layoutAccessButtons(w, cr.right, cr.bottom, GetDpiForWindow(w));
    InvalidateRect(w, nullptr, FALSE);
}

void paintAccessButton(const DRAWITEMSTRUCT &d) {
    ensureD2D();
    if (!theme.d2dRT) return;
    const RECT r = d.rcItem;
    const int bw = std::max(1L, r.right - r.left), bh = std::max(1L, r.bottom - r.top);
    HDC mem = CreateCompatibleDC(d.hDC);
    HBITMAP bmp = CreateCompatibleBitmap(d.hDC, bw, bh);
    auto oldBmp = SelectObject(mem, bmp);
    RECT lr{0, 0, bw, bh};

    theme.d2dRT->BindDC(mem, &lr);
    theme.d2dRT->BeginDraw();
    theme.d2dRT->SetTransform(D2D1::Matrix3x2F::Identity());
    theme.d2dRT->Clear(d2dColor(theme.card));

    const bool primary = (d.CtlID == AccessApprove);
    const bool hot = (d.hwndItem == hotButton);
    const bool pressed = (d.itemState & ODS_SELECTED) != 0;
    const bool enabled = !(d.itemState & ODS_DISABLED);
    const COLORREF fg = !enabled ? theme.muted : primary ? theme.accentText : theme.ink;

    if (primary && enabled) {
        const COLORREF topC = pressed ? RGB(32, 96, 212) : hot ? RGB(48, 120, 242) : RGB(45, 117, 240);
        const COLORREF botC = pressed ? RGB(40, 106, 224) : hot ? RGB(66, 138, 252) : RGB(58, 130, 246);
        fillGradientButton(0.0f, 0.0f, float(bw), float(bh), pxf(8.0f), topC, botC, pressed ? 0.08f : 0.16f);
    } else {
        const COLORREF fill = !enabled ? theme.bg : pressed ? theme.tint : hot ? theme.btnHover : theme.bg;
        const COLORREF edge = !enabled ? theme.line : hot ? theme.muted : theme.line;
        fillRoundRect(0.0f, 0.0f, float(bw), float(bh), pxf(8.0f), fill, edge, 1.0f, 1.0f);
    }
    drawText(getText(d.hwndItem), theme.fmtSemiBold.Get(), 0.0f, 0.0f, float(bw), float(bh), fg,
             DWRITE_TEXT_ALIGNMENT_CENTER);
    theme.d2dRT->EndDraw();

    BitBlt(d.hDC, r.left, r.top, bw, bh, mem, 0, 0, SRCCOPY);
    SelectObject(mem, oldBmp);
    DeleteObject(bmp);
    DeleteDC(mem);
}

void paintAccessWindow(HWND w) {
    ensureD2D();
    PAINTSTRUCT ps{};
    HDC dc = BeginPaint(w, &ps);
    RECT cr{};
    GetClientRect(w, &cr);
    const int cw = std::max(1L, cr.right), ch = std::max(1L, cr.bottom);
    HDC mem = CreateCompatibleDC(dc);
    HBITMAP bmp = CreateCompatibleBitmap(dc, cw, ch);
    auto oldBmp = SelectObject(mem, bmp);

    if (theme.d2dRT) {
        RECT lr{0, 0, cw, ch};
        theme.d2dRT->BindDC(mem, &lr);
        theme.d2dRT->BeginDraw();
        theme.d2dRT->SetTransform(D2D1::Matrix3x2F::Identity());
        theme.d2dRT->Clear(d2dColor(theme.card));

        auto edgeBr = makeBrush(theme.line, theme.highContrast ? 1.0f : theme.darkMode ? 0.85f : 1.0f);
        theme.d2dRT->DrawRectangle(D2D1::RectF(0.5f, 0.5f, float(cw) - 0.5f, float(ch) - 0.5f), edgeBr.Get(), 1.0f);

        const float pad = pxf(24.0f);
        const float textW = float(cw) - pad * 2.0f;
        drawText(T(tv::i18n::Key::AccessWindowTitle), theme.fmtHost.Get(), pad, pxf(16.0f), textW, pxf(24.0f),
                 theme.ink);
        drawText(T(tv::i18n::Key::AccessWindowSubtitle), theme.fmtSmall.Get(), pad, pxf(42.0f), textW, pxf(18.0f),
                 theme.muted);

        std::wstring status;
        COLORREF statusColor = theme.muted;
        if (dialogs.accessError) {
            status = T(tv::i18n::Key::AccessLoadFailed);
            if (!dialogs.accessErrorText.empty()) status += L" " + dialogs.accessErrorText;
            statusColor = theme.warnOrange;
        } else if (!dialogs.accessLoaded) {
            status = T(tv::i18n::Key::AccessLoading);
        } else if (dialogs.accessActing) {
            status = T(tv::i18n::Key::AccessBusy);
        } else if (!dialogs.access.enabled) {
            status = T(tv::i18n::Key::AccessUnavailable);
        } else if (accessAtDeviceLimit() && !dialogs.access.pending.empty()) {
            status = T(tv::i18n::Key::AccessDeviceLimit);
            statusColor = theme.warnOrange;
        } else {
            status = T(tv::i18n::Key::AccessPendingHint);
        }
        drawText(status, theme.fmtSmall.Get(), pad, pxf(64.0f), textW, pxf(18.0f), statusColor);

        if (dialogs.accessLoaded && dialogs.access.enabled) {
            const auto content = buildAccessContent(dialogs.access);
            const float clipTop = pxf(float(kAccessContentTop) - 1.0f);
            const float clipBottom = float(ch) - pxf(float(kAccessViewportBottom));
            if (clipBottom > clipTop) {
                theme.d2dRT->PushAxisAlignedClip(D2D1::RectF(0.0f, clipTop, float(cw), clipBottom),
                                                 D2D1_ANTIALIAS_MODE_ALIASED);
                auto rowTop = [&](int dip) { return float(px(kAccessContentTop + dip - dialogs.accessScroll)); };
                auto header = [&](int dip, const std::wstring &text) {
                    drawText(text, theme.fmtMedium.Get(), pad, rowTop(dip), textW, pxf(22.0f), theme.ink);
                };
                auto emptyText = [&](int dip, const std::wstring &text) {
                    drawText(text, theme.fmtSmall.Get(), pad, rowTop(dip), textW, pxf(20.0f), theme.muted);
                };
                auto hintText = [&](int dip, const std::wstring &text) {
                    drawText(text, theme.fmtSmall.Get(), pad, rowTop(dip), textW,
                             pxf(float(kAccessHintHeight)), theme.muted);
                };

                header(content.pendingHeaderDip,
                       T(tv::i18n::Key::AccessPendingTitle) + L" (" +
                           std::to_wstring(dialogs.access.pending.size()) + L")");
                if (content.pendingEmptyDip >= 0)
                    emptyText(content.pendingEmptyDip, T(tv::i18n::Key::AccessPendingEmpty));
                header(content.devicesHeaderDip,
                       T(tv::i18n::Key::AccessDevicesTitle) + L" (" +
                           std::to_wstring(dialogs.access.devices.size()) + L")");
                if (content.devicesEmptyDip >= 0)
                    emptyText(content.devicesEmptyDip, T(tv::i18n::Key::AccessDevicesEmpty));
                header(content.deniedHeaderDip,
                       T(tv::i18n::Key::AccessDeniedTitle) + L" (" +
                           std::to_wstring(dialogs.access.denied.size()) + L")");
                hintText(content.deniedHintDip, T(tv::i18n::Key::AccessDeniedHint));
                hintText(content.deniedStoredHintDip, T(tv::i18n::Key::AccessDeniedStoredHint));
                if (content.deniedEmptyDip >= 0)
                    emptyText(content.deniedEmptyDip, T(tv::i18n::Key::AccessDeniedEmpty));

                for (const auto &row : content.rows) {
                    RECT rr{};
                    if (!accessRowPixelRect(w, row.topDip, rr))
                        continue;
                    const bool selected =
                        dialogs.accessSelectedKind == row.kind && dialogs.accessSelected == row.index;
                    fillRoundRect(float(rr.left), float(rr.top), float(rr.right - rr.left),
                                  float(rr.bottom - rr.top), pxf(8.0f),
                                  selected ? theme.tint : theme.bg,
                                  selected ? theme.accent : theme.line, 1.0f,
                                  selected ? 1.6f : 1.0f);

                    std::wstring title, detail;
                    if (row.kind == 0 && row.index >= 0 &&
                        row.index < int(dialogs.access.pending.size())) {
                        const auto &p = dialogs.access.pending[row.index];
                        title = p.code.empty() ? (p.name.empty() ? T(tv::i18n::Key::AccessUnknownDevice) : p.name)
                                               : (p.name.empty() ? p.code : p.code + L" \u00B7 " + p.name);
                        detail = pendingDetailText(p);
                    } else if (row.kind == 1 && row.index >= 0 &&
                               row.index < int(dialogs.access.devices.size())) {
                        const auto &d = dialogs.access.devices[row.index];
                        title = pickIdentity(d.name, d.login, {}, d.ip);
                        detail = deviceDetailText(d, title);
                    } else if (row.kind == 2 && row.index >= 0 &&
                               row.index < int(dialogs.access.denied.size())) {
                        const auto &d = dialogs.access.denied[row.index];
                        title = d.ip;
                        detail = d.transport;
                    }
                    const float rx = float(rr.left) + pxf(12.0f);
                    const float rw = float(rr.right - rr.left) - pxf(24.0f);
                    drawText(title, theme.fmtSemiBold.Get(), rx, float(rr.top) + pxf(5.0f), rw, pxf(20.0f),
                             theme.ink);
                    drawText(detail, theme.fmtSmall.Get(), rx, float(rr.top) + pxf(24.0f), rw, pxf(20.0f),
                             theme.muted);
                }
                theme.d2dRT->PopAxisAlignedClip();
            }
        }
        theme.d2dRT->EndDraw();
    }

    BitBlt(dc, 0, 0, cw, ch, mem, 0, 0, SRCCOPY);
    SelectObject(mem, oldBmp);
    DeleteObject(bmp);
    DeleteDC(mem);
    EndPaint(w, &ps);
}

void startAccessAction(int actionId) {
    if (dialogs.accessBusy || !dialogs.accessLoaded || !dialogs.access.enabled || !dialogs.accessWindow)
        return;
    if (actionId == AccessApprove && accessAtDeviceLimit())
        return;
    std::wstring path;
    std::string body = "{}";
    if (actionId == AccessApprove || actionId == AccessDeny) {
        if (!accessPendingSelected()) return;
        const auto &p = dialogs.access.pending[dialogs.accessSelected];
        if (!isValidAccessId(p.id)) return;
        path = L"/api/access/pending/" + p.id +
               (actionId == AccessDeny ? L"/deny" : L"/approve");
    } else if (actionId == AccessRevoke) {
        if (!accessDeviceSelected()) return;
        const auto &d = dialogs.access.devices[dialogs.accessSelected];
        if (!isValidAccessId(d.id)) return;
        path = L"/api/access/devices/" + d.id + L"/revoke";
    } else if (actionId == AccessRemove) {
        if (!accessDeniedSelected()) return;
        const auto &d = dialogs.access.denied[dialogs.accessSelected];
        if (d.ip.empty() || (d.transport != L"serve" && d.transport != L"direct")) return;
        path = L"/api/access/denied/remove";
        auto doc = tv::MutJsonDoc::object();
        doc.root().set("ip", utf8(d.ip)).set("transport", utf8(d.transport));
        body = doc.dump();
    } else {
        return;
    }

    HWND owner = dialogs.accessWindow;
    HWND main = mainWindow;
    if (!owner || !main || !IsWindow(owner) || !IsWindow(main)) return;
    dialogs.accessBusy = true;
    dialogs.accessActing = true;
    syncAccessButtons(owner);
    // Pending and device actions carry an empty JSON object. Blocked-source
    // removal carries only the selected source and never approves it.
    std::thread([main, path, body] {
        auto result = std::make_unique<AccessActionResult>();
        std::string err;
        result->ok = accessAction(path, body, &err);
        result->error = err;
        if (PostMessageW(main, accessActionDone, 0, reinterpret_cast<LPARAM>(result.get())))
            result.release();
    }).detach();
}

} // namespace

void accessBeginFetch() {
    if (!dialogs.accessWindow || !IsWindow(dialogs.accessWindow) || dialogs.accessBusy)
        return;
    HWND owner = dialogs.accessWindow;
    HWND main = mainWindow;
    if (!main || !IsWindow(main))
        return;
    dialogs.accessBusy = true;
    syncAccessButtons(owner);
    std::thread([main] {
        auto snapshot = std::make_unique<AccessSnapshot>(fetchAccess());
        if (PostMessageW(main, accessFetched, 0, reinterpret_cast<LPARAM>(snapshot.get())))
            snapshot.release();
    }).detach();
}

void accessApplySnapshot(std::unique_ptr<AccessSnapshot> snapshot) {
    dialogs.accessBusy = false;
    if (!snapshot)
        return;
    bool keepSelection = false;
    int keepKind = dialogs.accessSelectedKind;
    std::wstring keepId, keepTransport;
    if (keepKind == 0 && accessPendingSelected())
        keepId = dialogs.access.pending[dialogs.accessSelected].id;
    else if (keepKind == 1 && accessDeviceSelected())
        keepId = dialogs.access.devices[dialogs.accessSelected].id;
    else if (keepKind == 2 && accessDeniedSelected()) {
        keepId = dialogs.access.denied[dialogs.accessSelected].ip;
        keepTransport = dialogs.access.denied[dialogs.accessSelected].transport;
    }
    keepSelection = !keepId.empty();
    if (!snapshot->ok) {
        dialogs.accessError = true;
        dialogs.accessErrorText = tv::i18n::toWide(snapshot->error);
    } else {
        dialogs.accessError = false;
        dialogs.accessErrorText.clear();
        dialogs.access = *snapshot;
        dialogs.accessLoaded = true;
        if (!dialogs.access.enabled) {
            dialogs.accessSelected = -1;
        } else if (keepSelection) {
            int found = -1;
            if (keepKind == 0) {
                for (int i = 0; i < int(dialogs.access.pending.size()); ++i) {
                    if (dialogs.access.pending[i].id == keepId) { found = i; break; }
                }
            } else if (keepKind == 1) {
                for (int i = 0; i < int(dialogs.access.devices.size()); ++i) {
                    if (dialogs.access.devices[i].id == keepId) { found = i; break; }
                }
            } else {
                for (int i = 0; i < int(dialogs.access.denied.size()); ++i) {
                    if (dialogs.access.denied[i].ip == keepId &&
                        dialogs.access.denied[i].transport == keepTransport) {
                        found = i;
                        break;
                    }
                }
            }
            dialogs.accessSelectedKind = keepKind;
            dialogs.accessSelected = found;
        } else {
            dialogs.accessSelected = -1;
        }
    }
    if (dialogs.accessWindow && IsWindow(dialogs.accessWindow)) {
        clampAccessScroll(dialogs.accessWindow);
        syncAccessButtons(dialogs.accessWindow);
        InvalidateRect(dialogs.accessWindow, nullptr, FALSE);
    }
}

void accessFinishAction(std::unique_ptr<AccessActionResult> result) {
    dialogs.accessBusy = false;
    dialogs.accessActing = false;
    bool ok = result && result->ok;
    std::wstring err = result ? tv::i18n::toWide(result->error) : std::wstring{};
    if (dialogs.accessWindow && IsWindow(dialogs.accessWindow)) {
        if (!ok) {
            std::wstring body = T(tv::i18n::Key::AccessActionFailed);
            if (!err.empty()) body += L" " + err;
            MessageBoxW(dialogs.accessWindow, body.c_str(), T(tv::i18n::Key::AccessWindowTitle).c_str(),
                        MB_ICONWARNING);
        }
        dialogs.accessSelectedKind = 0;
        dialogs.accessSelected = -1;
        clampAccessScroll(dialogs.accessWindow);
        syncAccessButtons(dialogs.accessWindow);
        InvalidateRect(dialogs.accessWindow, nullptr, FALSE);
        accessBeginFetch();
    }
}

LRESULT CALLBACK accessProc(HWND w, UINT msg, WPARAM a, LPARAM b) {
    switch (msg) {
    case WM_CREATE: {
        BOOL dark = theme.darkMode ? TRUE : FALSE;
        DwmSetWindowAttribute(w, 20, &dark, sizeof dark);
        DWORD corner = 2; // DWMWCP_ROUND
        DwmSetWindowAttribute(w, 33, &corner, sizeof corner);
        dialogs.accessWindow = w;
        auto createButton = [&](int id, tv::i18n::Key key) {
            return CreateWindowExW(0, L"BUTTON", T(key).c_str(),
                                   WS_CHILD | WS_TABSTOP | BS_OWNERDRAW, 0, 0, 1, 1, w,
                                   reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),
                                   GetModuleHandleW(nullptr), nullptr);
        };
        dialogs.accessApproveBtn = createButton(AccessApprove, tv::i18n::Key::AccessApprove);
        dialogs.accessDenyBtn = createButton(AccessDeny, tv::i18n::Key::AccessDeny);
        dialogs.accessRevokeBtn = createButton(AccessRevoke, tv::i18n::Key::AccessRevoke);
        dialogs.accessRemoveBtn = createButton(AccessRemove, tv::i18n::Key::AccessRemove);
        dialogs.accessCloseBtn = createButton(AccessClose, tv::i18n::Key::AccessClose);
        dialogs.accessRefreshBtn = createButton(AccessRefresh, tv::i18n::Key::AccessRefresh);
        for (HWND h : {dialogs.accessApproveBtn, dialogs.accessDenyBtn, dialogs.accessRevokeBtn,
                       dialogs.accessRemoveBtn, dialogs.accessCloseBtn, dialogs.accessRefreshBtn}) {
            if (h) SetWindowSubclass(h, hoverProc, 1, 0);
        }
        SetTimer(w, 1, 2000, nullptr);
        syncAccessButtons(w);
        return 0;
    }
    case WM_NCHITTEST: {
        LRESULT hit = DefWindowProcW(w, msg, a, b);
        if (hit != HTCLIENT)
            return hit;
        POINT pt{GET_X_LPARAM(b), GET_Y_LPARAM(b)};
        ScreenToClient(w, &pt);
        int kind = 0, index = -1;
        if (accessRowHit(w, pt, kind, index))
            return HTCLIENT;
        return HTCAPTION;
    }
    case WM_SIZE:
        clampAccessScroll(w);
        syncAccessButtons(w);
        return 0;
    case WM_DPICHANGED: {
        auto r = reinterpret_cast<const RECT *>(b);
        SetWindowPos(w, nullptr, r->left, r->top, r->right - r->left, r->bottom - r->top, SWP_NOZORDER);
        clampAccessScroll(w);
        syncAccessButtons(w);
        return 0;
    }
    case WM_ERASEBKGND:
        return 1;
    case WM_PAINT:
        paintAccessWindow(w);
        return 0;
    case WM_DRAWITEM:
        paintAccessButton(*reinterpret_cast<DRAWITEMSTRUCT *>(b));
        return TRUE;
    case WM_TIMER:
        if (a == 1)
            accessBeginFetch();
        return 0;
    case WM_MOUSEWHEEL: {
        const int delta = GET_WHEEL_DELTA_WPARAM(a);
        const int steps = delta / WHEEL_DELTA;
        if (steps != 0) {
            dialogs.accessScroll -= steps * 54;
            clampAccessScroll(w);
            InvalidateRect(w, nullptr, FALSE);
        }
        return 0;
    }
    case WM_LBUTTONDOWN: {
        POINT pt{GET_X_LPARAM(b), GET_Y_LPARAM(b)};
        int kind = 0, index = -1;
        if (accessRowHit(w, pt, kind, index)) {
            dialogs.accessSelectedKind = kind;
            dialogs.accessSelected = index;
            syncAccessButtons(w);
            InvalidateRect(w, nullptr, FALSE);
        }
        return 0;
    }
    case WM_COMMAND: {
        const int id = LOWORD(a);
        const int code = HIWORD(a);
        if (code != BN_CLICKED)
            break;
        if (id == AccessClose) {
            if (!dialogs.accessActing)
                DestroyWindow(w);
            return 0;
        }
        if (id == AccessRefresh) {
            accessBeginFetch();
            return 0;
        }
        if (id == AccessApprove || id == AccessDeny || id == AccessRevoke || id == AccessRemove) {
            startAccessAction(id);
            return 0;
        }
        break;
    }
    case WM_CLOSE:
        if (dialogs.accessActing)
            return 0;
        DestroyWindow(w);
        return 0;
    case WM_DESTROY:
        KillTimer(w, 1);
        if (dialogs.accessWindow == w)
            dialogs.accessWindow = nullptr;
        dialogs.accessApproveBtn = nullptr;
        dialogs.accessDenyBtn = nullptr;
        dialogs.accessRevokeBtn = nullptr;
        dialogs.accessRemoveBtn = nullptr;
        dialogs.accessCloseBtn = nullptr;
        dialogs.accessRefreshBtn = nullptr;
        return 0;
    }
    return DefWindowProcW(w, msg, a, b);
}

void openAccessWindow() {
    if (dialogs.accessWindow && IsWindow(dialogs.accessWindow)) {
        SetForegroundWindow(dialogs.accessWindow);
        return;
    }
    RECT r{};
    if (mainWindow && IsWindow(mainWindow))
        GetWindowRect(mainWindow, &r);
    else
        SystemParametersInfoW(SPI_GETWORKAREA, 0, &r, 0);
    MONITORINFO mi{sizeof mi};
    GetMonitorInfoW(MonitorFromWindow(mainWindow ? mainWindow : GetForegroundWindow(), MONITOR_DEFAULTTONEAREST), &mi);
    const int availW = std::max(1L, mi.rcWork.right - mi.rcWork.left);
    const int availH = std::max(1L, mi.rcWork.bottom - mi.rcWork.top);
    const int w = std::min(px(680), availW - px(12));
    const int h = std::min(px(560), availH - px(12));
    const int x = std::clamp<int>((r.left + r.right - w) / 2, mi.rcWork.left, std::max<int>(mi.rcWork.left, mi.rcWork.right - w));
    const int y = std::clamp<int>((r.top + r.bottom - h) / 2, mi.rcWork.top, std::max<int>(mi.rcWork.top, mi.rcWork.bottom - h));

    dialogs.access = AccessSnapshot{};
    dialogs.accessLoaded = false;
    dialogs.accessError = false;
    dialogs.accessErrorText.clear();
    dialogs.accessSelectedKind = 0;
    dialogs.accessSelected = -1;
    dialogs.accessScroll = 0;
    dialogs.accessActing = false;

    const std::wstring title = T(tv::i18n::Key::AccessWindowTitle);
    HWND hwnd = CreateWindowExW(WS_EX_TOOLWINDOW, accessClass, title.c_str(),
                                WS_POPUP | WS_VISIBLE | WS_CLIPCHILDREN, x, y, w, h, mainWindow, nullptr,
                                GetModuleHandleW(nullptr), nullptr);
    if (!hwnd) {
        dialogs.accessWindow = nullptr;
        return;
    }
    dialogs.accessWindow = hwnd;
    accessBeginFetch();
}

} // namespace panel_ui
