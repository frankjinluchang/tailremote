#pragma once
#include "HttpClient.h"
#include "I18n.h"
#include "SettingsStore.h"
#include "Tailnet.h"
#include <windows.h>
#include "Json.h"
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>
#include <optional>
#include <memory>

namespace panel {
struct Peer {
    std::wstring name, dns, url;
    std::optional<int> latencyMs;
    std::string networkPath;
    std::string deviceType = "laptop";
    bool viewing = false;
    std::string id;
    bool available = true;
    bool canWake = false;
    std::string mac;
    std::string lastSeen;
    bool operator==(const Peer &) const = default;
};
struct DirectAddress {
    std::wstring label, url;
};
struct DirectTls {
    bool available = false;
    std::wstring certSha256, certSha256Display, shortCode, notAfter, notAfterLocal;
    std::wstring subject, issuer, certPath, certPem;
};
struct AccessPending {
    std::wstring id, code, login, name, peer, ip, userAgent;
    int64_t createdAt = 0;
    int64_t expiresAt = 0;
};
struct AccessDevice {
    std::wstring id, login, name, peer, ip, userAgent;
    int64_t createdAt = 0;
    int64_t lastSeen = 0;
    int activeSessions = 0;
    bool unattended = false;
};
struct AccessSnapshot {
    bool enabled = false;
    bool ok = true;
    std::string error;
    std::vector<AccessPending> pending;
    std::vector<AccessDevice> devices;
    bool selfEnrollActive = false;
    int64_t selfEnrollExpiresAt = 0;
};
struct Snapshot {
    std::wstring name, networkError, url;
    int displays = 0, connections = 0;
    bool reachable = false, login = false, remoteUnlock = false, writeFailed = false;
    bool directEnabled = false;
    int directPort = 7444;
    std::wstring directError;
    std::vector<DirectAddress> directAddresses;
    DirectTls directTls;
    std::string language = tv::i18n::detectSystemLanguage();
    std::string deviceType = tv::deviceType();
    std::string skippedUpdateVersion;
    std::string updateState = "idle";
    std::string updateCurrent, updateAvailable, updateNotes;
    double updateProgress = 0.0;
    std::vector<std::string> controllingPeerIds;
};
inline uint16_t apiPort() {
    static const uint16_t cached = []() -> uint16_t {
        wchar_t buf[16]{};
        DWORD n = GetEnvironmentVariableW(L"TAILREMOTE_PANEL_PORT", buf, ARRAYSIZE(buf));
        if (n > 0 && n < ARRAYSIZE(buf)) {
            wchar_t *end = nullptr;
            unsigned long v = wcstoul(buf, &end, 10);
            if (end && *end == L'\0' && v >= 1024 && v <= 65535)
                return static_cast<uint16_t>(v);
        }
        return 17581;
    }();
    return cached;
}
inline bool isIsolated() {
    return apiPort() != 17581;
}
inline std::wstring originHeader() {
    std::wstring hdr = L"Origin: http://127.0.0.1:" + std::to_wstring(apiPort()) + L"\r\n";
    if (const std::string localKey = tv::settings::readLocalKey(); !localKey.empty()) {
        hdr += tv::settings::kLocalKeyHeaderW;
        hdr += L": ";
        hdr += tv::i18n::toWide(localKey);
        hdr += L"\r\n";
    }
    return hdr;
}
inline std::wstring jsonHeaders() {
    return originHeader() + L"Content-Type: application/json\r\n";
}
inline bool serviceInstalled() {
    if (isIsolated())
        return false;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm)
        return false;
    SC_HANDLE svc = OpenServiceW(scm, L"TailRemote", SERVICE_QUERY_STATUS);
    bool ok = false;
    if (svc) {
        SERVICE_STATUS_PROCESS ssp{};
        DWORD needed = 0;
        ok = QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp),
                                  &needed) != FALSE;
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return ok;
}
inline std::wstring wide(const std::string &str) {
    return tv::i18n::toWide(str);
}
inline std::wstring formatTlsNotAfterLocal(const std::wstring &iso) {
    unsigned year = 0, month = 0, day = 0, hour = 0, minute = 0, second = 0;
    if (swscanf_s(iso.c_str(), L"%u-%u-%uT%u:%u:%uZ", &year, &month, &day, &hour, &minute, &second) != 6)
        return iso;
    SYSTEMTIME utc{};
    utc.wYear = static_cast<WORD>(year);
    utc.wMonth = static_cast<WORD>(month);
    utc.wDay = static_cast<WORD>(day);
    utc.wHour = static_cast<WORD>(hour);
    utc.wMinute = static_cast<WORD>(minute);
    utc.wSecond = static_cast<WORD>(second);
    FILETIME ft{}, local{};
    if (!SystemTimeToFileTime(&utc, &ft) || !FileTimeToLocalFileTime(&ft, &local)) return iso;
    SYSTEMTIME lst{};
    if (!FileTimeToSystemTime(&local, &lst)) return iso;
    wchar_t buf[64]{};
    swprintf_s(buf, ARRAYSIZE(buf), L"%04u-%02u-%02u %02u:%02u",
               lst.wYear, lst.wMonth, lst.wDay, lst.wHour, lst.wMinute);
    return buf;
}
inline tv::JsonDoc request(const tv::http::ClientConnection &connection, const wchar_t *path,
                           std::string body = {}, std::string *errOut = nullptr) {
    auto fail = [&](const char *msg) -> tv::JsonDoc {
        if (errOut) *errOut = msg;
        return {};
    };
    const std::wstring headers = jsonHeaders();
    tv::http::RequestOptions opts;
    opts.method = body.empty() ? L"GET" : L"POST";
    opts.path = path;
    opts.headers = headers.c_str();
    opts.body = body;
    opts.maxBytes = 2 * 1024 * 1024;
    auto resp = connection.send(opts);
    if (!resp.transportOk) return fail("host unavailable");
    if (resp.status != 200) return fail("host request failed");
    if (resp.truncated) return fail("invalid response");
    auto doc = tv::JsonDoc::parse(resp.body);
    if (!doc) return fail("invalid response");
    return doc;
}
inline Snapshot fetch(std::optional<bool> setting) {
    Snapshot s;
    s.writeFailed = setting.has_value();
    s.remoteUnlock = serviceInstalled();
    auto conn = tv::http::connectDirect(L"127.0.0.1", apiPort(), 2000, 2000, 2000, 4000);
    if (!conn)
        return s;
    if (setting) {
        auto body = tv::MutJsonDoc::object();
        body.root().set("launchAtLogin", *setting);
        if (request(conn, L"/api/settings", body.dump()))
            s.writeFailed = false;
    }
    auto statusDoc = request(conn, L"/api/status");
    if (!statusDoc)
        return s;
    auto status = statusDoc.root();
    s.skippedUpdateVersion = status.str("skippedUpdateVersion");
    s.name = wide(status.str("name"));
    if (auto dt = status.str("deviceType"); !dt.empty()) s.deviceType = std::move(dt);
    s.url = wide(status.str("url"));
    s.networkError = wide(status.str("networkError"));
    s.displays = int(status["displays"].size());
    s.connections = status.i32("connections", 0);
    status["sessions"].forEachArray([&](tv::JsonVal sess) {
        if (!sess.isObject()) return;
        auto pid = sess.str("peerId");
        if (!pid.empty()) s.controllingPeerIds.push_back(std::move(pid));
    });
    s.login = status.boolean("launchAtLogin", false);
    s.remoteUnlock = status.boolean("remoteUnlock", s.remoteUnlock);
    if (auto d = status["direct"]; d.isObject()) {
        s.directEnabled = d.boolean("enabled", false);
        s.directPort = d.i32("port", 7444);
        s.directError = wide(d.str("error"));
        d["addresses"].forEachArray([&](tv::JsonVal a) {
            if (!a.isObject()) return;
            s.directAddresses.push_back({
                wide(a.str("label")),
                wide(a.str("url")),
            });
        });
    }
    if (s.directEnabled) {
        auto tlsDoc = request(conn, L"/api/tls");
        if (tlsDoc) {
            auto tlsRoot = tlsDoc.root();
            auto tls = tlsRoot["tls"];
            if (tls.isObject()) {
                std::string certSha = tls.str("certSha256");
                if (certSha.empty()) certSha = tls.str("sha256");
                std::string display = tls.str("certSha256Display");
                if (display.empty()) display = tls.str("sha256Display");
                s.directTls.certSha256 = wide(certSha);
                s.directTls.certSha256Display = wide(display);
                s.directTls.shortCode = wide(tls.str("shortCode"));
                s.directTls.notAfter = wide(tls.str("notAfter"));
                s.directTls.notAfterLocal = formatTlsNotAfterLocal(s.directTls.notAfter);
                s.directTls.subject = wide(tls.str("subject"));
                s.directTls.issuer = wide(tls.str("issuer"));
                s.directTls.certPem = wide(tlsRoot.str("certPem"));
                s.directTls.certPath = wide(tlsRoot.str("certPath"));
                s.directTls.available = !s.directTls.certSha256.empty();
            }
        }
    }
    if (auto u = status["update"]; u.isObject()) {
        s.updateCurrent = u.str("current");
        s.updateState = u.str("state", "idle");
        s.updateAvailable = u.str("available");
        s.updateNotes = u.str("notes");
        s.updateProgress = u.num("progress", 0.0);
    }
    s.reachable = true;
    return s;
}

inline bool isValidAccessId(const std::wstring &id) {
    if (id.empty() || id.size() > 64)
        return false;
    for (wchar_t c : id) {
        const bool ok = (c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'z') ||
                        (c >= L'A' && c <= L'Z') || c == L'-' || c == L'_';
        if (!ok)
            return false;
    }
    return true;
}

inline AccessSnapshot fetchAccess(std::string *errOut = nullptr) {
    AccessSnapshot out;
    auto fail = [&](const char *msg) {
        if (errOut) *errOut = msg;
        out.ok = false;
        out.error = msg ? msg : "";
        return out;
    };
    auto conn = tv::http::connectDirect(L"127.0.0.1", apiPort(), 2000, 2000, 2000, 4000);
    if (!conn)
        return fail("host unavailable");
    std::string err;
    auto doc = request(conn, L"/api/access", {}, &err);
    if (!doc)
        return fail(err.empty() ? "host request failed" : err.c_str());
    auto root = doc.root();
    out.enabled = root.boolean("enabled", false);
    root["pending"].forEachArray([&](tv::JsonVal p) {
        if (!p.isObject())
            return;
        AccessPending item;
        item.id = wide(p.str("id"));
        item.code = wide(p.str("code"));
        item.login = wide(p.str("login"));
        item.name = wide(p.str("name"));
        item.peer = wide(p.str("peer"));
        item.ip = wide(p.str("ip"));
        item.userAgent = wide(p.str("userAgent"));
        item.createdAt = p.i64("createdAt", 0);
        item.expiresAt = p.i64("expiresAt", 0);
        if (isValidAccessId(item.id))
            out.pending.push_back(std::move(item));
    });
    root["devices"].forEachArray([&](tv::JsonVal d) {
        if (!d.isObject())
            return;
        AccessDevice item;
        item.id = wide(d.str("id"));
        item.login = wide(d.str("login"));
        item.name = wide(d.str("name"));
        item.peer = wide(d.str("peer"));
        item.ip = wide(d.str("ip"));
        item.userAgent = wide(d.str("userAgent"));
        item.createdAt = d.i64("createdAt", 0);
        item.lastSeen = d.i64("lastSeen", 0);
        item.activeSessions = d.i32("activeSessions", 0);
        item.unattended = d.boolean("unattended", false);
        if (isValidAccessId(item.id))
            out.devices.push_back(std::move(item));
    });
    if (auto se = root["selfEnroll"]; se.isObject()) {
        out.selfEnrollActive = se.boolean("active", false);
        out.selfEnrollExpiresAt = se.i64("expiresAt", 0);
    }
    return out;
}

// POSTs an approval action with a non-empty JSON body (the shared request()
// helper selects GET when the body is empty).
inline bool accessAction(const std::wstring &path, std::string *errOut = nullptr) {
    auto fail = [&](const std::string &msg) {
        if (errOut) *errOut = msg;
        return false;
    };
    const std::wstring headers = jsonHeaders();
    tv::http::RequestOptions opts;
    opts.method = L"POST";
    opts.path = path.c_str();
    opts.headers = headers.c_str();
    opts.body = "{}";
    opts.maxBytes = 32768;
    auto resp = tv::http::requestDirect(L"127.0.0.1", apiPort(), opts, 2000, 2000, 2000, 4000);
    if (!resp.transportOk)
        return fail("host unavailable");
    auto doc = tv::JsonDoc::parse(resp.body);
    if (resp.status == 200 && doc && doc.isObject() && doc.root().boolean("ok", false))
        return true;
    std::string err = doc && doc.isObject() ? doc.root().str("error") : "";
    return fail(err.empty() ? "host request failed" : err);
}
inline bool isValidAccessEnrollUrl(const std::wstring &url) {
    return url == L"http://127.0.0.1:" + std::to_wstring(apiPort()) + L"/enroll";
}
inline bool accessSelfEnroll(bool cancel, std::wstring &openUrlOut, std::string *errOut = nullptr) {
    openUrlOut.clear();
    auto fail = [&](const std::string &msg) {
        if (errOut) *errOut = msg;
        return false;
    };
    const std::wstring headers = jsonHeaders();
    const std::wstring path = cancel ? L"/api/access/self-enroll/cancel"
                                     : L"/api/access/self-enroll/start";
    tv::http::RequestOptions opts;
    opts.method = L"POST";
    opts.path = path.c_str();
    opts.headers = headers.c_str();
    opts.body = "{}";
    opts.maxBytes = 32768;
    auto resp = tv::http::requestDirect(L"127.0.0.1", apiPort(), opts, 2000, 2000, 2000, 4000);
    if (!resp.transportOk)
        return fail("host unavailable");
    auto doc = tv::JsonDoc::parse(resp.body);
    if (resp.status != 200 || !doc || !doc.isObject())
        return fail(doc && doc.isObject() ? doc.root().str("error") : "host request failed");
    if (cancel) {
        if (doc.root().boolean("ok", false)) return true;
        std::string err = doc.root().str("error");
        return fail(err.empty() ? "host request failed" : err);
    }
    const std::wstring url = wide(doc.root().str("url"));
    if (!isValidAccessEnrollUrl(url))
        return fail("invalid enrollment URL");
    openUrlOut = url;
    return true;
}
inline bool postSettings(const std::string &payload) {
    auto conn = tv::http::connectDirect(L"127.0.0.1", apiPort(), 2000, 2000, 2000, 4000);
    return conn && static_cast<bool>(request(conn, L"/api/settings", payload));
}
inline std::optional<std::wstring> updateDirect(const std::string &payload) {
    auto conn = tv::http::connectDirect(L"127.0.0.1", apiPort(), 2000, 2000, 2000, 4000);
    if (!conn) return L"Host unavailable";
    std::string err;
    if (!request(conn, L"/api/direct", payload, &err))
        return wide(err.empty() ? "host request failed" : err);
    return std::nullopt;
}
inline std::optional<tv::JsonDoc> fetchHostUpdateState() {
    auto conn = tv::http::connectDirect(L"127.0.0.1", apiPort(), 1500, 1500, 1500, 3000);
    if (!conn) return std::nullopt;
    auto doc = request(conn, L"/api/status");
    if (!doc) return std::nullopt;
    return doc;
}
inline std::optional<tv::JsonDoc> requestHostUpdateCheck(bool manual, bool &hostReachable) {
    hostReachable = false;
    auto conn = tv::http::connectDirect(L"127.0.0.1", apiPort(), 2000, 2000, 5000, 20000);
    if (!conn) return std::nullopt;
    auto body = tv::MutJsonDoc::object();
    body.root().set("manual", manual);
    std::string err;
    auto doc = request(conn, L"/api/update/check", body.dump(), &err);
    if (!doc) {
        if (err != "host unavailable") hostReachable = true;
        return std::nullopt;
    }
    hostReachable = true;
    return doc;
}
inline std::optional<tv::JsonDoc> startHostUpdateInstall(bool relaunchPanel, DWORD panelPid, bool &hostReachable) {
    hostReachable = false;
    auto conn = tv::http::connectDirect(L"127.0.0.1", apiPort(), 2000, 2000, 5000, 20000);
    if (!conn) return std::nullopt;
    auto body = tv::MutJsonDoc::object();
    body.root()
        .set("manual", true)
        .set("relaunchPanel", relaunchPanel)
        .set("panelPid", static_cast<uint64_t>(panelPid));
    std::string err;
    auto doc = request(conn, L"/api/update/install", body.dump(), &err);
    if (!doc) {
        if (err != "host unavailable") hostReachable = true;
        return std::nullopt;
    }
    hostReachable = true;
    return doc;
}
inline std::optional<std::vector<Peer>> discover(bool refresh = false) {
    const wchar_t *path = refresh ? L"/api/peers?refresh=1" : L"/api/peers";
    const std::wstring headers = originHeader();
    tv::http::RequestOptions opts;
    opts.method = L"GET";
    opts.path = path;
    opts.headers = headers.c_str();
    opts.maxBytes = 2 * 1024 * 1024;
    auto resp = tv::http::requestDirect(L"127.0.0.1", apiPort(), opts, 2000, 2000, 2000, 30000);
    if (!resp.transportOk || resp.truncated || resp.status != 200)
        return {};
    auto peersDoc = tv::JsonDoc::parse(resp.body);
    if (!peersDoc)
        return {};
    std::vector<Peer> out;
    peersDoc.root().forEachArray([&](tv::JsonVal p) {
        auto dns = wide(p.str("dns"));
        auto idStr = p.str("id");
        if (dns.empty() && idStr.empty())
            return;
        if (!dns.empty() &&
            dns.find_first_not_of(L"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-.") !=
                dns.npos)
            return;
        std::optional<int> latencyMs;
        if (auto lat = p["latencyMs"]; lat.isInt()) latencyMs = lat.i32();
        auto urlStr = p.str("url");
        std::wstring url = urlStr.empty() ? (dns.empty() ? std::wstring() : (L"https://" + dns + L":7443")) : wide(urlStr);
        std::string dtype = p.str("deviceType", "laptop") == "desktop" ? "desktop" : "laptop";
        bool viewing = p.boolean("viewing", false);
        bool available = p.boolean("available", true);
        bool canWake = p.boolean("canWake", false);
        std::string mac = p.str("mac");
        std::string lastSeen = p.str("lastSeen");
        out.push_back({wide(p.str("name", p.str("dns"))), dns, std::move(url), latencyMs, p.str("networkPath"),
                       std::move(dtype), viewing, std::move(idStr), available, canWake, std::move(mac), std::move(lastSeen)});
    });
    return out;
}
struct WakeCallResult {
    bool ok = false;
    std::string via;
    std::string error;
};
inline WakeCallResult wakePeer(const std::string &peerKey) {
    WakeCallResult res;
    auto bodyDoc = tv::MutJsonDoc::object();
    bodyDoc.root().set("peer", peerKey);
    std::string body = bodyDoc.dump();
    const std::wstring headers = jsonHeaders();
    tv::http::RequestOptions opts;
    opts.method = L"POST";
    opts.path = L"/api/wake";
    opts.headers = headers.c_str();
    opts.body = body;
    opts.maxBytes = 32768;
    auto resp = tv::http::requestDirect(L"127.0.0.1", apiPort(), opts, 2000, 2000, 3000, 12000);
    if (!resp.transportOk) {
        res.error = "TailRemote host did not respond.";
        return res;
    }
    auto doc = tv::JsonDoc::parse(resp.body);
    if (resp.status == 200 && doc.isObject() && doc.root().boolean("ok", false)) {
        res.ok = true;
        res.via = doc.root().str("via");
        return res;
    }
    res.error = doc.isObject() ? doc.root().str("error") : "";
    if (res.error.empty()) res.error = "Could not send Wake-on-LAN packet.";
    return res;
}
} // namespace panel
