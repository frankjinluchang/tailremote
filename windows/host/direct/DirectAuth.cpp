#include <winsock2.h>
#include "HostInternal.h"
#include "SettingsStore.h"
#include "PairTray.h"
#include "WinFs.h"
#include <bcrypt.h>
#include <mbedtls/sha256.h>
#include <wtsapi32.h>
#include <algorithm>
#include <cctype>
#include <chrono>
#include <ctime>

namespace tv {
bool canPrompt(uint32_t pid) {
    DWORD session = 0;
    if (!ProcessIdToSessionId(pid, &session) || !session || session != WTSGetActiveConsoleSessionId())
        return false;
    WTSINFOEXW* info = nullptr;
    DWORD bytes = 0;
    if (!WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, session, WTSSessionInfoEx,
                                     reinterpret_cast<LPWSTR*>(&info), &bytes)) return false;
    bool ok = bytes >= sizeof(WTSINFOEXW) && info->Level == 1 &&
              info->Data.WTSInfoExLevel1.SessionState == WTSActive &&
              info->Data.WTSInfoExLevel1.SessionFlags == WTS_SESSIONSTATE_UNLOCK;
    WTSFreeMemory(info);
    return ok;
}
}

namespace tv::host_detail {
using Clock = DirectAuth::Clock;
using namespace std::chrono_literals;
namespace {
constexpr size_t kMaxTrackedAuthPeers = 256;
constexpr size_t kMaxDeniedSources = 64;

std::string toLowerCopy(std::string s) {
    for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

bool constantTimeEqualText(std::string_view a, std::string_view b) {
    if (a.empty() || a.size() != b.size()) return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < a.size(); ++i)
        diff |= static_cast<unsigned char>(a[i]) ^ static_cast<unsigned char>(b[i]);
    return diff == 0;
}

std::string digest(std::string_view s) {
    unsigned char bytes[32];
    if (mbedtls_sha256(reinterpret_cast<const unsigned char*>(s.data()), s.size(), bytes, 0)) return {};
    constexpr char hex[] = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (auto b : bytes) {
        out += hex[b >> 4];
        out += hex[b & 15];
    }
    return out;
}

bool extractSessionCookie(const Req& req, std::string& out) {
    if (!req.has_header("Cookie")) return false;
    std::string header = req.get_header_value("Cookie");
    size_t pos = 0;
    while (pos <= header.size()) {
        size_t semi = header.find(';', pos);
        std::string part = header.substr(pos, semi == std::string::npos ? std::string::npos : semi - pos);
        part.erase(0, part.find_first_not_of(" \t"));
        auto eq = part.find('=');
        if (eq != std::string::npos && part.substr(0, eq) == "tr_sess") {
            out = part.substr(eq + 1);
            return true;
        }
        if (semi == std::string::npos) break;
        pos = semi + 1;
    }
    return false;
}

std::string sessionCookieHeader(const std::string& cookie) {
    return "tr_sess=" + cookie + "; Path=/; HttpOnly; SameSite=Strict; Secure; Max-Age=" +
           std::to_string(kAuthCookieMaxAge);
}

std::string clearSessionCookieHeader() {
    return "tr_sess=; Path=/; HttpOnly; SameSite=Strict; Secure; Max-Age=0";
}

void replyAuthError(Res& res, std::string_view msg, int status, int retryAfter = 0,
                    bool clearCookie = false) {
    if (retryAfter > 0) res.set_header("Retry-After", std::to_string(retryAfter));
    if (clearCookie) res.set_header("Set-Cookie", clearSessionCookieHeader());
    res.set_header("Cache-Control", "no-store");
    auto doc = MutJsonDoc::object();
    doc.root().set("error", msg).set("authRequired", true);
    if (status == 401) doc.root().set("approvalRequired", true);
    reply(res, doc, status);
}

void replyDenied(Res& res, bool clearCookie = false) {
    if (clearCookie) res.set_header("Set-Cookie", clearSessionCookieHeader());
    res.set_header("Cache-Control", "no-store");
    auto doc = MutJsonDoc::object();
    doc.root().set("error", "Denied.").set("denied", true);
    reply(res, doc, 403);
}

bool originMatches(const std::string& actual, const std::string& expected) {
    return !actual.empty() && toLowerCopy(actual) == toLowerCopy(expected);
}

int rateLimitRetryAfterLocked(AuthFailures& authFailures, const std::string& key,
                              Clock::time_point now, size_t maxAllowed) {
    constexpr auto kWindow = std::chrono::seconds(60);
    auto it = authFailures.byPeer.find(key);
    if (it == authFailures.byPeer.end()) return 0;
    std::erase_if(it->second, [&](const auto& t) { return now - t >= kWindow; });
    if (it->second.empty()) {
        authFailures.byPeer.erase(it);
        return 0;
    }
    if (it->second.size() < maxAllowed) return 0;
    const auto oldest = it->second.front();
    auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(now - oldest).count();
    long long remSec = (60000 - elapsedMs + 999) / 1000;
    if (remSec < 1) remSec = 1;
    if (remSec > 60) remSec = 60;
    return static_cast<int>(remSec);
}

void recordRateEventLocked(AuthFailures& authFailures, const std::string& key,
                           Clock::time_point now) {
    constexpr auto kWindow = std::chrono::seconds(60);
    auto it = authFailures.byPeer.find(key);
    if (it == authFailures.byPeer.end() && authFailures.byPeer.size() >= kMaxTrackedAuthPeers) {
        for (auto cur = authFailures.byPeer.begin(); cur != authFailures.byPeer.end();) {
            std::erase_if(cur->second, [&](const auto& t) { return now - t >= kWindow; });
            if (cur->second.empty()) cur = authFailures.byPeer.erase(cur);
            else ++cur;
        }
        if (authFailures.byPeer.size() >= kMaxTrackedAuthPeers) {
            auto oldestIt = authFailures.byPeer.begin();
            for (auto cur = authFailures.byPeer.begin(); cur != authFailures.byPeer.end(); ++cur) {
                if (cur->second.back() < oldestIt->second.back()) oldestIt = cur;
            }
            authFailures.byPeer.erase(oldestIt);
        }
    }
    auto& list = authFailures.byPeer[key];
    std::erase_if(list, [&](const auto& t) { return now - t >= kWindow; });
    list.push_back(now);
}

void clearRateEventsLocked(AuthFailures& authFailures, const std::string& key) {
    authFailures.byPeer.erase(key);
}

std::string rateKey(AuthTransport transport, const std::string& ip) {
    return std::string(authTransportName(transport)) + "|" + ip;
}

int64_t epochNowSec() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch()).count();
}

bool isDeniedLocked(const HostState& state, AuthTransport transport, const std::string& ip) {
    for (const auto& entry : state.auth.denied) {
        if (entry.transport == transport && entry.ip == ip) return true;
    }
    return false;
}

bool validDeniedIP(std::string_view ip) {
    if (ip.empty() || ip.size() >= 64) return false;
    for (unsigned char c : ip) {
        if (c < 0x20 || c == 0x7f) return false;
    }
    return true;
}

bool addDeniedLocked(HostState& state, AuthTransport transport, const std::string& ip) {
    for (const auto& entry : state.auth.denied) {
        if (entry.transport == transport && entry.ip == ip) return false;
    }
    if (state.auth.denied.size() < kMaxDeniedSources) {
        state.auth.denied.push_back({transport, ip});
        return true;
    }
    return false;
}

// Records a denial only after the updated deny list is persisted. A write
// failure leaves the pending request undecided and the in-memory list intact.
bool denyPendingLocked(HostState& state, DirectAuth::Pending& pending) {
    const bool added = addDeniedLocked(state, pending.transport, pending.ip);
    if (added && !state.auth.saveDenied()) {
        if (!state.auth.denied.empty()) state.auth.denied.pop_back();
        return false;
    }
    pending.decision = DirectAuth::Decision::Deny;
    return true;
}

int transportRank(AuthTransport transport) {
    return transport == AuthTransport::Serve ? 0 : 1;
}

// Callers must hold state.mutex. The returned copy orders serve rows before
// direct rows, then by source address, matching the admin GET /api/access contract.
std::vector<AuthDenied> listDeniedLocked(const HostState& state) {
    std::vector<AuthDenied> out = state.auth.denied;
    std::sort(out.begin(), out.end(), [](const AuthDenied& a, const AuthDenied& b) {
        const int ra = transportRank(a.transport);
        const int rb = transportRank(b.transport);
        if (ra != rb) return ra < rb;
        return a.ip < b.ip;
    });
    return out;
}

// Validates user-visible labels: trimmed, non-empty, bounded UTF-8 with no
// control characters. Pairing display labels also replace quotes so the tray
// and panel cannot be confused by embedded delimiters.
bool validateLabel(std::string_view raw, size_t maxBytes, std::string& out, bool sanitizeQuotes) {
    out.clear();
    size_t start = 0, end = raw.size();
    while (start < end && (raw[start] == ' ' || raw[start] == '\t' || raw[start] == '\r' || raw[start] == '\n')) ++start;
    while (end > start && (raw[end - 1] == ' ' || raw[end - 1] == '\t' || raw[end - 1] == '\r' || raw[end - 1] == '\n')) --end;
    if (start >= end || end - start > maxBytes) return false;
    size_t i = start;
    while (i < end) {
        const unsigned char c = static_cast<unsigned char>(raw[i]);
        if (c < 0x80) {
            if (c < 0x20 || c == 0x7f) return false;
            ++i;
            continue;
        }
        size_t need = 0;
        uint32_t cp = 0;
        if (c >= 0xC2 && c <= 0xDF) { need = 1; cp = c & 0x1Fu; }
        else if (c >= 0xE0 && c <= 0xEF) { need = 2; cp = c & 0x0Fu; }
        else if (c >= 0xF0 && c <= 0xF4) { need = 3; cp = c & 0x07u; }
        else return false;
        if (i + need >= end) return false;
        for (size_t k = 1; k <= need; ++k) {
            const unsigned char cc = static_cast<unsigned char>(raw[i + k]);
            if ((cc & 0xC0) != 0x80) return false;
            cp = (cp << 6) | static_cast<uint32_t>(cc & 0x3F);
        }
        if ((need == 1 && cp < 0x80) || (need == 2 && cp < 0x800) ||
            (need == 3 && cp < 0x10000) || cp > 0x10FFFF ||
            (cp >= 0xD800 && cp <= 0xDFFF) ||
            (cp >= 0x80 && cp <= 0x9F) || cp == 0x2028 || cp == 0x2029) return false;
        i += need + 1;
    }
    out.assign(raw.substr(start, end - start));
    if (sanitizeQuotes) {
        for (auto& c : out) if (c == '"') c = '\'';
    }
    return true;
}

std::string randomCodeLocked(const DirectAuth& auth) {
    static constexpr char kAlphabet[] = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    for (int attempt = 0; attempt < 32; ++attempt) {
        unsigned char bytes[6];
        if (BCryptGenRandom(nullptr, bytes, sizeof(bytes), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
            return {};
        std::string code;
        code.reserve(6);
        for (unsigned char b : bytes) code.push_back(kAlphabet[b % (sizeof(kAlphabet) - 1)]);
        bool used = false;
        for (const auto& p : auth.pending) {
            if (p.decision == DirectAuth::Decision::Pending && p.code == code) { used = true; break; }
        }
        if (!used) return code;
    }
    return {};
}

void wipeString(std::string& s) {
    if (!s.empty()) SecureZeroMemory(s.data(), s.size());
    s.clear();
}

DirectAuth::Credential* findDeviceByIdLocked(DirectAuth& auth, const std::string& id) {
    for (auto& c : auth.trusted) if (constantTimeEqualText(c.id, id)) return &c;
    return nullptr;
}

DirectAuth::Credential* findDeviceByBrowserDigestLocked(DirectAuth& auth, const std::string& digestHex) {
    for (auto& c : auth.trusted) {
        if (!c.browserDigest.empty() && c.secure &&
            constantTimeEqualText(c.browserDigest, digestHex)) return &c;
    }
    return nullptr;
}

size_t countDevicesLocked(const DirectAuth& auth) {
    return auth.trusted.size();
}

int countPendingLocked(const DirectAuth& auth, bool includeTombstones = true) {
    int count = 0;
    for (const auto& p : auth.pending) {
        if (includeTombstones || p.decision == DirectAuth::Decision::Pending) ++count;
    }
    return count;
}

int countPendingForIpLocked(const DirectAuth& auth, AuthTransport transport, const std::string& ip) {
    int count = 0;
    for (const auto& p : auth.pending) {
        if (p.transport == transport && p.ip == ip) ++count;
    }
    return count;
}

void ensureGrantCapacityLocked(DirectAuth& auth) {
    if (auth.grants.size() < size_t(kAuthMaxGrants)) return;
    if (!auth.grants.empty()) auth.grants.erase(auth.grants.begin());
}

void touchDeviceLocked(HostState& state, DirectAuth::Credential& device) {
    const int64_t now = epochNowSec();
    device.lastSeen = now;
    if (now - device.lastSeenPersisted >= 60) {
        device.lastSeenPersisted = now;
        (void)state.auth.save();
    }
}

DirectAuth::Pending* findPendingByIdLocked(DirectAuth& auth, const std::string& request) {
    for (auto& p : auth.pending) if (constantTimeEqualText(p.request, request)) return &p;
    return nullptr;
}

void wipePending(DirectAuth::Pending& p) {
    wipeString(p.cookie);
    wipeString(p.secret);
}

// Callers must hold state.mutex. Removing a blocked source clears its
// persisted deny entry and any stale deny tombstones for that source. Approved
// devices, grants, cookies and other pending rows are untouched. Returns 0 on
// success, 404 when absent and 500 when the updated deny list cannot be saved.
int removeDeniedLocked(HostState& state, AuthTransport transport, const std::string& ip) {
    auto& denied = state.auth.denied;
    auto deniedIt = std::find_if(denied.begin(), denied.end(), [&](const AuthDenied& entry) {
        return entry.transport == transport && entry.ip == ip;
    });
    if (deniedIt == denied.end()) return 404;
    const auto savedOffset = deniedIt - denied.begin();
    const AuthDenied savedEntry = *deniedIt;
    denied.erase(deniedIt);
    if (!state.auth.saveDenied()) {
        denied.insert(denied.begin() + savedOffset, savedEntry);
        return 500;
    }
    auto& pending = state.auth.pending;
    for (auto it = pending.begin(); it != pending.end();) {
        auto& p = *it;
        if (p.decision == DirectAuth::Decision::Deny && p.transport == transport && p.ip == ip) {
            wipePending(p);
            it = pending.erase(it);
        } else {
            ++it;
        }
    }
    return 0;
}

void removePendingAtLocked(HostState& state, size_t index) {
    if (index >= state.auth.pending.size()) return;
    auto& p = state.auth.pending[index];
    if (p.decision == DirectAuth::Decision::Persistent && !p.deviceId.empty()) {
        auto& trusted = state.auth.trusted;
        auto it = std::find_if(trusted.begin(), trusted.end(),
                               [&](const auto& c) { return c.id == p.deviceId; });
        if (it != trusted.end()) {
            trusted.erase(it);
            (void)state.auth.save();
        }
    }
    wipePending(p);
    state.auth.pending.erase(state.auth.pending.begin() + index);
}

void reapLocked(HostState& state) {
    const auto now = Clock::now();
    for (size_t i = 0; i < state.auth.pending.size();) {
        if (state.auth.pending[i].expiry <= now) removePendingAtLocked(state, i);
        else ++i;
    }
}

bool sourceSecure(AuthTransport transport, const Req& r) {
    // Tailscale Serve terminates TLS in front of the loopback backend; the
    // Windows main listener therefore sees plaintext HTTP for Serve requests.
    return transport == AuthTransport::Serve || r.isTls;
}

std::string sourceIp(const Req& r, AuthTransport transport) {
    return transport == AuthTransport::Direct ? directPeerIP(r) : peerIP(r);
}

bool isAuthRoute(const Req& r) {
    if (r.method == "GET" && r.path == "/api/auth-info") return true;
    return r.method == "POST" &&
           (r.path == "/api/auth" || r.path == "/api/pair-request" || r.path == "/api/pair-result");
}

bool isDirectAdminPath(std::string_view path) {
    return path == "/api/settings" || path == "/api/peers" || path == "/api/direct" ||
           path.starts_with("/api/direct/") || path == "/api/pair-prompt" ||
           path == "/api/update/check" || path == "/api/access" ||
           path.starts_with("/api/access/");
}

void sendNoStoreJson(Res& res, const MutJsonDoc& doc, int status) {
    res.set_header("Cache-Control", "no-store");
    reply(res, doc, status);
}

void sendNoStoreEmpty(Res& res, int status) {
    res.set_header("Cache-Control", "no-store");
    replyEmpty(res, status);
}

const DirectAuth::Pending* promptCandidateLocked(const HostState& state, Clock::time_point now) {
    for (const auto& p : state.auth.pending) {
        if (p.decision == DirectAuth::Decision::Pending && !p.promptDismissed && p.expiry > now)
            return &p;
    }
    return nullptr;
}

int approvePendingLocked(HostState& state, DirectAuth::Pending& p) {
    if (countDevicesLocked(state.auth) >= size_t(kAuthMaxDevices)) return 1;
    auto id = settings::generateLocalKey();
    auto cookie = settings::generateLocalKey();
    const bool native = p.platform != "web" && p.secure;
    auto secret = native ? settings::generateLocalKey() : std::string{};
    if (!settings::isValidLocalKey(id) || !settings::isValidLocalKey(cookie) ||
        (native && !settings::isValidLocalKey(secret))) return 2;
    DirectAuth::Credential device;
    device.id = id;
    device.name = p.name;
    device.platform = p.platform;
    device.digest = native ? digest(secret) : std::string{};
    device.browserDigest = digest(cookie);
    device.transport = authTransportName(p.transport);
    device.ip = p.ip;
    device.login = p.login;
    device.createdAt = epochNowSec();
    device.lastSeen = 0;
    device.unattended = false;
    device.secure = true;
    device.legacyCookie = false;
    if (device.digest.empty() && native || device.browserDigest.empty()) {
        wipeString(secret);
        wipeString(cookie);
        return 2;
    }
    const size_t oldSize = state.auth.trusted.size();
    state.auth.trusted.push_back(device);
    if (!state.auth.save()) {
        state.auth.trusted.resize(oldSize);
        wipeString(secret);
        wipeString(cookie);
        return 2;
    }
    p.decision = DirectAuth::Decision::Persistent;
    p.deviceId = std::move(id);
    wipeString(p.cookie);
    wipeString(p.secret);
    p.cookie = std::move(cookie);
    p.secret = std::move(secret);
    return 0;
}

bool issueSessionLocked(HostState& state, const Req& r, Res& res, AuthTransport transport,
                        const std::string& credentialId,
                        const std::string& cookieIn = {}) {
    std::string cookie = cookieIn.empty() ? settings::generateLocalKey() : cookieIn;
    if (!settings::isValidLocalKey(cookie)) return false;
    const auto key = digest(cookie);
    if (key.empty()) return false;
    ensureGrantCapacityLocked(state.auth);
    DirectAuth::Grant grant;
    grant.credentialId = credentialId;
    grant.transport = transport;
    grant.ip = sourceIp(r, transport);
    grant.secure = true;
    state.auth.grants[key] = std::move(grant);
    res.set_header("Set-Cookie", sessionCookieHeader(cookie));
    return true;
}

bool authenticateCookieLocked(HostState& state, Req& r, AuthTransport transport,
                              bool& invalidCookie) {
    invalidCookie = false;
    std::string cookie;
    if (!extractSessionCookie(r, cookie)) return false;
    invalidCookie = true;
    if (!settings::isValidLocalKey(cookie)) return false;
    const auto key = digest(cookie);
    if (key.empty()) return false;
    const bool secure = sourceSecure(transport, r);
    std::string matchedOwner;
    for (const auto& [owner, grant] : state.auth.grants) {
        if (grant.transport == transport && constantTimeEqualText(owner, key)) {
            matchedOwner = owner;
            break;
        }
    }
    if (!matchedOwner.empty()) {
        auto it = state.auth.grants.find(matchedOwner);
        if (it == state.auth.grants.end()) return false;
        auto& grant = it->second;
        if (grant.secure && !secure) return false;
        if (!grant.credentialId.empty()) {
            DirectAuth::Credential* device = findDeviceByIdLocked(state.auth, grant.credentialId);
            if (!device) {
                state.auth.grants.erase(it);
                return false;
            }
            touchDeviceLocked(state, *device);
        }
        r.authorizationId = matchedOwner;
        invalidCookie = false;
        return true;
    }
    if (!secure) return false;
    DirectAuth::Credential* device = findDeviceByBrowserDigestLocked(state.auth, key);
    if (!device) return false;
    ensureGrantCapacityLocked(state.auth);
    DirectAuth::Grant grant;
    grant.credentialId = device->id;
    grant.transport = transport;
    grant.ip = sourceIp(r, transport);
    grant.secure = true;
    state.auth.grants[key] = std::move(grant);
    touchDeviceLocked(state, *device);
    r.authorizationId = key;
    invalidCookie = false;
    return true;
}

int revokeDeviceLocked(HostState& state, const std::string& id, size_t& sessionsClosed) {
    auto& auth = state.auth;
    auto it = std::find_if(auth.trusted.begin(), auth.trusted.end(),
                           [&](const auto& c) { return c.id == id; });
    if (it == auth.trusted.end()) return 404;
    const auto old = *it;
    auth.trusted.erase(it);
    if (!auth.save()) {
        auth.trusted.push_back(old);
        return 500;
    }
    std::vector<std::string> owners;
    for (auto git = auth.grants.begin(); git != auth.grants.end();) {
        if (git->second.credentialId == id) {
            owners.push_back(git->first);
            git = auth.grants.erase(git);
        } else {
            ++git;
        }
    }
    for (size_t i = 0; i < auth.pending.size();) {
        if (auth.pending[i].deviceId == id) {
            wipePending(auth.pending[i]);
            auth.pending.erase(auth.pending.begin() + i);
        } else {
            ++i;
        }
    }
    for (auto sit = state.sessions.begin(); sit != state.sessions.end();) {
        if (std::find(owners.begin(), owners.end(), sit->second.owner) != owners.end()) {
            sit = state.endSession(sit);
            ++sessionsClosed;
        } else {
            ++sit;
        }
    }
    return 200;
}

bool localAdminAllowed(HostState& state, const Req& r, Res& res) {
    (void)state;
    // The admin listener is the only authority. Host, Origin, proxy headers,
    // and the retired local key are deliberately ignored here.
    if (r.channel != http::Channel::AdminSocket) {
        replyError(res, "Local access required.", 403);
        return false;
    }
    return true;
}

bool adminBodyAllowed(const Req& r, Res& res, size_t limit = 4096) {
    if (!checkBodyLimit(r, res)) return false;
    if (r.contentLength > limit) {
        replyError(res, "Request body too large", 413);
        return false;
    }
    return true;
}

bool strictObjectKeys(JsonVal value, std::initializer_list<const char*> allowed) {
    if (!value.isObject()) return false;
    bool ok = true;
    value.forEachObject([&](std::string_view key, JsonVal) {
        bool found = false;
        for (const char* name : allowed) if (key == name) { found = true; break; }
        if (!found) ok = false;
    });
    return ok;
}

void loadDeniedFile(const std::wstring& path, std::vector<AuthDenied>& out) {
    // The deny list has its own store so a damaged deny file can never stop
    // approved devices from loading. Invalid rows are ignored individually.
    out.clear();
    std::string data;
    if (!settings::readPrivateFile(path, data) || data.empty()) return;
    auto doc = JsonDoc::parse(data);
    if (!doc.isArray()) return;
    doc.root().forEachArray([&](JsonVal row) {
        if (out.size() >= kMaxDeniedSources) return;
        if (!strictObjectKeys(row, {"ip", "transport"})) return;
        if (!row["ip"].isString() || !row["transport"].isString()) return;
        const std::string ip = row.str("ip");
        const std::string transport = row.str("transport");
        if (!validDeniedIP(ip)) return;
        AuthTransport kind = AuthTransport::Serve;
        if (transport == "serve") kind = AuthTransport::Serve;
        else if (transport == "direct") kind = AuthTransport::Direct;
        else return;
        for (const auto& entry : out) {
            if (entry.transport == kind && entry.ip == ip) return;
        }
        out.push_back({kind, ip});
    });
}
} // namespace

std::string directPeerIP(const Req& req) {
    const auto& ip = req.remote_addr;
    return ip.starts_with("::ffff:") ? ip.substr(7) : ip;
}

bool DirectAuth::load(const std::wstring& dir) {
    credentialsPath = fs::join(dir, L"trusted.json");
    deniedPath = fs::join(dir, L"denied.json");
    trusted.clear();
    pending.clear();
    denied.clear();
    grants.clear();
    bool ok = true;
    std::string data;
    if (!settings::readPrivateFile(credentialsPath, data)) {
        ok = false;
    } else if (!data.empty()) {
        auto doc = JsonDoc::parse(data);
        if (!doc.isArray()) {
            ok = false;
        } else {
            std::vector<Credential> rows;
            bool valid = true;
            size_t count = 0;
            doc.root().forEachArray([&](JsonVal row) {
                ++count;
                if (!row.isObject() || row.i32("v", 0) != 2) { valid = false; return; }
                auto id = row.str("id");
                auto digestHex = row.str("digest");
                auto cookieDigest = row.str("cookieDigest");
                auto browserDigest = row.str("browserDigest");
                if (!settings::isValidLocalKey(id)) { valid = false; return; }
                if (!digestHex.empty() && !settings::isValidLocalKey(digestHex)) { valid = false; return; }
                if (!cookieDigest.empty() && !settings::isValidLocalKey(cookieDigest)) { valid = false; return; }
                if (!browserDigest.empty() && !settings::isValidLocalKey(browserDigest)) { valid = false; return; }
                Credential device;
                device.id = id;
                device.name = row.str("name");
                device.platform = row.str("platform");
                device.digest = digestHex;
                device.cookieDigest = cookieDigest;
                device.browserDigest = browserDigest;
                device.transport = row.str("transport");
                device.ip = row.str("ip");
                device.login = row.str("login");
                device.createdAt = row.i64("createdAt", 0);
                device.lastSeen = row.i64("lastSeen", 0);
                device.unattended = row.boolean("unattended", false);
                device.secure = row.boolean("secure", true);
                device.legacyCookie = row.boolean("legacyCookie", false);
                rows.push_back(std::move(device));
            });
            if (!valid || rows.size() != count) {
                ok = false;
            } else {
                trusted = std::move(rows);
                resetSessions();
            }
        }
    }
    loadDeniedFile(deniedPath, denied);
    return ok;
}

bool DirectAuth::save() const {
    auto doc = MutJsonDoc::array();
    for (const auto& c : trusted) {
        doc.root().pushObj()
            .set("v", 2)
            .set("id", c.id).set("name", c.name).set("platform", c.platform)
            .set("digest", c.digest).set("cookieDigest", c.cookieDigest)
            .set("browserDigest", c.browserDigest)
            .set("transport", c.transport).set("ip", c.ip).set("login", c.login)
            .set("createdAt", c.createdAt).set("lastSeen", c.lastSeen)
            .set("unattended", c.unattended).set("secure", c.secure)
            .set("legacyCookie", c.legacyCookie);
    }
    return settings::writePrivateFile(credentialsPath, doc.dump());
}

bool DirectAuth::saveDenied() const {
    auto doc = MutJsonDoc::array();
    for (const auto& entry : denied) {
        doc.root().pushObj()
            .set("ip", entry.ip)
            .set("transport", authTransportName(entry.transport));
    }
    return settings::writePrivateFile(deniedPath, doc.dump());
}

void DirectAuth::resetSessions() {
    grants.clear();
    for (auto& p : pending) wipePending(p);
    pending.clear();
}

void DirectAuth::resetTransport(AuthTransport transport) {
    for (auto it = grants.begin(); it != grants.end();) {
        if (it->second.transport == transport) it = grants.erase(it);
        else ++it;
    }
}

bool authorizedLocked(const HostState& state, const Req& req) {
    if (req.authorizationId.empty()) return false;
    auto it = state.auth.grants.find(req.authorizationId);
    if (it == state.auth.grants.end()) return false;
    if (!it->second.credentialId.empty()) {
        bool found = false;
        for (const auto& c : state.auth.trusted) {
            if (constantTimeEqualText(c.id, it->second.credentialId)) { found = true; break; }
        }
        if (!found) return false;
    }
    return true;
}

bool authGateRequest(HostState& state, Req& r, Res& res, AuthTransport transport) {
    if (r.path.starts_with("/T/") || r.path.starts_with("/t/")) {
        sendNoStoreEmpty(res, 404);
        return true;
    }
    const auto ip = sourceIp(r, transport);
    const bool secure = sourceSecure(transport, r);
    const bool authRoute = isAuthRoute(r);
    std::string invalidCookieReason;
    {
        std::lock_guard lock(state.mutex);
        reapLocked(state);
        if (transport == AuthTransport::Direct && !state.directCfg.enabled) {
            replyError(res, "Direct access denied.", 403);
            return true;
        }
        bool invalidCookie = false;
        if (!authenticateCookieLocked(state, r, transport, invalidCookie)) {
            if (invalidCookie && !authRoute) {
                invalidCookieReason = "invalid";
            }
        }
        if (authRoute) return false;
        if (r.authorizationId.empty()) {
            if (!r.path.starts_with("/api/")) return false;
            if (isDeniedLocked(state, transport, ip)) {
                replyDenied(res, !invalidCookieReason.empty());
                return true;
            }
            replyAuthError(res, "Authentication required.", 401, 0, !invalidCookieReason.empty());
            return true;
        }
    }
    (void)secure;
    return false;
}

void registerAuthRoutes(http::Server& srv, HostState& state, AuthTransport transport) {
    if (transport == AuthTransport::Direct) {
        srv.enableDirectTls(state.auth.tls);
        srv.set_pre_routing_handler([&state](Req& r, Res& res) {
            using enum http::Server::HandlerResponse;
            testTrace(state.test, "direct: pre %s %s tls=%d", r.method.c_str(), r.path.c_str(),
                      r.isTls ? 1 : 0);
            if (!r.isTls) {
                replyError(res, "HTTPS required.", 403);
                return Handled;
            }
            auto host = r.get_header_value("Host");
            if (r.has_header("Tailscale-Funnel-Request") || host.empty()) {
                replyError(res, "Direct connection required.", 403);
                return Handled;
            }
            {
                std::lock_guard lock(state.mutex);
                if (!state.directCfg.enabled) {
                    replyError(res, "Direct access denied.", 403);
                    return Handled;
                }
            }
            // The denied-source removal route is absent on every non-admin
            // listener, including the legacy Direct admin prefix, so its
            // status matches Serve for every method.
            if (r.path == "/api/access/denied/remove") {
                replyError(res, "Not found.", 404);
                return Handled;
            }
            if (isDirectAdminPath(r.path)) {
                replyError(res, "Local access required.", 403);
                return Handled;
            }
            if (r.method == "GET" && r.path == "/api/drop-target") {
                if (!isSameOriginRequest(r, true)) {
                    replyError(res, "Open this action from TailRemote.", 403);
                    return Handled;
                }
            } else if (r.method != "GET" && r.method != "HEAD") {
                if (!originMatches(r.get_header_value("Origin"), "https://" + host)) {
                    replyError(res, "Open this action from TailRemote.", 403);
                    return Handled;
                }
                if (!checkBodyLimit(r, res)) return Handled;
            }
            testTrace(state.test, "direct: pre auth %s", r.path.c_str());
            if (authGateRequest(state, r, res, AuthTransport::Direct)) return Handled;
            testTrace(state.test, "direct: pre authorized %s", r.path.c_str());
            return Unhandled;
        });
    }

    srv.Get("/api/auth-info", [&state, transport](const Req& r, Res& res) {
        (void)r;
        std::lock_guard lock(state.mutex);
        auto doc = MutJsonDoc::object();
        doc.root().set("deviceId", state.directCfg.deviceId);
        if (transport == AuthTransport::Direct && !state.directCfg.hostKey.empty())
            doc.root().set("hostKey", state.directCfg.hostKey);
        auto methods = doc.root().addArr("methods");
        methods.push("approval").push("credential");
        sendNoStoreJson(res, doc, 200);
    });

    srv.Post("/api/pair-request", [&state, transport](const Req& r, Res& res) {
        if (!checkBodyLimit(r, res)) return;
        auto bodyDoc = JsonDoc::parse(r.body);
        if (!bodyDoc.isObject()) return replyError(res, "Invalid JSON body", 400);
        const auto body = bodyDoc.root();
        if (!body["name"].isString() || !body["platform"].isString())
            return replyError(res, "Invalid device information.", 400);
        const auto ip = sourceIp(r, transport);
        const auto key = rateKey(transport, ip);
        std::string name, platform;
        if (!validateLabel(body.str("name"), 128, name, true) ||
            !validateLabel(body.str("platform"), 32, platform, true))
            return replyError(res, "Invalid device information.", 400);
        auto& auth = state.auth;
        std::lock_guard lock(state.mutex);
        reapLocked(state);
        if (isDeniedLocked(state, transport, ip)) return replyDenied(res);
        const auto now = Clock::now();
        if (int retry = rateLimitRetryAfterLocked(state.pairRequests, key, now, kAuthPairRateMax)) {
            res.set_header("Retry-After", std::to_string(retry));
            return replyError(res, "Too many requests.", 429);
        }
        if (countPendingLocked(auth) >= kAuthMaxPending) {
            res.set_header("Retry-After", "30");
            return replyError(res, "Approval queue is full.", 429);
        }
        if (countPendingForIpLocked(auth, transport, ip) >= kAuthMaxPendingPerIp) {
            res.set_header("Retry-After", "60");
            return replyError(res, "Too many requests.", 429);
        }
        auto request = settings::generateLocalKey();
        auto code = randomCodeLocked(auth);
        if (!settings::isValidLocalKey(request) || code.empty())
            return replyError(res, "Request creation failed.", 500);
        recordRateEventLocked(state.pairRequests, key, now);
        DirectAuth::Pending p;
        p.request = std::move(request);
        p.ip = ip;
        p.name = std::move(name);
        p.platform = std::move(platform);
        p.code = std::move(code);
        p.transport = transport;
        p.created = now;
        p.expiry = now + std::chrono::seconds(kAuthPendingTtlSec);
        p.createdAt = epochNowSec();
        p.decision = DirectAuth::Decision::Pending;
        p.secure = true;
        const auto requestId = p.request;
        const auto codeText = p.code;
        auth.pending.push_back(std::move(p));
        auto doc = MutJsonDoc::object();
        doc.root().set("request", requestId).set("expiresIn", kAuthPendingTtlSec).set("code", codeText);
        res.set_header("Referrer-Policy", "no-referrer");
        sendNoStoreJson(res, doc, 202);
    });

    srv.Post("/api/pair-result", [&state, transport](const Req& r, Res& res) {
        if (!checkBodyLimit(r, res)) return;
        auto bodyDoc = JsonDoc::parse(r.body);
        if (!bodyDoc.isObject()) return replyError(res, "Invalid JSON body", 400);
        const auto request = bodyDoc.root().str("request");
        if (request.empty()) return replyError(res, "Invalid request.", 400);
        const auto ip = sourceIp(r, transport);
        const auto key = rateKey(transport, ip);
        std::lock_guard lock(state.mutex);
        auto& auth = state.auth;
        reapLocked(state);
        const auto now = Clock::now();
        if (int retry = rateLimitRetryAfterLocked(state.authFailures, key, now, kAuthFailMax)) {
            res.set_header("Retry-After", std::to_string(retry));
            return replyAuthError(res, "Too many attempts.", 429, retry);
        }
        size_t foundIndex = auth.pending.size();
        for (size_t i = 0; i < auth.pending.size(); ++i) {
            auto& p = auth.pending[i];
            if (p.transport == transport && p.ip == ip &&
                constantTimeEqualText(p.request, request)) {
                foundIndex = i;
                break;
            }
        }
        if (foundIndex == auth.pending.size()) {
            recordRateEventLocked(state.authFailures, key, now);
            return replyError(res, "Request expired.", 410);
        }
        auto& pending = auth.pending[foundIndex];
        if (pending.secure && !sourceSecure(transport, r)) {
            recordRateEventLocked(state.authFailures, key, now);
            return replyAuthError(res, "Authentication required.", 401, 0, true);
        }
        if (pending.decision == DirectAuth::Decision::Pending) {
            auto doc = MutJsonDoc::object();
            doc.root().set("status", "pending");
            return sendNoStoreJson(res, doc, 202);
        }
        if (pending.decision == DirectAuth::Decision::Deny) {
            replyDenied(res, true);
            wipePending(pending);
            auth.pending.erase(auth.pending.begin() + foundIndex);
            return;
        }
        if (pending.decision == DirectAuth::Decision::Persistent) {
            auto* device = findDeviceByIdLocked(auth, pending.deviceId);
            if (!device) {
                return replyError(res, "Request is no longer valid.", 403);
            }
            auto cookie = pending.cookie;
            auto secret = pending.secret;
            const auto deviceId = pending.deviceId;
            const bool sendCredential = pending.platform != "web" && pending.secure;
            if (!issueSessionLocked(state, r, res, transport, deviceId, cookie)) {
                wipeString(cookie);
                wipeString(secret);
                return replyError(res, "Session creation failed.", 500);
            }
            auto doc = MutJsonDoc::object();
            doc.root().set("ok", true);
            if (sendCredential) {
                doc.root().set("credentialId", deviceId).set("credential", secret);
            }
            wipePending(pending);
            auth.pending.erase(auth.pending.begin() + foundIndex);
            wipeString(cookie);
            wipeString(secret);
            clearRateEventsLocked(state.authFailures, key);
            return sendNoStoreJson(res, doc, 200);
        }
        return replyError(res, "Request expired.", 410);
    });

    srv.Post("/api/auth", [&state, transport](const Req& r, Res& res) {
        if (!checkBodyLimit(r, res)) return;
        auto bodyDoc = JsonDoc::parse(r.body);
        if (!bodyDoc.isObject()) return replyError(res, "Invalid JSON body", 400);
        const auto body = bodyDoc.root();
        if (!body["method"].isString() || body.str("method") != "credential")
            return replyError(res, "Invalid authentication request.", 400);
        if (!body["id"].isString() || !body["credential"].isString())
            return replyError(res, "Invalid authentication request.", 400);
        const auto id = body.str("id");
        auto credential = body.str("credential");
        const auto ip = sourceIp(r, transport);
        const auto key = rateKey(transport, ip);
        auto& auth = state.auth;
        std::lock_guard lock(state.mutex);
        reapLocked(state);
        const auto now = Clock::now();
        if (int retry = rateLimitRetryAfterLocked(state.authFailures, key, now, kAuthFailMax)) {
            res.set_header("Retry-After", std::to_string(retry));
            return replyAuthError(res, "Too many attempts.", 429, retry);
        }
        auto* device = findDeviceByIdLocked(auth, id);
        const auto secretHash = digest(credential);
        bool valid = device && !device->digest.empty() && !secretHash.empty() &&
                     constantTimeEqualText(device->digest, secretHash) &&
                     (!device->secure || sourceSecure(transport, r));
        wipeString(credential);
        if (!valid) {
            recordRateEventLocked(state.authFailures, key, now);
            return replyAuthError(res, "Authentication failed.", 401);
        }
        clearRateEventsLocked(state.authFailures, key);
        touchDeviceLocked(state, *device);
        if (!issueSessionLocked(state, r, res, transport, device->id)) {
            return replyError(res, "Session creation failed.", 500);
        }
        auto doc = MutJsonDoc::object();
        doc.root().set("ok", true);
        sendNoStoreJson(res, doc, 200);
    });
}

void registerPairPromptRoute(http::Server& srv, HostState& state) {
    srv.Post("/api/pair-prompt", [&state](const Req& r, Res& res) {
        if (!localAdminAllowed(state, r, res)) return;
        if (!adminBodyAllowed(r, res)) return;
        auto doc = JsonDoc::parse(r.body);
        if (!doc.isObject()) return replyError(res, "Invalid JSON body", 400);
        auto pid = DWORD(doc.root().i32("pid"));
        std::lock_guard lock(state.mutex);
        auto& auth = state.auth;
        reapLocked(state);
        if (!pid || (!state.test && !canPrompt(pid))) {
            auth.trayPid = 0;
            return sendNoStoreEmpty(res, 409);
        }
        auth.trayPid = pid;
        auth.traySeen = Clock::now();
        auto decision = doc.root().str("decision");
        if (decision.empty()) {
            const auto now = Clock::now();
            const auto* candidate = promptCandidateLocked(state, now);
            if (!candidate) return sendNoStoreEmpty(res, 200);
            auto prompt = MutJsonDoc::object();
            prompt.root().set("request", candidate->request)
                .set("name", candidate->name).set("platform", candidate->platform)
                .set("ip", candidate->ip).set("code", candidate->code)
                .set("allowApprove", countDevicesLocked(auth) < size_t(kAuthMaxDevices));
            res.set_header("Referrer-Policy", "no-referrer");
            return sendNoStoreJson(res, prompt, 200);
        }
        const auto request = doc.root().str("request");
        DirectAuth::Pending* pending = findPendingByIdLocked(auth, request);
        if (!pending || pending->decision != DirectAuth::Decision::Pending || pending->expiry <= Clock::now())
            return sendNoStoreEmpty(res, 200);
        if (decision == "unavailable") {
            pending->promptDismissed = true;
            return sendNoStoreEmpty(res, 200);
        }
        if (decision == "deny") {
            if (!denyPendingLocked(state, *pending))
                return replyError(res, "Could not save blocked sources.", 500);
            return sendNoStoreEmpty(res, 200);
        }
        if (decision == "persistent") {
            const int result = approvePendingLocked(state, *pending);
            if (result == 1) {
                auto err = MutJsonDoc::object();
                err.root().set("error", "Device limit reached.").set("code", "device-limit");
                return sendNoStoreJson(res, err, 409);
            }
            if (result == 2) return replyError(res, "Could not save credential.", 500);
            return sendNoStoreEmpty(res, 200);
        }
        return replyError(res, "Invalid decision.", 400);
    });
}

void registerAccessRoutes(http::Server& srv, HostState& state) {
    srv.Get("/api/access", [&state](const Req& r, Res& res) {
        if (!localAdminAllowed(state, r, res)) return;
        std::lock_guard lock(state.mutex);
        reapLocked(state);
        auto doc = MutJsonDoc::object();
        auto root = doc.root();
        root.set("enabled", true);
        auto limits = root.addObj("limits");
        limits.set("maxPending", kAuthMaxPending)
              .set("maxPendingPerIp", kAuthMaxPendingPerIp)
              .set("maxDevices", kAuthMaxDevices)
              .set("pendingTtlSec", kAuthPendingTtlSec);
        auto pendingArr = root.addArr("pending");
        for (const auto& p : state.auth.pending) {
            if (p.decision != DirectAuth::Decision::Pending) continue;
            auto row = pendingArr.pushObj();
            row.set("id", p.request).set("code", p.code).set("name", p.name)
               .set("platform", p.platform).set("transport", authTransportName(p.transport))
               .set("ip", p.ip).set("createdAt", p.createdAt);
            if (!p.login.empty()) row.set("login", p.login);
            row.set("expiresAt", p.createdAt + kAuthPendingTtlSec);
        }
        auto devicesArr = root.addArr("devices");
        for (const auto& c : state.auth.trusted) {
            uint64_t activeSessions = 0;
            for (const auto& [sid, active] : state.sessions) {
                (void)sid;
                auto git = state.auth.grants.find(active.owner);
                if (git != state.auth.grants.end() && git->second.credentialId == c.id) ++activeSessions;
            }
            auto row = devicesArr.pushObj();
            row.set("id", c.id).set("name", c.name).set("platform", c.platform)
               .set("unattended", c.unattended).set("transport", c.transport)
               .set("ip", c.ip).set("createdAt", c.createdAt).set("lastSeen", c.lastSeen)
               .set("activeSessions", activeSessions).set("secure", c.secure)
               .set("legacyCookie", c.legacyCookie);
            if (!c.login.empty()) row.set("login", c.login);
        }
        auto deniedArr = root.addArr("denied");
        for (const auto& entry : listDeniedLocked(state)) {
            auto row = deniedArr.pushObj();
            row.set("ip", entry.ip).set("transport", authTransportName(entry.transport));
        }
        sendNoStoreJson(res, doc, 200);
    });

    srv.Post("/api/access/pending/{id}/approve", [&state](const Req& r, Res& res) {
        if (!localAdminAllowed(state, r, res)) return;
        if (!adminBodyAllowed(r, res)) return;
        auto bodyDoc = JsonDoc::parse(r.body);
        if (!bodyDoc.isObject() || !strictObjectKeys(bodyDoc.root(), {}))
            return replyError(res, "Invalid approval request.", 400);
        std::lock_guard lock(state.mutex);
        reapLocked(state);
        auto& auth = state.auth;
        DirectAuth::Pending* pending = findPendingByIdLocked(auth, r.segment);
        if (!pending) {
            // A request that expired and was reaped is reported as gone; the
            // active list/CLI resolves only live ids.
            return replyError(res, "Pending request not found.", 404);
        }
        if (pending->expiry <= Clock::now()) {
            wipePending(*pending);
            auth.pending.erase(auth.pending.begin() + (pending - auth.pending.data()));
            return replyError(res, "Pending request expired.", 410);
        }
        if (pending->decision != DirectAuth::Decision::Pending)
            return replyError(res, "Pending request already decided.", 409);
        const int result = approvePendingLocked(state, *pending);
        if (result == 1) {
            auto err = MutJsonDoc::object();
            err.root().set("error", "Device limit reached.").set("code", "device-limit");
            return sendNoStoreJson(res, err, 409);
        }
        if (result == 2) return replyError(res, "Could not save credential.", 500);
        auto doc = MutJsonDoc::object();
        doc.root().set("ok", true).set("deviceId", pending->deviceId);
        sendNoStoreJson(res, doc, 200);
    });

    srv.Post("/api/access/pending/{id}/deny", [&state](const Req& r, Res& res) {
        if (!localAdminAllowed(state, r, res)) return;
        if (!adminBodyAllowed(r, res)) return;
        if (!r.body.empty()) {
            auto bodyDoc = JsonDoc::parse(r.body);
            if (!bodyDoc.isObject() || !strictObjectKeys(bodyDoc.root(), {}))
                return replyError(res, "Invalid deny request.", 400);
        }
        std::lock_guard lock(state.mutex);
        reapLocked(state);
        auto& auth = state.auth;
        DirectAuth::Pending* pending = findPendingByIdLocked(auth, r.segment);
        if (!pending) return replyError(res, "Pending request not found.", 404);
        if (pending->expiry <= Clock::now()) {
            wipePending(*pending);
            auth.pending.erase(auth.pending.begin() + (pending - auth.pending.data()));
            return replyError(res, "Pending request expired.", 410);
        }
        if (pending->decision != DirectAuth::Decision::Pending)
            return replyError(res, "Pending request already decided.", 409);
        if (!denyPendingLocked(state, *pending))
            return replyError(res, "Could not save blocked sources.", 500);
        auto doc = MutJsonDoc::object();
        doc.root().set("ok", true);
        sendNoStoreJson(res, doc, 200);
    });

    srv.Post("/api/access/denied/remove", [&state](const Req& r, Res& res) {
        if (!localAdminAllowed(state, r, res)) return;
        if (!adminBodyAllowed(r, res)) return;
        auto bodyDoc = JsonDoc::parse(r.body);
        if (!bodyDoc.isObject() || !strictObjectKeys(bodyDoc.root(), {"ip", "transport"}))
            return replyError(res, "Invalid deny-list request.", 400);
        const auto body = bodyDoc.root();
        if (!body["ip"].isString() || !body["transport"].isString())
            return replyError(res, "Invalid deny-list request.", 400);
        const std::string ip = body.str("ip");
        const std::string transport = body.str("transport");
        if (!validDeniedIP(ip) || (transport != "serve" && transport != "direct"))
            return replyError(res, "Invalid deny-list request.", 400);
        const AuthTransport kind = transport == "direct" ? AuthTransport::Direct : AuthTransport::Serve;
        std::lock_guard lock(state.mutex);
        reapLocked(state);
        const int removeResult = removeDeniedLocked(state, kind, ip);
        if (removeResult == 404) return replyError(res, "Unknown denied source.", 404);
        if (removeResult != 0) return replyError(res, "Could not save blocked sources.", 500);
        auto doc = MutJsonDoc::object();
        doc.root().set("ok", true);
        sendNoStoreJson(res, doc, 200);
    });

    srv.Post("/api/access/devices", [&state](const Req& r, Res& res) {
        if (!localAdminAllowed(state, r, res)) return;
        if (!adminBodyAllowed(r, res)) return;
        auto bodyDoc = JsonDoc::parse(r.body);
        if (!bodyDoc.isObject() || !strictObjectKeys(bodyDoc.root(), {"label", "unattended", "secure"}))
            return replyError(res, "Invalid device request.", 400);
        const auto body = bodyDoc.root();
        if (!body["unattended"].isBool() || !body.boolean("unattended", false))
            return replyError(res, "unattended must be true.", 400);
        if (body.contains("secure") && (!body["secure"].isBool() || !body.boolean("secure", true)))
            return replyError(res, "Plaintext Direct access is not supported; secure must be true.", 400);
        std::string label;
        if (!body["label"].isString() || !validateLabel(body.str("label"), 128, label, true))
            return replyError(res, "Invalid device label.", 400);
        std::lock_guard lock(state.mutex);
        reapLocked(state);
        auto& auth = state.auth;
        if (countDevicesLocked(auth) >= size_t(kAuthMaxDevices)) {
            auto err = MutJsonDoc::object();
            err.root().set("error", "Device limit reached.").set("code", "device-limit");
            return sendNoStoreJson(res, err, 409);
        }
        auto id = settings::generateLocalKey();
        auto token = settings::generateLocalKey();
        if (!settings::isValidLocalKey(id) || !settings::isValidLocalKey(token))
            return replyError(res, "Credential creation failed.", 500);
        DirectAuth::Credential device;
        device.id = id;
        device.name = label;
        device.platform = "automation";
        device.digest = digest(token);
        device.browserDigest = digest(token);
        device.transport = "unattended";
        device.createdAt = epochNowSec();
        device.lastSeen = 0;
        device.unattended = true;
        device.secure = true;
        device.legacyCookie = false;
        const size_t oldSize = auth.trusted.size();
        auth.trusted.push_back(device);
        if (!auth.save()) {
            auth.trusted.resize(oldSize);
            wipeString(token);
            return replyError(res, "Could not save credential.", 500);
        }
        auto doc = MutJsonDoc::object();
        auto root = doc.root();
        root.set("ok", true);
        auto dev = root.addObj("device");
        dev.set("id", device.id).set("name", device.name).set("platform", device.platform)
           .set("unattended", true).set("secure", true).set("createdAt", device.createdAt);
        auto cookie = root.addObj("cookie");
        cookie.set("name", "tr_sess").set("value", token)
              .set("attributes", "Path=/; HttpOnly; SameSite=Strict; Max-Age=31536000; Secure");
        auto credential = root.addObj("credential");
        credential.set("id", device.id).set("secret", token);
        res.set_header("Referrer-Policy", "no-referrer");
        sendNoStoreJson(res, doc, 201);
        wipeString(token);
    });

    auto revokeHandler = [&state](const Req& r, Res& res) {
        if (!localAdminAllowed(state, r, res)) return;
        if (!adminBodyAllowed(r, res)) return;
        size_t sessionsClosed = 0;
        int status = 0;
        {
            std::lock_guard lock(state.mutex);
            reapLocked(state);
            if (!settings::isValidLocalKey(r.segment)) {
                replyError(res, "Device not found.", 404);
                return;
            }
            status = revokeDeviceLocked(state, r.segment, sessionsClosed);
        }
        if (status == 404) return replyError(res, "Device not found.", 404);
        if (status == 500) return replyError(res, "Could not revoke credential.", 500);
        auto doc = MutJsonDoc::object();
        doc.root().set("ok", true).set("sessionsClosed", static_cast<uint64_t>(sessionsClosed));
        sendNoStoreJson(res, doc, 200);
    };
    srv.Post("/api/access/devices/{id}/revoke", revokeHandler);
    srv.Delete("/api/access/devices/{id}", revokeHandler);

    srv.Get("/api/direct/credentials", [&state](const Req& r, Res& res) {
        if (!localAdminAllowed(state, r, res)) return;
        std::lock_guard lock(state.mutex);
        reapLocked(state);
        auto doc = MutJsonDoc::array();
        for (const auto& c : state.auth.trusted) {
            doc.root().pushObj().set("id", c.id).set("name", c.name)
               .set("platform", c.platform).set("createdAt", c.createdAt);
        }
        sendNoStoreJson(res, doc, 200);
    });
    srv.Delete("/api/direct/credentials/{id}", revokeHandler);
}
}
