#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include "HostInternal.h"
#include "HostAccess.h"
#include "SettingsStore.h"
#include "WinFs.h"
#include <bcrypt.h>
#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace tv::host_detail {
namespace {

constexpr size_t kLoginMax = 128;
constexpr size_t kNameMax = 128;
constexpr size_t kPeerMax = 256;
constexpr size_t kIpMax = 64;
constexpr size_t kUserAgentMax = 256;

void secureWipe(std::string& s) {
    volatile char* p = s.empty() ? nullptr : &s[0];
    for (size_t i = 0; i < s.size(); ++i) p[i] = 0;
    s.clear();
}

void dropPending(AccessPending& p) {
    secureWipe(p.tokenHash);
    p = AccessPending{};
}

void dropDevice(AccessDevice& d) {
    secureWipe(d.tokenHash);
    d = AccessDevice{};
}

void dropEnroll(AccessEnroll& e) {
    secureWipe(e.challenge);
    e = AccessEnroll{};
}

struct AccessIdentity {
    std::string ip;
    std::string peer;
    std::string login;
    std::string name;
    std::string userAgent;
};

bool validateUnattendedLabel(std::string_view raw, std::string& out) {
    out.clear();
    while (!raw.empty() && raw.front() == ' ') raw.remove_prefix(1);
    while (!raw.empty() && raw.back() == ' ') raw.remove_suffix(1);
    if (raw.empty() || raw.size() > kNameMax) return false;
    size_t i = 0;
    while (i < raw.size()) {
        const unsigned char c = static_cast<unsigned char>(raw[i]);
        if (c < 0x80) {
            if (c < 0x20 || c == 0x7f) return false;
            ++i;
            continue;
        }
        size_t need = 0;
        uint32_t cp = 0;
        if (c >= 0xC2 && c <= 0xDF) {
            need = 1;
            cp = c & 0x1Fu;
        } else if (c >= 0xE0 && c <= 0xEF) {
            need = 2;
            cp = c & 0x0Fu;
        } else if (c >= 0xF0 && c <= 0xF4) {
            need = 3;
            cp = c & 0x07u;
        } else {
            return false;
        }
        if (i + need >= raw.size()) return false;
        for (size_t k = 1; k <= need; ++k) {
            const unsigned char cc = static_cast<unsigned char>(raw[i + k]);
            if ((cc & 0xC0u) != 0x80u) return false;
            cp = (cp << 6) | (cc & 0x3Fu);
        }
        if ((need == 1 && cp < 0x80) || (need == 2 && cp < 0x800) ||
            (need == 3 && cp < 0x10000) || cp > 0x10FFFF ||
            (cp >= 0xD800 && cp <= 0xDFFF)) {
            return false;
        }
        i += need + 1;
    }
    out.assign(raw.data(), raw.size());
    return true;
}

bool parseIpLiteral(std::string_view text, int& family, unsigned char out[16]) {
    family = 0;
    if (text.empty() || text.size() > 64) return false;
    std::string s(text);
    IN_ADDR v4{};
    if (InetPtonA(AF_INET, s.c_str(), &v4) == 1) {
        family = AF_INET;
        std::memcpy(out, &v4, 4);
        return true;
    }
    IN6_ADDR v6{};
    if (InetPtonA(AF_INET6, s.c_str(), &v6) == 1) {
        family = AF_INET6;
        std::memcpy(out, &v6, 16);
        return true;
    }
    return false;
}

std::string canonicalIp(std::string_view text) {
    int family = 0;
    unsigned char bytes[16]{};
    if (!parseIpLiteral(text, family, bytes)) return {};
    char buf[INET6_ADDRSTRLEN]{};
    if (!InetNtopA(family, bytes, buf, static_cast<DWORD>(sizeof(buf)))) return {};
    return buf;
}

bool isTailnetIpLiteral(std::string_view text) {
    int family = 0;
    unsigned char bytes[16]{};
    if (!parseIpLiteral(text, family, bytes)) return false;
    if (family == AF_INET) {
        const uint32_t addr = (static_cast<uint32_t>(bytes[0]) << 24) |
                              (static_cast<uint32_t>(bytes[1]) << 16) |
                              (static_cast<uint32_t>(bytes[2]) << 8) |
                              static_cast<uint32_t>(bytes[3]);
        return (addr & 0xFFC00000u) == 0x64400000u;
    }
    return bytes[0] == 0xfd && bytes[1] == 0x7a && bytes[2] == 0x11 &&
           bytes[3] == 0x5c && bytes[4] == 0xa1 && bytes[5] == 0xe0;
}

std::string trimCopy(std::string s) {
    const auto start = s.find_first_not_of(" \t\r\n");
    if (start == std::string::npos) return {};
    const auto end = s.find_last_not_of(" \t\r\n");
    return s.substr(start, end - start + 1);
}

std::string lowerCopy(std::string s) {
    for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::wstring accessFilePath(const HostState& state) {
    if (!state.accessFile.empty()) return state.accessFile;
    return settings::defaultDataPath(L"access.json");
}

std::string copyLabel(std::string_view src, size_t cap) {
    std::string out;
    out.reserve(std::min(src.size(), cap));
    bool lastSpace = false;
    for (unsigned char c : src) {
        if (out.size() >= cap) break;
        const char mapped = (c >= 0x20 && c <= 0x7e) ? static_cast<char>(c) : '?';
        if (mapped == ' ') {
            if (out.empty() || lastSpace) continue;
            lastSpace = true;
        } else {
            lastSpace = false;
        }
        out.push_back(mapped);
    }
    while (!out.empty() && out.back() == ' ') out.pop_back();
    return out;
}

bool isHex(std::string_view s, size_t len) {
    if (s.size() != len) return false;
    for (unsigned char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

bool randomBytes(uint8_t* out, size_t n) {
    return n > 0 && out && BCryptGenRandom(nullptr, out, static_cast<ULONG>(n),
                                           BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
}

bool randomHex(std::string& out, size_t nbytes) {
    out.clear();
    if (nbytes == 0 || nbytes > 32) return false;
    uint8_t raw[32]{};
    if (!randomBytes(raw, nbytes)) return false;
    static constexpr char kHex[] = "0123456789abcdef";
    out.resize(nbytes * 2);
    for (size_t i = 0; i < nbytes; ++i) {
        out[i * 2] = kHex[raw[i] >> 4];
        out[i * 2 + 1] = kHex[raw[i] & 0x0f];
    }
    volatile uint8_t* p = raw;
    for (size_t i = 0; i < sizeof(raw); ++i) p[i] = 0;
    return true;
}

bool sha256Hex(std::string_view data, std::string& outHex) {
    outHex.clear();
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    auto closeAll = [&] {
        if (hash) BCryptDestroyHash(hash);
        if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    };
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) return false;
    DWORD objLen = 0, hashLen = 0, written = 0;
    if (BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objLen), sizeof(objLen),
                          &written, 0) != 0 ||
        BCryptGetProperty(alg, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hashLen), sizeof(hashLen),
                          &written, 0) != 0 ||
        hashLen != 32 || objLen == 0 || objLen > 4096) {
        closeAll();
        return false;
    }
    std::vector<uint8_t> obj(objLen);
    if (BCryptCreateHash(alg, &hash, obj.data(), objLen, nullptr, 0, 0) != 0) {
        closeAll();
        return false;
    }
    uint8_t digest[32]{};
    constexpr size_t kChunk = 1024 * 1024;
    size_t done = 0;
    bool ok = true;
    while (done < data.size()) {
        const size_t take = std::min(kChunk, data.size() - done);
        if (BCryptHashData(hash, reinterpret_cast<PUCHAR>(const_cast<char*>(data.data() + done)),
                           static_cast<ULONG>(take), 0) != 0) {
            ok = false;
            break;
        }
        done += take;
    }
    if (ok && BCryptFinishHash(hash, digest, sizeof(digest), 0) != 0) ok = false;
    closeAll();
    if (!ok) return false;
    static constexpr char kHex[] = "0123456789abcdef";
    outHex.resize(64);
    for (size_t i = 0; i < sizeof(digest); ++i) {
        outHex[i * 2] = kHex[digest[i] >> 4];
        outHex[i * 2 + 1] = kHex[digest[i] & 0x0f];
    }
    return true;
}

bool randomPairingCode(std::string& out) {
    static constexpr char kAlphabet[] = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    constexpr size_t kAlphaLen = sizeof(kAlphabet) - 1;
    constexpr size_t kAcceptLimit = (256 / kAlphaLen) * kAlphaLen;
    out.clear();
    out.reserve(kAccessPairingCodeLen);
    for (int attempt = 0; attempt < 64 && out.size() < static_cast<size_t>(kAccessPairingCodeLen); ++attempt) {
        uint8_t raw[16]{};
        if (!randomBytes(raw, sizeof(raw))) {
            out.clear();
            return false;
        }
        for (size_t i = 0; i < sizeof(raw) && out.size() < static_cast<size_t>(kAccessPairingCodeLen); ++i) {
            if (raw[i] >= kAcceptLimit) continue;
            out.push_back(kAlphabet[raw[i] % kAlphaLen]);
        }
    }
    if (out.size() != static_cast<size_t>(kAccessPairingCodeLen)) {
        out.clear();
        return false;
    }
    return true;
}

// Every browser path is HTTPS (Direct is HTTPS-only; Serve sits behind
// Tailscale's HTTPS endpoint), so the device cookie is always Secure.
std::string deviceCookieAttrs() {
    return "HttpOnly; Secure; SameSite=Lax; Path=/";
}

std::string makeDeviceCookie(const std::string& token) {
    return std::string(kAccessDeviceCookie) + "=" + token + "; " + deviceCookieAttrs() +
           "; Max-Age=" + std::to_string(kAccessDeviceCookieMaxAge);
}

std::string clearDeviceCookie() {
    return std::string(kAccessDeviceCookie) + "=; " + deviceCookieAttrs() + "; Max-Age=0";
}

bool extractCookie(const Req& req, std::string_view name, std::string& out) {
    out.clear();
    if (!req.has_header("Cookie")) return false;
    const std::string header = req.get_header_value("Cookie");
    size_t pos = 0;
    while (pos <= header.size()) {
        const auto semi = header.find(';', pos);
        const auto part = trimCopy(header.substr(pos, semi == std::string::npos ? std::string::npos : semi - pos));
        const auto eq = part.find('=');
        if (eq != std::string::npos && std::string_view(trimCopy(part.substr(0, eq))) == name) {
            out = part.substr(eq + 1);
            return true;
        }
        if (semi == std::string::npos) break;
        pos = semi + 1;
    }
    return false;
}

// Reads the pre-issued tr_device cookie and hashes it. hasCookie distinguishes
// "absent" from "present but stale/invalid", which controls cookie clearing.
bool deviceTokenHash(const Req& req, std::string& hash, bool& hasCookie) {
    hash.clear();
    hasCookie = false;
    std::string token;
    if (!extractCookie(req, kAccessDeviceCookie, token)) {
        secureWipe(token);
        return false;
    }
    hasCookie = true;
    if (token.empty()) {
        secureWipe(token);
        return false;
    }
    const bool ok = sha256Hex(token, hash);
    secureWipe(token);
    return ok && !hash.empty();
}

AccessDevice* findDeviceByIdLocked(AccessState& a, const std::string& id) {
    if (id.empty()) return nullptr;
    for (auto& d : a.devices) {
        if (d.active && d.id == id) return &d;
    }
    return nullptr;
}

AccessDevice* findDeviceByTokenHashLocked(AccessState& a, const std::string& hash) {
    if (hash.empty()) return nullptr;
    AccessDevice* found = nullptr;
    for (auto& d : a.devices) {
        if (!d.active) continue;
        if (constantTimeEqual(d.tokenHash, hash)) found = &d;
    }
    return found;
}

AccessPending* findPendingByIdLocked(AccessState& a, const std::string& id) {
    if (id.empty()) return nullptr;
    for (auto& p : a.pending) {
        if (p.active && p.id == id) return &p;
    }
    return nullptr;
}

int findPendingIndexByTokenHashLocked(AccessState& a, const std::string& hash) {
    if (hash.empty()) return -1;
    int found = -1;
    for (int i = 0; i < kAccessMaxPending; ++i) {
        auto& p = a.pending[i];
        if (!p.active) continue;
        if (constantTimeEqual(p.tokenHash, hash)) found = i;
    }
    return found;
}

int countDevicesLocked(const AccessState& a) {
    int count = 0;
    for (const auto& d : a.devices) if (d.active) ++count;
    return count;
}

int countPendingLocked(const AccessState& a) {
    int count = 0;
    for (const auto& p : a.pending) if (p.active && !p.denied) ++count;
    return count;
}

int countPendingForIpLocked(const AccessState& a, const std::string& ip) {
    int count = 0;
    if (ip.empty()) return 0;
    for (const auto& p : a.pending) {
        if (p.active && !p.denied && p.ip == ip) ++count;
    }
    return count;
}

int allocDeviceSlotLocked(AccessState& a) {
    for (int i = 0; i < kAccessMaxDevices; ++i) {
        if (!a.devices[i].active) return i;
    }
    return -1;
}

int allocPendingSlotLocked(AccessState& a) {
    for (int i = 0; i < kAccessMaxPending; ++i) {
        if (!a.pending[i].active) return i;
    }
    // A denied tombstone only exists until its browser polls the result.
    // Reclaim the oldest one so a burst of denied requests cannot lock out
    // new pairing attempts for the rest of the TTL window.
    int oldestDenied = -1;
    int64_t oldestCreated = INT64_MAX;
    for (int i = 0; i < kAccessMaxPending; ++i) {
        auto& p = a.pending[i];
        if (p.active && p.denied && p.createdAt < oldestCreated) {
            oldestCreated = p.createdAt;
            oldestDenied = i;
        }
    }
    if (oldestDenied >= 0) {
        dropPending(a.pending[oldestDenied]);
        return oldestDenied;
    }
    return -1;
}

bool findDeviceIdInUseLocked(const AccessState& a, const std::string& id) {
    if (id.empty()) return true;
    for (const auto& d : a.devices) if (d.active && d.id == id) return true;
    for (const auto& p : a.pending) if (p.active && p.deviceId == id) return true;
    return false;
}

bool findPendingIdInUseLocked(const AccessState& a, const std::string& id) {
    if (id.empty()) return true;
    for (const auto& p : a.pending) if (p.active && p.id == id) return true;
    return false;
}

bool findPairingCodeInUseLocked(const AccessState& a, const std::string& code) {
    if (code.empty()) return true;
    for (const auto& p : a.pending) if (p.active && p.pairingCode == code) return true;
    return false;
}

void pruneLocked(AccessState& a, int64_t now) {
    for (auto& p : a.pending) {
        if (p.active && now > p.expiresAt) dropPending(p);
    }
    if (a.enroll.active && now > a.enroll.expiresAt) dropEnroll(a.enroll);
}

bool rateAllowLocked(AccessState& a, const std::string& ip, int64_t now) {
    int slot = -1;
    int oldest = 0;
    int64_t oldestStart = INT64_MAX;
    for (int i = 0; i < kAccessRateTrack; ++i) {
        auto& r = a.rate[i];
        if (!r.ip.empty() && now - r.windowStart < kAccessPendingRateWindowSec) {
            if (r.ip == ip) {
                slot = i;
                break;
            }
            if (r.windowStart < oldestStart) {
                oldestStart = r.windowStart;
                oldest = i;
            }
        } else if (slot < 0) {
            slot = i;
        }
    }
    if (slot < 0) slot = oldest;
    auto& r = a.rate[slot];
    if (r.ip.empty() || r.ip != ip ||
        now - r.windowStart >= kAccessPendingRateWindowSec) {
        r.ip = copyLabel(ip, kIpMax);
        r.windowStart = now;
        r.count = 0;
    }
    if (r.count >= kAccessPendingRateMax) return false;
    ++r.count;
    return true;
}

int createPendingLocked(AccessState& a, const AccessIdentity& identity, int64_t now,
                        std::string& outToken, std::string& outCode) {
    outToken.clear();
    outCode.clear();
    const int slot = allocPendingSlotLocked(a);
    if (slot < 0) return -1;

    std::string deviceId, pendingId, token, hash, code;
    bool haveDeviceId = false;
    for (int attempt = 0; attempt < 8; ++attempt) {
        if (!randomHex(deviceId, kAccessIdBytes)) break;
        if (!findDeviceIdInUseLocked(a, deviceId)) {
            haveDeviceId = true;
            break;
        }
    }
    bool havePendingId = false;
    for (int attempt = 0; attempt < 8; ++attempt) {
        if (!randomHex(pendingId, kAccessIdBytes)) break;
        if (!findPendingIdInUseLocked(a, pendingId)) {
            havePendingId = true;
            break;
        }
    }
    if (!haveDeviceId || !havePendingId || !randomHex(token, kAccessTokenBytes) ||
        !sha256Hex(token, hash)) {
        secureWipe(token);
        secureWipe(hash);
        return -2;
    }
    bool haveCode = false;
    for (int attempt = 0; attempt < 16; ++attempt) {
        if (!randomPairingCode(code)) break;
        if (!findPairingCodeInUseLocked(a, code)) {
            haveCode = true;
            break;
        }
    }
    if (!haveCode) {
        secureWipe(token);
        secureWipe(hash);
        return -2;
    }

    AccessPending& p = a.pending[slot];
    p = AccessPending{};
    p.active = true;
    p.id = pendingId;
    p.deviceId = deviceId;
    p.tokenHash = hash;
    p.pairingCode = code;
    p.peer = copyLabel(identity.peer, kPeerMax);
    p.ip = copyLabel(identity.ip, kIpMax);
    p.login = copyLabel(identity.login, kLoginMax);
    p.name = copyLabel(identity.name, kNameMax);
    p.userAgent = copyLabel(identity.userAgent, kUserAgentMax);
    p.createdAt = now;
    p.expiresAt = now + kAccessPendingTtlSec;
    outToken = std::move(token);
    outCode = code;
    secureWipe(hash);
    return 0;
}

bool loadRegistryLocked(AccessState& a, const std::wstring& path) {
    if (path.empty()) return false;
    if (GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES) return true;
    std::string bytes;
    std::string err;
    if (!settings::readPrivateFile(path, bytes, kAccessFileMaxBytes, &err)) return false;
    auto doc = JsonDoc::parse(bytes);
    if (!doc || !doc.root().isObject()) return false;
    auto devices = doc.root()["devices"];
    if (!devices.isArray()) return true;
    const int64_t now = accessNowSec();
    devices.forEachArray([&](JsonVal item) {
        if (!item.isObject()) return;
        const std::string id = item.str("id");
        const std::string hash = item.str("tokenHash");
        if (!accessIsValidId(id) || !isHex(hash, kAccessHashLen)) return;
        if (findDeviceByIdLocked(a, id)) return;
        const int slot = allocDeviceSlotLocked(a);
        if (slot < 0) return;
        AccessDevice& d = a.devices[slot];
        d = AccessDevice{};
        d.active = true;
        d.unattended = item.boolean("unattended", false);
        d.id = id;
        d.tokenHash = hash;
        d.login = d.unattended ? std::string{} : copyLabel(item.str("login"), kLoginMax);
        if (d.unattended) {
            std::string label;
            d.name = validateUnattendedLabel(item.str("name"), label)
                         ? label
                         : copyLabel(item.str("name"), kNameMax);
        } else {
            d.name = copyLabel(item.str("name"), kNameMax);
        }
        d.peer = copyLabel(item.str("peer"), kPeerMax);
        d.ip = copyLabel(item.str("ip"), kIpMax);
        d.userAgent = copyLabel(item.str("userAgent"), kUserAgentMax);
        int64_t created = item.i64("createdAt", 0);
        int64_t lastSeen = item.i64("lastSeen", 0);
        if (created <= 0) created = now;
        d.createdAt = created;
        d.lastSeen = lastSeen;
        d.lastSeenPersisted = lastSeen;
    });
    return true;
}

bool saveRegistryLocked(const AccessState& a, const std::wstring& path) {
    if (path.empty()) return false;
    auto doc = MutJsonDoc::object();
    auto root = doc.root();
    root.set("version", 1);
    auto devices = root.addArr("devices");
    for (const auto& d : a.devices) {
        if (!d.active) continue;
        auto row = devices.pushObj();
        row.set("id", d.id)
           .set("tokenHash", d.tokenHash)
           .set("login", d.login)
           .set("name", d.name)
           .set("peer", d.peer)
           .set("ip", d.ip)
           .set("userAgent", d.userAgent)
           .set("createdAt", static_cast<int64_t>(d.createdAt))
           .set("lastSeen", static_cast<int64_t>(d.lastSeen));
        if (d.unattended) row.set("unattended", true);
    }
    std::string payload = doc.dump(true);
    payload.push_back('\n');
    if (payload.size() > kAccessFileMaxBytes) return false;
    std::string err;
    return settings::writePrivateFileAtomic(path, payload, &err);
}

void sendRawJson(Res& res, int status, const std::string& body, const std::string& extraCookie = {}) {
    res.status = status;
    res.set_header("Cache-Control", "no-store");
    res.set_header("Referrer-Policy", "no-referrer");
    if (!extraCookie.empty()) res.set_header("Set-Cookie", extraCookie);
    res.set_content(body, "application/json; charset=utf-8");
}

void sendJsonError(Res& res, int status, std::string_view msg, const std::string& extraCookie = {}) {
    auto doc = MutJsonDoc::object();
    doc.root().set("error", msg);
    sendRawJson(res, status, doc.dump(), extraCookie);
}

void sendJsonOk(Res& res) {
    sendRawJson(res, 200, "{\"ok\":true}");
}

void sendApprovalRequired(Res& res, bool clearCookie) {
    sendRawJson(res, 401,
                "{\"error\":\"Device approval required.\",\"authRequired\":true,"
                "\"approvalRequired\":true}",
                clearCookie ? clearDeviceCookie() : std::string{});
}

constexpr const char* kPairingPlaceholder = "__PAIRING_CODE__";

constexpr const char* kWaitPagePrefix =
    "<!doctype html>\n"
    "<html lang=\"en\"><head><meta charset=\"utf-8\">\n"
    "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n"
    "<title>TailRemote - Device approval</title>\n"
    "<style>\n"
    "body{margin:0;background:#0f1115;color:#e7e9ee;font:16px/1.5 system-ui,sans-serif;"
    "display:flex;min-height:100vh;align-items:center;justify-content:center}\n"
    "main{max-width:34rem;padding:2rem;text-align:center}\n"
    "h1{font-size:1.35rem;margin:0 0 1rem}\n"
    "p{margin:.6rem 0;color:#b9bfcc}\n"
    "#msg{color:#e7e9ee}\n"
    "</style></head>\n"
    "<body><main>\n"
    "<h1>Device approval required</h1>\n"
    "<p id=\"msg\">Waiting for this device to be approved on the host...</p>\n"
    "<p>Pairing code: <strong id=\"pairing-code\">";

constexpr const char* kWaitPageSuffix =
    "</strong></p>\n"
    "<p>Compare this code with the request shown in the Access window on the host.</p>\n"
    "<p>Open the TailRemote panel on the host, choose Access, and approve this device.</p>\n"
    "</main>\n"
    "<script>\n"
    "(function(){\n"
    "  var msg=document.getElementById('msg');\n"
    "  var pairingCode=document.getElementById('pairing-code');\n"
    "  function poll(){\n"
    "    fetch('/api/access/claim',{credentials:'same-origin',cache:'no-store'})\n"
    "      .then(function(r){return r.json().catch(function(){return {};});})\n"
    "      .then(function(j){\n"
    "        var s=j&&j.state;\n"
    "        if(j&&j.code&&pairingCode){pairingCode.textContent=j.code;}\n"
    "        if(s==='approved'){window.location.reload();return;}\n"
    "        if(s==='denied'){msg.textContent='Access denied. This request was rejected on the host.';return;}\n"
    "        if(s==='expired'){window.location.reload();return;}\n"
    "        if(s==='missing'){msg.textContent='Approval session expired. Reload this page to request access again.';return;}\n"
    "        setTimeout(poll,2000);\n"
    "      })\n"
    "      .catch(function(){setTimeout(poll,3000);});\n"
    "  }\n"
    "  setTimeout(poll,1000);\n"
    "})();\n"
    "</script>\n"
    "</body></html>\n";

constexpr const char* kRatePage =
    "<!doctype html>\n"
    "<html lang=\"en\"><head><meta charset=\"utf-8\">\n"
    "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n"
    "<title>TailRemote - Device approval</title></head>\n"
    "<body><main><h1>Too many approval requests</h1>\n"
    "<p>Try again in a minute.</p></main></body></html>\n";

std::string renderWaitPage(const std::string& code) {
    std::string page = kWaitPagePrefix;
    page += code;
    page += kWaitPageSuffix;
    return page;
}

bool isNavigation(const Req& req) {
    if (req.method != "GET" && req.method != "HEAD") return false;
    if (req.path == "/" || req.path == "/index.html" || req.path.starts_with("/display/")) return true;
    const std::string accept = lowerCopy(req.get_header_value("Accept"));
    return accept.find("text/html") != std::string::npos;
}

void sendWaitingPage(HostState& state, const AccessIdentity& identity, Res& res,
                     const std::string& tokenHash, bool hasCookie) {
    const int64_t now = accessNowSec();
    std::string outToken, outCode;
    int status = 200;
    auto& a = state.access;
    {
        std::lock_guard lock(a.mutex);
        pruneLocked(a, now);
        int idx = tokenHash.empty() ? -1 : findPendingIndexByTokenHashLocked(a, tokenHash);
        if (idx >= 0 && a.pending[idx].denied) {
            // A denied request cannot be reused; the browser must pair again.
            dropPending(a.pending[idx]);
            idx = -1;
        }
        if (idx >= 0) {
            outCode = a.pending[idx].pairingCode;
        } else if (countPendingLocked(a) >= kAccessMaxPending) {
            status = 429;
        } else if (countPendingForIpLocked(a, identity.ip) >= kAccessMaxPendingPerIp) {
            status = 429;
        } else if (!rateAllowLocked(a, identity.ip, now)) {
            status = 429;
        } else {
            const int rc = createPendingLocked(a, identity, now, outToken, outCode);
            if (rc == -1) status = 429;
            else if (rc != 0) status = 500;
        }
    }
    if (status == 429) {
        secureWipe(outToken);
        res.status = 429;
        res.set_header("Cache-Control", "no-store");
        res.set_header("Referrer-Policy", "no-referrer");
        res.set_header("X-Frame-Options", "DENY");
        res.set_header("Retry-After", "60");
        if (hasCookie) res.set_header("Set-Cookie", clearDeviceCookie());
        res.set_content(kRatePage, "text/html; charset=utf-8");
        return;
    }
    if (status != 200) {
        secureWipe(outToken);
        replyError(res, "Could not create device approval request.", 500);
        return;
    }
    const std::string page = renderWaitPage(outCode);
    res.status = 200;
    res.set_header("Cache-Control", "no-store");
    res.set_header("Referrer-Policy", "no-referrer");
    res.set_header("X-Frame-Options", "DENY");
    res.set_header("Content-Security-Policy",
                   "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                   "connect-src 'self'; frame-ancestors 'none'");
    if (!outToken.empty()) res.set_header("Set-Cookie", makeDeviceCookie(outToken));
    res.set_content(page, "text/html; charset=utf-8");
    secureWipe(outToken);
}

int revokeSessionsForDevice(HostState& state, const std::string& deviceId) {
    std::vector<std::shared_ptr<Session>> closed;
    int count = 0;
    {
        std::lock_guard lock(state.mutex);
        for (auto it = state.sessions.begin(); it != state.sessions.end(); ) {
            if (!it->second.deviceId.empty() && it->second.deviceId == deviceId) {
                closed.push_back(std::move(it->second.session));
                it = state.sessions.erase(it);
                ++count;
            } else {
                ++it;
            }
        }
    }
    // Session destructors run after the host mutex is released.
    closed.clear();
    return count;
}

AccessIdentity identityForDirect(const Req& req) {
    AccessIdentity id;
    id.ip = directPeerIP(req);
    id.peer = id.ip;
    id.userAgent = req.get_header_value("User-Agent");
    return id;
}

AccessIdentity identityForServe(HostState& state, const Req& req, const std::string& callerIp) {
    AccessIdentity id;
    id.ip = callerIp;
    id.peer = callerIp;
    {
        std::lock_guard lock(state.mutex);
        for (const auto& peer : state.net.peers) {
            bool match = false;
            for (const auto& ip : peer.ips) {
                if (ip == callerIp) {
                    match = true;
                    break;
                }
            }
            if (!match) continue;
            if (!peer.dns.empty()) id.peer = peer.dns;
            else if (!peer.name.empty()) id.peer = peer.name;
            break;
        }
    }
    id.login = req.get_header_value("Tailscale-User-Login");
    id.name = req.get_header_value("Tailscale-User-Name");
    id.userAgent = req.get_header_value("User-Agent");
    return id;
}

bool lookupDeviceForRequest(HostState& state, const Req& req, std::string& deviceIdOut) {
    deviceIdOut.clear();
    auto& a = state.access;
    std::string hash;
    bool hasCookie = false;
    if (!deviceTokenHash(req, hash, hasCookie)) {
        secureWipe(hash);
        return false;
    }
    {
        std::lock_guard lock(a.mutex);
        const int64_t now = accessNowSec();
        AccessDevice* device = findDeviceByTokenHashLocked(a, hash);
        if (device) {
            deviceIdOut = device->id;
            device->lastSeen = now;
            if (now - device->lastSeenPersisted >= kAccessLastSeenPersistSec) {
                const auto path = accessFilePath(state);
                if (!path.empty() && saveRegistryLocked(a, path)) device->lastSeenPersisted = now;
            }
        }
    }
    secureWipe(hash);
    return !deviceIdOut.empty();
}

bool gateInternal(HostState& state, Req& req, Res& res, const AccessIdentity& identity) {
    auto& a = state.access;
    std::string deviceId;
    if (lookupDeviceForRequest(state, req, deviceId)) {
        req.accessDeviceId = std::move(deviceId);
        return false;
    }
    std::string hash;
    bool hasCookie = false;
    const bool hasHash = deviceTokenHash(req, hash, hasCookie);
    if (isNavigation(req)) {
        sendWaitingPage(state, identity, res, hasHash ? hash : std::string{}, hasCookie);
        secureWipe(hash);
        return true;
    }
    bool stale = hasCookie;
    if (hasHash) {
        std::lock_guard lock(a.mutex);
        const int64_t now = accessNowSec();
        pruneLocked(a, now);
        const int idx = findPendingIndexByTokenHashLocked(a, hash);
        if (idx >= 0 && !a.pending[idx].denied && now <= a.pending[idx].expiresAt) stale = false;
    }
    secureWipe(hash);
    sendApprovalRequired(res, stale);
    return true;
}

struct SelfIpSet {
    std::vector<std::string> ips;
    bool overflow = false;
};

void addSelfIp(SelfIpSet& set, std::string_view raw) {
    const std::string canonical = canonicalIp(raw);
    if (canonical.empty() || !isTailnetIpLiteral(canonical)) return;
    for (const auto& existing : set.ips) {
        if (existing == canonical) return;
    }
    if (set.ips.size() >= 32) {
        set.overflow = true;
        return;
    }
    set.ips.push_back(canonical);
}

bool enumerateInterfaceAddresses(ULONG family, std::vector<std::string>& out) {
    const ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
                        GAA_FLAG_SKIP_DNS_SERVER | GAA_FLAG_SKIP_FRIENDLY_NAME;
    ULONG size = 16384;
    for (int attempt = 0; attempt < 3; ++attempt) {
        std::vector<BYTE> buffer(size);
        ULONG result = GetAdaptersAddresses(
            family, flags, nullptr, reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buffer.data()), &size);
        if (result == ERROR_BUFFER_OVERFLOW) continue;
        if (result != NO_ERROR) return false;
        for (auto* adapter = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buffer.data());
             adapter != nullptr; adapter = adapter->Next) {
            for (auto* unicast = adapter->FirstUnicastAddress; unicast != nullptr;
                 unicast = unicast->Next) {
                if (!unicast->Address.lpSockaddr) continue;
                char text[INET6_ADDRSTRLEN]{};
                if (family == AF_INET &&
                    unicast->Address.lpSockaddr->sa_family == AF_INET) {
                    const auto* sin = reinterpret_cast<const sockaddr_in*>(
                        unicast->Address.lpSockaddr);
                    if (!InetNtopA(AF_INET, const_cast<IN_ADDR*>(&sin->sin_addr), text,
                                   static_cast<DWORD>(sizeof(text))))
                        continue;
                } else if (family == AF_INET6 &&
                           unicast->Address.lpSockaddr->sa_family == AF_INET6) {
                    const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(
                        unicast->Address.lpSockaddr);
                    if (!InetNtopA(AF_INET6, const_cast<IN6_ADDR*>(&sin6->sin6_addr), text,
                                   static_cast<DWORD>(sizeof(text))))
                        continue;
                } else {
                    continue;
                }
                if (text[0]) out.emplace_back(text);
            }
        }
        return true;
    }
    return false;
}

bool collectLiveSelfIps(HostState& state, std::vector<std::string>& out) {
    if (state.liveSelfIpsProvider) return state.liveSelfIpsProvider(out);
    if (!enumerateInterfaceAddresses(AF_INET, out)) return false;
    return enumerateInterfaceAddresses(AF_INET6, out);
}

bool collectSelfSource(HostState& state, const Req& req, bool& selfOut) {
    selfOut = false;
    SelfIpSet set;
    {
        std::lock_guard lock(state.mutex);
        for (const auto& ip : state.net.selfIps) addSelfIp(set, ip);
    }
    // Live enumeration is required even when the cached status has addresses:
    // an unavailable interface list cannot prove the caller is not this node.
    std::vector<std::string> live;
    if (!collectLiveSelfIps(state, live)) return false;
    for (const auto& ip : live) addSelfIp(set, ip);
    if (set.overflow || set.ips.empty()) return false;
    const std::string caller = canonicalIp(peerIP(req));
    if (caller.empty()) return false;
    for (const auto& ip : set.ips) {
        if (ip == caller) {
            selfOut = true;
            break;
        }
    }
    return true;
}

bool isLoopbackPeerAddress(std::string_view address) {
    int family = 0;
    unsigned char bytes[16]{};
    if (!parseIpLiteral(address, family, bytes)) return false;
    if (family == AF_INET) return bytes[0] == 127;
    if (bytes[0] == 0 && bytes[1] == 0 && bytes[2] == 0 && bytes[3] == 0 &&
        bytes[4] == 0 && bytes[5] == 0 && bytes[6] == 0 && bytes[7] == 0 &&
        bytes[8] == 0 && bytes[9] == 0 && bytes[10] == 0 && bytes[11] == 0 &&
        bytes[12] == 0 && bytes[13] == 0 && bytes[14] == 0 && bytes[15] == 1) {
        return true;
    }
    // IPv4-mapped loopback (::ffff:127.0.0.0/104).
    return bytes[0] == 0 && bytes[1] == 0 && bytes[2] == 0 && bytes[3] == 0 &&
           bytes[4] == 0 && bytes[5] == 0 && bytes[6] == 0 && bytes[7] == 0 &&
           bytes[8] == 0 && bytes[9] == 0 && bytes[10] == 0xff && bytes[11] == 0xff &&
           bytes[12] == 127;
}

bool serveOriginValid(std::string_view url) {
    if (url.size() < 10 || url.size() >= 320) return false;
    if (url.substr(0, 8) != "https://") return false;
    for (size_t i = 8; i < url.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(url[i]);
        const bool ok = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
                        (c >= 'a' && c <= 'z') || c == '.' || c == '-' ||
                        c == ':' || c == '[' || c == ']';
        if (!ok) return false;
    }
    return true;
}

bool serveOriginForHost(HostState& state, std::string& out) {
    out.clear();
    std::string authority;
    {
        std::lock_guard lock(state.mutex);
        authority = state.net.authority;
    }
    if (authority.empty()) return false;
    std::string url = "https://" + authority;
    if (!serveOriginValid(url)) return false;
    out = std::move(url);
    return true;
}

bool contentTypeIs(const Req& req, std::string_view expected) {
    const std::string ct = req.get_header_value("Content-Type");
    if (ct.size() < expected.size()) return false;
    for (size_t i = 0; i < expected.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(ct[i])) !=
            std::tolower(static_cast<unsigned char>(expected[i]))) {
            return false;
        }
    }
    if (ct.size() == expected.size()) return true;
    const char next = ct[expected.size()];
    return next == ';' || next == ' ' || next == '\t';
}

// Extract one fixed-name field from an application/x-www-form-urlencoded body.
// Returns 1 when found once, 0 when absent, and -1 for malformed/duplicate
// input. No percent-decoding is performed; values must already be strict hex.
int formExtract(std::string_view body, std::string_view name, std::string& out) {
    out.clear();
    if (body.empty() || name.empty()) return -1;
    int found = 0;
    size_t i = 0;
    while (i < body.size()) {
        const size_t start = i;
        while (i < body.size() && body[i] != '&') ++i;
        const size_t end = i;
        if (i < body.size()) ++i;
        if (end == start) return -1;
        size_t eq = start;
        while (eq < end && body[eq] != '=') ++eq;
        if (eq == end) return -1;
        if (body.substr(start, eq - start) == name) {
            if (++found > 1) return -1;
            out = std::string(body.substr(eq + 1, end - eq - 1));
        }
    }
    return found;
}

bool parseExchangeBody(const Req& req, std::string& idOut, std::string& verifierOut) {
    idOut.clear();
    verifierOut.clear();
    if (req.body.empty() || req.body.size() > 2048) return false;
    if (contentTypeIs(req, "application/json")) {
        auto doc = JsonDoc::parse(req.body);
        const auto root = doc.root();
        if (!root.isObject()) return false;
        const auto idVal = root["id"];
        const auto verifierVal = root["verifier"];
        if (!idVal.isString() || !verifierVal.isString()) return false;
        idOut = idVal.str();
        verifierOut = verifierVal.str();
        return true;
    }
    if (contentTypeIs(req, "application/x-www-form-urlencoded")) {
        if (formExtract(req.body, "id", idOut) != 1) return false;
        if (formExtract(req.body, "verifier", verifierOut) != 1) return false;
        return true;
    }
    return false;
}

bool adminRequestAllowed(HostState& state, const Req& req, const char* method, Res& res,
                         bool requireJsonWhenBody = true) {
    if (!state.local || !state.local(req)) {
        replyError(res, "Local access required.", 403);
        return false;
    }
    if (req.method != method) {
        replyError(res, "Method not allowed", 405);
        return false;
    }
    if (std::string_view(method) == "POST") {
        const std::string expected = "http://" + state.localHost;
        if (!originMatches(req.get_header_value("Origin"), expected)) {
            replyError(res, "Open this action from TailRemote.", 403);
            return false;
        }
        if (requireJsonWhenBody && !req.body.empty() && !contentTypeIs(req, "application/json")) {
            replyError(res, "Expected JSON body.", 400);
            return false;
        }
    }
    return true;
}

bool deviceIdInUseLocked(const AccessState& a, const std::string& id) {
    if (id.empty()) return true;
    for (const auto& d : a.devices) {
        if (d.active && d.id == id) return true;
    }
    for (const auto& p : a.pending) {
        if (p.active && p.deviceId == id) return true;
    }
    return false;
}

void sendAccessError(Res& res, int status, std::string_view msg) {
    sendJsonError(res, status, msg);
}

void handleEnrollPage(HostState& state, const Req& req, Res& res) {
    std::string serveOrigin;
    int mode = 0;
    if (serveOriginForHost(state, serveOrigin)) {
        std::lock_guard lock(state.access.mutex);
        pruneLocked(state.access, accessNowSec());
        if (!state.access.enroll.active) mode = 3;
        else if (state.access.enroll.armed) mode = 2;
        else mode = 1;
    }
    if (mode == 0) {
        static const char page[] =
            "<!doctype html>\n"
            "<html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
            "<title>TailRemote - Use this browser</title>"
            "<style>"
            "body{font-family:system-ui,sans-serif;background:#111;color:#eee;margin:0;padding:32px;}"
            "main{max-width:560px;margin:0 auto;}"
            "h1{font-size:20px;margin:0 0 12px;}"
            "p{font-size:14px;line-height:1.5;color:#bbb;}"
            "</style></head><body><main>"
            "<h1>Use this browser on this host</h1>"
            "<p>Tailscale Serve is not available on this host. Connect Tailscale and try again "
            "from the TailRemote Hub Access tab.</p>"
            "</main></body></html>";
        res.status = 200;
        res.set_header("Cache-Control", "no-store");
        res.set_header("Referrer-Policy", "no-referrer");
        res.set_header("X-Frame-Options", "DENY");
        res.set_header("Content-Security-Policy",
                       "default-src 'none'; style-src 'unsafe-inline'; "
                       "frame-ancestors 'none'; base-uri 'none'");
        res.set_content(page, "text/html; charset=utf-8");
        return;
    }
    const bool showButton = mode == 1;
    std::string controls;
    if (showButton) {
        controls =
            "<form id=\"enroll-form\" method=\"post\" action=\"" + serveOrigin +
            "/api/enroll/exchange\" autocomplete=\"off\">"
            "<input type=\"hidden\" name=\"id\" id=\"enroll-id\">"
            "<input type=\"hidden\" name=\"verifier\" id=\"enroll-verifier\">"
            "<button type=\"button\" id=\"enroll-go\">Approve this browser</button>"
            "</form>"
            "<p id=\"note\"></p>"
            "<script>(function(){"
            "var go=document.getElementById('enroll-go');"
            "var note=document.getElementById('note');"
            "var form=document.getElementById('enroll-form');"
            "function hex(buf){var s='';for(var i=0;i<buf.length;i++){"
            "var h=buf[i].toString(16);s+=(h.length<2?'0':'')+h;}return s;}"
            "go.addEventListener('click',function(){"
            "if(go.disabled)return;go.disabled=true;note.textContent='Confirming...';"
            "var b=new Uint8Array(32);crypto.getRandomValues(b);"
            "var verifier=hex(b);"
            "crypto.subtle.digest('SHA-256',new TextEncoder().encode(verifier)).then(function(d){"
            "var challenge=hex(new Uint8Array(d));"
            "return fetch('/api/enroll/arm',{method:'POST',cache:'no-store',"
            "credentials:'same-origin',"
            "headers:{'Content-Type':'application/json','X-TailRemote-Bootstrap':'1'},"
            "body:JSON.stringify({challenge:challenge})});"
            "}).then(function(r){if(!r.ok)throw new Error('arm');return r.json();})"
            ".then(function(j){if(!j||!j.id)throw new Error('id');"
            "document.getElementById('enroll-id').value=j.id;"
            "document.getElementById('enroll-verifier').value=verifier;"
            "form.submit();"
            "}).catch(function(){go.disabled=false;"
            "note.textContent='Enrollment failed or expired. Start again from the TailRemote Hub.';});"
            "});"
            "})();</script>";
    }
    std::string message;
    if (mode == 1) {
        message = "Approve this browser once to open the host's Tailscale Serve URL. "
                  "This works only for a browser on this host running as your user.";
    } else if (mode == 2) {
        message = "An enrollment is already in progress. Finish it in the browser that "
                  "opened this page, or start again from the TailRemote Hub.";
    } else {
        message = "No enrollment is in progress. Open the TailRemote Hub on this host, "
                  "go to the Access tab, and choose Use this browser.";
    }
    std::string page =
        "<!doctype html>\n"
        "<html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        "<title>TailRemote - Use this browser</title>"
        "<style>"
        "body{font-family:system-ui,sans-serif;background:#111;color:#eee;margin:0;padding:32px;}"
        "main{max-width:560px;margin:0 auto;}"
        "h1{font-size:20px;margin:0 0 12px;}"
        "p{font-size:14px;line-height:1.5;color:#bbb;}"
        "button{background:#2f6fed;color:#fff;border:0;border-radius:8px;padding:10px 16px;"
        "font-size:14px;cursor:pointer;}"
        "button[disabled]{background:#444;color:#999;cursor:default;}"
        "#note{min-height:20px;color:#e0a030;font-size:13px;}"
        "</style></head><body><main>"
        "<h1>Use this browser on this host</h1><p>" +
        message + "</p>" + controls + "</main></body></html>";
    res.status = 200;
    res.set_header("Cache-Control", "no-store");
    res.set_header("Referrer-Policy", "no-referrer");
    res.set_header("X-Frame-Options", "DENY");
    if (showButton) {
        res.set_header("Content-Security-Policy",
                       "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                       "connect-src 'self'; form-action " + serveOrigin +
                       "; frame-ancestors 'none'; base-uri 'none'");
    } else {
        res.set_header("Content-Security-Policy",
                       "default-src 'none'; style-src 'unsafe-inline'; "
                       "frame-ancestors 'none'; base-uri 'none'");
    }
    res.set_content(page, "text/html; charset=utf-8");
}

} // namespace

int64_t accessNowSec() {
    const std::time_t t = std::time(nullptr);
    return t > 0 ? static_cast<int64_t>(t) : 0;
}

bool accessIsValidId(std::string_view id) {
    if (id.empty() || id.size() > kAccessIdMax) return false;
    for (unsigned char c : id) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
              (c >= 'A' && c <= 'Z') || c == '-' || c == '_')) {
            return false;
        }
    }
    return true;
}

bool accessIsClaimPath(const http::Request& req) {
    return req.method == "GET" && req.path == kAccessClaimPath;
}

bool accessIsAdminPath(std::string_view path) {
    const std::string_view prefix(kAccessAdminPrefix);
    if (path.size() < prefix.size() || path.substr(0, prefix.size()) != prefix) return false;
    return path.size() == prefix.size() || path[prefix.size()] == '/';
}

bool accessIsLocalEnrollPath(std::string_view path) {
    return path == kAccessEnrollPagePath || path == kAccessEnrollArmPath;
}

bool accessIsExchangePath(std::string_view path) {
    return path == kAccessEnrollExchangePath;
}

bool accessIsTailnetIp(std::string_view ip) {
    return isTailnetIpLiteral(ip);
}

bool accessValidateUnattendedLabel(std::string_view raw, std::string& out) {
    return validateUnattendedLabel(raw, out);
}

bool accessInit(HostState& state) {
    auto& a = state.access;
    std::lock_guard lock(a.mutex);
    for (auto& p : a.pending) dropPending(p);
    for (auto& d : a.devices) dropDevice(d);
    for (auto& r : a.rate) r = AccessRate{};
    dropEnroll(a.enroll);
    const auto path = accessFilePath(state);
    if (path.empty()) return true;
    if (!loadRegistryLocked(a, path)) {
        // Fail closed: a corrupt/unreadable registry never leaves partial
        // device records trusted.
        for (auto& d : a.devices) dropDevice(d);
        return false;
    }
    return true;
}

void accessShutdown(HostState& state) {
    auto& a = state.access;
    const auto path = accessFilePath(state);
    std::lock_guard lock(a.mutex);
    bool dirty = false;
    for (auto& d : a.devices) {
        if (d.active && d.lastSeen != d.lastSeenPersisted) {
            dirty = true;
            break;
        }
    }
    if (dirty && !path.empty()) (void)saveRegistryLocked(a, path);
    for (auto& p : a.pending) dropPending(p);
    for (auto& d : a.devices) dropDevice(d);
    for (auto& r : a.rate) r = AccessRate{};
    dropEnroll(a.enroll);
}

void accessClearPending(HostState& state) {
    auto& a = state.access;
    std::lock_guard lock(a.mutex);
    for (auto& p : a.pending) dropPending(p);
}

bool accessGateDirect(HostState& state, http::Request& req, http::Response& res) {
    return gateInternal(state, req, res, identityForDirect(req));
}

bool accessGateServe(HostState& state, http::Request& req, http::Response& res) {
    AccessIdentity identity = identityForServe(state, req, peerIP(req));
    return gateInternal(state, req, res, identity);
}

bool accessDeviceForRequest(HostState& state, const http::Request& req,
                            std::string& deviceIdOut) {
    return lookupDeviceForRequest(state, req, deviceIdOut);
}

bool accessSelfSource(HostState& state, const http::Request& req, bool& selfOut) {
    return collectSelfSource(state, req, selfOut);
}

bool accessLocalEnrollAllowed(HostState& state, const http::Request& req) {
    if (state.port <= 0) return false;
    if (req.has_header("X-Forwarded-For")) return false;
    if (!isLoopbackPeerAddress(req.remote_addr)) return false;
    if (req.get_header_value("Host") != state.localHost) return false;
    if (state.loopbackOwnerVerifier) {
        return state.loopbackOwnerVerifier(req.remote_port, state.port);
    }
    const int pid = loopbackPeerPid(req.remote_port, state.port);
    if (pid <= 0) return false;
    return settings::isAuthorizedLocalOwnerProcess(static_cast<std::uint32_t>(pid));
}

void accessHandleLocalEnroll(HostState& state, const http::Request& req,
                             http::Response& res) {
    if (!accessLocalEnrollAllowed(state, req)) {
        sendAccessError(res, 403, "Enrollment is only available on this host.");
        return;
    }
    if (req.path == kAccessEnrollPagePath) {
        if (req.method != "GET") {
            sendAccessError(res, 405, "Method not allowed");
            return;
        }
        handleEnrollPage(state, req, res);
        return;
    }
    if (req.path != kAccessEnrollArmPath) {
        sendAccessError(res, 404, "Not found");
        return;
    }
    if (req.method != "POST") {
        sendAccessError(res, 405, "Method not allowed");
        return;
    }
    const std::string loopbackOrigin = "http://" + state.localHost;
    if (!originMatches(req.get_header_value("Origin"), loopbackOrigin)) {
        sendAccessError(res, 403, "Enrollment requires this host's browser.");
        return;
    }
    if (req.get_header_value(kAccessEnrollBootstrapHeader) != "1") {
        sendAccessError(res, 403, "Enrollment requires this host's browser.");
        return;
    }
    if (!contentTypeIs(req, "application/json")) {
        sendAccessError(res, 400, "Expected JSON enrollment body.");
        return;
    }
    if (req.body.empty() || req.body.size() > 1024) {
        sendAccessError(res, 400, "Expected JSON enrollment body.");
        return;
    }
    auto doc = JsonDoc::parse(req.body);
    const auto root = doc.root();
    const std::string challenge = root.isObject() ? root["challenge"].str() : std::string{};
    if (!isHex(challenge, kAccessEnrollChallengeHexLen)) {
        sendAccessError(res, 400, "Invalid enrollment challenge.");
        return;
    }
    const int64_t now = accessNowSec();
    int status = 0;
    const char* message = nullptr;
    bool limited = false;
    std::string id;
    int64_t expires = 0;
    {
        auto& a = state.access;
        std::lock_guard lock(a.mutex);
        pruneLocked(a, now);
        if (!a.enroll.active) {
            status = 409;
            message = "No enrollment is in progress.";
            limited = !rateAllowLocked(a, "enroll-arm-invalid", now);
        } else if (a.enroll.armed) {
            status = 409;
            message = "Enrollment is already in progress.";
            limited = !rateAllowLocked(a, "enroll-arm-invalid", now);
        } else {
            a.enroll.challenge = challenge;
            a.enroll.armed = true;
            id = a.enroll.id;
            expires = a.enroll.expiresAt;
        }
    }
    if (status != 0) {
        if (limited) sendAccessError(res, 429, "Too many enrollment attempts.");
        else sendAccessError(res, status, message ? message : "Enrollment failed.");
        return;
    }
    auto out = MutJsonDoc::object();
    out.root().set("id", id).set("expiresAt", static_cast<int64_t>(expires));
    sendRawJson(res, 200, out.dump());
}

void accessHandleSelfEnrollExchange(HostState& state, const http::Request& req,
                                    http::Response& res) {
    if (req.method != "POST") {
        sendAccessError(res, 405, "Method not allowed");
        return;
    }
    bool self = false;
    if (!collectSelfSource(state, req, self) || !self) {
        sendAccessError(res, 403, "Self Tailscale Serve requests are not allowed.");
        return;
    }
    std::string serveOrigin;
    if (!serveOriginForHost(state, serveOrigin)) {
        sendAccessError(res, 403, "Self Tailscale Serve requests are not allowed.");
        return;
    }
    const std::string loopbackOrigin = "http://" + state.localHost;
    const std::string origin = req.get_header_value("Origin");
    if (!originMatches(origin, serveOrigin) && !originMatches(origin, loopbackOrigin)) {
        sendAccessError(res, 403, "Open this action from TailRemote.");
        return;
    }
    std::string id;
    std::string verifier;
    if (!parseExchangeBody(req, id, verifier) || !isHex(id, kAccessEnrollIdHexLen) ||
        !isHex(verifier, kAccessEnrollVerifierHexLen)) {
        int status = 403;
        const char* message = "Enrollment failed or expired.";
        {
            auto& a = state.access;
            std::lock_guard lock(a.mutex);
            const int64_t now = accessNowSec();
            pruneLocked(a, now);
            if (!rateAllowLocked(a, "enroll-exchange-invalid", now)) {
                status = 429;
                message = "Too many enrollment attempts.";
            }
        }
        secureWipe(id);
        secureWipe(verifier);
        sendAccessError(res, status, message);
        return;
    }

    std::string hostName = deviceName();
    std::string rawLabel = hostName.empty() ? std::string("Browser on this host")
                                             : hostName + " - this browser";
    std::string deviceNameLabel = copyLabel(rawLabel, kNameMax);
    std::string userAgent = req.get_header_value("User-Agent");
    std::string callerIp = peerIP(req);

    const int64_t now = accessNowSec();
    int status = 0;
    const char* message = nullptr;
    std::string token;
    std::string tokenHash;
    std::string computed;
    {
        auto& a = state.access;
        std::lock_guard lock(a.mutex);
        pruneLocked(a, now);
        AccessEnroll& en = a.enroll;
        const bool match = en.active && constantTimeEqual(en.id, id);
        if (!match) {
            if (!rateAllowLocked(a, "enroll-exchange-invalid", now)) {
                status = 429;
                message = "Too many enrollment attempts.";
            } else {
                status = 403;
                message = "Enrollment failed or expired.";
            }
        } else if (!en.armed || now > en.expiresAt) {
            dropEnroll(en);
            if (!rateAllowLocked(a, "enroll-exchange-invalid", now)) {
                status = 429;
                message = "Too many enrollment attempts.";
            } else {
                status = 403;
                message = "Enrollment failed or expired.";
            }
        } else {
            std::string deviceId = en.deviceId;
            const bool verified = sha256Hex(verifier, computed) &&
                                  constantTimeEqual(computed, en.challenge);
            // Single-use: any matching exchange attempt consumes the record,
            // whether it succeeds or fails.
            dropEnroll(en);
            if (!verified) {
                status = 403;
                message = "Enrollment failed or expired.";
            } else if (countDevicesLocked(a) >= kAccessMaxDevices) {
                status = 409;
                message = "Device limit reached.";
            } else if (!randomHex(token, kAccessTokenBytes) ||
                       !sha256Hex(token, tokenHash)) {
                status = 500;
                message = "Could not approve device.";
            } else if (!accessIsValidId(deviceId) || !isHex(tokenHash, kAccessHashLen) ||
                       findDeviceByIdLocked(a, deviceId) ||
                       findDeviceByTokenHashLocked(a, tokenHash)) {
                status = 500;
                message = "Could not persist device approval.";
            } else {
                const int slot = allocDeviceSlotLocked(a);
                if (slot < 0) {
                    status = 409;
                    message = "Device limit reached.";
                } else {
                    AccessDevice& d = a.devices[slot];
                    d = AccessDevice{};
                    d.active = true;
                    d.unattended = false;
                    d.id = deviceId;
                    d.tokenHash = tokenHash;
                    d.login.clear();
                    d.name = deviceNameLabel;
                    d.peer = "this host";
                    d.ip = copyLabel(callerIp, kIpMax);
                    d.userAgent = copyLabel(userAgent, kUserAgentMax);
                    d.createdAt = now;
                    d.lastSeen = now;
                    d.lastSeenPersisted = now;
                    if (!saveRegistryLocked(a, accessFilePath(state))) {
                        dropDevice(d);
                        status = 500;
                        message = "Could not persist device approval.";
                    }
                }
            }
        }
    }
    secureWipe(verifier);
    secureWipe(computed);
    secureWipe(tokenHash);
    if (status != 0) {
        secureWipe(token);
        sendAccessError(res, status, message ? message : "Enrollment failed.");
        return;
    }
    res.status = 302;
    res.set_header("Location", "/");
    res.set_header("Cache-Control", "no-store");
    res.set_header("Referrer-Policy", "no-referrer");
    res.set_header("X-Frame-Options", "DENY");
    res.set_header("Set-Cookie", makeDeviceCookie(token));
    res.set_content("", "text/plain");
    secureWipe(token);
}

void accessReplyApprovalRequired(http::Response& res) {
    sendApprovalRequired(res, false);
}

bool accessDeviceValid(HostState& state, const std::string& deviceId) {
    if (deviceId.empty()) return false;
    std::lock_guard lock(state.access.mutex);
    return findDeviceByIdLocked(state.access, deviceId) != nullptr;
}

bool accessHandleClaim(HostState& state, const http::Request& req, http::Response& res) {
    auto& a = state.access;
    std::string hash;
    bool hasCookie = false;
    const bool hasHash = deviceTokenHash(req, hash, hasCookie);
    enum class ClaimResult { Missing, Pending, Expired, Denied, Approved };
    ClaimResult result = ClaimResult::Missing;
    std::string code;
    int64_t expiresAt = 0;
    {
        std::lock_guard lock(a.mutex);
        const int64_t now = accessNowSec();
        if (hasHash) {
            if (findDeviceByTokenHashLocked(a, hash)) {
                result = ClaimResult::Approved;
            } else {
                const int idx = findPendingIndexByTokenHashLocked(a, hash);
                if (idx >= 0) {
                    AccessPending& p = a.pending[idx];
                    if (now > p.expiresAt) {
                        dropPending(p);
                        result = ClaimResult::Expired;
                    } else if (p.denied) {
                        dropPending(p);
                        result = ClaimResult::Denied;
                    } else {
                        expiresAt = p.expiresAt;
                        code = p.pairingCode;
                        result = ClaimResult::Pending;
                    }
                }
            }
        }
    }
    secureWipe(hash);
    const std::string clearCookie = clearDeviceCookie();
    switch (result) {
    case ClaimResult::Approved:
        sendRawJson(res, 200, "{\"state\":\"approved\"}");
        break;
    case ClaimResult::Pending:
        sendRawJson(res, 200, "{\"state\":\"pending\",\"expiresAt\":" +
                                  std::to_string(static_cast<long long>(expiresAt)) +
                                  ",\"code\":\"" + code + "\"}");
        break;
    case ClaimResult::Denied:
        sendRawJson(res, 200, "{\"state\":\"denied\"}", clearCookie);
        break;
    case ClaimResult::Expired:
        sendRawJson(res, 404, "{\"state\":\"expired\"}", clearCookie);
        break;
    case ClaimResult::Missing:
    default:
        sendRawJson(res, 404, "{\"state\":\"missing\"}", hasCookie ? clearCookie : std::string{});
        break;
    }
    return true;
}

void registerAccessRoutes(http::Server& server, HostState& state) {
    auto handleState = [&state](const Req& r, Res& res) {
        if (!adminRequestAllowed(state, r, "GET", res)) return;
        std::vector<AccessPending> pends;
        std::vector<AccessDevice> devs;
        bool enrollActive = false;
        int64_t enrollExpires = 0;
        {
            std::lock_guard lock(state.access.mutex);
            pruneLocked(state.access, accessNowSec());
            if (state.access.enroll.active) {
                enrollActive = true;
                enrollExpires = state.access.enroll.expiresAt;
            }
            for (const auto& p : state.access.pending) {
                if (p.active && !p.denied) pends.push_back(p);
            }
            for (const auto& d : state.access.devices) {
                if (d.active) devs.push_back(d);
            }
        }
        std::vector<int> activeSessions(devs.size(), 0);
        {
            std::lock_guard lock(state.mutex);
            for (const auto& [sid, active] : state.sessions) {
                (void)sid;
                if (active.deviceId.empty()) continue;
                for (size_t i = 0; i < devs.size(); ++i) {
                    if (devs[i].id == active.deviceId) {
                        ++activeSessions[i];
                        break;
                    }
                }
            }
        }
        auto doc = MutJsonDoc::object();
        auto root = doc.root();
        root.set("enabled", true);
        auto pendingArr = root.addArr("pending");
        for (auto& p : pends) {
            auto row = pendingArr.pushObj();
            row.set("id", p.id)
               .set("code", p.pairingCode)
               .set("login", p.login)
               .set("name", p.name)
               .set("peer", p.peer)
               .set("ip", p.ip)
               .set("userAgent", p.userAgent)
               .set("createdAt", static_cast<int64_t>(p.createdAt))
               .set("expiresAt", static_cast<int64_t>(p.expiresAt));
            secureWipe(p.tokenHash);
        }
        auto deviceArr = root.addArr("devices");
        for (size_t i = 0; i < devs.size(); ++i) {
            auto& d = devs[i];
            auto row = deviceArr.pushObj();
            row.set("id", d.id)
               .set("login", d.login)
               .set("name", d.name)
               .set("peer", d.peer)
               .set("ip", d.ip)
               .set("userAgent", d.userAgent)
               .set("createdAt", static_cast<int64_t>(d.createdAt))
               .set("lastSeen", static_cast<int64_t>(d.lastSeen))
               .set("activeSessions", activeSessions[i])
               .set("unattended", d.unattended);
            secureWipe(d.tokenHash);
        }
        auto selfEnroll = root.addObj("selfEnroll");
        selfEnroll.set("active", enrollActive).set("expiresAt", static_cast<int64_t>(enrollExpires));
        sendRawJson(res, 200, doc.dump());
    };

    auto handleDeviceAdd = [&state](const Req& r, Res& res) {
        if (!adminRequestAllowed(state, r, "POST", res)) return;
        if (!contentTypeIs(r, "application/json")) {
            sendAccessError(res, 400, "Expected JSON body.");
            return;
        }
        if (r.body.empty() || r.body.size() > 2048) {
            sendAccessError(res, 400, "Invalid request body.");
            return;
        }
        auto doc = JsonDoc::parse(r.body);
        const auto root = doc.root();
        if (!root.isObject()) {
            sendAccessError(res, 400, "Expected JSON body.");
            return;
        }
        bool badField = false;
        root.forEachObject([&](std::string_view key, JsonVal) {
            if (key != "label" && key != "unattended") badField = true;
        });
        const auto unattendedVal = root["unattended"];
        const auto labelVal = root["label"];
        if (badField || !unattendedVal.isBool() || !unattendedVal.boolean()) {
            sendAccessError(res, 400, "Invalid request body.");
            return;
        }
        if (!labelVal.isString()) {
            sendAccessError(res, 400, "Label is required.");
            return;
        }
        std::string label;
        if (!validateUnattendedLabel(labelVal.str(), label)) {
            sendAccessError(res, 400, "Invalid label.");
            return;
        }

        const int64_t now = accessNowSec();
        std::string id;
        std::string token;
        std::string hash;
        int status = 0;
        const char* message = nullptr;
        bool generated = false;
        {
            auto& a = state.access;
            std::lock_guard lock(a.mutex);
            pruneLocked(a, now);
            if (countDevicesLocked(a) >= kAccessMaxDevices) {
                status = 409;
                message = "Device limit reached.";
            } else {
                for (int attempt = 0; attempt < 8 && !generated; ++attempt) {
                    if (!randomHex(id, kAccessIdBytes) ||
                        !randomHex(token, kAccessTokenBytes) ||
                        !sha256Hex(token, hash)) {
                        break;
                    }
                    if (!deviceIdInUseLocked(a, id) &&
                        !findDeviceByTokenHashLocked(a, hash)) {
                        generated = true;
                    }
                }
                if (!generated) {
                    status = 500;
                    message = "Could not create device.";
                } else {
                    const int slot = allocDeviceSlotLocked(a);
                    if (slot < 0) {
                        status = 409;
                        message = "Device limit reached.";
                    } else {
                        AccessDevice& d = a.devices[slot];
                        d = AccessDevice{};
                        d.active = true;
                        d.unattended = true;
                        d.id = id;
                        d.tokenHash = hash;
                        d.name = label;
                        d.createdAt = now;
                        d.lastSeen = 0;
                        d.lastSeenPersisted = 0;
                        if (!saveRegistryLocked(a, accessFilePath(state))) {
                            dropDevice(d);
                            status = 500;
                            message = "Failed to persist device.";
                        }
                    }
                }
            }
        }
        if (status != 0) {
            secureWipe(token);
            secureWipe(hash);
            sendAccessError(res, status, message ? message : "Error");
            return;
        }

        const std::string attributes = deviceCookieAttrs() + "; Max-Age=" +
                                       std::to_string(kAccessDeviceCookieMaxAge);
        std::string setCookie = std::string(kAccessDeviceCookie) + "=" + token + "; " + attributes;
        auto out = MutJsonDoc::object();
        auto outRoot = out.root();
        outRoot.set("ok", true);
        auto device = outRoot.addObj("device");
        device.set("id", id)
            .set("name", label)
            .set("unattended", true)
            .set("login", "")
            .set("peer", "")
            .set("ip", "")
            .set("userAgent", "")
            .set("createdAt", static_cast<int64_t>(now))
            .set("lastSeen", static_cast<int64_t>(0))
            .set("activeSessions", 0);
        auto cookie = outRoot.addObj("cookie");
        cookie.set("name", kAccessDeviceCookie)
            .set("value", token)
            .set("attributes", attributes)
            .set("setCookie", setCookie);
        std::string body = out.dump();
        sendRawJson(res, 201, body);
        secureWipe(token);
        secureWipe(hash);
        secureWipe(setCookie);
        secureWipe(body);
    };

    auto handleSelfEnrollStart = [&state](const Req& r, Res& res) {
        if (!adminRequestAllowed(state, r, "POST", res)) return;
        std::string serveOrigin;
        if (!serveOriginForHost(state, serveOrigin)) {
            sendAccessError(res, 409, "Tailscale Serve is not available.");
            return;
        }
        (void)serveOrigin;
        if (state.port <= 0) {
            sendAccessError(res, 500, "Host listener is not available.");
            return;
        }
        const int64_t now = accessNowSec();
        std::string id;
        std::string deviceId;
        bool generated = false;
        int64_t expires = 0;
        {
            auto& a = state.access;
            std::lock_guard lock(a.mutex);
            pruneLocked(a, now);
            for (int attempt = 0; attempt < 4 && !generated; ++attempt) {
                if (!randomHex(id, kAccessEnrollIdBytes) ||
                    !randomHex(deviceId, kAccessIdBytes)) {
                    break;
                }
                if (!deviceIdInUseLocked(a, deviceId) && id != a.enroll.id) generated = true;
            }
            if (generated) {
                dropEnroll(a.enroll);
                a.enroll.active = true;
                a.enroll.armed = false;
                a.enroll.id = id;
                a.enroll.deviceId = deviceId;
                a.enroll.createdAt = now;
                a.enroll.expiresAt = now + kAccessEnrollTtlSec;
                expires = a.enroll.expiresAt;
            }
        }
        if (!generated) {
            sendAccessError(res, 500, "Could not start enrollment.");
            return;
        }
        auto out = MutJsonDoc::object();
        out.root()
            .set("url", "http://127.0.0.1:" + std::to_string(state.port) + "/enroll")
            .set("expiresAt", static_cast<int64_t>(expires));
        sendRawJson(res, 200, out.dump());
    };

    auto handleSelfEnrollCancel = [&state](const Req& r, Res& res) {
        if (!adminRequestAllowed(state, r, "POST", res)) return;
        {
            auto& a = state.access;
            std::lock_guard lock(a.mutex);
            pruneLocked(a, accessNowSec());
            dropEnroll(a.enroll);
        }
        sendJsonOk(res);
    };

    auto handleApprove = [&state](const Req& r, Res& res) {
        if (!adminRequestAllowed(state, r, "POST", res)) return;
        if (!accessIsValidId(r.segment)) {
            sendAccessError(res, 404, "Not found");
            return;
        }
        const int64_t now = accessNowSec();
        int status = 0;
        const char* msg = nullptr;
        {
            auto& a = state.access;
            std::lock_guard lock(a.mutex);
            AccessPending* p = findPendingByIdLocked(a, r.segment);
            if (!p) {
                status = 404;
                msg = "Pending request not found.";
            } else if (now > p->expiresAt) {
                status = 409;
                msg = "Pending request expired.";
            } else if (p->denied) {
                status = 409;
                msg = "Pending request already handled.";
            } else if (countDevicesLocked(a) >= kAccessMaxDevices) {
                status = 409;
                msg = "Device limit reached.";
            } else if (!accessIsValidId(p->deviceId) || !isHex(p->tokenHash, kAccessHashLen) ||
                       findDeviceByIdLocked(a, p->deviceId) ||
                       findDeviceByTokenHashLocked(a, p->tokenHash)) {
                status = 500;
                msg = "Failed to persist device approval.";
            } else {
                const int slot = allocDeviceSlotLocked(a);
                if (slot < 0) {
                    status = 409;
                    msg = "Device limit reached.";
                } else {
                    AccessDevice& d = a.devices[slot];
                    d = AccessDevice{};
                    d.active = true;
                    d.unattended = false;
                    d.id = p->deviceId;
                    d.tokenHash = p->tokenHash;
                    d.login = p->login;
                    d.name = p->name;
                    d.peer = p->peer;
                    d.ip = p->ip;
                    d.userAgent = p->userAgent;
                    d.createdAt = p->createdAt > 0 ? p->createdAt : now;
                    d.lastSeen = now;
                    d.lastSeenPersisted = now;
                    if (!saveRegistryLocked(a, accessFilePath(state))) {
                        dropDevice(d);
                        status = 500;
                        msg = "Failed to persist device approval.";
                    } else {
                        dropPending(*p);
                    }
                }
            }
        }
        if (status != 0) {
            sendAccessError(res, status, msg ? msg : "Error");
            return;
        }
        sendJsonOk(res);
    };

    auto handleDeny = [&state](const Req& r, Res& res) {
        if (!adminRequestAllowed(state, r, "POST", res)) return;
        if (!accessIsValidId(r.segment)) {
            sendAccessError(res, 404, "Not found");
            return;
        }
        const int64_t now = accessNowSec();
        int status = 0;
        const char* msg = nullptr;
        {
            auto& a = state.access;
            std::lock_guard lock(a.mutex);
            AccessPending* p = findPendingByIdLocked(a, r.segment);
            if (!p) {
                status = 404;
                msg = "Pending request not found.";
            } else if (now > p->expiresAt) {
                status = 409;
                msg = "Pending request expired.";
            } else if (p->denied) {
                status = 409;
                msg = "Pending request already handled.";
            } else {
                p->denied = true;
            }
        }
        if (status != 0) {
            sendAccessError(res, status, msg ? msg : "Error");
            return;
        }
        sendJsonOk(res);
    };

    auto handleRevoke = [&state](const Req& r, Res& res) {
        if (!adminRequestAllowed(state, r, "POST", res)) return;
        if (!accessIsValidId(r.segment)) {
            sendAccessError(res, 404, "Not found");
            return;
        }
        int status = 0;
        const char* msg = nullptr;
        {
            auto& a = state.access;
            std::lock_guard lock(a.mutex);
            AccessDevice* d = findDeviceByIdLocked(a, r.segment);
            if (!d) {
                status = 404;
                msg = "Device not found.";
            } else {
                AccessDevice backup = *d;
                d->active = false;
                if (!saveRegistryLocked(a, accessFilePath(state))) {
                    *d = backup;
                    secureWipe(backup.tokenHash);
                    status = 500;
                    msg = "Failed to persist device revocation.";
                } else {
                    dropDevice(*d);
                    secureWipe(backup.tokenHash);
                }
            }
        }
        if (status != 0) {
            sendAccessError(res, status, msg ? msg : "Error");
            return;
        }
        const int closed = revokeSessionsForDevice(state, r.segment);
        auto out = MutJsonDoc::object();
        out.root().set("ok", true).set("sessionsClosed", closed);
        sendRawJson(res, 200, out.dump());
    };

    // Every path is routed through Any so an unsupported method reaches our
    // 405 check instead of falling through to a static-file 404.
    server.Any(std::string(kAccessAdminPrefix), handleState);
    server.Any("/api/access/devices", handleDeviceAdd);
    server.Any(kAccessSelfEnrollStartPath, handleSelfEnrollStart);
    server.Any(kAccessSelfEnrollCancelPath, handleSelfEnrollCancel);
    server.Any("/api/access/pending/{id}/approve", handleApprove);
    server.Any("/api/access/pending/{id}/deny", handleDeny);
    server.Any("/api/access/devices/{id}/revoke", handleRevoke);
    server.Any(kAccessEnrollPagePath, [&state](const Req& r, Res& res) {
        accessHandleLocalEnroll(state, r, res);
    });
    server.Any(kAccessEnrollArmPath, [&state](const Req& r, Res& res) {
        accessHandleLocalEnroll(state, r, res);
    });
    server.Any(kAccessEnrollExchangePath, [&state](const Req& r, Res& res) {
        accessHandleSelfEnrollExchange(state, r, res);
    });
}

} // namespace tv::host_detail
