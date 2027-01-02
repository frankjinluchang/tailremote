#include <winsock2.h>
#include "CliInternal.h"
#include "AfUnixHttp.h"
#include "HttpClient.h"
#include "I18n.h"
#include "SettingsStore.h"
#include "WinFs.h"
#include <windows.h>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace tv {
namespace {

using cli::fail;

constexpr size_t kMaxLabelBytes = 128;

void accessUsage(FILE* stream) {
    std::fputs(
        "Usage: tailremote access <command> [options]\n"
        "\n"
        "Commands:\n"
        "  list                              List pending requests, approved devices, and blocked sources\n"
        "  pending                           List pending approval requests\n"
        "  devices                           List approved devices\n"
        "  approve <id|code>                 Approve a pending request\n"
        "  deny <id|code>                    Deny a pending request\n"
        "  revoke <device-id>                Revoke an approved device and close its sessions\n"
        "  denied list                       List blocked sources\n"
        "  denied remove <ip> --transport <serve|direct>\n"
        "                                    Remove a blocked source\n"
        "  device add --label <text> --unattended --cookie-out <path>\n"
        "                                    Create an approved unattended device and\n"
        "                                    write its tr_sess cookie to a private file\n"
        "\n"
        "Options:\n"
        "  --json                            Print machine-readable JSON\n"
        "  --port <N>                        Local admin port override\n",
        stream);
}

struct CliHttpResponse {
    unsigned long status = 0;
    unsigned long transportError = 0;
    bool transportOk = false;
    std::string body;
};

std::string adminTransportMessage(unsigned long err, const std::wstring& socketPath, int port) {
    const std::string path = i18n::toUtf8(socketPath);
    if (err == 10002 || err == WSAECONNREFUSED) {
        return "TailRemote host is not running or its admin socket (" + path +
               ") is stale for port " + std::to_string(port) + ".";
    }
    if (err == WSAEACCES) {
        return "Access denied connecting to the TailRemote admin socket (" + path +
               "). Run this command as the authorized Windows user.";
    }
    if (err == WSAETIMEDOUT) {
        return "Timed out querying the TailRemote admin socket (" + path + ").";
    }
    return "Local admin request to the TailRemote admin socket (" + path +
           ") failed (Winsock error " + std::to_string(err) + ").";
}

int reportApiFailure(const CliHttpResponse& resp, const std::wstring& socketPath, int port) {
    if (!resp.transportOk) return fail(adminTransportMessage(resp.transportError, socketPath, port));
    std::string msg;
    auto doc = JsonDoc::parse(resp.body);
    if (doc.isObject()) msg = doc.root().str("error");
    if (msg.empty()) msg = "Request failed (HTTP " + std::to_string(resp.status) + ").";
    if (resp.status == 403) {
        msg += " Run this command as the authorized Windows user or an administrator.";
    }
    return fail(msg);
}

bool apiCall(int port, const char* method, const std::string& path, const std::string& body,
             CliHttpResponse& out, int receiveTimeoutMs = 5000) {
    const std::wstring socketPath = settings::resolveAdminSocketPath(port);
    tv::http::RequestOptions opts;
    const std::wstring wideMethod = i18n::toWide(method);
    const std::wstring widePath = i18n::toWide(path);
    opts.method = wideMethod.c_str();
    opts.path = widePath.c_str();
    opts.body = body;
    opts.maxBytes = 1024 * 1024;
    auto resp = tv::http::afUnixRequest(socketPath, opts, 1500, 1500, receiveTimeoutMs);
    out.transportOk = resp.transportOk;
    out.status = resp.status;
    out.transportError = static_cast<unsigned long>(resp.winError);
    out.body = std::move(resp.body);
    if (!out.transportOk) {
        reportApiFailure(out, socketPath, port);
        return false;
    }
    if (out.status < 200 || out.status >= 300) {
        reportApiFailure(out, socketPath, port);
        return false;
    }
    return true;
}

void secureWipe(std::string& s) {
    if (!s.empty()) SecureZeroMemory(s.data(), s.size());
    s.clear();
}

void printJsonBody(const std::string& body) {
    if (!body.empty()) std::fwrite(body.data(), 1, body.size(), stdout);
    if (body.empty() || body.back() != '\n') std::fputc('\n', stdout);
    std::fflush(stdout);
}

void appendJsonString(std::string& out, std::string_view s) {
    out.push_back('"');
    for (unsigned char c : s) {
        switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\b': out += "\\b"; break;
        case '\f': out += "\\f"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20) {
                char buf[8];
                std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                out += buf;
            } else {
                out.push_back(static_cast<char>(c));
            }
        }
    }
    out.push_back('"');
}

bool appendJsonValue(std::string& out, JsonVal v) {
    if (!v) return false;
    if (v.isNull()) {
        out += "null";
        return true;
    }
    if (v.isBool()) {
        out += v.boolean() ? "true" : "false";
        return true;
    }
    if (v.isInt()) {
        out += std::to_string(v.i64());
        return true;
    }
    if (v.isNum()) {
        const double d = v.num();
        if (!std::isfinite(d)) {
            out += "null";
            return true;
        }
        char buf[64];
        std::snprintf(buf, sizeof(buf), "%.17g", d);
        out += buf;
        return true;
    }
    if (v.isString()) {
        appendJsonString(out, v.str());
        return true;
    }
    if (v.isArray()) {
        out.push_back('[');
        bool first = true;
        bool ok = true;
        v.forEachArray([&](JsonVal item) {
            if (!first) out.push_back(',');
            first = false;
            if (!appendJsonValue(out, item)) ok = false;
        });
        out.push_back(']');
        return ok;
    }
    if (v.isObject()) {
        out.push_back('{');
        bool first = true;
        bool ok = true;
        v.forEachObject([&](std::string_view key, JsonVal item) {
            if (!first) out.push_back(',');
            first = false;
            appendJsonString(out, key);
            out.push_back(':');
            if (!appendJsonValue(out, item)) ok = false;
        });
        out.push_back('}');
        return ok;
    }
    return false;
}

bool fetchState(int port, JsonDoc& doc) {
    CliHttpResponse resp;
    if (!apiCall(port, "GET", "/api/access", {}, resp)) return false;
    auto parsed = JsonDoc::parse(resp.body);
    if (!parsed.isObject()) {
        fail("Invalid response from the local admin endpoint.");
        return false;
    }
    doc = std::move(parsed);
    return true;
}

std::string labelFor(JsonVal row) {
    for (const char* key : {"name", "login", "ip"}) {
        const std::string v = row.str(key);
        if (!v.empty()) return v;
    }
    return "Unknown device";
}

void printPending(JsonVal state) {
    auto pending = state["pending"];
    const size_t n = pending.isArray() ? pending.size() : 0;
    std::printf("Pending requests: %zu\n", n);
    pending.forEachArray([](JsonVal p) {
        if (!p.isObject()) return;
        std::printf("  - id: %s\n", p.str("id").c_str());
        const std::string code = p.str("code");
        std::printf("    code: %s\n", code.empty() ? "(none)" : code.c_str());
        std::printf("    name: %s\n", p.str("name").c_str());
        std::printf("    platform: %s\n", p.str("platform").c_str());
        const std::string transport = p.str("transport");
        if (!transport.empty()) std::printf("    transport: %s\n", transport.c_str());
        const std::string ip = p.str("ip");
        if (!ip.empty()) std::printf("    address: %s\n", ip.c_str());
        std::printf("    expiresAt: %lld\n", static_cast<long long>(p.i64("expiresAt", 0)));
    });
}

void printDevices(JsonVal state) {
    auto devices = state["devices"];
    const size_t n = devices.isArray() ? devices.size() : 0;
    std::printf("Approved devices: %zu\n", n);
    devices.forEachArray([](JsonVal d) {
        if (!d.isObject()) return;
        std::printf("  - id: %s\n", d.str("id").c_str());
        std::printf("    name: %s\n", labelFor(d).c_str());
        const std::string platform = d.str("platform");
        if (!platform.empty()) std::printf("    platform: %s\n", platform.c_str());
        std::printf("    unattended: %s\n", d.boolean("unattended", false) ? "yes" : "no");
        std::printf("    activeSessions: %d\n", d.i32("activeSessions", 0));
        std::printf("    createdAt: %lld\n", static_cast<long long>(d.i64("createdAt", 0)));
        const int64_t lastSeen = d.i64("lastSeen", 0);
        if (lastSeen > 0) std::printf("    lastSeen: %lld\n", static_cast<long long>(lastSeen));
        else std::printf("    lastSeen: never\n");
    });
}

void printDenied(JsonVal state) {
    auto denied = state["denied"];
    const size_t n = denied.isArray() ? denied.size() : 0;
    std::printf("Blocked sources: %zu\n", n);
    if (n == 0) {
        std::printf("No blocked sources.\n");
        return;
    }
    denied.forEachArray([](JsonVal d) {
        if (!d.isObject()) return;
        std::printf("  - address: %s\n", d.str("ip").c_str());
        const std::string transport = d.str("transport");
        if (!transport.empty()) std::printf("    transport: %s\n", transport.c_str());
    });
}

bool isSafeId(std::string_view s) {
    if (s.empty() || s.size() > 64) return false;
    for (unsigned char c : s) {
        const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
                        (c >= 'A' && c <= 'Z') || c == '-' || c == '_';
        if (!ok) return false;
    }
    return true;
}

bool isHex64(std::string_view s) {
    if (s.size() != 64) return false;
    for (unsigned char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

int cmdList(int port, bool json, bool pendingOnly, bool devicesOnly) {
    if (json && !pendingOnly && !devicesOnly) {
        CliHttpResponse resp;
        if (!apiCall(port, "GET", "/api/access", {}, resp)) return 1;
        printJsonBody(resp.body);
        return 0;
    }
    JsonDoc state;
    if (!fetchState(port, state)) return 1;
    const auto root = state.root();
    if (json) {
        const char* key = pendingOnly ? "pending" : "devices";
        std::string out = "{";
        appendJsonString(out, key);
        out.push_back(':');
        if (!appendJsonValue(out, root[key])) {
            return fail("Invalid response from the local admin endpoint.");
        }
        out.push_back('}');
        printJsonBody(out);
        return 0;
    }
    if (pendingOnly) {
        printPending(root);
    } else if (devicesOnly) {
        printDevices(root);
    } else {
        printPending(root);
        printDevices(root);
        printDenied(root);
    }
    std::fflush(stdout);
    return 0;
}

int cmdDeniedList(int port, bool json) {
    JsonDoc state;
    if (!fetchState(port, state)) return 1;
    const auto root = state.root();
    if (json) {
        std::string out = "{\"denied\":";
        if (!appendJsonValue(out, root["denied"])) {
            return fail("Invalid response from the local admin endpoint.");
        }
        out.push_back('}');
        printJsonBody(out);
        return 0;
    }
    printDenied(root);
    std::fflush(stdout);
    return 0;
}

bool validDeniedIpArg(const std::string& ip) {
    if (ip.empty() || ip.size() >= 64) return false;
    for (unsigned char c : ip) {
        if (c < 0x20 || c == 0x7f) return false;
    }
    return true;
}

int cmdDeniedRemove(int port, const std::vector<std::string>& args) {
    std::string ip;
    std::string transport;
    bool haveIp = false;
    bool haveTransport = false;
    bool json = false;
    for (size_t i = 0; i < args.size(); ++i) {
        const auto& arg = args[i];
        if (arg == "--json") {
            json = true;
        } else if (arg == "--transport") {
            if (i + 1 >= args.size()) return fail("Missing value after --transport.");
            if (haveTransport) return fail("Duplicate --transport option.");
            transport = args[++i];
            haveTransport = true;
        } else if (!arg.empty() && arg[0] == '-') {
            return fail("Unknown option for access command.");
        } else if (!haveIp) {
            ip = arg;
            haveIp = true;
        } else {
            return fail("Unexpected argument for access denied remove.");
        }
    }
    if (!haveIp) return fail("Missing source address.");
    if (!validDeniedIpArg(ip)) return fail("Invalid source address.");
    if (!haveTransport) return fail("Missing --transport value (serve or direct).");
    if (transport != "serve" && transport != "direct") {
        return fail("Invalid --transport value. Use serve or direct.");
    }
    auto requestDoc = MutJsonDoc::object();
    requestDoc.root().set("ip", ip).set("transport", transport);
    CliHttpResponse resp;
    if (!apiCall(port, "POST", "/api/access/denied/remove", requestDoc.dump(), resp)) return 1;
    if (json) {
        printJsonBody(resp.body);
    } else {
        std::printf("Removed blocked source %s (transport: %s).\n", ip.c_str(), transport.c_str());
    }
    std::fflush(stdout);
    return 0;
}

bool findPendingToken(JsonVal state, const std::string& arg, std::string& idOut,
                      std::string& codeOut, std::string& errOut) {
    idOut.clear();
    codeOut.clear();
    errOut.clear();
    auto pending = state["pending"];
    bool idMatched = false;
    pending.forEachArray([&](JsonVal p) {
        if (idMatched || !p.isObject()) return;
        const std::string id = p.str("id");
        if (!id.empty() && id == arg) {
            idOut = id;
            idMatched = true;
        }
    });
    if (idMatched) return true;

    size_t start = 0, end = arg.size();
    while (start < end && (arg[start] == ' ' || arg[start] == '\t')) ++start;
    while (end > start && (arg[end - 1] == ' ' || arg[end - 1] == '\t')) --end;
    std::string code;
    for (size_t i = start; i < end; ++i) {
        unsigned char c = static_cast<unsigned char>(arg[i]);
        if (c >= 'a' && c <= 'z') c = static_cast<unsigned char>(c - 'a' + 'A');
        code.push_back(static_cast<char>(c));
    }
    if (code.size() != 6) {
        errOut = "Pending request not found.";
        return false;
    }
    int matches = 0;
    std::string matchId;
    pending.forEachArray([&](JsonVal p) {
        if (!p.isObject()) return;
        const std::string pcode = p.str("code");
        if (!pcode.empty() && pcode == code) {
            ++matches;
            const std::string id = p.str("id");
            if (!id.empty()) matchId = id;
        }
    });
    if (matches == 1 && !matchId.empty()) {
        idOut = matchId;
        codeOut = code;
        return true;
    }
    if (matches > 1) {
        errOut = "Multiple pending requests share that code; use the full id.";
        return false;
    }
    errOut = "Pending request not found.";
    return false;
}

int cmdApproveDeny(int port, const std::string& arg, bool approve, bool json) {
    if (arg.empty()) return fail("Missing pending request id or code.");
    if (arg.size() >= 128) return fail("Invalid pending request id or code.");
    JsonDoc state;
    if (!fetchState(port, state)) return 1;
    std::string id, code, err;
    if (!findPendingToken(state.root(), arg, id, code, err)) {
        return fail(err.empty() ? "Pending request not found." : err);
    }
    if (!isSafeId(id)) return fail("Invalid pending request id.");
    const std::string path =
        "/api/access/pending/" + id + "/" + (approve ? "approve" : "deny");
    CliHttpResponse resp;
    if (!apiCall(port, "POST", path, "{}", resp)) return 1;
    if (json) {
        printJsonBody(resp.body);
    } else if (approve) {
        if (!code.empty())
            std::printf("Approved pending request %s (code %s).\n", id.c_str(), code.c_str());
        else
            std::printf("Approved pending request %s.\n", id.c_str());
    } else {
        if (!code.empty()) std::printf("Denied pending request %s (code %s).\n", id.c_str(), code.c_str());
        else std::printf("Denied pending request %s.\n", id.c_str());
    }
    std::fflush(stdout);
    return 0;
}

int cmdRevoke(int port, const std::string& id, bool json) {
    if (id.empty()) return fail("Missing device id.");
    if (!isSafeId(id)) {
        return fail("Invalid device id. Use an id shown by `tailremote access devices`.");
    }
    const std::string path = "/api/access/devices/" + id + "/revoke";
    CliHttpResponse resp;
    if (!apiCall(port, "POST", path, "{}", resp)) return 1;
    if (json) {
        printJsonBody(resp.body);
    } else {
        auto doc = JsonDoc::parse(resp.body);
        const int64_t closed = doc.isObject() ? doc.root().i64("sessionsClosed", 0) : 0;
        std::printf("Revoked device %s (sessions closed: %lld).\n", id.c_str(),
                    static_cast<long long>(closed));
    }
    std::fflush(stdout);
    return 0;
}

bool validateLabel(const std::string& src, std::string& out, std::string& err) {
    out.clear();
    err.clear();
    if (src.empty()) {
        err = "Label is required.";
        return false;
    }
    size_t start = 0, end = src.size();
    while (start < end && (src[start] == ' ' || src[start] == '\t' || src[start] == '\r' || src[start] == '\n')) ++start;
    while (end > start && (src[end - 1] == ' ' || src[end - 1] == '\t' || src[end - 1] == '\r' || src[end - 1] == '\n')) --end;
    const size_t n = end - start;
    if (n == 0) {
        err = "Label is required.";
        return false;
    }
    if (n > kMaxLabelBytes) {
        err = "Label must be at most 128 UTF-8 bytes.";
        return false;
    }
    size_t i = start;
    while (i < end) {
        const unsigned char c = static_cast<unsigned char>(src[i]);
        if (c < 0x80) {
            if (c < 0x20 || c == 0x7f) {
                err = "Label must not contain control characters.";
                return false;
            }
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
            err = "Label must be valid UTF-8.";
            return false;
        }
        if (i + need >= end) {
            err = "Label must be valid UTF-8.";
            return false;
        }
        for (size_t k = 1; k <= need; ++k) {
            const unsigned char cc = static_cast<unsigned char>(src[i + k]);
            if ((cc & 0xC0) != 0x80) {
                err = "Label must be valid UTF-8.";
                return false;
            }
            cp = (cp << 6) | static_cast<uint32_t>(cc & 0x3F);
        }
        if ((need == 1 && cp < 0x80) || (need == 2 && cp < 0x800) ||
            (need == 3 && cp < 0x10000) || cp > 0x10FFFF ||
            (cp >= 0xD800 && cp <= 0xDFFF) ||
            (cp >= 0x80 && cp <= 0x9F) || cp == 0x2028 || cp == 0x2029) {
            err = "Label must not contain control characters.";
            return false;
        }
        i += need + 1;
    }
    out = src.substr(start, n);
    return true;
}

bool makeAbsolutePath(const std::wstring& in, std::wstring& out) {
    out.clear();
    if (in.empty()) return false;
    const DWORD needed = GetFullPathNameW(in.c_str(), 0, nullptr, nullptr);
    if (needed == 0) return false;
    std::wstring buf(static_cast<size_t>(needed), L'\0');
    const DWORD written = GetFullPathNameW(in.c_str(), needed, buf.data(), nullptr);
    if (written == 0 || written >= needed) return false;
    buf.resize(written);
    out = std::move(buf);
    return true;
}

bool rollbackDevice(int port, const std::string& deviceId) {
    if (!isSafeId(deviceId)) return false;
    CliHttpResponse resp;
    const std::string path = "/api/access/devices/" + deviceId + "/revoke";
    return apiCall(port, "POST", path, "{}", resp, 5000);
}

int cmdDeviceAdd(int port, const std::vector<std::string>& options) {
    std::string labelArg;
    std::string cookieOut;
    bool haveLabel = false;
    bool haveCookieOut = false;
    bool unattended = false;
    bool json = false;
    for (size_t i = 0; i < options.size(); ++i) {
        const auto& opt = options[i];
        if (opt == "--label") {
            if (haveLabel || i + 1 >= options.size()) return fail("Invalid --label option.");
            labelArg = options[++i];
            haveLabel = true;
        } else if (opt == "--cookie-out") {
            if (haveCookieOut || i + 1 >= options.size()) return fail("Invalid --cookie-out option.");
            cookieOut = options[++i];
            haveCookieOut = true;
        } else if (opt == "--unattended") {
            unattended = true;
        } else if (opt == "--json") {
            json = true;
        } else {
            return fail("Unknown option for `access device add`.");
        }
    }
    if (!unattended) return fail("--unattended is required for `access device add`.");
    if (!haveCookieOut || cookieOut.empty() || cookieOut == "-") {
        return fail("--cookie-out <path> is required (and must not be `-`).");
    }
    if (!haveLabel) return fail("--label <text> is required.");
    std::string label, labelErr;
    if (!validateLabel(labelArg, label, labelErr)) {
        return fail(labelErr.empty() ? "Invalid label." : labelErr);
    }

    const std::wstring wideOut = i18n::toWide(cookieOut);
    std::wstring absOut;
    if (!makeAbsolutePath(wideOut, absOut)) {
        return fail("Invalid cookie output path.");
    }
    std::string fileErr;
    if (!settings::createPrivateExclusiveFile(absOut, &fileErr)) {
        return fail(fileErr.empty() ? "Cannot create the cookie output file." : fileErr);
    }

    auto requestDoc = MutJsonDoc::object();
    requestDoc.root().set("label", label).set("unattended", true).set("secure", true);
    std::string requestBody = requestDoc.dump();
    CliHttpResponse resp;
    const bool apiOk = apiCall(port, "POST", "/api/access/devices", requestBody, resp);
    secureWipe(requestBody);
    if (!apiOk) {
        DeleteFileW(absOut.c_str());
        return 1;
    }

    auto rootDoc = JsonDoc::parse(resp.body);
    const auto root = rootDoc.root();
    const auto device = root["device"];
    const auto cookie = root["cookie"];
    const std::string deviceId = device.isObject() ? device.str("id") : std::string{};
    const std::string deviceName = device.isObject() ? device.str("name") : std::string{};
    const bool deviceUnattended = device.isObject() && device.boolean("unattended", false);
    const bool deviceAutomation = device.isObject() && device.str("platform") == "automation";
    const std::string cookieName = cookie.isObject() ? cookie.str("name") : std::string{};
    const std::string cookieAttrs = cookie.isObject() ? cookie.str("attributes") : std::string{};
    std::string rawValue = cookie.isObject() ? cookie["value"].str() : std::string{};
    const bool responseOk = root.isObject() && device.isObject() && cookie.isObject() &&
                            isHex64(deviceId) && isHex64(rawValue) && deviceUnattended &&
                            deviceAutomation && cookieName == "tr_sess" &&
                            cookieAttrs.find("Secure") != std::string::npos &&
                            cookieAttrs.find("Max-Age=31536000") != std::string::npos;
    if (!responseOk) {
        secureWipe(rawValue);
        secureWipe(resp.body);
        DeleteFileW(absOut.c_str());
        bool rolledBack = false;
        const bool haveSafeId = !deviceId.empty() && isSafeId(deviceId);
        if (haveSafeId) rolledBack = rollbackDevice(port, deviceId);
        std::string msg = "The local admin endpoint returned an invalid device response.";
        if (haveSafeId) {
            msg += " Device ID: " + deviceId + ".";
            msg += rolledBack ? " The device was revoked."
                              : " The device may have been created; run `tailremote access devices` "
                                "and revoke it.";
        } else {
            msg += " The device may have been created; run `tailremote access devices` "
                   "and revoke the newest device.";
        }
        return fail(msg);
    }

    std::string cookieLine = "tr_sess=" + rawValue + "\n";
    std::string writeErr;
    const bool wrote = settings::writeCreatedPrivateFile(absOut, cookieLine, &writeErr);
    secureWipe(cookieLine);
    if (!wrote) {
        secureWipe(rawValue);
        secureWipe(resp.body);
        DeleteFileW(absOut.c_str());
        const bool rolledBack = rollbackDevice(port, deviceId);
        std::string msg = "The device was created but its cookie could not be written. "
                          "Device ID: " + deviceId + ".";
        msg += rolledBack ? " The new device was revoked; run `tailremote access devices` to verify."
                          : " The new device could not be revoked; run `tailremote access devices` "
                            "and revoke it.";
        return fail(msg);
    }

    if (json) {
        std::string out = "{\"ok\":true,\"device\":";
        if (!appendJsonValue(out, device)) {
            secureWipe(rawValue);
            secureWipe(resp.body);
            return fail("Invalid response from the local admin endpoint.");
        }
        out += ",\"cookieOut\":";
        appendJsonString(out, cookieOut);
        out += "}";
        printJsonBody(out);
    } else {
        const std::string displayName = deviceName.empty() ? label : deviceName;
        std::printf("Device created.\n");
        std::printf("  Device ID: %s\n", deviceId.c_str());
        std::printf("  Label: %s\n", displayName.c_str());
        std::printf("  Unattended: yes\n");
        std::printf("  Cookie file: %s (private owner-only ACL)\n", cookieOut.c_str());
        std::printf("  Cookie: tr_sess (HttpOnly, Secure, SameSite=Strict, Path=/, Max-Age=31536000)\n");
        std::fflush(stdout);
    }
    secureWipe(rawValue);
    secureWipe(resp.body);
    return 0;
}

bool parsePort(const std::string& s, int& out) {
    if (s.empty()) return false;
    int value = 0;
    auto [end, ec] = std::from_chars(s.data(), s.data() + s.size(), value);
    if (ec != std::errc{} || end != s.data() + s.size()) return false;
    if (value <= 0 || value > 65535) return false;
    out = value;
    return true;
}

} // namespace

namespace cli {
int runAccess(const std::vector<std::string>& args) {
    if (args.size() < 3) {
        accessUsage(stderr);
        return fail("Missing access subcommand.");
    }
    int port = 17581;
    std::vector<std::string> rest;
    for (size_t i = 2; i < args.size(); ++i) {
        if (args[i] == "--port") {
            if (i + 1 >= args.size()) return fail("Missing value after --port.");
            if (!parsePort(args[++i], port)) return fail("Invalid --port value.");
        } else {
            rest.push_back(args[i]);
        }
    }
    if (rest.empty()) {
        accessUsage(stderr);
        return fail("Missing access subcommand.");
    }
    const std::string& action = rest[0];
    if (action == "--help" || action == "-h" || action == "help") {
        accessUsage(stdout);
        std::fflush(stdout);
        return 0;
    }
    if (action == "device") {
        if (rest.size() < 2 || rest[1] != "add") {
            return fail("Usage: tailremote access device add --label <text> "
                        "--unattended --cookie-out <path>");
        }
        std::vector<std::string> sub(rest.begin() + 2, rest.end());
        return cmdDeviceAdd(port, sub);
    }
    if (action == "list" || action == "pending" || action == "devices") {
        bool json = false;
        for (size_t i = 1; i < rest.size(); ++i) {
            if (rest[i] == "--json") json = true;
            else return fail("Unknown option for access command.");
        }
        return cmdList(port, json, action == "pending", action == "devices");
    }
    if (action == "approve" || action == "deny") {
        std::string token;
        bool json = false;
        for (size_t i = 1; i < rest.size(); ++i) {
            if (rest[i] == "--json") json = true;
            else if (token.empty()) token = rest[i];
            else return fail("Unknown option for access command.");
        }
        if (token.empty()) return fail("Missing pending request id or code.");
        return cmdApproveDeny(port, token, action == "approve", json);
    }
    if (action == "revoke") {
        std::string id;
        bool json = false;
        for (size_t i = 1; i < rest.size(); ++i) {
            if (rest[i] == "--json") json = true;
            else if (id.empty()) id = rest[i];
            else return fail("Unknown option for access command.");
        }
        if (id.empty()) return fail("Missing device id.");
        return cmdRevoke(port, id, json);
    }
    if (action == "denied") {
        if (rest.size() < 2) return fail("Missing access denied subcommand.");
        const std::string& sub = rest[1];
        if (sub == "list") {
            bool json = false;
            for (size_t i = 2; i < rest.size(); ++i) {
                if (rest[i] == "--json") json = true;
                else return fail("Unknown option for access command.");
            }
            return cmdDeniedList(port, json);
        }
        if (sub == "remove") {
            std::vector<std::string> subArgs(rest.begin() + 2, rest.end());
            return cmdDeniedRemove(port, subArgs);
        }
        return fail("Unknown access denied subcommand.");
    }
    return fail("Unknown access subcommand.");
}
} // namespace cli
} // namespace tv
