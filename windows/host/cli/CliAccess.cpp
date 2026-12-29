#include "CliInternal.h"
#include "HttpClient.h"
#include "I18n.h"
#include "SettingsStore.h"
#include "WinFs.h"
#include <windows.h>
#include <shellapi.h>
#include <winhttp.h>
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
        "  list                              List pending requests and approved devices\n"
        "  pending                           List pending approval requests\n"
        "  devices                           List approved devices\n"
        "  approve <id|code>                 Approve a pending request (id or display code)\n"
        "  deny <id|code>                    Deny a pending request (id or display code)\n"
        "  revoke <device-id>                Revoke an approved device and close its sessions\n"
        "  device add --label <text> --unattended --cookie-out <path>\n"
        "                                    Create an approved unattended device and\n"
        "                                    write its cookie to a private file\n"
        "  enroll [--cancel] [--open]        Start (or cancel) same-host Serve enrollment\n"
        "\n"
        "Options:\n"
        "  --json                            Print machine-readable JSON\n"
        "  --port <N>                        Local admin port override\n",
        stream);
}

struct CliHttpResponse {
    unsigned long status = 0;
    unsigned long winHttpError = 0;
    bool transportOk = false;
    std::string body;
};

std::string winHttpMessage(unsigned long err, int port) {
    if (err == ERROR_WINHTTP_CANNOT_CONNECT) {
        return "TailRemote host is not running or the local admin endpoint is unreachable on "
               "127.0.0.1:" + std::to_string(port) + ".";
    }
    if (err == ERROR_WINHTTP_TIMEOUT) {
        return "Timed out querying 127.0.0.1:" + std::to_string(port) + ".";
    }
    return "Local admin request to 127.0.0.1:" + std::to_string(port) + " failed.";
}

int reportApiFailure(const CliHttpResponse& resp, int port) {
    if (!resp.transportOk) return fail(winHttpMessage(resp.winHttpError, port));
    std::string msg;
    auto doc = JsonDoc::parse(resp.body);
    if (doc.isObject()) msg = doc.root().str("error");
    if (msg.empty()) msg = "Request failed (HTTP " + std::to_string(resp.status) + ").";
    if (resp.status == 403) {
        msg += " Run this command as the host user or an elevated administrator.";
    }
    return fail(msg);
}

bool apiCall(int port, const char* method, const std::string& path, const std::string& body,
             CliHttpResponse& out, int receiveTimeoutMs = 5000) {
    std::wstring headers = L"Origin: http://127.0.0.1:";
    headers += std::to_wstring(port);
    headers += L"\r\n";
    if (!body.empty()) headers += L"Content-Type: application/json\r\n";
    if (const std::string localKey = settings::readLocalKey(); !localKey.empty()) {
        headers += settings::kLocalKeyHeaderW;
        headers += L": ";
        headers += i18n::toWide(localKey);
        headers += L"\r\n";
    }
    tv::http::RequestOptions opts;
    const std::wstring wideMethod = i18n::toWide(method);
    const std::wstring widePath = i18n::toWide(path);
    opts.method = wideMethod.c_str();
    opts.path = widePath.c_str();
    opts.headers = headers.c_str();
    opts.body = body;
    opts.maxBytes = 1024 * 1024;
    auto resp = tv::http::requestDirect(L"127.0.0.1", static_cast<uint16_t>(port), opts, 1500,
                                        1500, 2000, receiveTimeoutMs);
    out.transportOk = resp.transportOk;
    out.status = resp.status;
    out.winHttpError = resp.winHttpError;
    out.body = std::move(resp.body);
    if (!out.transportOk) {
        reportApiFailure(out, port);
        return false;
    }
    if (out.status < 200 || out.status >= 300) {
        reportApiFailure(out, port);
        return false;
    }
    return true;
}

void secureWipe(std::string& s) {
    volatile char* p = s.empty() ? nullptr : &s[0];
    for (size_t i = 0; i < s.size(); ++i) p[i] = 0;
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

bool fetchState(int port, JsonDoc& doc, std::string* rawOut = nullptr) {
    CliHttpResponse resp;
    if (!apiCall(port, "GET", "/api/access", {}, resp)) return false;
    auto parsed = JsonDoc::parse(resp.body);
    if (!parsed.isObject()) {
        fail("Invalid response from the local admin endpoint.");
        return false;
    }
    if (rawOut) *rawOut = resp.body;
    doc = std::move(parsed);
    return true;
}

std::string labelFor(JsonVal row) {
    for (const char* key : {"name", "login", "peer", "ip"}) {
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
        const std::string id = p.str("id");
        const std::string code = p.str("code");
        const std::string ip = p["ip"].str().empty() ? p.str("peer") : p.str("ip");
        const std::string label = labelFor(p);
        std::printf("  - id: %s\n", id.c_str());
        std::printf("    code: %s\n", code.empty() ? "(none)" : code.c_str());
        std::printf("    device: %s\n", label.c_str());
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
        const std::string id = d.str("id");
        const bool unattended = d.boolean("unattended", false);
        const int64_t lastSeen = d.i64("lastSeen", 0);
        std::printf("  - id: %s\n", id.c_str());
        std::printf("    label: %s\n", labelFor(d).c_str());
        std::printf("    kind: %s\n", unattended ? "unattended" : "attended");
        if (lastSeen > 0) std::printf("    lastSeen: %lld\n", static_cast<long long>(lastSeen));
        else std::printf("    lastSeen: never\n");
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
    if (!apiCall(port, "POST", path, {}, resp)) return 1;
    if (json) {
        printJsonBody(resp.body);
    } else if (approve) {
        if (!code.empty()) std::printf("Approved pending request %s (code %s).\n", id.c_str(), code.c_str());
        else std::printf("Approved pending request %s.\n", id.c_str());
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
    if (!apiCall(port, "POST", path, {}, resp)) return 1;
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
    while (start < end && src[start] == ' ') ++start;
    while (end > start && src[end - 1] == ' ') --end;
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
            (cp >= 0xD800 && cp <= 0xDFFF)) {
            err = "Label must be valid UTF-8.";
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
    if (!haveCookieOut || cookieOut.empty()) {
        return fail("--cookie-out <path> is required for `access device add`.");
    }
    if (cookieOut == "-") {
        return fail("--cookie-out - is not supported; automation reads the file.");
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
    requestDoc.root().set("label", label).set("unattended", true);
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
    const std::string rawValue = cookie.isObject() ? cookie["value"].str() : std::string{};
    const bool responseOk = root.isObject() && device.isObject() && cookie.isObject() &&
                            !deviceId.empty() && isHex64(rawValue) && deviceUnattended;
    if (!responseOk) {
        secureWipe(rawValue);
        secureWipe(resp.body);
        DeleteFileW(absOut.c_str());
        return fail("The local admin endpoint returned an invalid device response. "
                    "The device may have been created; run `tailremote access devices` "
                    "and revoke the newest device.");
    }

    std::string cookieLine = "tr_device=" + rawValue + "\n";
    std::string writeErr;
    const bool wrote = settings::writeCreatedPrivateFile(absOut, cookieLine, &writeErr);
    secureWipe(cookieLine);
    if (!wrote) {
        secureWipe(rawValue);
        secureWipe(resp.body);
        DeleteFileW(absOut.c_str());
        return fail("The device was created but its cookie could not be written. "
                    "Run `tailremote access devices` and revoke the newest device.");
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
        std::printf("  Set tr_device for the host HTTPS origin(s); it is HttpOnly, Secure, "
                    "SameSite=Lax, Path=/, Max-Age=31536000.\n");
        std::fflush(stdout);
    }
    secureWipe(rawValue);
    secureWipe(resp.body);
    return 0;
}

bool validEnrollUrl(std::string_view url) {
    constexpr std::string_view prefix = "http://127.0.0.1:";
    if (!url.starts_with(prefix)) return false;
    size_t i = prefix.size();
    if (i >= url.size() || url[i] < '1' || url[i] > '9') return false;
    unsigned long parsedPort = 0;
    size_t digits = 0;
    while (i < url.size() && url[i] >= '0' && url[i] <= '9' && digits < 5) {
        parsedPort = parsedPort * 10UL + static_cast<unsigned long>(url[i] - '0');
        ++i;
        ++digits;
    }
    if (digits == 0 || parsedPort == 0 || parsedPort > 65535) return false;
    return url.substr(i) == "/enroll";
}

bool openEnrollBrowser(std::string_view url) {
    const std::wstring wide = i18n::toWide(url);
    const HINSTANCE result =
        ShellExecuteW(nullptr, L"open", wide.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    return reinterpret_cast<INT_PTR>(result) > 32;
}

int cmdEnroll(int port, bool cancel, bool openBrowser, bool json) {
    if (cancel && openBrowser) return fail("--open cannot be combined with --cancel.");
    const std::string path = cancel ? "/api/access/self-enroll/cancel"
                                    : "/api/access/self-enroll/start";
    CliHttpResponse resp;
    if (!apiCall(port, "POST", path, {}, resp)) return 1;
    if (cancel) {
        if (json) printJsonBody(resp.body);
        else {
            std::fputs("Enrollment cancelled.\n", stdout);
            std::fflush(stdout);
        }
        return 0;
    }
    auto doc = JsonDoc::parse(resp.body);
    const auto root = doc.root();
    const std::string url = root.isObject() ? root.str("url") : std::string{};
    const int64_t expires = root.isObject() ? root.i64("expiresAt", 0) : 0;
    if (!validEnrollUrl(url)) {
        return fail("The local admin endpoint returned an invalid enrollment URL.");
    }
    if (json) {
        printJsonBody(resp.body);
    } else {
        std::printf("Enrollment URL: %s\n", url.c_str());
        if (expires > 0) std::printf("Expires at: %lld\n", static_cast<long long>(expires));
        std::printf("Open it in the owner's browser on this host within the expiry window.\n");
        std::fflush(stdout);
    }
    if (openBrowser && !openEnrollBrowser(url)) {
        return fail("Could not open the enrollment URL in the default browser.");
    }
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
    if (action == "enroll") {
        bool cancel = false, openBrowser = false, json = false;
        for (size_t i = 1; i < rest.size(); ++i) {
            if (rest[i] == "--cancel") cancel = true;
            else if (rest[i] == "--open") openBrowser = true;
            else if (rest[i] == "--json") json = true;
            else return fail("Unknown option for `access enroll`.");
        }
        return cmdEnroll(port, cancel, openBrowser, json);
    }
    return fail("Unknown access subcommand.");
}
} // namespace cli
} // namespace tv
