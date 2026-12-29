#include <winsock2.h>
#include "HostInternal.h"
#include "WinFs.h"
#include <iphlpapi.h>
#include <tlhelp32.h>
#include <winsvc.h>
#include <algorithm>
#include <cctype>
#include <vector>

namespace tv::host_detail {
static std::string trim(std::string s) {
    auto start = s.find_first_not_of(" \t\r\n");
    if (start == std::string::npos) return {};
    return s.substr(start, s.find_last_not_of(" \t\r\n") - start + 1);
}
static std::string toLowerCopy(std::string s) {
    for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}
std::string peerIP(const Req& req) {
    auto chain = req.get_header_value("X-Forwarded-For");
    auto pos = chain.find_last_of(',');
    if (pos != std::string::npos) chain.erase(0, pos + 1);
    return trim(chain);
}
std::string directPeerIP(const Req& req) {
    return req.remote_addr.empty() ? "unknown" : req.remote_addr;
}

bool originMatches(const std::string& actual, const std::string& expected) {
    return !actual.empty() && toLowerCopy(actual) == toLowerCopy(expected);
}

// Find the PID owning the client side of a loopback TCP connection in the
// IPv4 TCP table. The MIB row for the client socket has local = clientPort and
// remote = serverPort. Returns 0 on any lookup failure.
int loopbackPeerPid(int clientPort, int serverPort) {
    if (clientPort <= 0 || clientPort > 65535 || serverPort <= 0 || serverPort > 65535) return 0;
    ULONG size = 0;
    if (GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS, 0) !=
            ERROR_INSUFFICIENT_BUFFER ||
        size == 0) {
        return 0;
    }
    std::vector<BYTE> buf(size);
    if (GetExtendedTcpTable(buf.data(), &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS, 0) != NO_ERROR) {
        return 0;
    }
    const auto* table = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(buf.data());
    const DWORD loopbackNet = htonl(INADDR_LOOPBACK);
    const u_short clientPortNet = htons(static_cast<u_short>(clientPort));
    const u_short serverPortNet = htons(static_cast<u_short>(serverPort));
    for (DWORD i = 0; i < table->dwNumEntries; ++i) {
        const auto& row = table->table[i];
        if (row.dwLocalAddr == loopbackNet && row.dwRemoteAddr == loopbackNet &&
            static_cast<u_short>(row.dwLocalPort) == clientPortNet &&
            static_cast<u_short>(row.dwRemotePort) == serverPortNet) {
            return static_cast<int>(row.dwOwningPid);
        }
    }
    return 0;
}

namespace {

bool isLoopbackPeerSystemTailscaled(int clientPort, int serverPort) {
    const int peerPid = loopbackPeerPid(clientPort, serverPort);
    if (peerPid <= 0) return false;

    // Query SCM for the running Tailscale service PID first.
    DWORD servicePid = 0;
    if (SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)) {
        if (SC_HANDLE svc = OpenServiceW(scm, L"Tailscale", SERVICE_QUERY_STATUS)) {
            SERVICE_STATUS_PROCESS ssp{};
            DWORD needed = 0;
            if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp),
                                     sizeof(ssp), &needed) &&
                ssp.dwCurrentState == SERVICE_RUNNING && ssp.dwProcessId != 0) {
                servicePid = ssp.dwProcessId;
            }
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
    }
    if (servicePid != 0 && servicePid == static_cast<DWORD>(peerPid)) return true;

    HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, static_cast<DWORD>(peerPid));
    if (!proc) {
        // Match LocalSystem tailscaled.exe child workers of the SCM service PID.
        if (GetLastError() != ERROR_ACCESS_DENIED || servicePid == 0) return false;
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == INVALID_HANDLE_VALUE) return false;
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        bool matchedSubproc = false;
        if (Process32FirstW(snap, &pe)) {
            do {
                if (pe.th32ProcessID == static_cast<DWORD>(peerPid)) {
                    matchedSubproc = (pe.th32ParentProcessID == servicePid &&
                                      _wcsicmp(pe.szExeFile, L"tailscaled.exe") == 0);
                    break;
                }
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
        return matchedSubproc;
    }
    wchar_t imgBuf[MAX_PATH]{};
    DWORD imgLen = ARRAYSIZE(imgBuf);
    bool imageOk = false;
    if (QueryFullProcessImageNameW(proc, 0, imgBuf, &imgLen)) {
        auto imgName = fs::filename(std::wstring_view(imgBuf, imgLen));
        imageOk = (_wcsicmp(imgName.c_str(), L"tailscaled.exe") == 0);
    }
    bool isSystem = false;
    if (imageOk) {
        HANDLE tok = nullptr;
        if (OpenProcessToken(proc, TOKEN_QUERY, &tok)) {
            DWORD tokSize = 0;
            GetTokenInformation(tok, TokenUser, nullptr, 0, &tokSize);
            if (tokSize > 0) {
                std::vector<BYTE> tokBuf(tokSize);
                if (GetTokenInformation(tok, TokenUser, tokBuf.data(), tokSize, &tokSize)) {
                    const auto* user = reinterpret_cast<const TOKEN_USER*>(tokBuf.data());
                    isSystem = user->User.Sid && IsWellKnownSid(user->User.Sid, WinLocalSystemSid);
                }
            }
            CloseHandle(tok);
        }
    }
    CloseHandle(proc);
    return imageOk && isSystem;
}

bool requestIsStateChange(const Req& r) {
    return r.method != "GET" && r.method != "HEAD";
}

bool isLegacyTokenPath(const std::string& path) {
    return path == "/api/auth" || path.starts_with("/T/") || path.starts_with("/t/");
}

std::string lastXff(const Req& r) {
    const std::string chain = r.get_header_value("X-Forwarded-For");
    if (chain.empty()) return {};
    std::string last = chain;
    auto pos = last.find_last_of(',');
    if (pos != std::string::npos) last.erase(0, pos + 1);
    return trim(std::move(last));
}

bool checkBodyLimit(const Req& r, Res& res) {
    if (r.method == "GET" || r.method == "HEAD" || r.path == "/api/files/upload") return true;
    if (r.has_header("Transfer-Encoding") && !trim(r.get_header_value("Transfer-Encoding")).empty()) {
        replyError(res, "Chunked transfer encoding is not supported on this endpoint", 411);
        return false;
    }
    const size_t limit = r.path == "/api/clipboard" ? (4 * 1024 * 1024) : (512 * 1024);
    if (r.contentLength > limit) {
        replyError(res, "Request body too large", 413);
        return false;
    }
    return true;
}

} // namespace

bool accessRequestIsTrustedServe(HostState& state, const Req& req, bool& selfOut,
                                 bool* selfVerificationFailed) {
    selfOut = false;
    if (selfVerificationFailed) *selfVerificationFailed = false;
    if (req.has_header("Tailscale-Funnel-Request")) return false;
    const bool proxyOk = state.tailscaleProxyVerifier
        ? state.tailscaleProxyVerifier(req.remote_port, state.port)
        : (state.test ? true : isLoopbackPeerSystemTailscaled(req.remote_port, state.port));
    if (!proxyOk) return false;
    std::string authority;
    {
        std::lock_guard lock(state.mutex);
        authority = state.net.authority;
    }
    const std::string host = req.get_header_value("Host");
    if (host.empty() || authority.empty() || host != authority) return false;
    const std::string caller = lastXff(req);
    if (caller.empty() || !accessIsTailnetIp(caller)) return false;

    bool self = false;
    if (!accessSelfSource(state, req, self)) {
        if (selfVerificationFailed) *selfVerificationFailed = true;
        return false;
    }
    selfOut = self;
    return true;
}

void registerTailnetAuth(http::Server& server, HostState& state) {
    server.set_pre_routing_handler([&state](Req& r, Res& res) {
        if (r.has_header("Tailscale-Funnel-Request")) {
            replyError(res, "Private connection required.", 403);
            return http::Server::HandlerResponse::Handled;
        }
        const std::string host = r.get_header_value("Host");
        if (host.empty()) {
            replyError(res, "Host header required.", 403);
            return http::Server::HandlerResponse::Handled;
        }

        // Same-host enrollment page/arm are served only to this host's
        // loopback owner. They do not require (and cannot carry) the local key.
        if (accessIsLocalEnrollPath(r.path)) {
            if (accessLocalEnrollAllowed(state, r)) {
                if (!checkBodyLimit(r, res)) return http::Server::HandlerResponse::Handled;
                return http::Server::HandlerResponse::Unhandled;
            }
            replyError(res, "Enrollment is only available on this host.", 403);
            return http::Server::HandlerResponse::Handled;
        }

        const bool local = state.local && state.local(r);
        if (local) {
            if (requestIsStateChange(r)) {
                if (!originMatches(r.get_header_value("Origin"), "http://" + host)) {
                    replyError(res, "Open this action from TailRemote.", 403);
                    return http::Server::HandlerResponse::Handled;
                }
            }
            if (!checkBodyLimit(r, res)) return http::Server::HandlerResponse::Handled;
            return http::Server::HandlerResponse::Unhandled;
        }

        bool self = false;
        bool selfVerificationFailed = false;
        if (!accessRequestIsTrustedServe(state, r, self, &selfVerificationFailed)) {
            replyError(res,
                       selfVerificationFailed ? "Unable to verify Tailscale Serve source."
                                              : "Private connection required.",
                       403);
            return http::Server::HandlerResponse::Handled;
        }

        if (accessIsClaimPath(r)) {
            if (self) {
                replyError(res, "Self Tailscale Serve requests are not allowed.", 403);
                return http::Server::HandlerResponse::Handled;
            }
            accessHandleClaim(state, r, res);
            return http::Server::HandlerResponse::Handled;
        }
        if (accessIsAdminPath(r.path)) {
            replyError(res, "Local access required.", 403);
            return http::Server::HandlerResponse::Handled;
        }

        if (self) {
            // The exchange route re-verifies self-source and reads the body.
            if (accessIsExchangePath(r.path) && r.method == "POST") {
                if (!checkBodyLimit(r, res)) return http::Server::HandlerResponse::Handled;
                return http::Server::HandlerResponse::Unhandled;
            }
            std::string deviceId;
            if (!accessDeviceForRequest(state, r, deviceId)) {
                replyError(res, "Self Tailscale Serve requests are not allowed.", 403);
                return http::Server::HandlerResponse::Handled;
            }
            r.accessDeviceId = std::move(deviceId);
        } else {
            if (accessGateServe(state, r, res)) {
                return http::Server::HandlerResponse::Handled;
            }
        }

        // Old shared-token paths fall through to normal routing after approval
        // (normally a 404), without origin/body special handling and without
        // ever minting or validating a token cookie.
        if (isLegacyTokenPath(r.path)) return http::Server::HandlerResponse::Unhandled;

        if (requestIsStateChange(r)) {
            const std::string serveOrigin = "https://" + host;
            if (!originMatches(r.get_header_value("Origin"), serveOrigin)) {
                replyError(res, "Open this action from TailRemote.", 403);
                return http::Server::HandlerResponse::Handled;
            }
            if (!checkBodyLimit(r, res)) return http::Server::HandlerResponse::Handled;
        }
        return http::Server::HandlerResponse::Unhandled;
    });
}

void registerDirectAuth(http::Server& srv, HostState& state) {
    srv.set_pre_routing_handler([&](Req& r, Res& res) {
        DirectConfig cfgCopy;
        {
            std::lock_guard lock(state.mutex);
            cfgCopy = state.directCfg;
        }
        if (!cfgCopy.enabled) {
            replyError(res, "Direct Network is disabled.", 403);
            return http::Server::HandlerResponse::Handled;
        }
        const std::string host = r.get_header_value("Host");
        if (r.has_header("Tailscale-Funnel-Request") || host.empty()) {
            replyError(res, "Direct connection required.", 403);
            return http::Server::HandlerResponse::Handled;
        }
        if (accessIsLocalEnrollPath(r.path) || accessIsExchangePath(r.path)) {
            replyError(res, "Enrollment is only available on this host.", 403);
            return http::Server::HandlerResponse::Handled;
        }
        if (accessIsClaimPath(r)) {
            accessHandleClaim(state, r, res);
            return http::Server::HandlerResponse::Handled;
        }
        if (accessIsAdminPath(r.path)) {
            replyError(res, "Local access required.", 403);
            return http::Server::HandlerResponse::Handled;
        }
        if (r.path == "/api/direct" || r.path == "/api/settings" || r.path == "/api/peers") {
            replyError(res, "Local access required.", 403);
            return http::Server::HandlerResponse::Handled;
        }
        if (accessGateDirect(state, r, res)) {
            return http::Server::HandlerResponse::Handled;
        }
        if (isLegacyTokenPath(r.path)) return http::Server::HandlerResponse::Unhandled;

        if (r.method != "GET" && r.method != "HEAD" && r.path.starts_with("/api/")) {
            const std::string origin = directOriginForHost(host);
            if (!originMatches(r.get_header_value("Origin"), origin)) {
                replyError(res, "Open this action from TailRemote.", 403);
                return http::Server::HandlerResponse::Handled;
            }
            if (!checkBodyLimit(r, res)) return http::Server::HandlerResponse::Handled;
        }
        return http::Server::HandlerResponse::Unhandled;
    });
}

} // namespace tv::host_detail
