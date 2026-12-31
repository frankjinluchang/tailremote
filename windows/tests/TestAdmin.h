#pragma once
#include "AdminSocket.h"
#include "HostInternal.h"
#include "SettingsStore.h"
#include "TailHTTP.h"
#include "TestHttp.h"
#include "WinFs.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <atomic>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#if defined(__has_include)
#  if __has_include(<afunix.h>)
#    include <afunix.h>
#    define TV_TEST_HAVE_AFUNIX_HEADER 1
#  endif
#endif
#ifndef TV_TEST_HAVE_AFUNIX_HEADER
#  define UNIX_PATH_MAX 108
typedef struct sockaddr_un {
    ADDRESS_FAMILY sun_family;
    char sun_path[UNIX_PATH_MAX];
} SOCKADDR_UN, *PSOCKADDR_UN;
#endif
#ifndef AF_UNIX
#  define AF_UNIX 1
#endif

inline std::wstring uniqueAdminDir(const wchar_t* tag) {
    wchar_t temp[MAX_PATH]{};
    if (GetTempPathW(ARRAYSIZE(temp), temp) == 0) return {};
    static std::atomic<unsigned> sequence{0};
    for (int attempt = 0; attempt < 64; ++attempt) {
        const std::wstring name = L"tr-admin-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
                                  std::to_wstring(sequence.fetch_add(1, std::memory_order_relaxed)) + L"-" +
                                  (tag ? tag : L"sock");
        const std::wstring dir = tv::fs::join(temp, name);
        if (GetFileAttributesW(dir.c_str()) == INVALID_FILE_ATTRIBUTES) return dir;
    }
    return {};
}

inline bool applyTestSddl(const std::wstring& target, const wchar_t* sddl) {
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, nullptr) || !sd) {
        return false;
    }
    PACL dacl = nullptr;
    BOOL present = FALSE, defaulted = FALSE;
    const bool ok = GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) && present && dacl &&
                    SetNamedSecurityInfoW(const_cast<LPWSTR>(target.c_str()), SE_FILE_OBJECT,
                                          DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                          nullptr, nullptr, dacl, nullptr) == ERROR_SUCCESS;
    LocalFree(sd);
    return ok;
}

inline std::wstring sidString(const std::vector<unsigned char>& sid) {
    if (sid.empty()) return {};
    LPWSTR text = nullptr;
    if (!ConvertSidToStringSidW(const_cast<BYTE*>(sid.data()), &text) || !text) return {};
    std::wstring out(text);
    LocalFree(text);
    return out;
}

inline HttpReply rawAdminRequest(const std::wstring& socketPath, const std::string& method,
                                 const std::string& path,
                                 const std::vector<std::pair<std::string, std::string>>& extraHeaders = {},
                                 const std::string& body = {}) {
    HttpReply out;
    std::string utf8;
    if (!socketPath.empty()) {
        const int n = WideCharToMultiByte(CP_UTF8, 0, socketPath.data(), int(socketPath.size()),
                                          nullptr, 0, nullptr, nullptr);
        if (n > 0) {
            utf8.resize(size_t(n));
            WideCharToMultiByte(CP_UTF8, 0, socketPath.data(), int(socketPath.size()),
                                utf8.data(), n, nullptr, nullptr);
        }
    }
    if (utf8.empty() || utf8.size() + 1 > 108) {
        out.winError = WSAEINVAL;
        return out;
    }
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, utf8.c_str(), utf8.size() + 1);
    SOCKET fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd == INVALID_SOCKET) {
        out.winError = WSAGetLastError();
        return out;
    }
    if (connect(fd, reinterpret_cast<sockaddr*>(&addr), static_cast<int>(sizeof(addr))) != 0) {
        out.winError = WSAGetLastError();
        closesocket(fd);
        return out;
    }
    DWORD timeout = 5000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));

    bool hasHost = false;
    bool hasContentLength = false;
    for (const auto& [k, v] : extraHeaders) {
        (void)v;
        if (_stricmp(k.c_str(), "Host") == 0) hasHost = true;
        if (_stricmp(k.c_str(), "Content-Length") == 0) hasContentLength = true;
    }
    std::string req = method + " " + path + " HTTP/1.1\r\n";
    if (!hasHost) req += "Host: localhost\r\n";
    req += "Connection: close\r\n";
    for (const auto& [k, v] : extraHeaders) req += k + ": " + v + "\r\n";
    if ((!body.empty() || (method != "GET" && method != "HEAD")) && !hasContentLength) {
        req += "Content-Length: " + std::to_string(body.size()) + "\r\n";
    }
    req += "\r\n" + body;
    size_t sent = 0;
    while (sent < req.size()) {
        const int n = send(fd, req.data() + sent, static_cast<int>(req.size() - sent), 0);
        if (n <= 0) break;
        sent += static_cast<size_t>(n);
    }
    std::string raw;
    char buf[8192];
    for (;;) {
        const int n = recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) break;
        raw.append(buf, static_cast<size_t>(n));
    }
    closesocket(fd);
    const size_t sep = raw.find("\r\n\r\n");
    if (sep == std::string::npos) return out;
    out.headers = raw.substr(0, sep);
    out.body = raw.substr(sep + 4);
    const size_t sp = out.headers.find(' ');
    if (sp != std::string::npos) out.status = std::atoi(out.headers.c_str() + sp + 1);
    return out;
}

struct AdminServerFixture {
    tv::http::Server server;
    tv::admin_socket::Listener listener;
    std::thread worker;
    std::wstring dir;
    std::wstring socketPath;
    bool started = false;
    std::string error;

    AdminServerFixture(const wchar_t* tag, const std::function<void(tv::http::Server&)>& registerRoutes) {
        dir = uniqueAdminDir(tag);
        socketPath = tv::fs::join(dir, L"admin.sock");
        server.set_channel(tv::http::Channel::AdminSocket);
        tv::host_detail::installAdminGuard(server);
        if (registerRoutes) registerRoutes(server);
        if (dir.empty() ||
            !tv::admin_socket::create(socketPath, tv::settings::authorizedUserSidBytes(), &listener, &error)) {
            return;
        }
        if (!server.adopt_listener(listener.socket)) {
            error = "could not adopt admin listener";
            tv::admin_socket::destroy(listener);
            return;
        }
        listener.socket = INVALID_SOCKET;
        worker = std::thread([this] { server.listen_after_bind(); });
        started = true;
    }

    ~AdminServerFixture() {
        server.stop();
        if (worker.joinable()) worker.join();
        tv::admin_socket::destroy(listener);
        if (!dir.empty()) tv::fs::removeAll(dir);
    }

    HttpReply request(const std::string& method, const std::string& path,
                      const std::vector<std::pair<std::string, std::string>>& headers = {},
                      const std::string& body = {}) const {
        return rawAdminRequest(socketPath, method, path, headers, body);
    }
};
