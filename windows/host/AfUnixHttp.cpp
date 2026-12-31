#include <winsock2.h>
#include <ws2tcpip.h>
#include "AfUnixHttp.h"
#include "SettingsStore.h"
#include <windows.h>
#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

#if defined(__has_include)
#  if __has_include(<afunix.h>)
#    include <afunix.h>
#    define TV_HAVE_AFUNIX_HEADER 1
#  endif
#endif
#ifndef TV_HAVE_AFUNIX_HEADER
#  define UNIX_PATH_MAX 108
typedef struct sockaddr_un {
    ADDRESS_FAMILY sun_family;
    char sun_path[UNIX_PATH_MAX];
} SOCKADDR_UN, *PSOCKADDR_UN;
#endif
#ifndef AF_UNIX
#  define AF_UNIX 1
#endif

namespace tv::http {
namespace {

constexpr size_t kUnixPathMax = 108;
constexpr size_t kHeaderLimit = 65536;

bool ensureWsa() {
    static std::once_flag once;
    static int rc = -1;
    std::call_once(once, [] {
        WSADATA w{};
        rc = WSAStartup(MAKEWORD(2, 2), &w);
    });
    return rc == 0;
}

std::string w2u(const wchar_t* text) {
    if (!text || !*text) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, text, -1, nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    // With cchWideChar == -1 the required size includes the terminating NUL,
    // so the buffer must be `n` bytes and the conversion result must be checked.
    std::string out(size_t(n), '\0');
    if (WideCharToMultiByte(CP_UTF8, 0, text, -1, out.data(), n, nullptr, nullptr) <= 0) return {};
    if (out.back() != '\0') return {};
    out.resize(size_t(n - 1));
    return out;
}

std::string lowerAscii(std::string_view text) {
    std::string out(text);
    for (char& c : out) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return out;
}

std::string_view trim(std::string_view s) {
    const auto first = s.find_first_not_of(" \t\r\n");
    if (first == s.npos) return {};
    const auto last = s.find_last_not_of(" \t\r\n");
    return s.substr(first, last - first + 1);
}

bool makeUnixAddr(const std::wstring& path, sockaddr_un& addr, std::string* err) {
    const int n = WideCharToMultiByte(CP_UTF8, 0, path.c_str(), int(path.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) {
        if (err) *err = "invalid admin socket path";
        return false;
    }
    std::string u(size_t(n), '\0');
    if (WideCharToMultiByte(CP_UTF8, 0, path.c_str(), int(path.size()), u.data(), n, nullptr, nullptr) <= 0) {
        if (err) *err = "invalid admin socket path";
        return false;
    }
    if (u.empty() || u.size() + 1 > kUnixPathMax) {
        if (err) *err = "admin socket path is too long";
        return false;
    }
    std::memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, u.c_str(), u.size() + 1);
    return true;
}

bool sendAll(SOCKET s, std::string_view data, const std::function<bool()>& cancel, int* winError) {
    size_t sent = 0;
    while (sent < data.size()) {
        if (cancel && cancel()) {
            if (winError) *winError = WSAEINTR;
            return false;
        }
        const int n = send(s, data.data() + sent,
                           static_cast<int>(std::min<size_t>(data.size() - sent, 65536)), 0);
        if (n <= 0) {
            if (winError) *winError = WSAGetLastError();
            return false;
        }
        sent += static_cast<size_t>(n);
    }
    return true;
}

SOCKET connectWithTimeout(const std::wstring& socketPath, int timeoutMs, int* winError) {
    if (winError) *winError = 0;
    if (!ensureWsa()) {
        if (winError) *winError = WSAGetLastError();
        return INVALID_SOCKET;
    }
    sockaddr_un addr{};
    std::string err;
    if (!makeUnixAddr(socketPath, addr, &err)) {
        if (winError) *winError = WSAEINVAL;
        return INVALID_SOCKET;
    }
    SOCKET s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) {
        if (winError) *winError = WSAGetLastError();
        return INVALID_SOCKET;
    }
    u_long nonblocking = 1;
    if (ioctlsocket(s, FIONBIO, &nonblocking) != 0) {
        if (winError) *winError = WSAGetLastError();
        closesocket(s);
        return INVALID_SOCKET;
    }
    const int rc = connect(s, reinterpret_cast<sockaddr*>(&addr), static_cast<int>(sizeof(addr)));
    if (rc == 0) {
        nonblocking = 0;
        ioctlsocket(s, FIONBIO, &nonblocking);
        return s;
    }
    int e = WSAGetLastError();
    if (e != WSAEWOULDBLOCK && e != WSAEINPROGRESS) {
        if (winError) *winError = e;
        closesocket(s);
        return INVALID_SOCKET;
    }
    fd_set writeSet;
    fd_set exceptSet;
    FD_ZERO(&writeSet);
    FD_ZERO(&exceptSet);
    FD_SET(s, &writeSet);
    FD_SET(s, &exceptSet);
    timeval tv{};
    tv.tv_sec = timeoutMs / 1000;
    tv.tv_usec = (timeoutMs % 1000) * 1000;
    const int selected = select(0, nullptr, &writeSet, &exceptSet, &tv);
    if (selected <= 0) {
        e = selected == 0 ? WSAETIMEDOUT : WSAGetLastError();
        if (winError) *winError = e;
        closesocket(s);
        return INVALID_SOCKET;
    }
    int soError = 0;
    int soLen = static_cast<int>(sizeof(soError));
    if (getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soError), &soLen) != 0) {
        e = WSAGetLastError();
        if (winError) *winError = e;
        closesocket(s);
        return INVALID_SOCKET;
    }
    if (soError == 0 && FD_ISSET(s, &exceptSet)) soError = WSAECONNREFUSED;
    if (soError != 0) {
        if (winError) *winError = soError;
        closesocket(s);
        return INVALID_SOCKET;
    }
    nonblocking = 0;
    ioctlsocket(s, FIONBIO, &nonblocking);
    return s;
}

} // namespace

AfUnixResponse afUnixRequest(const std::wstring& socketPath, const RequestOptions& opts,
                             int connectTimeoutMs, int sendTimeoutMs, int receiveTimeoutMs) {
    AfUnixResponse out;
    if (socketPath.empty()) {
        out.error = "admin socket path is empty";
        return out;
    }
    if (settings::isAdminSocketOverridePath(socketPath)) {
        std::string aclErr;
        if (!settings::validateAdminSocketOverrideParent(socketPath, settings::authorizedUserSidBytes(), &aclErr)) {
            out.winError = WSAEACCES;
            out.error = "refusing insecure TAILREMOTE_ADMIN_SOCKET parent: " + aclErr;
            return out;
        }
    }
    int connectError = 0;
    SOCKET s = connectWithTimeout(socketPath, connectTimeoutMs, &connectError);
    if (s == INVALID_SOCKET) {
        out.winError = connectError;
        out.error = "admin socket unavailable (" + std::to_string(connectError) + ")";
        return out;
    }
    struct SocketGuard {
        SOCKET s;
        ~SocketGuard() { if (s != INVALID_SOCKET) closesocket(s); }
    } socketGuard{s};
    DWORD timeout = static_cast<DWORD>(std::max(1, sendTimeoutMs));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
    timeout = static_cast<DWORD>(std::max(1, receiveTimeoutMs));
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));

    const std::string method = w2u(opts.method && *opts.method ? opts.method : L"GET");
    const std::string path = w2u(opts.path && *opts.path ? opts.path : L"/");
    const std::string extraHeaders = w2u(opts.headers);
    std::string request = method + " " + path + " HTTP/1.1\r\n";
    request += "Host: localhost\r\n";
    request += "Connection: close\r\n";
    bool hasContentType = false;
    if (!extraHeaders.empty()) {
        size_t start = 0;
        while (start < extraHeaders.size()) {
            size_t end = extraHeaders.find('\n', start);
            if (end == std::string::npos) end = extraHeaders.size();
            std::string_view line(extraHeaders.data() + start, end - start);
            if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
            start = end + 1;
            const auto colon = line.find(':');
            if (colon == std::string_view::npos) continue;
            const std::string name = lowerAscii(trim(line.substr(0, colon)));
            const auto value = trim(line.substr(colon + 1));
            if (name == "host" || name == "connection" || name == "content-length" ||
                name == "origin" || name == "x-tailremote-local") {
                continue;
            }
            if (name == "content-type") hasContentType = true;
            request.append(line);
            request += "\r\n";
        }
    }
    const bool hasBody = !opts.body.empty();
    if (hasBody && !hasContentType) request += "Content-Type: application/json\r\n";
    if (hasBody || (method != "GET" && method != "HEAD")) {
        request += "Content-Length: " + std::to_string(opts.body.size()) + "\r\n";
    }
    request += "\r\n";
    if (hasBody) request.append(opts.body);

    int sendError = 0;
    if (!sendAll(s, request, opts.shouldCancel, &sendError)) {
        out.winError = sendError;
        out.error = "could not send admin request (" + std::to_string(sendError) + ")";
        return out;
    }

    std::string raw;
    char buf[65536];
    bool headerSeen = false;
    size_t bodyStart = 0;
    size_t contentLength = 0;
    bool hasContentLength = false;
    int status = 0;
    size_t headerEnd = std::string::npos;
    for (;;) {
        if (opts.shouldCancel && opts.shouldCancel()) {
            out.winError = WSAEINTR;
            out.error = "admin request cancelled";
            return out;
        }
        const int n = recv(s, buf, static_cast<int>(sizeof(buf)), 0);
        if (n <= 0) {
            if (n < 0) {
                out.winError = WSAGetLastError();
                out.error = "could not read admin response (" + std::to_string(out.winError) + ")";
                return out;
            }
            break;
        }
        raw.append(buf, static_cast<size_t>(n));
        if (!headerSeen) {
            headerEnd = raw.find("\r\n\r\n");
            if (headerEnd == std::string::npos) {
                if (raw.size() > kHeaderLimit) {
                    out.error = "admin response headers too large";
                    return out;
                }
                continue;
            }
            headerSeen = true;
            const size_t statusLineEnd = raw.find("\r\n");
            if (statusLineEnd == std::string::npos || statusLineEnd > headerEnd) {
                out.error = "invalid admin HTTP response";
                return out;
            }
            const std::string statusLine = raw.substr(0, statusLineEnd);
            const auto sp = statusLine.find(' ');
            if (sp == std::string::npos) {
                out.error = "invalid admin HTTP status line";
                return out;
            }
            status = std::atoi(statusLine.c_str() + sp + 1);
            if (status <= 0) {
                out.error = "invalid admin HTTP status code";
                return out;
            }
            bodyStart = headerEnd + 4;
            out.headers = raw.substr(statusLineEnd + 2, headerEnd - (statusLineEnd + 2));
            size_t lineStart = 0;
            while (lineStart < out.headers.size()) {
                size_t lineEnd = out.headers.find("\r\n", lineStart);
                if (lineEnd == std::string::npos) lineEnd = out.headers.size();
                const std::string_view line(out.headers.data() + lineStart, lineEnd - lineStart);
                lineStart = lineEnd + 2;
                const auto colon = line.find(':');
                if (colon == std::string_view::npos) continue;
                const std::string name = lowerAscii(trim(line.substr(0, colon)));
                const auto value = trim(line.substr(colon + 1));
                if (name == "content-length") {
                    if (value.empty()) {
                        out.error = "invalid admin Content-Length";
                        return out;
                    }
                    uint64_t parsed = 0;
                    for (char c : value) {
                        if (c < '0' || c > '9') {
                            out.error = "invalid admin Content-Length";
                            return out;
                        }
                        parsed = parsed * 10 + static_cast<uint64_t>(c - '0');
                        if (parsed > 64ull * 1024ull * 1024ull) {
                            out.error = "admin Content-Length too large";
                            return out;
                        }
                    }
                    contentLength = static_cast<size_t>(parsed);
                    hasContentLength = true;
                } else if (name == "transfer-encoding" &&
                           lowerAscii(std::string(value)).find("chunked") != std::string::npos) {
                    out.error = "chunked admin responses are not supported";
                    return out;
                }
            }
        }
        if (headerSeen) {
            const size_t available = raw.size() - bodyStart;
            const size_t maxBytes = opts.maxBytes ? opts.maxBytes : 2 * 1024 * 1024;
            if (hasContentLength) {
                if (available >= contentLength || available >= maxBytes) break;
            } else if (available >= maxBytes) {
                break;
            }
        }
    }

    if (!headerSeen) {
        out.error = "admin connection closed before response headers";
        return out;
    }
    const size_t maxBytes = opts.maxBytes ? opts.maxBytes : 2 * 1024 * 1024;
    out.status = status;
    if (status == 204 || status == 304) {
        out.transportOk = true;
        return out;
    }
    const size_t available = raw.size() - bodyStart;
    if (hasContentLength) {
        const size_t take = std::min(available, contentLength);
        if (take > maxBytes) {
            out.body.assign(raw.data() + bodyStart, maxBytes);
            out.truncated = true;
        } else {
            out.body.assign(raw.data() + bodyStart, take);
            out.truncated = contentLength > take;
        }
        if (take < contentLength && contentLength <= maxBytes) {
            out.winError = WSAECONNRESET;
            out.error = "admin response body was incomplete";
            out.transportOk = false;
            return out;
        }
    } else {
        if (available > maxBytes) {
            out.body.assign(raw.data() + bodyStart, maxBytes);
            out.truncated = true;
        } else {
            out.body.assign(raw.data() + bodyStart, available);
        }
    }
    out.transportOk = out.status > 0;
    return out;
}

} // namespace tv::http
