#pragma once
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>
#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

struct HttpReply {
    int status = 0;
    std::string headers;
    std::string body;
    DWORD winError = 0;
};

inline HttpReply rawRequest(int port, const std::string& method, const std::string& path,
                     const std::string& hostHeader,
                     const std::vector<std::pair<std::string, std::string>>& extraHeaders = {},
                     const std::string& body = {}, const char* source = nullptr) {
    HttpReply out;
    SOCKET fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (fd == INVALID_SOCKET) return out;

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    if (source) {
        inet_pton(AF_INET, source, &addr.sin_addr);
        if (bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
            closesocket(fd);
            return out;
        }
    }
    addr.sin_port = htons(static_cast<uint16_t>(port));
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    if (connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        closesocket(fd);
        return out;
    }

    std::string req = method + " " + path + " HTTP/1.1\r\n"
                      "Host: " + hostHeader + "\r\n"
                      "Connection: close\r\n";
    for (const auto& [k, v] : extraHeaders) {
        req += k + ": " + v + "\r\n";
    }
    if (!body.empty()) {
        req += "Content-Length: " + std::to_string(body.size()) + "\r\n";
    }
    req += "\r\n" + body;

    size_t sent = 0;
    while (sent < req.size()) {
        int n = send(fd, req.data() + sent, static_cast<int>(req.size() - sent), 0);
        if (n <= 0) break;
        sent += static_cast<size_t>(n);
    }

    std::string raw;
    char buf[4096];
    for (;;) {
        int n = recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) break;
        raw.append(buf, static_cast<size_t>(n));
    }
    closesocket(fd);

    const size_t sep = raw.find("\r\n\r\n");
    if (sep == std::string::npos) return out;
    out.headers = raw.substr(0, sep);
    out.body = raw.substr(sep + 4);
    const size_t sp1 = out.headers.find(' ');
    if (sp1 != std::string::npos) {
        out.status = std::atoi(out.headers.c_str() + sp1 + 1);
    }
    return out;
}

inline std::string sessionCookie(const HttpReply& reply) {
    auto start = reply.headers.find("tr_sess=");
    if (start == std::string::npos) return {};
    return reply.headers.substr(start, reply.headers.find(';', start) - start);
}

inline std::wstring wideHttp(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), int(s.size()), nullptr, 0);
    std::wstring out(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), int(s.size()), out.data(), n);
    return out;
}

// HTTPS request for Direct listeners. WinHTTP cannot bind a source address; use
// rawRequest for source-specific Serve tests and plaintext rejection checks.
inline HttpReply tlsRequest(int port, const std::string& method, const std::string& path,
                            const std::string& hostHeader,
                            const std::vector<std::pair<std::string, std::string>>& extraHeaders = {},
                            const std::string& body = {}) {
    HttpReply out;
    HINTERNET session = WinHttpOpen(L"TailRemote test", WINHTTP_ACCESS_TYPE_NO_PROXY, nullptr, nullptr, 0);
    if (!session) { out.winError = GetLastError(); return out; }
    WinHttpSetTimeouts(session, 3000, 3000, 3000, 8000);
    DWORD protocols = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
    WinHttpSetOption(session, WINHTTP_OPTION_SECURE_PROTOCOLS, &protocols, sizeof(protocols));
    HINTERNET connection = WinHttpConnect(session, L"127.0.0.1", INTERNET_PORT(port), 0);
    if (!connection) {
        out.winError = GetLastError();
        WinHttpCloseHandle(session);
        return out;
    }
    const std::wstring wMethod = wideHttp(method);
    const std::wstring wPath = wideHttp(path);
    HINTERNET request = WinHttpOpenRequest(connection, wMethod.c_str(), wPath.c_str(), nullptr, nullptr,
                                           nullptr, WINHTTP_FLAG_SECURE);
    if (!request) {
        out.winError = GetLastError();
        WinHttpCloseHandle(connection);
        WinHttpCloseHandle(session);
        return out;
    }
    DWORD flags = SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_CN_INVALID |
                  SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID;
    WinHttpSetOption(request, WINHTTP_OPTION_SECURITY_FLAGS, &flags, sizeof(flags));
    DWORD redirect = WINHTTP_DISABLE_REDIRECTS;
    WinHttpSetOption(request, WINHTTP_OPTION_DISABLE_FEATURE, &redirect, sizeof(redirect));
    // WinHTTP derives the Host header from the connect target (127.0.0.1:port).
    (void)hostHeader;
    std::wstring headers;
    for (const auto& [k, v] : extraHeaders) headers += wideHttp(k) + L": " + wideHttp(v) + L"\r\n";
    if (!body.empty() && extraHeaders.end() == std::find_if(extraHeaders.begin(), extraHeaders.end(),
            [](const auto& h) { return _stricmp(h.first.c_str(), "Content-Type") == 0; })) {
        headers += L"Content-Type: application/json\r\n";
    }
    LPVOID bodyPtr = body.empty() ? nullptr : const_cast<char*>(body.data());
    DWORD bodyLen = static_cast<DWORD>(body.size());
    BOOL ok = WinHttpSendRequest(request, headers.c_str(), DWORD(headers.size()), bodyPtr, bodyLen, bodyLen, 0);
    if (ok) ok = WinHttpReceiveResponse(request, nullptr);
    if (!ok) {
        out.winError = GetLastError();
    } else {
        DWORD status = 0, size = sizeof(status);
        if (WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                WINHTTP_HEADER_NAME_BY_INDEX, &status, &size, WINHTTP_NO_HEADER_INDEX)) {
            out.status = int(status);
        }
        size = 0;
        WinHttpQueryHeaders(request, WINHTTP_QUERY_RAW_HEADERS_CRLF, WINHTTP_HEADER_NAME_BY_INDEX, nullptr,
                            &size, WINHTTP_NO_HEADER_INDEX);
        if (size > 0) {
            std::wstring raw(size / sizeof(wchar_t), L'\0');
            if (WinHttpQueryHeaders(request, WINHTTP_QUERY_RAW_HEADERS_CRLF, WINHTTP_HEADER_NAME_BY_INDEX,
                                    raw.data(), &size, WINHTTP_NO_HEADER_INDEX)) {
                raw.resize(size / sizeof(wchar_t));
                std::string utf8(size, '\0');
                int n = WideCharToMultiByte(CP_UTF8, 0, raw.data(), int(raw.size()), utf8.data(), size,
                                            nullptr, nullptr);
                utf8.resize(n > 0 ? n : 0);
                const auto sep = utf8.find("\r\n\r\n");
                out.headers = sep == std::string::npos ? utf8 : utf8.substr(0, sep);
            }
        }
        for (;;) {
            DWORD available = 0;
            if (!WinHttpQueryDataAvailable(request, &available) || available == 0) break;
            std::string chunk(available, '\0');
            DWORD read = 0;
            if (!WinHttpReadData(request, chunk.data(), available, &read) || read == 0) break;
            out.body.append(chunk.data(), read);
        }
    }
    WinHttpCloseHandle(request);
    WinHttpCloseHandle(connection);
    WinHttpCloseHandle(session);
    return out;
}

inline std::string headerValue(const HttpReply& reply, const std::string& name) {
    auto lower = [](std::string s) {
        for (auto& c : s) c = char(std::tolower(static_cast<unsigned char>(c)));
        return s;
    };
    const std::string want = lower(name);
    size_t pos = reply.headers.find("\r\n");
    pos = pos == std::string::npos ? reply.headers.size() : pos + 2;
    while (pos < reply.headers.size()) {
        const auto end = reply.headers.find("\r\n", pos);
        const std::string line = reply.headers.substr(pos, end == std::string::npos ? std::string::npos : end - pos);
        const auto colon = line.find(':');
        if (colon != std::string::npos && lower(line.substr(0, colon)) == want) {
            auto value = line.substr(colon + 1);
            const auto first = value.find_first_not_of(" \t");
            return first == std::string::npos ? std::string{} : value.substr(first);
        }
        if (end == std::string::npos) break;
        pos = end + 2;
    }
    return {};
}
