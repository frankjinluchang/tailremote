#include "Host.h"
#include "SettingsStore.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <roapi.h>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>

#if defined(__has_include)
#  if __has_include(<afunix.h>)
#    include <afunix.h>
#    define TV_HTTP_TEST_HAVE_AFUNIX_HEADER 1
#  endif
#endif
#ifndef TV_HTTP_TEST_HAVE_AFUNIX_HEADER
#  define UNIX_PATH_MAX 108
typedef struct sockaddr_un {
    ADDRESS_FAMILY sun_family;
    char sun_path[UNIX_PATH_MAX];
} SOCKADDR_UN, *PSOCKADDR_UN;
#endif
#ifndef AF_UNIX
#  define AF_UNIX 1
#endif

namespace {

// Test-only raw TCP <-> AF_UNIX byte pump. The Python HTTP contract harness
// speaks TCP; this fixture forwards each TCP connection to the real AF_UNIX
// admin listener so the production route/channel code is exercised unchanged.
// This proxy is never built into or used by the production host.
int startAdminProxy(int adminPort) {
    WSADATA wsa{};
    WSAStartup(MAKEWORD(2, 2), &wsa);
    SOCKET listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listener == INVALID_SOCKET) return -1;
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(listener, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 || listen(listener, SOMAXCONN) != 0) {
        closesocket(listener);
        return -1;
    }
    int len = sizeof(addr);
    if (getsockname(listener, reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
        closesocket(listener);
        return -1;
    }
    const int proxyPort = ntohs(addr.sin_port);

    const std::wstring socketPath = tv::settings::resolveAdminSocketPath(adminPort);
    std::string utf8;
    if (!socketPath.empty()) {
        const int n = WideCharToMultiByte(CP_UTF8, 0, socketPath.data(), int(socketPath.size()),
                                          nullptr, 0, nullptr, nullptr);
        if (n > 0) {
            utf8.resize(size_t(n));
            WideCharToMultiByte(CP_UTF8, 0, socketPath.data(), int(socketPath.size()), utf8.data(),
                                n, nullptr, nullptr);
        }
    }
    sockaddr_un unixAddr{};
    unixAddr.sun_family = AF_UNIX;
    if (!utf8.empty() && utf8.size() + 1 <= 108) {
        std::memcpy(unixAddr.sun_path, utf8.c_str(), utf8.size() + 1);
    }

    std::thread([listener, unixAddr, utf8] {
        for (;;) {
            SOCKET client = accept(listener, nullptr, nullptr);
            if (client == INVALID_SOCKET) break;
            if (utf8.empty()) {
                closesocket(client);
                continue;
            }
            std::thread([client, unixAddr] {
                SOCKET admin = socket(AF_UNIX, SOCK_STREAM, 0);
                if (admin == INVALID_SOCKET ||
                    connect(admin, reinterpret_cast<const sockaddr*>(&unixAddr),
                            static_cast<int>(sizeof(unixAddr))) != 0) {
                    if (admin != INVALID_SOCKET) closesocket(admin);
                    closesocket(client);
                    return;
                }
                auto sendAll = [](SOCKET to, const char* data, int size) {
                    int sent = 0;
                    while (sent < size) {
                        const int n = send(to, data + sent, size - sent, 0);
                        if (n <= 0) return false;
                        sent += n;
                    }
                    return true;
                };
                auto pump = [&](SOCKET from, SOCKET to) {
                    char buf[65536];
                    for (;;) {
                        const int n = recv(from, buf, sizeof(buf), 0);
                        if (n <= 0) break;
                        if (!sendAll(to, buf, n)) break;
                    }
                    shutdown(to, SD_SEND);
                };
                std::thread up(pump, client, admin);
                std::thread down(pump, admin, client);
                up.join();
                down.join();
                closesocket(client);
                closesocket(admin);
            }).detach();
        }
    }).detach();
    return proxyPort;
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc != 3 && argc != 4) return 2;
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    RoInitialize(RO_INIT_MULTITHREADED);
    std::atomic_bool quitting = false;
    tv::HostTestOptions options;
    options.webDirOverride = argv[1];
    options.transferDirectory = argv[2];
    if (argc == 4) options.dataDirectory = argv[3];
    options.serveProxy = true;
    options.listening = [](int port) {
        const int proxyPort = startAdminProxy(port);
        std::cout << port << std::endl;
        std::cout << proxyPort << std::endl;
    };
    std::thread input([&] { std::string line; std::getline(std::cin, line); quitting = true; });
    std::string err;
    if (!tv::serve(true, quitting, nullptr, nullptr, &options, &err)) {
        std::cerr << err << std::endl;
        std::exit(1);
    }
    input.join();
    RoUninitialize();
}
