#include "Host.h"
#include <windows.h>
#include <roapi.h>
#include <iostream>
#include <string>
#include <thread>

namespace {
std::wstring envValue(const wchar_t* name) {
    const DWORD needed = GetEnvironmentVariableW(name, nullptr, 0);
    if (needed == 0) return {};
    std::wstring value(needed, L'\0');
    const DWORD got = GetEnvironmentVariableW(name, value.data(), needed);
    if (got == 0) return {};
    value.resize(got);
    return value;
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
    if (argc == 4) options.localKeyPath = argv[3];
    const std::wstring tlsEnv = envValue(L"TAILREMOTE_HTTP_TEST_TLS_DIR");
    if (!tlsEnv.empty()) options.tlsDirectory = tlsEnv;
    options.accessFile = envValue(L"TAILREMOTE_HTTP_TEST_ACCESS_FILE");
    if (options.accessFile.empty()) {
        std::cerr << "TAILREMOTE_HTTP_TEST_ACCESS_FILE is required" << std::endl;
        return 2;
    }
    options.listening = [](int port) { std::cout << port << std::endl; };
    std::thread input([&] { std::string line; std::getline(std::cin, line); quitting = true; });
    std::string err;
    if (!tv::serve(true, quitting, nullptr, nullptr, &options, &err)) {
        std::cerr << err << std::endl;
        std::exit(1);
    }
    input.join();
    RoUninitialize();
}
