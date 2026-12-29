#pragma once
#include <atomic>
#include <functional>
#include <string>
namespace tv {
// Explicit fixture options are honored only by serve(test=true).
struct HostTestOptions {
    int port = 0;
    std::wstring webDirOverride;
    std::wstring transferDirectory;
    std::wstring localKeyPath;
    // Test-only TLS identity directory override (TAILREMOTE_HTTP_TEST_TLS_DIR).
    std::wstring tlsDirectory;
    // Test-only access registry path. Production hosts use the real
    // ProgramData registry path.
    std::wstring accessFile;
    std::function<void(int)> listening;
};
bool serve(bool test, std::atomic_bool& quitting, void* fixtureWindow = nullptr, const char* testOutput = nullptr,
           const HostTestOptions* options = nullptr, std::string* errOut = nullptr);
}
