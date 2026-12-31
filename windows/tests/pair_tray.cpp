#include "direct/PairTray.h"
#include "I18n.h"
#include "SettingsStore.h"
#include <windows.h>
#include <cstdlib>
#include <thread>

int wmain(int argc, wchar_t** argv) {
    if (argc != 2 && argc != 3) return 2;
    const uint16_t port = uint16_t(_wtoi(argv[1]));
    auto language = argc == 3 ? tv::i18n::toUtf8(argv[2]) : "system";
    std::atomic_bool quitting = false;
    std::thread worker([&] { tv::runPairTray(quitting, port, language); });
    const auto socketPath = tv::settings::resolveAdminSocketPath(port);
    while (!socketPath.empty() && GetFileAttributesW(socketPath.c_str()) != INVALID_FILE_ATTRIBUTES) Sleep(100);
    quitting = true;
    worker.join();
    return 0;
}
