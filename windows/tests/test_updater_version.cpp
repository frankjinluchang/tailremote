// Tests for the fork update feed: version ordering, full ProductVersion
// resource, manifest policy parsing, notify-only status fields and no-install.
#include "updater/Updater.h"
#include "TailHTTP.h"
#include <windows.h>
#include <atomic>
#include <cstdio>
#include <mutex>
#include <string>
#include <thread>
#include <utility>

using namespace tv;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::fprintf(stderr, "FAIL: %s (%s:%d)\n", #cond, __FILE__, __LINE__); \
            return 1;                                                            \
        }                                                                        \
    } while (0)

namespace {

constexpr const char* kTestVersion = "2.6.1-fork.2";

std::string replaceAll(std::string s, const std::string& from, const std::string& to) {
    if (from.empty()) return s;
    size_t pos = 0;
    while ((pos = s.find(from, pos)) != std::string::npos) {
        s.replace(pos, from.size(), to);
        pos += to.size();
    }
    return s;
}

} // namespace

int main() {
    // 1. Feed URL is the fork GitHub Pages manifest, not upstream.
    CHECK(std::wstring(updater::kManifestUrl) ==
          L"https://frankjinluchang.github.io/tailremote/latest.json");

    // 2. Fork-aware version ordering and upstream guard.
    CHECK(updater::isNewerVersion("2.6.1-fork.3", "2.6.1-fork.2"));
    CHECK(updater::isNewerVersion("2.6.1-fork.10", "2.6.1-fork.2"));
    CHECK(updater::isNewerVersion("2.6.1-fork.10", "2.6.1-fork.9"));
    CHECK(updater::isNewerVersion("v2.6.1-fork.10", "v2.6.1-fork.9"));
    CHECK(!updater::isNewerVersion("2.6.1-fork.2", "2.6.1-fork.3"));
    CHECK(!updater::isNewerVersion("2.6.1-fork.2", "2.6.1-fork.2"));
    CHECK(!updater::isNewerVersion("2.6.1-fork.2", "2.6.2"));
    CHECK(!updater::isNewerVersion("2.6.1-fork.2", "3.0.0"));
    CHECK(updater::isNewerVersion("2.6.2-fork.1", "2.6.1-fork.2"));
    CHECK(!updater::isNewerVersion("2.6.0-fork.9", "2.6.1-fork.2"));
    // A fork remote at the same base outranks a non-fork local; the reverse
    // (non-fork remote for a fork local) is blocked above.
    CHECK(updater::isNewerVersion("2.6.1-fork.2", "2.6.1"));
    CHECK(updater::isNewerVersion("2.6.1-fork.0", "2.6.1"));
    CHECK(updater::isNewerVersion("2.6.2", "2.6.1"));
    CHECK(!updater::isNewerVersion("2.6.1", "2.6.1"));
    CHECK(updater::isNewerVersion("2.6.1", "2.6.1-beta"));
    CHECK(!updater::isNewerVersion("2.6.1-beta", "2.6.1"));
    CHECK(!updater::isNewerVersion("2.6.1-fork.x", "2.6.1"));
    CHECK(!updater::isNewerVersion("2.6.1-fork.18446744073709551616", "2.6.1"));

    // 3. currentVersion() reads the full ProductVersion string resource.
    CHECK(std::string(kTestVersion) == "2.6.1-fork.2");
    CHECK(updater::currentVersion() == kTestVersion);

    // 4. Local fixture feed server.
    const std::string shaSetup(64, 'a');
    const std::string shaZip(64, 'b');
    const std::string goodRelease =
        "https://github.com/frankjinluchang/tailremote/releases/tag/v2.6.1-fork.3";
    const std::string setupUrl =
        "https://github.com/frankjinluchang/tailremote/releases/download/v2.6.1-fork.3/"
        "TailRemote-2.6.1-fork.3-windows-x64-setup.exe";
    const std::string zipUrl =
        "https://github.com/frankjinluchang/tailremote/releases/download/v2.6.1-fork.3/"
        "TailRemote-2.6.1-fork.3-windows-x64.zip";
    const std::string baseManifest =
        R"({"version":"2.6.1-fork.3","pubDate":"2027-01-02","releaseUrl":")" + goodRelease +
        R"(","notes":"Fork release notes","autoInstall":false,"platforms":{)"
        R"("windows-x64-setup":{"version":"2.6.1-fork.3","urls":[")" + setupUrl +
        R"("],"sha256":")" + shaSetup + R"("},)"
        R"("windows-x64":{"version":"2.6.1-fork.3","urls":[")" + zipUrl +
        R"("],"sha256":")" + shaZip + R"("}}})";

    http::Server server;
    CHECK(server.wsaOk());
    const int port = server.bind_to_any_port("127.0.0.1");
    CHECK(port > 0);
    std::mutex manifestMutex;
    std::string manifest = baseManifest;
    std::atomic<int> requestCount{0};
    server.Get("/latest.json", [&](const http::Request&, http::Response& res) {
        std::string body;
        {
            std::lock_guard lock(manifestMutex);
            body = manifest;
        }
        ++requestCount;
        res.set_content(std::move(body), "application/json");
    });
    std::thread serverThread([&] { server.listen_after_bind(); });
    struct ServerStop {
        http::Server& s;
        std::thread& t;
        ~ServerStop() {
            s.stop();
            if (t.joinable()) t.join();
        }
    } serverStop{server, serverThread};
    auto setManifest = [&](const std::string& body) {
        std::lock_guard lock(manifestMutex);
        manifest = body;
    };
    const std::wstring manifestUrl =
        L"http://127.0.0.1:" + std::to_wstring(port) + L"/latest.json";

    // 5. Fork manifest parse: full version, releaseUrl, autoInstall=false,
    // windows-x64 platform selection, SHA/policy propagation.
    requestCount = 0;
    auto res = updater::checkForUpdates("en", true, "", manifestUrl);
    CHECK(res.ok);
    CHECK(res.updateAvailable);
    CHECK(res.currentVersion == kTestVersion);
    CHECK(res.info.version == "2.6.1-fork.3");
    CHECK(res.info.notes == "Fork release notes");
    CHECK(!res.info.autoInstall);
    CHECK(res.info.releaseUrl == goodRelease);
    CHECK(res.info.urls.size() == 1);
    const bool installed = updater::isInstalledBuild();
    CHECK(res.info.isSetup == installed);
    CHECK(res.info.urls[0] == (installed ? setupUrl : zipUrl));
    CHECK(res.info.sha256 == (installed ? shaSetup : shaZip));
    CHECK(requestCount.load() == 1);

    // Missing autoInstall defaults to true (legacy auto-install behavior).
    setManifest(replaceAll(baseManifest, ",\"autoInstall\":false", ""));
    res = updater::checkForUpdates("en", true, "", manifestUrl);
    CHECK(res.ok && res.updateAvailable);
    CHECK(res.info.autoInstall);
    CHECK(res.info.releaseUrl == goodRelease);

    // A non-boolean policy is rejected rather than guessed.
    setManifest(replaceAll(baseManifest, "\"autoInstall\":false", "\"autoInstall\":\"false\""));
    res = updater::checkForUpdates("en", true, "", manifestUrl);
    CHECK(!res.ok);
    CHECK(res.error == "Invalid update manifest");

    // Non-https releaseUrl is ignored and replaced with the fork tag fallback.
    setManifest(replaceAll(baseManifest, goodRelease, "http://example.invalid/release"));
    res = updater::checkForUpdates("en", true, "", manifestUrl);
    CHECK(res.ok && res.updateAvailable);
    CHECK(res.info.releaseUrl == updater::forkReleaseUrl("2.6.1-fork.3"));
    CHECK(updater::forkReleaseUrl("v2.6.1-fork.3") == goodRelease);

    // Absent releaseUrl falls back to the fork tag URL using the full version.
    setManifest(replaceAll(baseManifest, "\"releaseUrl\":\"" + goodRelease + "\",", ""));
    res = updater::checkForUpdates("en", true, "", manifestUrl);
    CHECK(res.ok && res.updateAvailable);
    CHECK(res.info.releaseUrl == goodRelease);

    // Upstream/non-fork remote versions are never offered to a fork build.
    setManifest(replaceAll(baseManifest, "2.6.1-fork.3", "2.6.2"));
    res = updater::checkForUpdates("en", true, "", manifestUrl);
    CHECK(res.ok);
    CHECK(!res.updateAvailable);

    // Numeric fork ordering through the manifest path.
    setManifest(replaceAll(baseManifest, "2.6.1-fork.3", "2.6.1-fork.10"));
    res = updater::checkForUpdates("en", true, "", manifestUrl);
    CHECK(res.ok && res.updateAvailable);
    CHECK(res.info.version == "2.6.1-fork.10");
    CHECK(res.info.releaseUrl ==
          "https://github.com/frankjinluchang/tailremote/releases/tag/v2.6.1-fork.10");

    // Equal fork version is not offered.
    setManifest(replaceAll(baseManifest, "2.6.1-fork.3", "2.6.1-fork.2"));
    res = updater::checkForUpdates("en", true, "", manifestUrl);
    CHECK(res.ok);
    CHECK(!res.updateAvailable);

    // 6. RemoteManager status fields and notify-only no-install behavior.
    setManifest(baseManifest);
    updater::RemoteManager manager;
    manager.setManifestUrlOverride(manifestUrl);
    auto check = manager.checkNow("en", true, "");
    CHECK(check.ok && check.updateAvailable);
    auto snap = manager.snapshot();
    CHECK(snap.current == kTestVersion);
    CHECK(snap.available == "2.6.1-fork.3");
    CHECK(snap.notes == "Fork release notes");
    CHECK(snap.releaseUrl == goodRelease);
    CHECK(!snap.autoInstall);
    CHECK(snap.phase == updater::RemotePhase::Available);
    CHECK(snap.error.empty());

    const auto status = updater::describeUpdateStatus(snap);
    CHECK(status.state == "available");
    CHECK(status.current == kTestVersion);
    CHECK(status.available == "2.6.1-fork.3");
    CHECK(status.notes == "Fork release notes");
    CHECK(status.releaseUrl == goodRelease);
    CHECK(!status.autoInstall);
    CHECK(!status.hasProgress);
    CHECK(status.error.empty());

    // installAvailable must refuse without switching to downloading; the
    // offline/apply helper must also refuse before touching the network.
    CHECK(!manager.installAvailable(false, 0));
    auto afterInstall = manager.snapshot();
    CHECK(afterInstall.phase == updater::RemotePhase::Available);
    CHECK(afterInstall.available == "2.6.1-fork.3");
    auto apply = updater::downloadAndApplyUpdate(check.info, false, 0);
    CHECK(!apply.ok);
    CHECK(apply.error.find("Automatic installation is disabled") != std::string::npos);
    CHECK(manager.snapshot().phase == updater::RemotePhase::Available);

    // Upstream update clears the available state even when numeric base is
    // higher; idle state retains the feed's autoInstall policy.
    setManifest(replaceAll(baseManifest, "2.6.1-fork.3", "2.6.2"));
    auto noUpdate = manager.checkNow("en", true, "");
    CHECK(noUpdate.ok);
    CHECK(!noUpdate.updateAvailable);
    auto idle = manager.snapshot();
    CHECK(idle.phase == updater::RemotePhase::Idle);
    CHECK(idle.available.empty());
    CHECK(idle.notes.empty());
    CHECK(idle.releaseUrl.empty());
    CHECK(!idle.autoInstall);
    const auto idleStatus = updater::describeUpdateStatus(idle);
    CHECK(idleStatus.state == "idle");
    CHECK(idleStatus.current == kTestVersion);
    CHECK(idleStatus.available.empty());
    CHECK(idleStatus.releaseUrl.empty());
    CHECK(!idleStatus.autoInstall);
    CHECK(!idleStatus.hasProgress);

    // autoInstall=true preserves the legacy policy and still exposes the link.
    setManifest(replaceAll(baseManifest, "\"autoInstall\":false", "\"autoInstall\":true"));
    auto legacy = manager.checkNow("en", true, "");
    CHECK(legacy.ok && legacy.updateAvailable);
    CHECK(legacy.info.autoInstall);
    auto available = manager.snapshot();
    CHECK(available.phase == updater::RemotePhase::Available);
    CHECK(available.autoInstall);
    CHECK(available.releaseUrl == goodRelease);
    const auto availableStatus = updater::describeUpdateStatus(available);
    CHECK(availableStatus.state == "available");
    CHECK(availableStatus.autoInstall);
    CHECK(availableStatus.releaseUrl == goodRelease);

    // 7. Status view covers downloading/error fields.
    {
        updater::RemoteSnapshot ds;
        ds.current = kTestVersion;
        ds.available = "2.6.1-fork.3";
        ds.notes = "Fork release notes";
        ds.releaseUrl = goodRelease;
        ds.autoInstall = false;
        ds.phase = updater::RemotePhase::Downloading;
        ds.progress = 0.4;
        auto v = updater::describeUpdateStatus(ds);
        CHECK(v.state == "downloading");
        CHECK(v.hasProgress);
        CHECK(v.progress > 0.39 && v.progress < 0.41);
        ds.phase = updater::RemotePhase::Error;
        ds.error = "boom";
        auto ve = updater::describeUpdateStatus(ds);
        CHECK(ve.state == "error");
        CHECK(ve.error == "boom");
        CHECK(ve.available == "2.6.1-fork.3");
        CHECK(ve.releaseUrl == goodRelease);
        CHECK(!ve.hasProgress);

        // A failed check with no cached newer release keeps the error state but
        // omits stale availability metadata (used by the neutral footer icon).
        ds.available.clear();
        ds.notes.clear();
        ds.releaseUrl.clear();
        auto uncached = updater::describeUpdateStatus(ds);
        CHECK(uncached.state == "error");
        CHECK(uncached.error == "boom");
        CHECK(uncached.available.empty());
        CHECK(uncached.notes.empty());
        CHECK(uncached.releaseUrl.empty());
        CHECK(!uncached.hasProgress);
    }

    std::puts("test_updater_version: ALL PASSED");
    return 0;
}
