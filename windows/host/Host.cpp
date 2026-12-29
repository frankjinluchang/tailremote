#include <winsock2.h>
#include "Host.h"
#include "HostInternal.h"
#include "mdns/DirectMdns.h"
#include "DisplayModes.h"
#include "Firewall.h"
#include "I18n.h"
#include "Service.h"
#include "SettingsStore.h"
#include "TlsIdentity.h"
#include "VirtualDisplay.h"
#include "WinFs.h"
#include <algorithm>
#include <charconv>
#include <cmath>
#include <objbase.h>
#include <roapi.h>
#include <thread>
#include <vector>

namespace tv {
namespace host_detail {
void reply(Res& res, const MutJsonDoc& body, int status) {
    res.status = status;
    res.set_content(body.dump(), "application/json");
}
void replyError(Res& res, std::string_view msg, int status) {
    auto doc = MutJsonDoc::object();
    doc.root().set("error", msg);
    reply(res, doc, status);
}
JsonDoc parseBody(const std::string& text) {
    return JsonDoc::parse(text);
}
void registerPeersRoute(http::Server& server, HostState& state, std::function<void()> onLocalRequest) {
    server.Get("/api/peers", [&state, onLocalRequest = std::move(onLocalRequest)](const Req& r, Res& res) {
        if (onLocalRequest && state.local && state.local(r)) onLocalRequest();
        std::vector<TailnetPeer> peers;
        bool online = false;
        {
            std::lock_guard lock(state.mutex);
            online = !state.net.authority.empty();
            peers = state.net.peers;
        }
        auto writePeers = [&](const std::vector<TailnetPeer>& list, bool complete) {
            auto outDoc = MutJsonDoc::array();
            for (const auto& p : list) {
                auto row = outDoc.root().pushObj();
                row.set("id", p.id);
                if (!p.deviceId.empty()) row.set("deviceId", p.deviceId);
                row.set("name", p.name)
                   .set("dns", p.dns)
                   .set("os", p.os)
                   .set("url", p.url.empty() ? (p.dns.empty() ? std::string() : ("https://" + p.dns + ":7443")) : p.url)
                   .set("deviceType", p.deviceType.empty() ? "laptop" : p.deviceType)
                   .set("available", p.available)
                   .set("canWake", !p.lan.empty())
                   .set("viewing", p.viewing);
                if (!p.lan.empty()) {
                    row.set("mac", p.lan.front().mac)
                       .set("broadcast", p.lan.front().broadcast)
                       .set("subnet", p.lan.front().subnet);
                }
                if (p.latencyMs) row.set("latencyMs", *p.latencyMs);
                if (!p.networkPath.empty()) row.set("networkPath", p.networkPath);
                if (!p.lastSeen.empty()) row.set("lastSeen", p.lastSeen);
            }
            res.set_header("X-Discovery-Complete", complete ? "1" : "0");
            reply(res, outDoc);
        };
        if (!online) return writePeers({}, true);

        const bool refresh = r.has_param("refresh") && r.get_param_value("refresh") == "1";
        writePeers(state.peerCache.get(peers, refresh), true);
    });
}
} // namespace host_detail
using namespace host_detail;

bool serve(bool test, std::atomic_bool& quitting, void* fixtureWindow, const char* testOutput,
           const HostTestOptions* options, std::string* errOut) {
    if (!test) options = nullptr;
    auto web = options && !options->webDirOverride.empty() ? options->webDirOverride : fs::join(executableDirectory(), L"Web");
    if (!fs::exists(fs::join(web, L"index.html"))) {
        if (errOut) *errOut = "Missing Web assets";
        return false;
    }
    HostState state(options ? options->transferDirectory : std::wstring{});
    state.test = test;
    state.physicalModes = !test || testOutput;
    state.port = options ? options->port : (test ? 17582 : 17581);
    state.localHost = "127.0.0.1:" + std::to_string(state.port);
    state.localKey = settings::generateLocalKey();
    if (state.localKey.empty()) {
        if (errOut) *errOut = "Could not generate local management key";
        return false;
    }
    const std::wstring localKeyOverride = options ? options->localKeyPath : std::wstring{};
    const bool persistLocalKey = !test || !localKeyOverride.empty();
    if (persistLocalKey && !settings::writeLocalKey(state.localKey, localKeyOverride, errOut)) {
        return false;
    }
    struct LocalKeyCleanup {
        bool active = false;
        std::string key;
        std::wstring pathOverride;
        ~LocalKeyCleanup() {
            if (active) settings::removeLocalKey(key, pathOverride);
        }
    } localKeyCleanup{persistLocalKey, state.localKey, localKeyOverride};
    state.web = std::move(web);
    state.directCfg = test ? DirectConfig{} : loadDirectConfig();
    if (options) state.accessFile = options->accessFile;
    if (test && (!options || options->accessFile.empty())) {
        if (errOut) *errOut = "Test host requires an access file override";
        return false;
    }
    (void)accessInit(state);
    state.restorePending = state.physicalModes;

    http::Server server;
    if (!server.wsaOk()) {
        if (errOut) *errOut = "Winsock initialization failed";
        return false;
    }
    std::mutex directServerMutex;
    uint16_t boundDirectPort = 0;
    std::atomic_bool directBindPending{false};
    std::unique_ptr<http::Server> directServer;
    std::thread directThread;
    DirectMdnsAdvertiser directMdns;
    std::shared_ptr<tls::Identity> directIdentity;
    const std::wstring tlsDirectory =
        test ? (options ? options->tlsDirectory : std::wstring{}) : settings::defaultDataPath(L"tls");
    bool netKnown = false;
    std::atomic_bool directTlsRecheck{false};

    auto& mutex = state.mutex;
    auto& net = state.net;
    auto& directCfg = state.directCfg;
    auto& directError = state.directError;
    auto& lastSessionError = state.lastSessionError;
    auto& lastSessionErrorAtMs = state.lastSessionErrorAtMs;
    auto& rtc = state.rtc;
    auto& transfer = state.transfer;
    auto& updaterMgr = state.updaterMgr;
    auto& sessions = state.sessions;
    auto& restorePending = state.restorePending;
    auto& idleSince = state.idleSince;

    auto syncMdnsLocked = [&] {
        if (test || options || quitting) {
            directMdns.stop();
            return;
        }
        std::string authority;
        bool directOn = false;
        {
            std::lock_guard lock(mutex);
            authority = net.authority;
            directOn = directCfg.enabled;
        }
        const bool hasDirect = directOn && directServer && boundDirectPort > 0;
        std::string hostIP;
        if (hasDirect) {
            auto ifaces = listDirectInterfaces();
            if (!ifaces.empty()) hostIP = ifaces.front().address;
        }
        const std::string devId = settings::loadOrCreateDeviceId();
        if (!authority.empty() && hasDirect && !hostIP.empty()) {
            directMdns.start(deviceName(), hostIP, boundDirectPort, "https", "https://" + authority, devId);
            return;
        }
        if (!authority.empty()) {
            uint16_t servePort = 7443;
            if (auto colon = authority.rfind(':'); colon != std::string::npos) {
                unsigned long parsed = std::strtoul(authority.c_str() + colon + 1, nullptr, 10);
                if (parsed > 0 && parsed <= 65535) servePort = static_cast<uint16_t>(parsed);
            }
            directMdns.start(deviceName(), {}, servePort, {}, "https://" + authority, devId);
            return;
        }
        if (hasDirect) {
            directMdns.start(deviceName(), hostIP, boundDirectPort, "https", {}, devId);
            return;
        }
        directMdns.stop();
    };

    auto syncMdns = [&] {
        std::lock_guard dlock(directServerMutex);
        syncMdnsLocked();
    };

    auto makeTlsInfo = [](const std::shared_ptr<tls::Identity>& identity) {
        DirectTlsInfo info;
        if (!identity) return info;
        const auto& meta = identity->metadata();
        if (meta.certSha256.empty()) return info;
        info.available = true;
        info.certSha256 = meta.certSha256;
        info.certSha256Display = meta.certSha256Display;
        info.shortCode = meta.shortCode;
        info.notAfter = meta.notAfter;
        info.subject = meta.subject;
        info.issuer = meta.issuer;
        info.certPem = meta.certPem;
        info.certPath = i18n::toUtf8(meta.certPath);
        return info;
    };

    auto loadExistingTlsDns = [&] {
        std::vector<std::string> names;
        if (tlsDirectory.empty()) return names;
        std::string metaText;
        if (!settings::readPrivateFile(fs::join(tlsDirectory, L"meta.json"), metaText, 64 * 1024)) return names;
        JsonDoc metaDoc = JsonDoc::parse(metaText);
        if (!metaDoc.isObject() || !metaDoc.root().isObject()) return names;
        metaDoc.root()["dns"].forEachArray([&](JsonVal item) {
            std::string name = item.str();
            if (!name.empty()) names.push_back(std::move(name));
        });
        return names;
    };

    auto probeTlsIdentity = [&](bool forceRotate, std::string* err) -> std::shared_ptr<tls::Identity> {
        if (tlsDirectory.empty()) {
            if (err) *err = "HTTPS certificate directory is unavailable";
            return nullptr;
        }
        std::string authority;
        bool known = false;
        {
            std::lock_guard lock(mutex);
            authority = net.authority;
            known = netKnown;
        }
        tls::IdentityOptions identityOptions;
        identityOptions.directory = tlsDirectory;
        identityOptions.ipv4s = tls::Identity::directIPv4Sans();
        identityOptions.dnsNames = tls::Identity::osDnsNames(authority);
        if (!known && authority.empty()) {
            // Startup binds Direct before the first Tailscale refresh. Keep the
            // existing certificate's DNS names until the tailnet state is known
            // so a restart does not churn the leaf/fingerprint.
            for (auto& name : loadExistingTlsDns()) identityOptions.dnsNames.push_back(std::move(name));
        }
        identityOptions.forceRotate = forceRotate;
        return tls::Identity::loadOrCreate(identityOptions, err);
    };

    auto refresh = [&] {
        bool wasConnected = false;
        {
            std::lock_guard lock(mutex);
            wasConnected = !net.authority.empty();
        }
        auto attempt = [&]() -> TailnetResult {
            TailnetResult r;
            if (test) {
                r.net.ip = "127.0.0.1";
                return r;
            }
            r = readTailnet();
            if (!r.ok()) return r;
            if (!configureServe(r.net, r.error, &r.errKind)) {
                if (r.errKind == TailnetErrKind::None) r.errKind = TailnetErrKind::Fatal;
            }
            return r;
        };
        TailnetResult res = attempt();
        if (!res.ok() && res.errKind == TailnetErrKind::Transient && wasConnected) {
            for (int i = 0; i < 10 && !quitting; ++i) Sleep(200);
            if (quitting) return;
            res = attempt();
        }
        Tailnet current = std::move(res.net);
        if (!res.ok()) {
            current.authority.clear();
            current.error = res.error;
        }
        {
            std::lock_guard lock(mutex);
            const bool wasKnown = netKnown;
            const bool authorityChanged = net.authority != current.authority;
            net = std::move(current);
            netKnown = true;
            if (!wasKnown || authorityChanged) {
                directTlsRecheck.store(true, std::memory_order_release);
            }
        }
        syncMdns();
    };
    state.available = [test, fixtureWindow, testOutput] {
        auto outputs = displays();
        if (test && testOutput)
            std::erase_if(outputs,[&](const auto& d){return d.primary || d.id!=testOutput;});
        if (test && fixtureWindow) {
            auto window = static_cast<HWND>(fixtureWindow);
            auto monitor = MonitorFromWindow(window,MONITOR_DEFAULTTONEAREST);
            std::erase_if(outputs,[&](auto& d) {
                HMONITOR m = d.monitor;
                if (!m && d.output) { DXGI_OUTPUT_DESC info{}; d.output->GetDesc(&info); m = info.Monitor; }
                return m != monitor;
            });
            if (!outputs.empty()) {
                auto& d=outputs.front();
                d.id="fixture"; d.primary=true; d.window=window;
                GetClientRect(window,&d.bounds);
            }
        }
        return outputs;
    };
    auto restoreModes = [&] {
        bool complete=true;
        for (auto& d : state.available()) if (!modes::restore(d)) complete=false;
        return complete;
    };
    using Clock = std::chrono::steady_clock;
    state.local = [&state](const Req& r){
        return r.get_header_value("Host") == state.localHost &&
               !r.has_header("X-Forwarded-For") &&
               !state.localKey.empty() &&
               constantTimeEqual(r.get_header_value(settings::kLocalKeyHeader), state.localKey);
    };
    registerTailnetAuth(server, state);
    updaterMgr.setOnStateChanged([&](const updater::RemoteSnapshot& snap) {
        if (quitting) return;
        uint8_t stateCode = 0;
        switch (snap.phase) {
        case updater::RemotePhase::Idle:        stateCode = 0; break;
        case updater::RemotePhase::Available:   stateCode = 2; break;
        case updater::RemotePhase::Downloading: stateCode = 3; break;
        case updater::RemotePhase::Verifying:   stateCode = 4; break;
        case updater::RemotePhase::Installing:  stateCode = 5; break;
        case updater::RemotePhase::Error:       stateCode = 6; break;
        }
        uint8_t progressPct = 255u;
        if (std::isfinite(snap.progress)) {
            const double clamped = std::max(0.0, std::min(1.0, snap.progress));
            progressPct = static_cast<uint8_t>(std::lround(clamped * 100.0));
        }
        const std::string_view avail = (snap.phase != updater::RemotePhase::Idle) ? std::string_view(snap.available) : std::string_view{};
        const std::string_view err = (snap.phase == updater::RemotePhase::Error) ? std::string_view(snap.error) : std::string_view{};
        const std::string_view notes = (snap.phase != updater::RemotePhase::Idle) ? std::string_view(snap.notes) : std::string_view{};
        const uint16_t availLen = static_cast<uint16_t>(std::min<size_t>(avail.size(), 0xFFFFu));
        const uint16_t errLen = static_cast<uint16_t>(std::min<size_t>(err.size(), 0xFFFFu));
        const uint16_t notesLen = static_cast<uint16_t>(std::min<size_t>(notes.size(), 0xFFFFu));
        std::vector<uint8_t> frame;
        frame.reserve(9u + availLen + errLen + notesLen);
        frame.push_back(0x16u);
        frame.push_back(stateCode);
        frame.push_back(progressPct);
        frame.push_back(static_cast<uint8_t>(availLen & 0xFFu));
        frame.push_back(static_cast<uint8_t>((availLen >> 8) & 0xFFu));
        frame.insert(frame.end(), avail.data(), avail.data() + availLen);
        frame.push_back(static_cast<uint8_t>(errLen & 0xFFu));
        frame.push_back(static_cast<uint8_t>((errLen >> 8) & 0xFFu));
        frame.insert(frame.end(), err.data(), err.data() + errLen);
        frame.push_back(static_cast<uint8_t>(notesLen & 0xFFu));
        frame.push_back(static_cast<uint8_t>((notesLen >> 8) & 0xFFu));
        frame.insert(frame.end(), notes.data(), notes.data() + notesLen);
        std::vector<std::shared_ptr<Session>> targets;
        {
            std::lock_guard lock(mutex);
            targets.reserve(sessions.size());
            for (const auto& [k, active] : sessions) targets.push_back(active.session);
        }
        for (const auto& s : targets) s->sendBinary(frame);
    });

    auto stopDirectServer = [&] {
        std::lock_guard dlock(directServerMutex);
        directMdns.stop();
        if (directServer) {
            directServer->stop();
        }
        if (directThread.joinable()) directThread.join();
        directServer.reset();
        directIdentity.reset();
        boundDirectPort = 0;
        {
            std::lock_guard lock(mutex);
            state.directTls = {};
        }
    };

    bool directFirewallSynced = true;
    auto applyDirectConfigLocked = [&](const DirectConfig& next, bool persist, std::string* applyErr = nullptr, bool* appliedOut = nullptr) -> bool {
        if (appliedOut) *appliedOut = false;
        auto syncDirectFirewall = [&](uint16_t port) -> bool {
            if (test || options) return true;
            if (ensureFirewallRules({}, port)) return true;
            if (!persist) return false;
            return requestElevatedFirewallSync();
        };
        if (!next.enabled) {
            if (persist && !saveDirectConfig(next, applyErr)) return false;
            if (directServer) directServer->stop();
            if (directThread.joinable()) directThread.join();
            directServer.reset();
            directIdentity.reset();
            boundDirectPort = 0;
            directBindPending.store(false, std::memory_order_release);
            directFirewallSynced = syncDirectFirewall(0);
            {
                std::lock_guard lock(mutex);
                directCfg = next;
                state.directTls = {};
                if (appliedOut) *appliedOut = true;
                if (!directFirewallSynced && persist) {
                    directError = "Could not update Windows Firewall rule";
                    if (applyErr) *applyErr = directError;
                } else {
                    directError.clear();
                }
            }
            syncMdnsLocked();
            return directFirewallSynced || !persist;
        }
        if (directServer && boundDirectPort == next.port) {
            if (persist && !saveDirectConfig(next, applyErr)) return false;
            directBindPending.store(false, std::memory_order_release);
            if (persist && !directFirewallSynced) {
                directFirewallSynced = syncDirectFirewall(next.port);
            }
            {
                std::lock_guard lock(mutex);
                directCfg = next;
                if (appliedOut) *appliedOut = true;
                if (!directFirewallSynced && persist) {
                    directError = "Could not update Windows Firewall rule for port " + std::to_string(next.port);
                    if (applyErr) *applyErr = directError;
                } else {
                    directError.clear();
                }
            }
            syncMdnsLocked();
            return directFirewallSynced || !persist;
        }

        std::string tlsErr;
        auto candidateIdentity = probeTlsIdentity(false, &tlsErr);
        if (!candidateIdentity) {
            std::string err = tlsErr.empty()
                ? "Could not initialize the Direct Network HTTPS certificate"
                : "Could not initialize the Direct Network HTTPS certificate: " + tlsErr;
            if (applyErr) *applyErr = err;
            std::lock_guard lock(mutex);
            directError = err;
            return false;
        }
        const bool reuseIdentity = directIdentity && directServer &&
            candidateIdentity->metadata().certSha256 == directIdentity->metadata().certSha256;
        std::shared_ptr<tls::Identity> identityForServer = reuseIdentity ? directIdentity : candidateIdentity;

        auto srv = std::make_unique<http::Server>();
        if (!srv->wsaOk()) {
            std::string err = "Winsock initialization failed";
            if (applyErr) *applyErr = err;
            std::lock_guard lock(mutex);
            directError = err;
            return false;
        }
        std::string credentialErr;
        if (!srv->setTlsIdentity(identityForServer, &credentialErr)) {
            std::string err = credentialErr.empty()
                ? "Could not initialize the Direct Network HTTPS listener"
                : credentialErr;
            if (applyErr) *applyErr = err;
            std::lock_guard lock(mutex);
            directError = err;
            return false;
        }
        registerDirectAuth(*srv, state);
        registerCommonRoutes(*srv, true, state);

        if (!srv->bind_to_port(options ? "127.0.0.1" : "0.0.0.0", next.port)) {
            std::string err = "Could not bind Direct Network port " + std::to_string(next.port);
            const std::string detail = srv->lastError();
            if (!detail.empty()) err += ": " + detail;
            if (applyErr) *applyErr = err;
            std::lock_guard lock(mutex);
            directError = err;
            return false;
        }
        // Persist configuration before stopping the previous listener.
        if (persist && !saveDirectConfig(next, applyErr)) {
            srv->stop();
            return false;
        }
        if (directServer) directServer->stop();
        if (directThread.joinable()) directThread.join();
        directServer.reset();
        directIdentity.reset();
        boundDirectPort = 0;
        {
            std::lock_guard lock(mutex);
            directCfg = next;
            if (appliedOut) *appliedOut = true;
            directError.clear();
            state.directTls = makeTlsInfo(identityForServer);
        }
        directServer = std::move(srv);
        directIdentity = identityForServer;
        boundDirectPort = next.port;
        directBindPending.store(false, std::memory_order_release);
        http::Server* raw = directServer.get();
        directThread = std::thread([raw] { raw->listen_after_bind(); });
        syncMdnsLocked();
        directFirewallSynced = syncDirectFirewall(next.port);
        if (!directFirewallSynced && persist) {
            std::string err = "Could not update Windows Firewall rule for port " + std::to_string(next.port);
            if (applyErr) *applyErr = err;
            std::lock_guard lock(mutex);
            directError = err;
            return false;
        }
        return true;
    };

    auto rotateDirectCertificateLocked = [&](bool forceRotate, std::string* applyErr) -> bool {
        DirectConfig cfg;
        {
            std::lock_guard lock(mutex);
            cfg = directCfg;
        }
        auto fail = [&](std::string err) -> bool {
            if (applyErr) *applyErr = err;
            std::lock_guard lock(mutex);
            directError = std::move(err);
            return false;
        };
        if (!cfg.enabled) return fail("Direct Network is not enabled");
        if (!directServer) return fail("Direct Network listener is not running");

        std::string tlsErr;
        auto candidate = probeTlsIdentity(forceRotate, &tlsErr);
        if (!candidate) {
            return fail(tlsErr.empty()
                            ? "Could not initialize a new HTTPS certificate for rotation"
                            : ("Could not initialize a new HTTPS certificate for rotation: " + tlsErr));
        }
        if (!forceRotate && directIdentity &&
            candidate->metadata().certSha256 == directIdentity->metadata().certSha256) {
            return true;
        }

        auto srv = std::make_unique<http::Server>();
        if (!srv->wsaOk()) return fail("Winsock initialization failed");
        std::string credentialErr;
        if (!srv->setTlsIdentity(candidate, &credentialErr)) {
            return fail(credentialErr.empty() ? "Could not initialize the rotated HTTPS listener" : credentialErr);
        }
        registerDirectAuth(*srv, state);
        registerCommonRoutes(*srv, true, state);

        // Windows needs the old listener to release the port before the new
        // one can bind. Keep the old server/certificate so it can be restored.
        if (directServer) directServer->stop();
        if (directThread.joinable()) directThread.join();
        if (!srv->bind_to_port(options ? "127.0.0.1" : "0.0.0.0", cfg.port)) {
            std::string err = "Could not bind the rotated Direct Network listener on port " +
                              std::to_string(cfg.port);
            const std::string detail = srv->lastError();
            if (!detail.empty()) err += ": " + detail;
            if (directServer &&
                directServer->bind_to_port(options ? "127.0.0.1" : "0.0.0.0", cfg.port)) {
                http::Server* oldRaw = directServer.get();
                directThread = std::thread([oldRaw] { oldRaw->listen_after_bind(); });
                boundDirectPort = cfg.port;
                directTlsRecheck.store(true, std::memory_order_release);
                return fail(err + " (the previous listener was restored)");
            }
            // No listener remains. Drop stale state so the maintenance bind
            // retry loop can rebuild Direct Network with the new identity.
            directServer.reset();
            directIdentity.reset();
            boundDirectPort = 0;
            {
                std::lock_guard lock(mutex);
                state.directTls = {};
            }
            directBindPending.store(true, std::memory_order_release);
            directTlsRecheck.store(true, std::memory_order_release);
            return fail(err + " (the previous listener could not be restored)");
        }

        {
            std::lock_guard lock(mutex);
            state.directTls = makeTlsInfo(candidate);
            directError.clear();
        }
        directServer = std::move(srv);
        directIdentity = std::move(candidate);
        boundDirectPort = cfg.port;
        directBindPending.store(false, std::memory_order_release);
        http::Server* raw = directServer.get();
        directThread = std::thread([raw] { raw->listen_after_bind(); });
        directTlsRecheck.store(false, std::memory_order_release);
        syncMdnsLocked();
        return true;
    };

    registerCommonRoutes(server, false, state);
    registerAccessRoutes(server, state);
    registerPeersRoute(server, state, [&] {
        if (!test) updaterMgr.checkIfStale(resolvedLanguage(), skippedUpdateVersion());
    });
    server.Post("/api/settings", [&](const Req& r,Res& res){
        if (!state.local(r) || test) return replyError(res, "Local settings required", 403);
        auto bodyDoc = parseBody(r.body);
        if (!bodyDoc) return replyError(res, "Invalid JSON body", 400);
        auto body = bodyDoc.root();
        std::string saveErr;
        if (!saveSettings(body, &saveErr)) {
            return replyError(res, saveErr.empty() ? "Could not save settings" : saveErr, 400);
        }
        auto outDoc = MutJsonDoc::object();
        outDoc.root().set("ok", true);
        reply(res, outDoc);
    });
    server.Post("/api/direct", [&](const Req& r, Res& res){
        if (!state.local(r) || (test && !options)) return replyError(res, "Local access required.", 403);
        auto bodyDoc = parseBody(r.body);
        if (!bodyDoc) return replyError(res, "Invalid JSON body", 400);
        auto body = bodyDoc.root();
        if (!body.isObject()) return replyError(res, "Expected a JSON object", 400);
        std::vector<std::shared_ptr<Session>> revoked;
        {
            std::lock_guard dlock(directServerMutex);
            DirectConfig prev;
            {
                std::lock_guard lock(mutex);
                prev = directCfg;
            }
            DirectConfig next = prev;
            if (body["enabled"].isBool())
                next.enabled = body.boolean("enabled");
            if (auto pv = body["port"]; !pv.isNull()) {
                if (!pv.isInt())
                    return replyError(res, "Direct port must be between 1024 and 65535 (excluding 7443 and 17581).", 400);
                int p = pv.i32();
                if (!isValidDirectPort(p))
                    return replyError(res, "Direct port must be between 1024 and 65535 (excluding 7443 and 17581).", 400);
                next.port = static_cast<uint16_t>(p);
            }
            const bool rotateCertificate = body.boolean("rotateCertificate", false);
            if (rotateCertificate && !next.enabled) {
                return replyError(res, "Direct Network must be enabled to rotate its certificate.", 400);
            }
            const bool revokeDirect = (!next.enabled && prev.enabled);
            std::string applyErr;
            bool applied = false;
            const bool ok = applyDirectConfigLocked(next, !test, &applyErr, &applied);
            if (applied && revokeDirect) {
                std::lock_guard lock(mutex);
                for (auto it = sessions.begin(); it != sessions.end(); ) {
                    if (it->second.direct) {
                        revoked.push_back(std::move(it->second.session));
                        it = sessions.erase(it);
                    } else {
                        ++it;
                    }
                }
            }
            if (!ok) {
                return replyError(res, applyErr.empty() ? "Could not apply Direct Network settings" : applyErr, 500);
            }
            if (rotateCertificate) {
                std::string rotateErr;
                if (!rotateDirectCertificateLocked(true, &rotateErr)) {
                    return replyError(res, rotateErr.empty() ? "Could not rotate the Direct Network certificate"
                                                             : rotateErr, 500);
                }
            }
            if (applied && !next.enabled) accessClearPending(state);
            std::lock_guard lock(mutex);
            const std::string certSha = state.directTls.certSha256;
            reply(res, directStatusDoc(directCfg, directError, certSha));
        }
        // Release revoked Direct sessions after both locks.
    });
    if (state.port == 0) state.port = server.bind_to_any_port("127.0.0.1");
    else if (!server.bind_to_port("127.0.0.1", state.port)) state.port = -1;
    if (state.port <= 0) {
        if (errOut) *errOut = "TailRemote port is already in use";
        return false;
    }
    state.localHost = "127.0.0.1:" + std::to_string(state.port);
    if (!test && directCfg.enabled) {
        std::lock_guard dlock(directServerMutex);
        if (!applyDirectConfigLocked(directCfg, false)) {
            directBindPending.store(true, std::memory_order_release);
        }
    }
    rtc.startHevcProbe();
    if (test) refresh();
    std::jthread maintenance([&](std::stop_token stop){
        if (!test && !stop.stop_requested() && !quitting) refresh();
        unsigned ticks = 0;
        bool powerActive = false;
        while (!stop.stop_requested() && !quitting) {
            Sleep(200);
            bool hasSessions = false;
            if (++ticks % 5 == 0) {
                std::vector<std::shared_ptr<Session>> expired;
                bool shouldRestore = false;
                {
                    std::lock_guard lock(mutex);
                    for (const auto& [k, active] : sessions) {
                        recordSessionDiagLocked(state, active.session->diagnostics());
                    }
                    for (auto it = sessions.begin(); it != sessions.end(); ) {
                        if (it->second.session->expired()) {
                            expired.push_back(std::move(it->second.session));
                            it = sessions.erase(it);
                        } else {
                            ++it;
                        }
                    }
                    hasSessions = !sessions.empty();
                    if (restorePending && sessions.empty()) {
                        auto now=Clock::now();
                        if (!idleSince) idleSince=now;
                        if (now-*idleSince >= std::chrono::seconds(3)) {
                            shouldRestore = true;
                        }
                    }
                }
                if (shouldRestore) {
                    std::lock_guard modeLock(state.displayModeMutex);
                    std::lock_guard lock(mutex);
                    if (restorePending && sessions.empty() &&
                        idleSince && (Clock::now() - *idleSince >= std::chrono::seconds(3))) {
                        restorePending = !restoreModes();
                        idleSince = Clock::now();
                    }
                }
                // Release expired sessions outside `mutex`.
            } else {
                std::lock_guard lock(mutex);
                hasSessions = !sessions.empty();
            }
            if (hasSessions != powerActive) {
                powerActive = hasSessions;
                if (powerActive) {
                    transfer.syncSequence();
                    if (!test) updaterMgr.checkIfStale(resolvedLanguage(), skippedUpdateVersion());
                }
                SetThreadExecutionState(powerActive
                    ? (ES_CONTINUOUS | ES_DISPLAY_REQUIRED | ES_SYSTEM_REQUIRED)
                    : ES_CONTINUOUS);
            }
            if (!test && !quitting && directBindPending.load(std::memory_order_acquire) && ticks % 10 == 0) {
                std::lock_guard dlock(directServerMutex);
                DirectConfig retryCfg;
                {
                    std::lock_guard lock(mutex);
                    retryCfg = directCfg;
                }
                if (!retryCfg.enabled) {
                    directBindPending.store(false, std::memory_order_release);
                } else if (!directServer || boundDirectPort != retryCfg.port) {
                    applyDirectConfigLocked(retryCfg, false);
                } else {
                    directBindPending.store(false, std::memory_order_release);
                }
            }
            if (!test && !quitting &&
                ((directTlsRecheck.load(std::memory_order_acquire) && ticks % 25 == 0) ||
                 ticks % 250 == 0)) {
                std::lock_guard dlock(directServerMutex);
                bool directEnabled = false;
                {
                    std::lock_guard lock(mutex);
                    directEnabled = directCfg.enabled;
                }
                if (directEnabled && directServer) {
                    std::string rotationErr;
                    if (rotateDirectCertificateLocked(false, &rotationErr)) {
                        directTlsRecheck.store(false, std::memory_order_release);
                    } else {
                        directTlsRecheck.store(true, std::memory_order_release);
                    }
                } else {
                    directTlsRecheck.store(false, std::memory_order_release);
                }
            }
            if (!test && ticks % 25 == 0) {
                settings::refreshLocalKeyAcl({}, true);
            }
            if (!test && ticks == 75 && !rtc.hevcSupported()) {
                HRESULT hrCom = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
                rtc.ensureHevcSupported();
                if (SUCCEEDED(hrCom)) CoUninitialize();
            }
            if (!test && (ticks == 50 || ticks % 108000 == 0)) {
                updaterMgr.checkAsync(resolvedLanguage(), skippedUpdateVersion());
            }
            if (hasSessions && ticks % 2 == 0) {
                if (auto event = transfer.pollClipboard()) {
                    std::vector<std::shared_ptr<Session>> targets;
                    {
                        std::lock_guard lock(mutex);
                        targets.reserve(sessions.size());
                        for (const auto& [k, active] : sessions) targets.push_back(active.session);
                    }
                    for (const auto& s : targets) s->sendBinary(*event);
                }
            }
            bool online = false;
            {
                std::lock_guard lock(mutex);
                online = !net.authority.empty();
            }
            if ((online && ticks % 100 == 0) || (!online && ticks % 40 == 0)) refresh();
        }
        if (powerActive) SetThreadExecutionState(ES_CONTINUOUS);
        server.stop();
    });
    if (options && options->listening) options->listening(state.port);
    server.listen_after_bind();
    stopDirectServer();
    maintenance.request_stop();
    maintenance.join();
    directMdns.stop();
    updaterMgr.setOnStateChanged(nullptr);
    sessions.clear();
    accessShutdown(state);
    if (state.physicalModes) restoreModes();
    return true;
}
}
