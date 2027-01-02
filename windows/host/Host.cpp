#include <winsock2.h>
#include "Host.h"
#include "HostInternal.h"
#include "AdminSocket.h"
#include "mdns/DirectMdns.h"
#include "DisplayModes.h"
#include "Firewall.h"
#include "Service.h"
#include "SettingsStore.h"
#include "VirtualDisplay.h"
#include "I18n.h"
#include "WinFs.h"
#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <objbase.h>
#include <roapi.h>
#include <thread>
#include <vector>

namespace tv {
namespace host_detail {
namespace {
std::string authorityHost(std::string authority) {
    if (authority.empty()) return {};
    if (authority.front() == '[') {
        auto end = authority.find(']');
        return end == std::string::npos || end == 1 ? std::string{} : authority.substr(1, end - 1);
    }
    auto colon = authority.rfind(':');
    if (colon != std::string::npos) authority.resize(colon);
    return authority;
}

http::DirectTlsNames collectDirectTlsNames(const Tailnet& known, bool probeTailnet) {
    http::DirectTlsNames names;
    names.dnsNames.push_back("localhost");
    wchar_t computer[256]{};
    DWORD computerLen = ARRAYSIZE(computer);
    if (GetComputerNameW(computer, &computerLen)) {
        auto host = i18n::toUtf8(std::wstring_view(computer, computerLen));
        if (!host.empty()) names.dnsNames.push_back(std::move(host));
    }
    Tailnet net = known;
    if (probeTailnet && net.authority.empty()) {
        auto result = readTailnet();
        if (result.ok()) net = std::move(result.net);
    }
    auto tailnetHost = authorityHost(net.authority);
    if (!tailnetHost.empty()) names.dnsNames.push_back(std::move(tailnetHost));
    for (const auto& ip : net.selfIps) names.ipAddresses.push_back(ip);
    for (const auto& iface : listDirectInterfaces()) names.ipAddresses.push_back(iface.address);
    names.ipAddresses.push_back("127.0.0.1");
    return names;
}
} // namespace

void testTrace(bool test, const char* fmt, ...) {
    if (!test) return;
    char body[1024];
    va_list args;
    va_start(args, fmt);
    const int n = std::vsnprintf(body, sizeof(body), fmt, args);
    va_end(args);
    if (n < 0) return;
    const size_t len = std::min<size_t>(static_cast<size_t>(n), sizeof(body) - 1);
    char line[1200];
    const int prefix = std::snprintf(line, sizeof(line), "[host %llu] ",
                                     static_cast<unsigned long long>(GetTickCount64()));
    if (prefix <= 0 || static_cast<size_t>(prefix) + len >= sizeof(line)) return;
    std::memcpy(line + prefix, body, len);
    line[prefix + len] = '\n';
    std::fwrite(line, 1, static_cast<size_t>(prefix) + len + 1, stderr);
    std::fflush(stderr);
}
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
        const bool refresh = r.has_param("refresh") && r.get_param_value("refresh") == "1";
        if (refresh && onLocalRequest && state.local && state.local(r)) onLocalRequest();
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
    state.testServeProxy = test && options && options->serveProxy;
    if (test && options && !options->dataDirectory.empty()) {
        settings::setDataDirectoryForTest(options->dataDirectory);
    }
    state.port = options ? options->port : (test ? 17582 : 17581);
    state.localHost = "127.0.0.1:" + std::to_string(state.port);
    state.web = std::move(web);
    state.directCfg = test ? DirectConfig{} : loadDirectConfig();
    const std::wstring dataDir = settings::resolveDataDirectory();
    if (!test || options) {
        const std::wstring& dir = dataDir;
        if (!dir.empty()) {
            (void)state.auth.load(dir);
            auto names = collectDirectTlsNames(state.net, !test && state.directCfg.enabled);
            state.directCfg.hostKey = state.auth.tls.load(fs::join(dir, L"direct.key"), names);
            state.directCfg.deviceId =
                settings::loadOrCreateDeviceId(test ? fs::join(dir, L"device.id") : std::wstring{});
        }
    }
    state.restorePending = state.physicalModes;

    http::Server server;
    if (!server.wsaOk()) {
        if (errOut) *errOut = "Winsock initialization failed";
        return false;
    }
    http::Server adminServer;
    if (!adminServer.wsaOk()) {
        if (errOut) *errOut = "Winsock initialization failed";
        return false;
    }
    adminServer.set_channel(http::Channel::AdminSocket);
    std::mutex directServerMutex;
    uint16_t boundDirectPort = 0;
    std::atomic_bool directBindPending{false};
    std::unique_ptr<http::Server> directServer;
    std::thread directThread;
    DirectMdnsAdvertiser directMdns;

    auto& mutex = state.mutex;
    auto& net = state.net;
    auto& directCfg = state.directCfg;
    auto& directError = state.directError;
    auto& lastSessionError = state.lastSessionError;
    auto& lastSessionErrorAtMs = state.lastSessionErrorAtMs;
    auto& authFailures = state.authFailures;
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
        const auto& devId = directCfg.deviceId;
        if (!authority.empty() && hasDirect && !hostIP.empty()) {
            directMdns.start(deviceName(), hostIP, boundDirectPort, "https", "https://" + authority, devId, directCfg.hostKey);
            return;
        }
        if (!authority.empty()) {
            uint16_t servePort = 7443;
            if (auto colon = authority.rfind(':'); colon != std::string::npos) {
                unsigned long parsed = std::strtoul(authority.c_str() + colon + 1, nullptr, 10);
                if (parsed > 0 && parsed <= 65535) servePort = static_cast<uint16_t>(parsed);
            }
            directMdns.start(deviceName(), {}, servePort, {}, "https://" + authority, devId, directCfg.hostKey);
            return;
        }
        if (hasDirect) {
            directMdns.start(deviceName(), hostIP, boundDirectPort, "https",
                             directBaseURL(hostIP, boundDirectPort) + "/", devId, directCfg.hostKey);
            return;
        }
        directMdns.stop();
    };

    auto syncMdns = [&] {
        std::lock_guard dlock(directServerMutex);
        syncMdnsLocked();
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
            net = std::move(current);
        }
        syncMdns();
    };
    state.available = [test, fixtureWindow, testOutput, options] {
        if (options && !fixtureWindow && !testOutput) {
            Display d{};
            d.id = "fixture";
            d.bounds = {0, 0, 640, 480};
            return std::vector<Display>{d};
        }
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
    // Local privilege is a property of the AF_UNIX admin channel only. Host,
    // Origin, proxy headers, and the retired local key never grant it.
    state.local = [](const Req& r) { return r.channel == http::Channel::AdminSocket; };
    registerTailnetAuth(server, state);
    registerAuthRoutes(server, state, AuthTransport::Serve);
    registerCommonRoutes(server, false, state, RouteSet::TcpServe);
    registerPeersRoute(server, state, [&] {
        if (!test) updaterMgr.checkIfStale(resolvedLanguage(), skippedUpdateVersion());
    });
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
            testTrace(test, "direct: stopping server port=%u", unsigned(boundDirectPort));
            directServer->stop();
        }
        if (directThread.joinable()) {
            testTrace(test, "direct: joining accept thread");
            directThread.join();
            testTrace(test, "direct: accept thread joined");
        }
        directServer.reset();
        boundDirectPort = 0;
    };

    bool directFirewallSynced = true;
    auto applyDirectConfigLocked = [&](const DirectConfig& next, bool persist, std::string* applyErr = nullptr,
                                       std::vector<std::shared_ptr<Session>>* revoked = nullptr) -> bool {
        auto publishLocked = [&] {
            if (revoked && !next.enabled && directCfg.enabled) {
                state.auth.resetTransport(AuthTransport::Direct);
                for (auto it = sessions.begin(); it != sessions.end();) {
                    if (it->second.direct) {
                        revoked->push_back(std::move(it->second.session));
                        it = state.endSession(it);
                    } else ++it;
                }
            }
            directCfg = next;
            for (auto it = authFailures.byPeer.begin(); it != authFailures.byPeer.end();) {
                if (it->first.starts_with("direct|")) it = authFailures.byPeer.erase(it);
                else ++it;
            }
        };
        auto syncDirectFirewall = [&](uint16_t port) -> bool {
            if (test || options) return true;
            if (ensureFirewallRules({}, port)) return true;
            if (!persist) return false;
            return requestElevatedFirewallSync();
        };
        if (!next.enabled) {
            if (persist && !saveDirectConfig(next, applyErr)) return false;
            if (directServer) {
                testTrace(test, "direct: disabling server port=%u", unsigned(boundDirectPort));
                directServer->stop();
            }
            if (directThread.joinable()) {
                testTrace(test, "direct: joining accept thread");
                directThread.join();
                testTrace(test, "direct: accept thread joined");
            }
            directServer.reset();
            boundDirectPort = 0;
            directBindPending.store(false, std::memory_order_release);
            directFirewallSynced = syncDirectFirewall(0);
            {
                std::lock_guard lock(mutex);
                publishLocked();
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
        if (next.hostKey.empty() || next.deviceId.empty()) {
            std::lock_guard lock(mutex);
            directError = "Could not load Direct identity";
            if (applyErr) *applyErr = directError;
            return false;
        }
        if (directServer && boundDirectPort == next.port) {
            if (persist && !saveDirectConfig(next, applyErr)) return false;
            directBindPending.store(false, std::memory_order_release);
            if (persist && !directFirewallSynced) {
                directFirewallSynced = syncDirectFirewall(next.port);
            }
            {
                std::lock_guard lock(mutex);
                publishLocked();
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

        auto srv = std::make_unique<http::Server>();
        if (!srv->wsaOk()) {
            std::string err = "Winsock initialization failed";
            if (applyErr) *applyErr = err;
            std::lock_guard lock(mutex);
            directError = err;
            return false;
        }
        registerAuthRoutes(*srv, state, AuthTransport::Direct);
        registerCommonRoutes(*srv, true, state, RouteSet::TcpDirect);

        if (!srv->bind_to_port(options ? "127.0.0.1" : "0.0.0.0", next.port)) {
            std::string err = "Could not bind Direct Network port " + std::to_string(next.port);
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
        boundDirectPort = 0;
        http::Server* raw = srv.get();
        std::thread nextThread([raw] { raw->listen_after_bind(); });
        {
            std::lock_guard lock(mutex);
            publishLocked();
            directError.clear();
        }
        directServer = std::move(srv);
        boundDirectPort = next.port;
        testTrace(test, "direct: listening port=%u", unsigned(next.port));
        directBindPending.store(false, std::memory_order_release);
        directThread = std::move(nextThread);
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

    installAdminGuard(adminServer);
    registerCommonRoutes(adminServer, false, state, RouteSet::Admin);
    registerPeersRoute(adminServer, state, [&] {
        if (!test) updaterMgr.checkIfStale(resolvedLanguage(), skippedUpdateVersion());
    });
    adminServer.Post("/api/settings", [&](const Req& r,Res& res){
        if (!state.local(r)) return replyError(res, "Local settings required", 403);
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
    adminServer.Post("/api/direct", [&](const Req& r, Res& res){
        if (!state.local(r) || (test && !options)) return replyError(res, "Local access required.", 403);
        auto bodyDoc = parseBody(r.body);
        if (!bodyDoc) return replyError(res, "Invalid JSON body", 400);
        auto body = bodyDoc.root();
        if (!body.isObject()) return replyError(res, "Expected a JSON object", 400);
        std::vector<std::shared_ptr<Session>> revoked;
        {
            std::lock_guard dlock(directServerMutex);
            DirectConfig next;
            bool wasEnabled = false;
            {
                std::lock_guard lock(mutex);
                next = directCfg;
                wasEnabled = directCfg.enabled;
            }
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
            if (next.enabled && !wasEnabled) {
                Tailnet netSnap;
                {
                    std::lock_guard lock(mutex);
                    netSnap = net;
                }
                auto dir = fs::parentPath(state.auth.credentialsPath);
                if (dir.empty()) return replyError(res, "Could not load Direct identity", 500);
                auto names = collectDirectTlsNames(netSnap, false);
                auto hostKey = state.auth.tls.load(fs::join(dir, L"direct.key"), names);
                if (hostKey.empty()) return replyError(res, "Could not load Direct identity", 500);
                {
                    std::lock_guard lock(mutex);
                    state.directCfg.hostKey = hostKey;
                    next.hostKey = hostKey;
                }
            }
            std::string applyErr;
            if (!applyDirectConfigLocked(next, !test, &applyErr, &revoked)) {
                return replyError(res, applyErr.empty() ? "Could not apply Direct Network settings" : applyErr, 500);
            }
            std::lock_guard lock(mutex);
            reply(res, directStatusDoc(directCfg, directError));
        }
        // Release revoked Direct sessions after both locks.
    });
    registerAccessRoutes(adminServer, state);
    registerPairPromptRoute(adminServer, state);
    if (state.port == 0) state.port = server.bind_to_any_port("127.0.0.1");
    else if (!server.bind_to_port("127.0.0.1", state.port)) state.port = -1;
    if (state.port <= 0) {
        if (errOut) *errOut = "TailRemote port is already in use";
        return false;
    }
    state.localHost = "127.0.0.1:" + std::to_string(state.port);
    admin_socket::Listener adminListener;
    std::thread adminThread;
    std::string adminErr;
    const std::wstring adminPath = admin_socket::defaultPath(state.port);
    const auto adminSid = settings::authorizedUserSidBytes();
    if (adminSid.empty()) {
        if (errOut) *errOut = "Could not start admin socket: authorized user SID is unavailable";
        server.stop();
        return false;
    }
    if (!admin_socket::create(adminPath, adminSid, &adminListener, &adminErr)) {
        if (errOut) *errOut = "Could not start admin socket: " + adminErr;
        server.stop();
        return false;
    }
    if (!adminServer.adopt_listener(adminListener.socket)) {
        admin_socket::destroy(adminListener);
        if (errOut) *errOut = "Could not adopt admin socket listener";
        server.stop();
        return false;
    }
    adminListener.socket = INVALID_SOCKET; // owned by adminServer from here
    adminThread = std::thread([&] { adminServer.listen_after_bind(); });
    std::string keyErr;
    if (!settings::removeLegacyLocalKey(&keyErr)) {
        testTrace(test, "serve: legacy local key left in place%s%s",
                  keyErr.empty() ? "" : ": ", keyErr.c_str());
    }
    testTrace(test, "serve: admin socket live port=%d", state.port);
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
                // Diagnose sessions outside `mutex`: Session::diagnostics() takes
                // the RTC stats locks, and holding the global state lock across
                // it stalls every HTTP request and shutdown whenever a session
                // is slow to answer.
                std::vector<std::shared_ptr<Session>> snapshot;
                {
                    std::lock_guard lock(mutex);
                    snapshot.reserve(sessions.size());
                    for (const auto& [k, active] : sessions) snapshot.push_back(active.session);
                }
                std::vector<SessionDiag> diags;
                diags.reserve(snapshot.size());
                std::vector<std::shared_ptr<Session>> expiredCandidates;
                for (const auto& s : snapshot) {
                    diags.push_back(s->diagnostics());
                    if (s->expired()) expiredCandidates.push_back(s);
                }
                testTrace(test, "maintenance: tick=%u sessions=%zu expired=%zu", ticks, snapshot.size(),
                          expiredCandidates.size());
                std::vector<std::shared_ptr<Session>> expired;
                bool shouldRestore = false;
                {
                    std::lock_guard lock(mutex);
                    for (const auto& diag : diags) recordSessionDiagLocked(state, diag);
                    for (auto it = sessions.begin(); it != sessions.end(); ) {
                        if (std::find(expiredCandidates.begin(), expiredCandidates.end(), it->second.session) !=
                            expiredCandidates.end()) {
                            expired.push_back(std::move(it->second.session));
                            it = state.endSession(it);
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
            if (!test && directBindPending.load(std::memory_order_acquire) && ticks % 10 == 0) {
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
            if (!test && ticks == 75 && !rtc.hevcSupported()) {
                HRESULT hrCom = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
                rtc.ensureHevcSupported();
                if (SUCCEEDED(hrCom)) CoUninitialize();
            }
            if (hasSessions && ticks % 2 == 0) {
                testTrace(test, "maintenance: clipboard poll tick=%u", ticks);
                if (auto event = transfer.pollClipboard()) {
                    std::vector<std::shared_ptr<Session>> targets;
                    {
                        std::lock_guard lock(mutex);
                        targets.reserve(sessions.size());
                        for (const auto& [k, active] : sessions) targets.push_back(active.session);
                    }
                    for (const auto& s : targets) s->sendBinary(*event);
                }
                testTrace(test, "maintenance: clipboard poll done tick=%u", ticks);
            }
            if (ticks % 100 == 0) expireAuthFailures(state);
            bool online = false;
            {
                std::lock_guard lock(mutex);
                online = !net.authority.empty();
            }
            if ((online && ticks % 100 == 0) || (!online && ticks % 40 == 0)) refresh();
        }
        testTrace(test, "maintenance: loop exit ticks=%u quitting=%d", ticks, quitting.load() ? 1 : 0);
        if (powerActive) SetThreadExecutionState(ES_CONTINUOUS);
        server.stop();
        adminServer.stop();
        testTrace(test, "maintenance: server.stop returned");
    });
    if (options && options->listening) options->listening(state.port);
    testTrace(test, "serve: listening port=%d", state.port);
    server.listen_after_bind();
    testTrace(test, "serve: main listener stopped");
    adminServer.stop();
    if (adminThread.joinable()) adminThread.join();
    admin_socket::destroy(adminListener);
    testTrace(test, "serve: admin socket stopped");
    stopDirectServer();
    testTrace(test, "serve: direct server stopped");
    maintenance.request_stop();
    maintenance.join();
    testTrace(test, "serve: maintenance joined");
    directMdns.stop();
    updaterMgr.setOnStateChanged(nullptr);
    {
        std::lock_guard lock(mutex);
        for (auto it = sessions.begin(); it != sessions.end(); ) {
            it = state.endSession(it);
        }
    }
    testTrace(test, "serve: sessions cleared");
    if (state.physicalModes) restoreModes();
    testTrace(test, "serve: returning");
    return true;
}
}
