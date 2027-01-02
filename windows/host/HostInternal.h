#pragma once
#include "DirectNetwork.h"
#include "direct/DirectAuth.h"
#include "rtc/ControlArbiter.h"
#include "rtc/Session.h"
#include "SessionToken.h"
#include "Tailnet.h"
#include "transfer/Transfer.h"
#include "updater/Updater.h"
#include "TailHTTP.h"
#include "SmallContainers.h"
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace tv::host_detail {
using Req = http::Request;
using Res = http::Response;
struct Active {
    std::string owner, clientId;
    std::vector<std::string> hostIPs;
    bool direct = false;
    std::shared_ptr<Session> session;
    std::string peerIp, clientIp;
    std::string sessionToken;
};
using SessionMap = tv::FlatMap<std::string, Active>;
struct AuthFailures {
    tv::FlatMap<std::string, std::vector<std::chrono::steady_clock::time_point>> byPeer;
    void clear() {
        byPeer.clear();
    }
};
struct HostState {
    bool test = false;
    bool physicalModes = false;
    // Test-only fixture used by tests/windows/http-test-host.cpp and the HTTP
    // contract harness: permits Serve requests on loopback when the exact
    // localHost is sent without proxy/Funnel headers.
    bool testServeProxy = false;
    int port = 0;
    std::string localHost;
    std::wstring web;
    std::mutex mutex;
    std::mutex displayModeMutex;
    Tailnet net;
    PeerCache peerCache;
    DirectConfig directCfg;
    std::string directError;
    std::string lastSessionError;
    std::string lastSessionErrorCode;
    uint64_t lastSessionErrorAtMs = 0;
    std::string lastVddInstallError;
    AuthFailures authFailures, pairRequests;
    DirectAuth auth;
    Rtc rtc;
    std::shared_ptr<ControlArbiter> control = std::make_shared<ControlArbiter>();
    Transfer transfer;
    updater::RemoteManager updaterMgr;
    SessionMap sessions;
    SessionMap::iterator endSession(SessionMap::iterator i) {
        if (control) control->unregisterSession(i->first);
        wipeControlSessionToken(i->second.sessionToken);
        return sessions.erase(i);
    }
    bool restorePending = false;
    std::optional<std::chrono::steady_clock::time_point> idleSince;
    std::function<bool(const Req&)> local;
    std::function<bool(int, int)> tailscaleProxyVerifier;
    std::function<std::vector<Display>()> available;

    explicit HostState(std::wstring transferDir = {}) : transfer(std::move(transferDir)) {}
};
struct PeerNetworkInfo {
    std::string peerId;
    std::string networkPath;
};
inline PeerNetworkInfo lookupPeerNetworkInfo(const std::vector<TailnetPeer>& peers, std::string_view owner) {
    PeerNetworkInfo out;
    for (const auto& peer : peers) {
        for (const auto& ip : peer.ips) {
            if (ip == owner) {
                out.peerId = peer.id;
                out.networkPath = peer.networkPathValue();
                return out;
            }
        }
    }
    return out;
}
inline void recordSessionDiagLocked(HostState& state, const SessionDiag& d) {
    if (!d.error.empty()) {
        state.lastSessionError = d.error;
        state.lastSessionErrorCode = d.errorCode;
        state.lastSessionErrorAtMs = GetTickCount64();
    } else if (d.connectedAtMs > state.lastSessionErrorAtMs) {
        state.lastSessionError.clear();
        state.lastSessionErrorCode.clear();
    }
}
void reply(Res& res, const MutJsonDoc& body, int status = 200);
void replyEmpty(Res& res, int status = 200);
void replyError(Res& res, std::string_view msg, int status = 400);
// Test-fixture only: prints a timestamped line to stderr so the HTTP contract
// harness can tell how far a request or teardown got when the host wedges or
// dies. Silent unless `test` is set, so the production host never writes it.
void testTrace(bool test, const char* fmt, ...);
void writeUpdateStatus(MutJsonVal out, const updater::RemoteSnapshot& s);
JsonDoc parseBody(const std::string& text);
std::string peerIP(const Req& req);
std::string directPeerIP(const Req& req);
bool authorizedLocked(const HostState& state, const Req& req);
std::string controlOwnerOf(const Req& req);
std::string controlLabelForRequestLocked(const HostState& state, const Req& req);
enum class ControlBindResult { Ok, ReloadRequired };
ControlBindResult bindControlSessionLocked(HostState& state, const Req& req,
                                           std::string_view pathId, std::string& outSessionId);
enum class ControlGateResult { Allowed, Local, Responded };
ControlGateResult gateControlAction(HostState& state, const Req& req, Res& res,
                                    GatedAction action, bool wakeRateLimit = false,
                                    std::string* outSessionId = nullptr);
ControlGateResult gateControlBinding(HostState& state, const Req& req, Res& res,
                                     std::string_view pathId, std::string* outSessionId = nullptr);
bool enforceControlHolder(HostState& state, std::string_view sessionId, Res& res,
                          GatedAction action, bool wakeRateLimit = false);
bool isSameOriginRequest(const Req& req, bool allowFetchMetadata);
void replyControlError(Res& res, const char* error, const char* code, int status);
bool checkBodyLimit(const Req& r, Res& res);
void registerTailnetAuth(http::Server& server, HostState& state);
bool authGateRequest(HostState& state, Req& r, Res& res, AuthTransport transport);
void registerAuthRoutes(http::Server& srv, HostState& state, AuthTransport transport);
void expireAuthFailures(HostState& state);
void registerTransferRoutes(http::Server& srv, bool isDirect, HostState& state, bool admin);
void registerSessionRoutes(http::Server& srv, bool isDirect, HostState& state);
enum class RouteSet { TcpServe, TcpDirect, Admin };
void registerCommonRoutes(http::Server& srv, bool isDirect, HostState& state, RouteSet set);
bool isAdminRouteAllowed(const Req& r);
void installAdminGuard(http::Server& srv);
void registerAccessRoutes(http::Server& srv, HostState& state);
void registerPairPromptRoute(http::Server& srv, HostState& state);
void registerPeersRoute(http::Server& server, HostState& state, std::function<void()> onLocalRequest = {});
} // namespace tv::host_detail
