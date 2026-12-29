#pragma once
#include "DirectNetwork.h"
#include "HostAccess.h"
#include "rtc/Session.h"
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
struct Active { std::string owner, clientId, deviceId; std::vector<std::string> hostIPs; bool direct = false; std::shared_ptr<Session> session; };
using SessionMap = tv::FlatMap<std::string, Active>;
struct DirectTlsInfo {
    bool available = false;
    std::string certSha256;
    std::string certSha256Display;
    std::string shortCode;
    std::string notAfter;
    std::string subject;
    std::string issuer;
    std::string certPem;
    std::string certPath;
};
struct HostState {
    bool test = false;
    bool physicalModes = false;
    int port = 0;
    std::string localHost;
    std::string localKey;
    std::wstring web;
    std::mutex mutex;
    std::mutex displayModeMutex;
    Tailnet net;
    PeerCache peerCache;
    DirectConfig directCfg;
    std::wstring accessFile;
    AccessState access;
    DirectTlsInfo directTls;
    std::string directError;
    std::string lastSessionError;
    std::string lastSessionErrorCode;
    uint64_t lastSessionErrorAtMs = 0;
    std::string lastVddInstallError;
    Rtc rtc;
    Transfer transfer;
    updater::RemoteManager updaterMgr;
    SessionMap sessions;
    bool restorePending = false;
    std::optional<std::chrono::steady_clock::time_point> idleSince;
    std::function<bool(const Req&)> local;
    std::function<bool(int, int)> tailscaleProxyVerifier;
    // Test hooks: loopback owner verification for /enroll and /api/enroll/arm,
    // and live interface self-IP enumeration. Production leaves both empty.
    std::function<bool(int, int)> loopbackOwnerVerifier;
    std::function<bool(std::vector<std::string>&)> liveSelfIpsProvider;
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
void writeUpdateStatus(MutJsonVal out, const updater::RemoteSnapshot& s);
JsonDoc parseBody(const std::string& text);
std::string peerIP(const Req& req);
std::string directPeerIP(const Req& req);
int loopbackPeerPid(int clientPort, int serverPort);
bool originMatches(const std::string& actual, const std::string& expected);
bool accessRequestIsTrustedServe(HostState& state, const Req& req, bool& selfOut,
                                 bool* selfVerificationFailed = nullptr);
void registerTailnetAuth(http::Server& server, HostState& state);
void registerDirectAuth(http::Server& srv, HostState& state);
void registerSessionRoutes(http::Server& srv, bool isDirect, HostState& state);
void registerCommonRoutes(http::Server& srv, bool isDirect, HostState& state);
void registerPeersRoute(http::Server& server, HostState& state, std::function<void()> onLocalRequest = {});
} // namespace tv::host_detail
