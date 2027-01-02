#include "HostInternal.h"
#include <cctype>
#include <cstddef>
#include <string>
#include <string_view>

namespace tv::host_detail {
namespace {

bool hasWhitespace(std::string_view value) {
    for (unsigned char c : value) {
        if (std::isspace(c)) return true;
    }
    return false;
}

bool isLocalChannel(const HostState& state, const Req& r) {
    return state.local && state.local(r);
}

void replyReloadRequired(Res& res) {
    replyControlError(res, "Reload the viewer to use this action.", "viewer-reload-required", 403);
}

void replyControlRequired(Res& res) {
    replyControlError(res, "You do not have control.", "control-required", 403);
}

void replyWakeRateLimited(Res& res) {
    replyControlError(res, "Too many wake requests.", "rate-limited", 429);
}

bool asciiEqualIgnoreCase(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        const auto ca = static_cast<unsigned char>(a[i]);
        const auto cb = static_cast<unsigned char>(b[i]);
        if (std::tolower(ca) != std::tolower(cb)) return false;
    }
    return true;
}

} // namespace

std::string controlOwnerOf(const Req& req) {
    return !req.authorizationId.empty() ? req.authorizationId : peerIP(req);
}

std::string controlLabelForRequestLocked(const HostState& state, const Req& req) {
    if (req.authorizationId.empty()) return sanitizeControlLabel(std::string_view{});
    const auto grant = state.auth.grants.find(req.authorizationId);
    if (grant == state.auth.grants.end() || grant->second.credentialId.empty()) {
        return sanitizeControlLabel(std::string_view{});
    }
    for (const auto& credential : state.auth.trusted) {
        if (credential.id == grant->second.credentialId) return sanitizeControlLabel(credential.name);
    }
    return sanitizeControlLabel(std::string_view{});
}

ControlBindResult bindControlSessionLocked(HostState& state, const Req& req,
                                           std::string_view pathId, std::string& outSessionId) {
    auto fail = [&] {
        if (state.control) state.control->noteReloadRequiredDenial();
        return ControlBindResult::ReloadRequired;
    };
    if (!req.has_header("X-TailRemote-Session") || !req.has_header("X-TailRemote-Session-Token")) {
        return fail();
    }
    const std::string sid = req.get_header_value("X-TailRemote-Session");
    const std::string token = req.get_header_value("X-TailRemote-Session-Token");
    if (sid.empty() || token.empty() || hasWhitespace(sid) || hasWhitespace(token)) return fail();
    if (!pathId.empty() && pathId != sid) return fail();
    const auto it = state.sessions.find(sid);
    if (it == state.sessions.end()) return fail();
    if (it->second.owner != controlOwnerOf(req)) return fail();
    if (!isControlSessionToken(token)) return fail();
    if (!controlSessionTokensEqual(token, it->second.sessionToken)) return fail();
    outSessionId = sid;
    return ControlBindResult::Ok;
}

void replyControlError(Res& res, const char* error, const char* code, int status) {
    auto doc = MutJsonDoc::object();
    doc.root().set("error", error).set("code", code);
    reply(res, doc, status);
}

ControlGateResult gateControlBinding(HostState& state, const Req& req, Res& res,
                                     std::string_view pathId, std::string* outSessionId) {
    if (isLocalChannel(state, req)) return ControlGateResult::Local;
    std::string sid;
    ControlBindResult result = ControlBindResult::ReloadRequired;
    {
        std::lock_guard lock(state.mutex);
        result = bindControlSessionLocked(state, req, pathId, sid);
    }
    if (result != ControlBindResult::Ok) {
        replyReloadRequired(res);
        return ControlGateResult::Responded;
    }
    if (outSessionId) *outSessionId = std::move(sid);
    return ControlGateResult::Allowed;
}

bool enforceControlHolder(HostState& state, std::string_view sessionId, Res& res,
                          GatedAction action, bool wakeRateLimit) {
    const auto outcome = state.control ? state.control->authorizeHostAction(sessionId, action, wakeRateLimit)
                                       : HostActionOutcome::Allowed;
    if (outcome == HostActionOutcome::Allowed) return true;
    if (outcome == HostActionOutcome::RateLimited) replyWakeRateLimited(res);
    else replyControlRequired(res);
    return false;
}

ControlGateResult gateControlAction(HostState& state, const Req& req, Res& res,
                                    GatedAction action, bool wakeRateLimit,
                                    std::string* outSessionId) {
    if (isLocalChannel(state, req)) return ControlGateResult::Local;
    std::string sid;
    bool bindingFailed = false;
    HostActionOutcome outcome = HostActionOutcome::ControlRequired;
    {
        std::lock_guard lock(state.mutex);
        if (bindControlSessionLocked(state, req, {}, sid) != ControlBindResult::Ok) {
            bindingFailed = true;
        } else {
            outcome = state.control ? state.control->authorizeHostAction(sid, action, wakeRateLimit)
                                    : HostActionOutcome::Allowed;
        }
    }
    if (bindingFailed) {
        replyReloadRequired(res);
        return ControlGateResult::Responded;
    }
    if (outcome == HostActionOutcome::ControlRequired) {
        replyControlRequired(res);
        return ControlGateResult::Responded;
    }
    if (outcome == HostActionOutcome::RateLimited) {
        replyWakeRateLimited(res);
        return ControlGateResult::Responded;
    }
    if (outSessionId) *outSessionId = std::move(sid);
    return ControlGateResult::Allowed;
}

bool isSameOriginRequest(const Req& req, bool allowFetchMetadata) {
    const std::string host = req.get_header_value("Host");
    if (host.empty()) return false;
    if (asciiEqualIgnoreCase(req.get_header_value("Origin"), "https://" + host)) return true;
    if (allowFetchMetadata && req.get_header_value("Sec-Fetch-Site") == "same-origin") return true;
    return false;
}

} // namespace tv::host_detail
