#include "ControlArbiter.h"
#include <algorithm>
#include <cstddef>
#include <mutex>
#include <optional>
#include <unordered_map>
#include <utility>
#include <vector>

namespace tv {
namespace {

constexpr auto kHelloInterval = std::chrono::milliseconds(500);
constexpr auto kTakeReleaseInterval = std::chrono::milliseconds(250);
constexpr auto kDeniedOutputInterval = std::chrono::milliseconds(1000);
constexpr auto kWakeInterval = std::chrono::milliseconds(1000);
constexpr const char kFallbackLabel[] = "Another viewer";

std::string paddedControlFrame(std::string_view keyword) {
    std::string out(keyword);
    if (out.size() < 32) out.append(32 - out.size(), ' ');
    return out;
}

bool isSpaceOrTab(uint32_t cp) {
    return cp == 0x20 || cp == 0x09;
}

bool isForbiddenScalar(uint32_t cp) {
    if (cp == 0) return true;
    if (cp <= 0x1F) return cp != 0x09;
    if (cp >= 0x7F && cp <= 0x9F) return true;
    if (cp == 0x2028 || cp == 0x2029) return true;
    // Unicode General_Category=Cf ranges.
    if (cp == 0x00AD || cp == 0x061C || cp == 0x06DD || cp == 0x070F ||
        cp == 0x08E2 || cp == 0x180E || cp == 0xFEFF) return true;
    if (cp >= 0x0600 && cp <= 0x0605) return true;
    if (cp >= 0x0890 && cp <= 0x0891) return true;
    if (cp >= 0x200B && cp <= 0x200F) return true;
    if (cp >= 0x202A && cp <= 0x202E) return true;
    if (cp >= 0x2060 && cp <= 0x2064) return true;
    if (cp >= 0x2066 && cp <= 0x206F) return true;
    if (cp >= 0xFFF9 && cp <= 0xFFFB) return true;
    if (cp == 0x110BD || cp == 0x110CD) return true;
    if (cp >= 0x13430 && cp <= 0x1343F) return true;
    if (cp >= 0x1BCA0 && cp <= 0x1BCA3) return true;
    if (cp >= 0x1D173 && cp <= 0x1D17A) return true;
    if (cp == 0xE0001) return true;
    if (cp >= 0xE0020 && cp <= 0xE007F) return true;
    return false;
}

// Strict UTF-8 decoder. Returns false for any malformed/overlong/surrogate
// sequence; never strips or substitutes.
bool decodeUtf8(std::string_view raw, std::vector<uint32_t>& out) {
    out.clear();
    out.reserve(raw.size());
    for (size_t i = 0; i < raw.size();) {
        const auto b0 = static_cast<unsigned char>(raw[i]);
        uint32_t cp = 0;
        size_t extra = 0;
        if (b0 <= 0x7F) {
            cp = b0;
        } else if (b0 >= 0xC2 && b0 <= 0xDF) {
            cp = b0 & 0x1Fu;
            extra = 1;
        } else if (b0 >= 0xE0 && b0 <= 0xEF) {
            cp = b0 & 0x0Fu;
            extra = 2;
        } else if (b0 >= 0xF0 && b0 <= 0xF4) {
            cp = b0 & 0x07u;
            extra = 3;
        } else {
            return false;
        }
        if (i + extra >= raw.size()) return false;
        for (size_t j = 1; j <= extra; ++j) {
            const auto b = static_cast<unsigned char>(raw[i + j]);
            if (b < 0x80 || b > 0xBF) return false;
            if (j == 1) {
                if (b0 == 0xE0 && b < 0xA0) return false;
                if (b0 == 0xED && b > 0x9F) return false; // surrogates
                if (b0 == 0xF0 && b < 0x90) return false;
                if (b0 == 0xF4 && b > 0x8F) return false;
            }
            cp = (cp << 6) | (b & 0x3Fu);
        }
        if (cp > 0x10FFFF) return false;
        out.push_back(cp);
        i += extra + 1;
    }
    return true;
}

void appendUtf8(std::string& out, uint32_t cp) {
    if (cp <= 0x7F) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FF) {
        out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0xFFFF) {
        out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else {
        out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    }
}

size_t utf8Bytes(uint32_t cp) {
    if (cp <= 0x7F) return 1;
    if (cp <= 0x7FF) return 2;
    if (cp <= 0xFFFF) return 3;
    return 4;
}

std::string sanitizeControlLabelImpl(std::string_view raw) {
    std::vector<uint32_t> scalars;
    if (!decodeUtf8(raw, scalars)) return kFallbackLabel;
    for (uint32_t cp : scalars) {
        if (isForbiddenScalar(cp)) return kFallbackLabel;
    }
    std::vector<uint32_t> collapsed;
    collapsed.reserve(scalars.size());
    bool pendingSpace = false;
    for (uint32_t cp : scalars) {
        if (isSpaceOrTab(cp)) {
            if (!collapsed.empty()) pendingSpace = true;
            continue;
        }
        if (pendingSpace) {
            collapsed.push_back(0x20);
            pendingSpace = false;
        }
        collapsed.push_back(cp);
    }
    std::vector<uint32_t> clipped;
    clipped.reserve(std::min<size_t>(collapsed.size(), 64));
    size_t bytes = 0;
    for (uint32_t cp : collapsed) {
        if (clipped.size() >= 64) break;
        const size_t n = utf8Bytes(cp);
        if (bytes + n > 128) break;
        clipped.push_back(cp);
        bytes += n;
    }
    while (!clipped.empty() && clipped.back() == 0x20) clipped.pop_back();
    if (clipped.empty()) return kFallbackLabel;
    std::string out;
    out.reserve(bytes);
    for (uint32_t cp : clipped) appendUtf8(out, cp);
    return out;
}

void appendJsonEscaped(std::string& out, std::string_view text) {
    for (unsigned char c : text) {
        switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\b': out += "\\b"; break;
        case '\f': out += "\\f"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20) {
                constexpr char hex[] = "0123456789abcdef";
                out += "\\u00";
                out.push_back(hex[c >> 4]);
                out.push_back(hex[c & 0x0F]);
            } else {
                out.push_back(static_cast<char>(c));
            }
            break;
        }
    }
}

} // namespace

ControlFrameKind classifyControlFrame(std::string_view frame) {
    if (frame.size() == 32) {
        static const std::string hello = paddedControlFrame("input-control-hello");
        static const std::string take = paddedControlFrame("input-control-take");
        static const std::string release = paddedControlFrame("input-control-release");
        if (frame == hello) return ControlFrameKind::Hello;
        if (frame == take) return ControlFrameKind::Take;
        if (frame == release) return ControlFrameKind::Release;
    }
    if (frame.size() > 32) return ControlFrameKind::Invalid;
    if (frame.starts_with("input-control-")) return ControlFrameKind::Invalid;
    return ControlFrameKind::Legacy;
}

std::string sanitizeControlLabel(std::string_view raw) {
    return sanitizeControlLabelImpl(raw);
}

std::string controlStateJson(uint64_t epoch, bool youControl, const std::string* controllerLabel,
                             uint64_t controllerSinceMs) {
    std::string out;
    out.reserve(160);
    out += "{\"type\":\"input-control-state\",\"protocol\":1,\"epoch\":";
    out += std::to_string(epoch);
    out += ",\"youControl\":";
    out += youControl ? "true" : "false";
    out += ",\"controller\":";
    if (!controllerLabel || controllerLabel->empty()) {
        out += "null";
    } else {
        out += "{\"label\":\"";
        appendJsonEscaped(out, *controllerLabel);
        out += "\",\"sinceMs\":";
        out += std::to_string(controllerSinceMs);
        out += "}";
    }
    out += "}";
    return out;
}

std::string controlDeniedJson(std::string_view action, uint64_t epoch) {
    std::string out;
    out.reserve(96);
    out += "{\"type\":\"input-control-denied\",\"protocol\":1,\"action\":\"";
    out += action;
    out += "\",\"epoch\":";
    out += std::to_string(epoch);
    out += "}";
    return out;
}

struct ControlArbiter::Impl {
    struct Lease {
        std::string sessionId;
        std::string ownerGrantId;
        std::string label;
        uint64_t sinceMs = 0;
    };
    struct SessionRec {
        std::string ownerGrantId;
        std::string label;
        std::weak_ptr<ControlRecipient> recipient;
        bool connected = false;
        bool helloSeen = false;
        std::optional<std::chrono::steady_clock::time_point> lastHello;
        std::optional<std::chrono::steady_clock::time_point> lastTakeRelease;
        std::optional<std::chrono::steady_clock::time_point> lastDeniedOutput;
        std::optional<std::chrono::steady_clock::time_point> lastWake;
    };
    struct Outgoing {
        std::shared_ptr<ControlRecipient> recipient;
        uint64_t epoch = 0;
        std::string json;
    };

    std::mutex mutex;
    SteadyClock steadyNow;
    WallClock wallNow;
    std::unordered_map<std::string, SessionRec> sessions;
    std::optional<Lease> lease;
    uint64_t epoch = 0;
    ControlCounters counters;

    std::vector<Outgoing> broadcastLocked() {
        std::vector<Outgoing> out;
        std::string label;
        uint64_t sinceMs = 0;
        const bool hasController = lease.has_value();
        if (lease) {
            label = lease->label;
            sinceMs = lease->sinceMs;
        }
        for (const auto& [id, rec] : sessions) {
            if (!rec.connected) continue;
            auto recipient = rec.recipient.lock();
            if (!recipient) continue;
            out.push_back({std::move(recipient), epoch,
                           controlStateJson(epoch, lease && lease->sessionId == id,
                                            hasController ? &label : nullptr, sinceMs)});
        }
        return out;
    }

    std::vector<Outgoing> helloLocked(const std::string& id, const SessionRec& rec) {
        std::vector<Outgoing> out;
        auto recipient = rec.recipient.lock();
        if (!recipient) return out;
        std::string label;
        uint64_t sinceMs = 0;
        const bool hasController = lease.has_value();
        if (lease) {
            label = lease->label;
            sinceMs = lease->sinceMs;
        }
        out.push_back({std::move(recipient), epoch,
                       controlStateJson(epoch, lease && lease->sessionId == id,
                                        hasController ? &label : nullptr, sinceMs)});
        return out;
    }

    void send(std::vector<Outgoing>& out) {
        for (auto& item : out) {
            if (item.recipient) item.recipient->enqueueControlState(item.epoch, std::move(item.json));
        }
        out.clear();
    }

    bool isHolderLocked(const std::string& id, const SessionRec& rec) const {
        return rec.connected && lease && lease->sessionId == id;
    }

    void cancelIfRecipient(const SessionRec& rec) {
        if (auto recipient = rec.recipient.lock()) recipient->cancelControlInput();
    }

    void noteDeniedOutputLocked(SessionRec& rec, std::chrono::steady_clock::time_point now, bool& sendDenied) {
        if (rec.lastDeniedOutput && now - *rec.lastDeniedOutput < kDeniedOutputInterval) {
            ++counters.rateLimited;
            sendDenied = false;
            return;
        }
        rec.lastDeniedOutput = now;
        sendDenied = true;
    }
};

ControlArbiter::ControlArbiter()
    : ControlArbiter([] { return std::chrono::steady_clock::now(); },
                     [] {
                         return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                                          std::chrono::system_clock::now().time_since_epoch())
                                                          .count());
                     }) {}

ControlArbiter::ControlArbiter(SteadyClock steady, WallClock wall) : impl_(std::make_unique<Impl>()) {
    impl_->steadyNow = std::move(steady);
    impl_->wallNow = std::move(wall);
    if (!impl_->steadyNow) impl_->steadyNow = [] { return std::chrono::steady_clock::now(); };
    if (!impl_->wallNow) {
        impl_->wallNow = [] {
            return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                             std::chrono::system_clock::now().time_since_epoch())
                                             .count());
        };
    }
}

ControlArbiter::~ControlArbiter() = default;

void ControlArbiter::registerSession(std::string id, std::string ownerGrantId, std::string label,
                                      std::shared_ptr<ControlRecipient> recipient) {
    if (!recipient) return;
    const std::string safe = sanitizeControlLabel(label);
    std::lock_guard lock(impl_->mutex);
    auto it = impl_->sessions.find(id);
    if (it != impl_->sessions.end()) {
        it->second.ownerGrantId = std::move(ownerGrantId);
        it->second.label = safe;
        it->second.recipient = std::move(recipient);
        return;
    }
    Impl::SessionRec rec;
    rec.ownerGrantId = std::move(ownerGrantId);
    rec.label = safe;
    rec.recipient = std::move(recipient);
    impl_->sessions.emplace(std::move(id), std::move(rec));
}

void ControlArbiter::unregisterSession(std::string_view id) {
    std::vector<Impl::Outgoing> out;
    {
        std::lock_guard lock(impl_->mutex);
        auto it = impl_->sessions.find(std::string(id));
        if (it == impl_->sessions.end()) return;
        const bool wasHolder = impl_->lease && impl_->lease->sessionId == it->first;
        if (wasHolder) {
            impl_->cancelIfRecipient(it->second);
            impl_->lease.reset();
            ++impl_->epoch;
        }
        impl_->sessions.erase(it);
        if (wasHolder) out = impl_->broadcastLocked();
    }
    impl_->send(out);
}

void ControlArbiter::setConnected(std::string_view id, bool connected) {
    std::vector<Impl::Outgoing> out;
    {
        std::lock_guard lock(impl_->mutex);
        auto it = impl_->sessions.find(std::string(id));
        if (it == impl_->sessions.end()) return;
        auto& rec = it->second;
        if (connected) {
            if (rec.connected) return;
            bool otherConnected = false;
            for (const auto& [otherId, other] : impl_->sessions) {
                if (otherId != it->first && other.connected) {
                    otherConnected = true;
                    break;
                }
            }
            rec.connected = true;
            if (!impl_->lease && !otherConnected) {
                Impl::Lease lease;
                lease.sessionId = it->first;
                lease.ownerGrantId = rec.ownerGrantId;
                lease.label = rec.label;
                lease.sinceMs = impl_->wallNow();
                impl_->lease = std::move(lease);
                ++impl_->epoch;
            }
            out = impl_->broadcastLocked();
        } else {
            if (!rec.connected) return;
            rec.connected = false;
            if (impl_->lease && impl_->lease->sessionId == it->first) {
                impl_->cancelIfRecipient(rec);
                impl_->lease.reset();
                ++impl_->epoch;
                out = impl_->broadcastLocked();
            }
        }
    }
    impl_->send(out);
}

void ControlArbiter::handleHello(std::string_view id) {
    std::vector<Impl::Outgoing> out;
    {
        std::lock_guard lock(impl_->mutex);
        auto it = impl_->sessions.find(std::string(id));
        if (it == impl_->sessions.end()) return;
        auto& rec = it->second;
        const auto now = impl_->steadyNow();
        if (rec.lastHello && now - *rec.lastHello < kHelloInterval) {
            ++impl_->counters.rateLimited;
            return;
        }
        rec.lastHello = now;
        rec.helloSeen = true;
        out = impl_->helloLocked(it->first, rec);
    }
    impl_->send(out);
}

void ControlArbiter::handleTake(std::string_view id) {
    std::vector<Impl::Outgoing> out;
    {
        std::lock_guard lock(impl_->mutex);
        auto it = impl_->sessions.find(std::string(id));
        if (it == impl_->sessions.end()) return;
        auto& rec = it->second;
        const auto now = impl_->steadyNow();
        if (rec.lastTakeRelease && now - *rec.lastTakeRelease < kTakeReleaseInterval) {
            ++impl_->counters.rateLimited;
            return;
        }
        rec.lastTakeRelease = now;
        if (!rec.connected) return;
        if (impl_->lease && impl_->lease->sessionId == it->first) return;
        if (impl_->lease) {
            auto old = impl_->sessions.find(impl_->lease->sessionId);
            if (old != impl_->sessions.end()) impl_->cancelIfRecipient(old->second);
        }
        Impl::Lease lease;
        lease.sessionId = it->first;
        lease.ownerGrantId = rec.ownerGrantId;
        lease.label = rec.label;
        lease.sinceMs = impl_->wallNow();
        impl_->lease = std::move(lease);
        ++impl_->epoch;
        ++impl_->counters.controlTakeovers;
        out = impl_->broadcastLocked();
    }
    impl_->send(out);
}

ControlReleaseOutcome ControlArbiter::handleRelease(std::string_view id) {
    std::vector<Impl::Outgoing> out;
    ControlReleaseOutcome outcome;
    {
        std::lock_guard lock(impl_->mutex);
        auto it = impl_->sessions.find(std::string(id));
        if (it == impl_->sessions.end()) return outcome;
        auto& rec = it->second;
        const auto now = impl_->steadyNow();
        if (rec.lastTakeRelease && now - *rec.lastTakeRelease < kTakeReleaseInterval) {
            ++impl_->counters.rateLimited;
            return outcome;
        }
        rec.lastTakeRelease = now;
        if (!impl_->lease || impl_->lease->sessionId != it->first) {
            bool sendDenied = false;
            impl_->noteDeniedOutputLocked(rec, now, sendDenied);
            outcome.sendDenied = sendDenied;
            outcome.epoch = impl_->epoch;
            return outcome;
        }
        impl_->cancelIfRecipient(rec);
        impl_->lease.reset();
        ++impl_->epoch;
        ++impl_->counters.controlReleases;
        outcome.allowed = true;
        outcome.epoch = impl_->epoch;
        out = impl_->broadcastLocked();
    }
    impl_->send(out);
    return outcome;
}

ControlSasOutcome ControlArbiter::handleSas(std::string_view id, const std::function<bool()>& releaseAndTrigger) {
    std::lock_guard lock(impl_->mutex);
    auto it = impl_->sessions.find(std::string(id));
    if (it == impl_->sessions.end()) return {};
    auto& rec = it->second;
    const auto now = impl_->steadyNow();
    ControlSasOutcome outcome;
    outcome.epoch = impl_->epoch;
    if (impl_->isHolderLocked(it->first, rec)) {
        outcome.allowed = true;
        outcome.sasOk = releaseAndTrigger ? releaseAndTrigger() : false;
        outcome.epoch = impl_->epoch;
        return outcome;
    }
    ++impl_->counters.inputDroppedNotController;
    impl_->noteDeniedOutputLocked(rec, now, outcome.sendDenied);
    outcome.sendLegacyFailure = !rec.helloSeen;
    outcome.epoch = impl_->epoch;
    return outcome;
}

bool ControlArbiter::runInputIfHolder(std::string_view id, const std::function<void()>& inject) {
    std::lock_guard lock(impl_->mutex);
    auto it = impl_->sessions.find(std::string(id));
    if (it != impl_->sessions.end() && impl_->isHolderLocked(it->first, it->second)) {
        if (inject) inject();
        return true;
    }
    ++impl_->counters.inputDroppedNotController;
    return false;
}

HostActionOutcome ControlArbiter::authorizeHostAction(std::string_view id, GatedAction action, bool wakeRateLimit) {
    std::lock_guard lock(impl_->mutex);
    auto it = impl_->sessions.find(std::string(id));
    if (it == impl_->sessions.end() || !impl_->isHolderLocked(it->first, it->second)) {
        const auto idx = static_cast<size_t>(action);
        if (idx < 6) ++impl_->counters.gatedDenials[idx];
        return HostActionOutcome::ControlRequired;
    }
    if (wakeRateLimit) {
        const auto now = impl_->steadyNow();
        auto& rec = it->second;
        if (rec.lastWake && now - *rec.lastWake < kWakeInterval) {
            ++impl_->counters.rateLimited;
            return HostActionOutcome::RateLimited;
        }
        rec.lastWake = now;
    }
    return HostActionOutcome::Allowed;
}

void ControlArbiter::noteReloadRequiredDenial() {
    std::lock_guard lock(impl_->mutex);
    ++impl_->counters.reloadRequiredDenials;
}

void ControlArbiter::noteInvalidControlFrame() {
    std::lock_guard lock(impl_->mutex);
    ++impl_->counters.invalidControlFrames;
}

ControlStatus ControlArbiter::status() const {
    std::lock_guard lock(impl_->mutex);
    ControlStatus out;
    out.epoch = impl_->epoch;
    if (impl_->lease) {
        out.hasController = true;
        out.controllerLabel = impl_->lease->label;
        out.controllerSinceMs = impl_->lease->sinceMs;
    }
    out.counters = impl_->counters;
    return out;
}

} // namespace tv
