#pragma once
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>

namespace tv {

enum class ControlFrameKind { Hello, Take, Release, Invalid, Legacy };

// Exact 32-byte viewer->host control frames. Oversized text and any other
// string beginning "input-control-" are Invalid; legacy/unknown short text is
// Legacy (ignored without an invalidControlFrames counter increment).
ControlFrameKind classifyControlFrame(std::string_view frame);

// Strict UTF-8 label sanitizer for viewer-facing control labels. Invalid
// UTF-8, forbidden Cc/Cf/U+2028/U+2029 scalars, or an empty result yield
// "Another viewer". U+0009 TAB and U+0020 SPACE collapse to one SPACE and are
// trimmed; output is capped at 64 scalars and 128 UTF-8 bytes.
std::string sanitizeControlLabel(std::string_view raw);

std::string controlStateJson(uint64_t epoch, bool youControl, const std::string* controllerLabel,
                             uint64_t controllerSinceMs);
std::string controlDeniedJson(std::string_view action, uint64_t epoch);

// A recipient is an RTC session's serialized data-channel sender. Neither
// method may perform a blocking datachannel send; enqueueControlState only
// queues (with coalescing/FIFO handled by the recipient). cancelControlInput
// runs synchronously under the arbiter lock (and therefore before any state
// broadcast), the only place per-session Input/stylus state is locked.
class ControlRecipient {
public:
    virtual ~ControlRecipient() = default;
    virtual void enqueueControlState(uint64_t epoch, std::string json) = 0;
    virtual void cancelControlInput() = 0;
};

enum class GatedAction : uint8_t {
    Unlock = 0,
    Wake,
    Clipboard,
    Upload,
    DropTarget,
    Display,
};

struct ControlCounters {
    uint64_t inputDroppedNotController = 0;
    uint64_t controlTakeovers = 0;
    uint64_t controlReleases = 0;
    uint64_t gatedDenials[6]{};
    uint64_t reloadRequiredDenials = 0;
    uint64_t invalidControlFrames = 0;
    uint64_t rateLimited = 0;
};

struct ControlStatus {
    uint64_t epoch = 0;
    bool hasController = false;
    std::string controllerLabel;
    uint64_t controllerSinceMs = 0;
    ControlCounters counters;
};

struct ControlReleaseOutcome {
    bool allowed = false;
    bool sendDenied = false;
    uint64_t epoch = 0;
};

struct ControlSasOutcome {
    bool allowed = false;
    bool sasOk = false;
    bool sendDenied = false;
    bool sendLegacyFailure = false;
    uint64_t epoch = 0;
};

enum class HostActionOutcome { Allowed, ControlRequired, RateLimited };

// Per-host, memory-only lease/epoch/live-registry/counters. One arbiter is
// shared by every Serve/Direct session on a host. Lease changes and the input
// gate are serialized by its mutex; recipients are queued after that mutex is
// released. It has no dependency on Windows headers.
class ControlArbiter {
public:
    using SteadyClock = std::function<std::chrono::steady_clock::time_point()>;
    using WallClock = std::function<uint64_t()>;

    ControlArbiter();
    ControlArbiter(SteadyClock steady, WallClock wall);
    ~ControlArbiter();
    ControlArbiter(const ControlArbiter&) = delete;
    ControlArbiter& operator=(const ControlArbiter&) = delete;

    void registerSession(std::string id, std::string ownerGrantId, std::string label,
                         std::shared_ptr<ControlRecipient> recipient);
    void unregisterSession(std::string_view id);

    // Auto-grant only when no lease is held and no other live session is
    // connected. Holder disconnect clears/cancels/broadcasts without
    // handover. Each accepted lease change bumps the host-global epoch by one.
    void setConnected(std::string_view id, bool connected);

    void handleHello(std::string_view id);
    void handleTake(std::string_view id);
    ControlReleaseOutcome handleRelease(std::string_view id);
    ControlSasOutcome handleSas(std::string_view id, const std::function<bool()>& releaseAndTrigger);

    // Input callback path: checks live+holder under the arbiter and invokes
    // inject() synchronously while holding the arbiter (arbiter -> Input).
    bool runInputIfHolder(std::string_view id, const std::function<void()>& inject);

    // HTTP host-action gate after token binding: holder check, optional
    // per-session wake rate limit, and gatedDenials/rateLimited counters.
    HostActionOutcome authorizeHostAction(std::string_view id, GatedAction action, bool wakeRateLimit);

    void noteReloadRequiredDenial();
    void noteInvalidControlFrame();

    ControlStatus status() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace tv
