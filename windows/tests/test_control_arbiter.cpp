#include "rtc/ControlArbiter.h"
#include <chrono>
#include <cstdio>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace tv;

#define CHECK(x) do { if (!(x)) { std::fprintf(stderr, "FAIL %d: %s\n", __LINE__, #x); return 1; } } while (0)

namespace {

const char* kFallback = "Another viewer";
const char* kEmoji = "\xF0\x9F\x98\x80";

struct FakeClock {
    std::chrono::steady_clock::time_point t{
        std::chrono::steady_clock::time_point{} + std::chrono::milliseconds(1000)};
    uint64_t wall = 5000;
};

std::unique_ptr<ControlArbiter> makeArbiter(FakeClock& clock) {
    return std::make_unique<ControlArbiter>(
        [&clock] { return clock.t; },
        [&clock] { return clock.wall; });
}

void at(FakeClock& clock, long long ms) {
    clock.t = std::chrono::steady_clock::time_point{} + std::chrono::milliseconds(ms);
}

struct FakeRecipient : ControlRecipient {
    struct State {
        uint64_t epoch = 0;
        std::string json;
    };
    std::vector<State> states;
    int cancels = 0;

    void enqueueControlState(uint64_t epoch, std::string json) override {
        states.push_back(State{epoch, std::move(json)});
    }
    void cancelControlInput() override { ++cancels; }
    const State& last() const { return states.back(); }
};

std::string padded(std::string keyword) {
    keyword.append(32 - keyword.size(), ' ');
    return keyword;
}

std::string repeat(std::string_view unit, size_t count) {
    std::string out;
    out.reserve(unit.size() * count);
    for (size_t i = 0; i < count; ++i) out.append(unit);
    return out;
}

bool containsValidLabelCase(const std::string& raw, const std::string& expected) {
    return sanitizeControlLabel(raw) == expected;
}

} // namespace

int main() {
    // 1. Exact 32-byte control frames, oversized text, and legacy strings.
    const std::string hello = padded("input-control-hello");
    const std::string take = padded("input-control-take");
    const std::string release = padded("input-control-release");
    CHECK(hello.size() == 32 && take.size() == 32 && release.size() == 32);
    CHECK(classifyControlFrame(hello) == ControlFrameKind::Hello);
    CHECK(classifyControlFrame(take) == ControlFrameKind::Take);
    CHECK(classifyControlFrame(release) == ControlFrameKind::Release);
    CHECK(classifyControlFrame(std::string()) == ControlFrameKind::Legacy);
    CHECK(classifyControlFrame("hello") == ControlFrameKind::Legacy);
    CHECK(classifyControlFrame("input-control") == ControlFrameKind::Legacy);
    CHECK(classifyControlFrame(std::string(32, 'x')) == ControlFrameKind::Legacy);
    CHECK(classifyControlFrame(std::string(33, 'x')) == ControlFrameKind::Invalid);
    CHECK(classifyControlFrame(hello + " ") == ControlFrameKind::Invalid);
    CHECK(classifyControlFrame("input-control-hello") == ControlFrameKind::Invalid);
    CHECK(classifyControlFrame("input-control-take") == ControlFrameKind::Invalid);
    CHECK(classifyControlFrame("input-control-release") == ControlFrameKind::Invalid);
    CHECK(classifyControlFrame("input-control-") == ControlFrameKind::Invalid);
    CHECK(classifyControlFrame("input-control-anything") == ControlFrameKind::Invalid);
    {
        std::string tabPadded = "input-control-hello";
        tabPadded.push_back('\t');
        tabPadded.append(32 - tabPadded.size(), ' ');
        CHECK(tabPadded.size() == 32);
        CHECK(classifyControlFrame(tabPadded) == ControlFrameKind::Invalid);
    }

    // 2. Label sanitizer: strict UTF-8, TAB/SPACE collapse, forbidden scalars,
    // and scalar/byte caps.
    const std::vector<std::pair<std::string, std::string>> labelCases = {
        {"", kFallback},
        {" \t \t ", kFallback},
        {"  Alice\tBob  ", "Alice Bob"},
        {"A\t\tB", "A B"},
        {"A" + std::string(100, ' ') + "B", "A B"},
        {std::string("A\n" "B"), kFallback},
        {std::string("A\0" "B", 3), kFallback},
        {std::string("A\x7f" "B"), kFallback},
        {std::string("A\xC2\x80" "B"), kFallback},
        {std::string("A\xC2\xA0" "B"), std::string("A\xC2\xA0" "B")},
        {std::string("A\xE2\x80\x8B" "B"), kFallback},
        {std::string("A\xE2\x80\xAE" "B"), kFallback},
        {std::string("A\xE2\x80\xA8" "B"), kFallback},
        {std::string("A\xE2\x80\xA9" "B"), kFallback},
        {std::string("A\xEF\xBB\xBF" "B"), kFallback},
        {std::string("A\xFF" "B"), kFallback},
        {std::string("A\xC0\xAF" "B"), kFallback},
        {std::string("A\xED\xA0\x80" "B"), kFallback},
        {std::string("A\xF4\x90\x80\x80" "B"), kFallback},
        {std::string("A\xC3\xA9 B\xF0\x9F\x98\x80"), std::string("A\xC3\xA9 B\xF0\x9F\x98\x80")},
        {repeat("a", 65), repeat("a", 64)},
        {repeat(kEmoji, 40), repeat(kEmoji, 32)},
        {repeat(kEmoji, 31) + "aaaaaa", repeat(kEmoji, 31) + "aaaa"},
        {repeat("\xC3\xA9", 65), repeat("\xC3\xA9", 64)},
        {repeat("a", 63) + " b", repeat("a", 63)},
    };
    for (const auto& [raw, expected] : labelCases) {
        CHECK(containsValidLabelCase(raw, expected));
    }
    CHECK(sanitizeControlLabel(repeat(kEmoji, 31) + "aaaaaa").size() == 128);
    CHECK(sanitizeControlLabel(repeat("\xC3\xA9", 64)).size() == 128);

    std::string emptyLabel;
    CHECK(controlStateJson(0, false, nullptr, 0) ==
          "{\"type\":\"input-control-state\",\"protocol\":1,\"epoch\":0,\"youControl\":false,\"controller\":null}");
    CHECK(controlStateJson(0, false, &emptyLabel, 0) ==
          "{\"type\":\"input-control-state\",\"protocol\":1,\"epoch\":0,\"youControl\":false,\"controller\":null}");
    {
        const std::string label = "A\"B\\C";
        CHECK(controlStateJson(7, true, &label, 1234) ==
              "{\"type\":\"input-control-state\",\"protocol\":1,\"epoch\":7,\"youControl\":true,"
              "\"controller\":{\"label\":\"A\\\"B\\\\C\",\"sinceMs\":1234}}");
        const std::string utf8 = "\xC3\xA9";
        CHECK(controlStateJson(1, false, &utf8, 2) ==
              "{\"type\":\"input-control-state\",\"protocol\":1,\"epoch\":1,\"youControl\":false,"
              "\"controller\":{\"label\":\"\xC3\xA9\",\"sinceMs\":2}}");
    }
    CHECK(controlDeniedJson("sas", 3) ==
          "{\"type\":\"input-control-denied\",\"protocol\":1,\"action\":\"sas\",\"epoch\":3}");
    CHECK(controlDeniedJson("release", 12) ==
          "{\"type\":\"input-control-denied\",\"protocol\":1,\"action\":\"release\",\"epoch\":12}");

    // 3. Lease/epoch/broadcast/rate-limit/disconnect/unregister behavior.
    {
        FakeClock clock;
        auto arbiter = makeArbiter(clock);
        CHECK(arbiter->status().epoch == 0);
        CHECK(!arbiter->status().hasController);

        // A null recipient is ignored and never becomes a live session.
        arbiter->registerSession("null", "grant", "Null", nullptr);
        arbiter->setConnected("null", true);
        CHECK(arbiter->status().epoch == 0);
        CHECK(!arbiter->status().hasController);
        arbiter->unregisterSession("null");

        auto A = std::make_shared<FakeRecipient>();
        auto B = std::make_shared<FakeRecipient>();
        auto C = std::make_shared<FakeRecipient>();
        const std::string labelA = "  Alice\tBob  ";
        const std::string safeA = "Alice Bob";
        const std::string labelB = "Bob";
        const std::string labelC = "Carol";
        arbiter->registerSession("A", "grant-a", labelA, A);
        arbiter->registerSession("B", "grant-a", labelB, B);
        arbiter->registerSession("C", "grant-c", labelC, C);

        at(clock, 1000);
        arbiter->setConnected("A", true);
        {
            const auto status = arbiter->status();
            CHECK(status.epoch == 1);
            CHECK(status.hasController);
            CHECK(status.controllerLabel == safeA);
            CHECK(status.controllerSinceMs == 5000);
            CHECK(A->states.size() == 1);
            CHECK(A->last().json == controlStateJson(1, true, &safeA, 5000));
            CHECK(B->states.empty());
        }

        at(clock, 1001);
        arbiter->setConnected("B", true);
        {
            const auto status = arbiter->status();
            CHECK(status.epoch == 1);
            CHECK(status.hasController);
            CHECK(A->states.size() == 2);
            CHECK(A->last().json == controlStateJson(1, true, &safeA, 5000));
            CHECK(B->states.size() == 1);
            CHECK(B->last().json == controlStateJson(1, false, &safeA, 5000));
        }

        at(clock, 1002);
        arbiter->handleHello("B");
        CHECK(B->states.size() == 2);
        CHECK(B->last().json == controlStateJson(1, false, &safeA, 5000));
        CHECK(arbiter->status().counters.rateLimited == 0);
        at(clock, 1003);
        arbiter->handleHello("B");
        CHECK(arbiter->status().counters.rateLimited == 1);
        CHECK(B->states.size() == 2);

        at(clock, 1100);
        arbiter->handleTake("B");
        {
            const auto status = arbiter->status();
            CHECK(status.epoch == 2);
            CHECK(status.hasController);
            CHECK(status.controllerLabel == labelB);
            CHECK(status.counters.controlTakeovers == 1);
            CHECK(A->cancels == 1);
            CHECK(B->cancels == 0);
            CHECK(A->last().json == controlStateJson(2, false, &labelB, 5000));
            CHECK(B->last().json == controlStateJson(2, true, &labelB, 5000));
        }

        at(clock, 1200);
        arbiter->handleTake("B");
        CHECK(arbiter->status().counters.rateLimited == 2);
        CHECK(arbiter->status().counters.controlTakeovers == 1);
        CHECK(arbiter->status().epoch == 2);

        at(clock, 1300);
        auto aDenied = arbiter->handleRelease("A");
        CHECK(!aDenied.allowed);
        CHECK(aDenied.sendDenied);
        CHECK(aDenied.epoch == 2);
        CHECK(arbiter->status().counters.controlReleases == 0);
        at(clock, 1400);
        auto aRate = arbiter->handleRelease("A");
        CHECK(!aRate.allowed);
        CHECK(!aRate.sendDenied);
        CHECK(arbiter->status().counters.rateLimited == 3);

        at(clock, 1700);
        arbiter->handleTake("A");
        {
            const auto status = arbiter->status();
            CHECK(status.epoch == 3);
            CHECK(status.controllerLabel == safeA);
            CHECK(status.counters.controlTakeovers == 2);
            CHECK(B->cancels == 1);
            CHECK(A->cancels == 1);
            CHECK(A->last().json == controlStateJson(3, true, &safeA, 5000));
            CHECK(B->last().json == controlStateJson(3, false, &safeA, 5000));
        }

        at(clock, 1800);
        auto bDenied = arbiter->handleRelease("B");
        CHECK(!bDenied.allowed);
        CHECK(bDenied.sendDenied);
        CHECK(bDenied.epoch == 3);
        at(clock, 1900);
        auto bRate = arbiter->handleRelease("B");
        CHECK(!bRate.allowed);
        CHECK(!bRate.sendDenied);
        CHECK(arbiter->status().counters.rateLimited == 4);
        at(clock, 2100);
        auto bSuppressed = arbiter->handleRelease("B");
        CHECK(!bSuppressed.allowed);
        CHECK(!bSuppressed.sendDenied);
        CHECK(bSuppressed.epoch == 3);
        CHECK(arbiter->status().counters.rateLimited == 5);
        at(clock, 3100);
        auto bDeniedAgain = arbiter->handleRelease("B");
        CHECK(!bDeniedAgain.allowed);
        CHECK(bDeniedAgain.sendDenied);
        CHECK(arbiter->status().counters.controlReleases == 0);

        at(clock, 3200);
        auto aReleased = arbiter->handleRelease("A");
        CHECK(aReleased.allowed);
        CHECK(!aReleased.sendDenied);
        CHECK(aReleased.epoch == 4);
        CHECK(arbiter->status().epoch == 4);
        CHECK(!arbiter->status().hasController);
        CHECK(arbiter->status().counters.controlReleases == 1);
        CHECK(A->cancels == 2);
        CHECK(A->last().json == controlStateJson(4, false, nullptr, 0));
        CHECK(B->last().json == controlStateJson(4, false, nullptr, 0));

        // No automatic handover after Release: B remains connected, watch-only.
        arbiter->setConnected("C", true); // A and B are connected: no auto-grant.
        CHECK(arbiter->status().epoch == 4);
        CHECK(!arbiter->status().hasController);
        arbiter->setConnected("C", false);
        CHECK(arbiter->status().epoch == 4);

        at(clock, 3350);
        arbiter->handleTake("B");
        CHECK(arbiter->status().epoch == 5);
        CHECK(arbiter->status().counters.controlTakeovers == 3);
        CHECK(A->cancels == 2);
        at(clock, 3360);
        arbiter->setConnected("B", false);
        {
            const auto status = arbiter->status();
            CHECK(status.epoch == 6);
            CHECK(!status.hasController);
            CHECK(B->cancels == 2);
            CHECK(A->last().json == controlStateJson(6, false, nullptr, 0));
        }
        // Holder disconnect does not hand over to A; reconnecting while A is
        // still live does not auto-grant.
        at(clock, 3370);
        arbiter->setConnected("B", true);
        CHECK(arbiter->status().epoch == 6);
        CHECK(!arbiter->status().hasController);
        CHECK(A->last().json == controlStateJson(6, false, nullptr, 0));

        at(clock, 3600);
        arbiter->handleTake("A");
        CHECK(arbiter->status().epoch == 7);
        CHECK(arbiter->status().counters.controlTakeovers == 4);
        CHECK(B->cancels == 2);
        CHECK(arbiter->status().controllerLabel == safeA);

        at(clock, 3700);
        arbiter->unregisterSession("A");
        CHECK(arbiter->status().epoch == 8);
        CHECK(!arbiter->status().hasController);
        CHECK(A->cancels == 3);
        CHECK(B->last().json == controlStateJson(8, false, nullptr, 0));

        // C connects while B is connected: no auto-grant. B then disconnects
        // (not holder). C must reconnect alone for the auto-grant to occur.
        at(clock, 3710);
        arbiter->setConnected("C", true);
        CHECK(arbiter->status().epoch == 8);
        CHECK(!arbiter->status().hasController);
        CHECK(C->last().json == controlStateJson(8, false, nullptr, 0));
        at(clock, 3720);
        arbiter->setConnected("B", false);
        CHECK(arbiter->status().epoch == 8);
        at(clock, 3730);
        arbiter->setConnected("C", false);
        CHECK(arbiter->status().epoch == 8);
        at(clock, 3740);
        arbiter->setConnected("C", true);
        {
            const auto status = arbiter->status();
            CHECK(status.epoch == 9);
            CHECK(status.hasController);
            CHECK(status.controllerLabel == labelC);
            CHECK(C->last().json == controlStateJson(9, true, &labelC, 5000));
        }
        at(clock, 3800);
        arbiter->unregisterSession("C");
        CHECK(arbiter->status().epoch == 10);
        CHECK(!arbiter->status().hasController);
        CHECK(C->cancels == 1);

        const auto status = arbiter->status();
        CHECK(status.counters.rateLimited == 5);
        CHECK(status.counters.controlTakeovers == 4);
        CHECK(status.counters.controlReleases == 1);
        CHECK(status.counters.inputDroppedNotController == 0);
        CHECK(status.counters.reloadRequiredDenials == 0);
        CHECK(status.counters.invalidControlFrames == 0);
        for (uint64_t denial : status.counters.gatedDenials) CHECK(denial == 0);
    }

    // 4. Input/SAS gating, legacy binary failure, and denied-output rate limit.
    {
        FakeClock clock;
        auto arbiter = makeArbiter(clock);
        auto H = std::make_shared<FakeRecipient>();
        auto W = std::make_shared<FakeRecipient>();
        arbiter->registerSession("H", "grant-h", "Holder", H);
        arbiter->registerSession("W", "grant-w", "Watcher", W);

        int injections = 0;
        CHECK(!arbiter->runInputIfHolder("missing", [&] { ++injections; }));
        CHECK(injections == 0);
        CHECK(arbiter->status().counters.inputDroppedNotController == 1);

        at(clock, 1000);
        arbiter->setConnected("H", true);
        arbiter->setConnected("W", true);
        CHECK(arbiter->status().epoch == 1);
        CHECK(arbiter->status().controllerLabel == "Holder");
        CHECK(arbiter->runInputIfHolder("H", [&] { ++injections; }));
        CHECK(injections == 1);
        CHECK(!arbiter->runInputIfHolder("W", [&] { ++injections; }));
        CHECK(injections == 1);
        CHECK(arbiter->status().counters.inputDroppedNotController == 2);

        int sasCalls = 0;
        auto sasDenied = arbiter->handleSas("W", [&] { ++sasCalls; return true; });
        CHECK(!sasDenied.allowed);
        CHECK(!sasDenied.sasOk);
        CHECK(sasDenied.sendDenied);
        CHECK(sasDenied.sendLegacyFailure);
        CHECK(sasDenied.epoch == 1);
        CHECK(sasCalls == 0);
        CHECK(arbiter->status().counters.inputDroppedNotController == 3);

        at(clock, 1200);
        auto sasSuppressed = arbiter->handleSas("W", [&] { ++sasCalls; return true; });
        CHECK(!sasSuppressed.allowed);
        CHECK(!sasSuppressed.sendDenied);
        CHECK(sasSuppressed.sendLegacyFailure);
        CHECK(arbiter->status().counters.rateLimited == 1);
        CHECK(arbiter->status().counters.inputDroppedNotController == 4);

        at(clock, 1500);
        const std::string holderLabel = "Holder";
        CHECK(W->states.size() == 1);
        arbiter->handleHello("W");
        CHECK(W->states.size() == 2);
        CHECK(W->last().json == controlStateJson(1, false, &holderLabel, 5000));

        at(clock, 2200);
        auto sasLegacyOff = arbiter->handleSas("W", [&] { ++sasCalls; return true; });
        CHECK(!sasLegacyOff.allowed);
        CHECK(sasLegacyOff.sendDenied);
        CHECK(!sasLegacyOff.sendLegacyFailure);
        CHECK(sasLegacyOff.epoch == 1);
        CHECK(arbiter->status().counters.inputDroppedNotController == 5);

        at(clock, 2300);
        auto sasSuppressed2 = arbiter->handleSas("W", [&] { ++sasCalls; return true; });
        CHECK(!sasSuppressed2.allowed);
        CHECK(!sasSuppressed2.sendDenied);
        CHECK(!sasSuppressed2.sendLegacyFailure);
        CHECK(arbiter->status().counters.rateLimited == 2);

        at(clock, 2400);
        auto sasAllowed = arbiter->handleSas("H", [&] { ++sasCalls; return true; });
        CHECK(sasAllowed.allowed);
        CHECK(sasAllowed.sasOk);
        CHECK(!sasAllowed.sendDenied);
        CHECK(!sasAllowed.sendLegacyFailure);
        CHECK(sasAllowed.epoch == 1);
        CHECK(sasCalls == 1);
        CHECK(arbiter->status().counters.inputDroppedNotController == 6);
        auto sasFailed = arbiter->handleSas("H", [] { return false; });
        CHECK(sasFailed.allowed);
        CHECK(!sasFailed.sasOk);
        CHECK(arbiter->status().epoch == 1);
        CHECK(arbiter->status().hasController);
        CHECK(arbiter->runInputIfHolder("H", [&] { ++injections; }));
        CHECK(injections == 2);

        arbiter->noteReloadRequiredDenial();
        arbiter->noteReloadRequiredDenial();
        arbiter->noteInvalidControlFrame();
        const auto status = arbiter->status();
        CHECK(status.counters.inputDroppedNotController == 6);
        CHECK(status.counters.rateLimited == 2);
        CHECK(status.counters.reloadRequiredDenials == 2);
        CHECK(status.counters.invalidControlFrames == 1);
        CHECK(status.counters.controlTakeovers == 0);
        CHECK(status.counters.controlReleases == 0);
        for (uint64_t denial : status.counters.gatedDenials) CHECK(denial == 0);
    }

    // 5. HTTP host-action gate: holder check, all six action counters, wake rate.
    {
        FakeClock clock;
        auto arbiter = makeArbiter(clock);
        auto H = std::make_shared<FakeRecipient>();
        auto W = std::make_shared<FakeRecipient>();
        arbiter->registerSession("H", "grant-h", "Holder", H);
        arbiter->registerSession("W", "grant-w", "Watcher", W);
        at(clock, 1000);
        arbiter->setConnected("H", true);
        arbiter->setConnected("W", true);
        CHECK(arbiter->status().epoch == 1);

        const GatedAction actions[] = {
            GatedAction::Unlock, GatedAction::Wake, GatedAction::Clipboard,
            GatedAction::Upload, GatedAction::DropTarget, GatedAction::Display,
        };
        for (size_t i = 0; i < sizeof(actions) / sizeof(actions[0]); ++i) {
            CHECK(arbiter->authorizeHostAction("W", actions[i], false) == HostActionOutcome::ControlRequired);
            CHECK(arbiter->authorizeHostAction("H", actions[i], false) == HostActionOutcome::Allowed);
            CHECK(arbiter->status().counters.gatedDenials[i] == 1);
        }

        at(clock, 5000);
        CHECK(arbiter->authorizeHostAction("H", GatedAction::Wake, true) == HostActionOutcome::Allowed);
        at(clock, 5500);
        CHECK(arbiter->authorizeHostAction("H", GatedAction::Wake, true) == HostActionOutcome::RateLimited);
        CHECK(arbiter->status().counters.rateLimited == 1);
        // A caller that does not request wake rate-limiting is not throttled.
        CHECK(arbiter->authorizeHostAction("H", GatedAction::Wake, false) == HostActionOutcome::Allowed);
        at(clock, 5999);
        CHECK(arbiter->authorizeHostAction("H", GatedAction::Wake, true) == HostActionOutcome::RateLimited);
        CHECK(arbiter->status().counters.rateLimited == 2);
        at(clock, 6000);
        CHECK(arbiter->authorizeHostAction("H", GatedAction::Wake, true) == HostActionOutcome::Allowed);

        CHECK(arbiter->authorizeHostAction("missing", GatedAction::Wake, true) ==
              HostActionOutcome::ControlRequired);
        CHECK(arbiter->status().counters.gatedDenials[static_cast<size_t>(GatedAction::Wake)] == 2);
        arbiter->noteReloadRequiredDenial();
        arbiter->noteReloadRequiredDenial();
        arbiter->noteInvalidControlFrame();

        // A disconnected former holder fails the holder check again.
        at(clock, 7000);
        arbiter->setConnected("H", false);
        CHECK(arbiter->status().epoch == 2);
        CHECK(!arbiter->status().hasController);
        CHECK(arbiter->authorizeHostAction("H", GatedAction::Clipboard, false) ==
              HostActionOutcome::ControlRequired);
        CHECK(arbiter->status().counters.gatedDenials[static_cast<size_t>(GatedAction::Clipboard)] == 2);

        const auto status = arbiter->status();
        CHECK(status.counters.gatedDenials[static_cast<size_t>(GatedAction::Unlock)] == 1);
        CHECK(status.counters.gatedDenials[static_cast<size_t>(GatedAction::Wake)] == 2);
        CHECK(status.counters.gatedDenials[static_cast<size_t>(GatedAction::Clipboard)] == 2);
        CHECK(status.counters.gatedDenials[static_cast<size_t>(GatedAction::Upload)] == 1);
        CHECK(status.counters.gatedDenials[static_cast<size_t>(GatedAction::DropTarget)] == 1);
        CHECK(status.counters.gatedDenials[static_cast<size_t>(GatedAction::Display)] == 1);
        CHECK(status.counters.rateLimited == 2);
        CHECK(status.counters.reloadRequiredDenials == 2);
        CHECK(status.counters.invalidControlFrames == 1);
        CHECK(status.counters.inputDroppedNotController == 0);
        CHECK(status.counters.controlTakeovers == 0);
        CHECK(status.counters.controlReleases == 0);
    }

    std::puts("test_control_arbiter: PASS");
    return 0;
}
