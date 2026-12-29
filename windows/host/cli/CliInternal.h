#pragma once
#include "Json.h"
#include <optional>
#include <string>
#include <vector>

namespace tv::cli {
int fail(const std::string& msg);
std::optional<JsonDoc> fetchStatus();
std::optional<JsonDoc> fetchLocalTls();
int emitStatus(const JsonDoc& statusDoc, bool includePeers);
int runStatus();
int runStart();
int runStop();
int runAccess(const std::vector<std::string>& args);
namespace testing {
// Test-only: redirects the local admin HTTP calls made by `status`, `url`,
// `update`, and `direct` to a fixture port. 0 restores production (17581).
void setApiPortOverride(int port);
} // namespace testing
} // namespace tv::cli
