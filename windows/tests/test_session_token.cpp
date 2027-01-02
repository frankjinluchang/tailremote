#include "SessionToken.h"
#include <cstdio>
#include <set>
#include <string>
#include <string_view>

using namespace tv::host_detail;

#define CHECK(x) do { if (!(x)) { std::fprintf(stderr, "FAIL %d: %s\n", __LINE__, #x); return 1; } } while (0)

int main() {
    // 32 CSPRNG bytes encoded as exactly 64 lowercase hex characters.
    const std::string token = generateControlSessionToken();
    CHECK(token.size() == kControlSessionTokenHex);
    CHECK(isControlSessionToken(token));
    CHECK(token.find_first_not_of("0123456789abcdef") == std::string::npos);
    CHECK(token.size() != 32); // not a session-ID-shaped 32-hex value

    // Fresh calls are independent; a stuck RNG would collide.
    std::set<std::string> tokens{token};
    for (int i = 0; i < 64; ++i) {
        const std::string next = generateControlSessionToken();
        CHECK(next.size() == 64);
        CHECK(isControlSessionToken(next));
        CHECK(tokens.insert(next).second);
    }

    // Lowercase hex format is exact: length, alphabet, and case.
    CHECK(isControlSessionToken(std::string(64, '0')));
    CHECK(isControlSessionToken(std::string(64, 'f')));
    for (const std::string& bad : {
             std::string(),
             std::string(63, 'a'),
             std::string(65, 'a'),
             std::string(64, 'A'),
             std::string(64, 'F'),
             std::string(64, 'g'),
             std::string(64, 'a') + " ",
             " " + std::string(64, 'a'),
             std::string(64, 'a').replace(0, 1, "-"),
             std::string(64, 'a').replace(0, 1, "_"),
         }) {
        CHECK(!isControlSessionToken(bad));
    }
    {
        std::string embedded = std::string(64, 'a');
        embedded[17] = '\0';
        CHECK(!isControlSessionToken(embedded));
        std::string high = std::string(64, 'a');
        high[0] = static_cast<char>(0x80);
        CHECK(!isControlSessionToken(high));
    }

    // Constant-time compare is exact and case/length sensitive.
    CHECK(controlSessionTokensEqual(token, token));
    {
        std::string last = token;
        last[63] = last[63] == '0' ? '1' : '0';
        CHECK(!controlSessionTokensEqual(token, last));
        std::string first = token;
        first[0] = first[0] == '0' ? '1' : '0';
        CHECK(!controlSessionTokensEqual(token, first));
        std::string upper = token;
        for (char& c : upper) {
            if (c >= 'a' && c <= 'f') c = static_cast<char>(c - 'a' + 'A');
        }
        CHECK(!controlSessionTokensEqual(token, upper));
        CHECK(!controlSessionTokensEqual(token, token.substr(0, 63)));
        CHECK(!controlSessionTokensEqual(token.substr(0, 63), token));
        CHECK(!controlSessionTokensEqual(std::string_view(), token));
        CHECK(controlSessionTokensEqual(std::string_view(), std::string_view()));
    }

    // Wipe empties the token, is idempotent, and does not affect copies.
    {
        std::string value = generateControlSessionToken();
        const std::string copy = value;
        wipeControlSessionToken(value);
        CHECK(value.empty());
        CHECK(copy.size() == 64 && isControlSessionToken(copy));
        wipeControlSessionToken(value);
        CHECK(value.empty());
        std::string empty;
        wipeControlSessionToken(empty);
        CHECK(empty.empty());
    }

    std::puts("test_session_token: PASS");
    return 0;
}
