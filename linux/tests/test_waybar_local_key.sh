#!/usr/bin/env bash
# Verify the Waybar module uses the verified CLI status path and never exposes
# the local key through curl config/argv or an unverified 7443 query.
set -euo pipefail

waybar="${1:?usage: $0 <waybar-tailremote.sh>}"

fail() {
    printf 'FAIL: %s\n' "$*" >&2
    exit 1
}

# The module must not read/send the key itself or keep the old 7443 default.
if grep -Eq 'X-TailRemote-Local|local\.key|curl|TAILREMOTE_API_URL|127\.0\.0\.1:7443' "$waybar"; then
    fail "waybar script still contains direct local-key/curl/7443 transport"
fi
grep -q 'status --json' "$waybar" || fail "waybar script does not invoke the CLI JSON status path"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/cfg/tailremote"
cat > "$tmp/bin/tailremote" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$FAKE_ARGV_LOG"
env > "$FAKE_ENV_LOG"
if [[ "${FAKE_CLI_FAIL:-0}" == "1" ]]; then
    exit 1
fi
printf '{"connections":2,"url":"https://host.tailnet.ts.net:7443","name":"Host"}'
EOF
chmod +x "$tmp/bin/tailremote"
printf '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n' \
    > "$tmp/cfg/tailremote/local.key"

export PATH="$tmp/bin:$PATH"
export XDG_CONFIG_HOME="$tmp/cfg"
export FAKE_ARGV_LOG="$tmp/argv.log"
export FAKE_ENV_LOG="$tmp/env.log"
unset TAILREMOTE_CLI TAILREMOTE_API_URL || true

out="$(bash "$waybar")"
[[ "$out" == *'"class":"connected"'* ]] || fail "waybar did not report connected output: $out"
[[ "$out" == *'TailRemote (Host)'* ]] || fail "waybar did not use CLI status JSON: $out"
[[ "$(cat "$FAKE_ARGV_LOG")" == "status --json" ]] || fail "unexpected CLI argv: $(cat "$FAKE_ARGV_LOG")"
if grep -q '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef' \
        "$FAKE_ARGV_LOG" "$FAKE_ENV_LOG"; then
    fail "local key leaked through CLI argv/env"
fi

: > "$FAKE_ARGV_LOG"
out="$(FAKE_CLI_FAIL=1 bash "$waybar")"
[[ "$out" == *'"class":"offline"'* ]] || fail "waybar did not report offline on CLI failure: $out"
[[ "$(cat "$FAKE_ARGV_LOG")" == "status --json" ]] || fail "offline path did not use verified CLI status"

printf 'test_waybar_local_key: PASS\n'
