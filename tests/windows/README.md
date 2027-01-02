# Windows HTTP/1.1 contract baseline

This suite drives the real `tv::serve(test=true)` host and production routes through
Python's TCP sockets. Neither the Python suite nor the C++ launcher imports an HTTP
library. Each test owns a fresh process, OS-assigned loopback port, web fixtures,
transfer directory, data directory, in-memory Direct settings, and auth-rate-limit state.
The launcher starts a test-only loopback TCP-to-AF_UNIX proxy in front of the host's
`admin-<port>.sock` so the Python suite can exercise the admin channel without
AF_UNIX support in Python. Direct fixture listeners
are also bound to loopback. Occupied-port reservations use Windows
`SO_EXCLUSIVEADDRUSE` to forbid wildcard/specific-address sharing. The
launcher stops cooperatively over stdin. Only its own process may be killed on a
shutdown timeout. The installed TailRemote service is never controlled.

From the repository root, in PowerShell:

```powershell
cmake -S windows -B "$env:LOCALAPPDATA\TailRemoteBuild-tailrtc\build-x64" -A x64 -DTAILREMOTE_HTTP_TESTS=ON
cmake --build "$env:LOCALAPPDATA\TailRemoteBuild-tailrtc\build-x64" --config Release --target TailRemote tailremote-http-test -j 4
python tests/windows/test_http_contract.py
```

An alternate launcher is supported with `--host C:\absolute\path\tailremote-http-test.exe`.
The tests require Python 3 and the existing Windows build dependencies; no pip
packages, browser, clipboard changes, capture sessions, or production port are used.

## Coverage

The unittest cases cover fragmented and lowercase headers; sequential Keep-Alive
including HEAD stream alignment; Expect/Continue; small, empty, large fixed-length
and chunked uploads with exact byte verification; invalid chunks; FIN, RST, and
chunked premature EOF cleanup after observing real partial writes; large UTF-8
filename downloads; missing tokens; stalled downloads, independent connection
progress and file release; static MIME types, HEAD lengths and traversal; Host,
Origin, forwarding and Funnel checks; HTTPS-only Direct bootstrap (plaintext
rejection and TLS pinning), approval via pair-request/pair-result with persistent
cookies, denial and blocked-source persistence/listing/removal (including a malformed
deny store, capped load, serve-before-direct API order, and 404 for the denied-remove
path on both TCP listeners), credential login, cookie attributes, unattended
device provisioning, the AF_UNIX admin-channel-only `/api/access` API and TCP route
separation, rate limiting, configuration hot swap, rollback and disable; API size
boundaries and malformed
JSON/framing; coalesced requests; and 20 concurrent mixed requests. Upload
collision and filename sanitization behavior is also checked. The retired six-letter
code login, `/T/` and `/t/` links, shared Direct token and `rotateToken` behavior are
covered as negative cases only.

Fork.13 adds `test_session_token_and_control_gates`: the offer token and its
`Cache-Control: no-store` header, token non-disclosure in status and host logs,
local/admin versus remote session-ID exposure, missing/partial/wrong/
cross-grant/path-mismatch binding, controller-only versus own-session routes,
display-mode session binding, Serve and Direct wake, the retired
`/api/control-state`, local-only install, exact `gatedDenials`/counter deltas and
stale-token deletion. The admin-route separation test now asserts exactly the
four added transfer routes and still-denied admin paths. Positive functional
uploads run over the admin channel because this Python harness cannot establish
an RTC-connected holder; remote gated routes are covered by token/holder
negative cases, while the portable arbiter test covers the lease and holder
logic.

The suite requires immediate final responses for rejected Expect requests and
connection closure after ambiguous framing or rejection with an unread body.
Unpadded fixed-length and chunked pipelines verify that prefetched bytes survive
request boundaries. The fixture uses a loopback Direct listener. It cannot exercise
the production SYSTEM tailscaled peer check.

Additional Windows unit tests run under CTest: `test_control_arbiter` (exact
control frames, label sanitizer, lease/epoch/auto-grant, Take/Release/
disconnect, rate limits, SAS and host-action gates) and `test_session_token`
(64-hex token generation, validation, constant-time equality and zeroization),
added by fork.13; `test_direct_auth` (Direct
TLS-only gate, approval queue, persistent/deny/revoke plus legacy scope rejection,
credential exchange,
unattended cookie Max-Age, Serve gate, offer tokens and no-store, reload-required
and own-session token binding, stale-token deletion, retired `/api/control-state`),
`test_session_bitrate` (control-bound input and release of held input on
disconnect), `test_host_access` (v1 store is not
imported, v2 store, persisted deny-store round-trip, malformed-file tolerance,
64-entry cap, serve-before-direct denied order, TLS SAN/reissue and certificate content/expiry-triggered
renewal, local admin contract and limits, pending TTL/reap and undelivered-device
rollback, blocked-source list/remove contract), `test_cli_access`
(`tailremote access` argument parsing, code resolution, private cookie file,
exclusive create, rollback, no-secret JSON, and blocked-source list/remove with
API errors), `test_admin_socket` (AF_UNIX
listener lifecycle, private directory/socket ACL, override parent validation,
lock, stale recovery and identity-checked unlink, legacy key ownership/private
checks) and `test_afunix_http` (raw Winsock HTTP-over-AF_UNIX round trips,
UTF-8 conversion, header filtering, forced no-store, wildcard dot rejection,
override parent client validation and error mapping),
`test_peers_auth` (Serve approval
including a browser on the host itself, TLS-only Direct, and the default 5 s peer
TTL except for its explicit stale-refresh check), `test_updater_version` (fork
version ordering, feed policy, and error status with and without a cached
available version) and
`test_direct_network` (HTTPS origin-only Direct URLs and mDNS `scheme=https`).

There is no separate `test_http_approval_contract.py`, Playwright
`test_browser_e2e.py` or `requirements-browser.txt` in this tree; browser approval
coverage lives in `test_http_contract.py` and the Windows unit tests above, and the
native panel UI is covered by `tests/gui/windows_ui_smoke.ps1`.
The smoke script additionally cycles the footer through idle, available, error
with a cached update and error without one, checking tooltips, layout width, the
accent versus neutral refresh-circle fill and visible version text.

## Fixture hooks

`HostTestOptions` is ignored outside test mode. It overrides the local port,
web directory and data directory (`dataDirectory`), reports the bound ephemeral
port, isolates Transfer, and permits
in-memory `/api/direct` changes (normal test mode still forbids them). Transfer's
optional fixture directory bypasses Known Folders and stale production clipboard
file cleanup, and seeds the `known` token for a file named `文件 café.png` within
that directory. `serveProxy` enables the launcher's test-only loopback Serve
fixture. Normal construction preserves the existing behavior.
