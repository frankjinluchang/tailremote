# Windows HTTP/1.1 contract baseline

This suite drives the real `tv::serve(test=true)` host and production routes through
Python's TCP sockets. Neither the Python suite nor the C++ launcher imports an HTTP
library. Each test owns a fresh process, OS-assigned loopback port, web fixtures,
transfer directory, in-memory Direct settings, private `access.json` registry, and approval state.
Direct fixture listeners are also bound to loopback; the Python suites use the real SChannel TLS
transport there (the in-process C++ approval test drives the same routes over a plaintext loopback
socket while still asserting HTTPS origins and Secure cookies). Occupied-port reservations use Windows
`SO_EXCLUSIVEADDRUSE` to forbid wildcard/specific-address sharing. The
launcher stops cooperatively over stdin. Only its own process may be killed on a
shutdown timeout. The installed TailRemote service is never controlled.

From the repository root, in PowerShell:

```powershell
cmake -S windows -B "$env:LOCALAPPDATA\TailRemoteBuild-tailrtc\build-x64" -A x64 -DTAILREMOTE_BUILD_TESTS=ON -DTAILREMOTE_HTTP_TESTS=ON
cmake --build "$env:LOCALAPPDATA\TailRemoteBuild-tailrtc\build-x64" --config Release --target TailRemote tailremote-http-test test_host_access test_cli_access test_peers_auth test_direct_network test_tls_identity test_tls_transport -j 4
python tests/windows/test_http_contract.py
python tests/windows/test_http_approval_contract.py
```

An alternate launcher is supported with `--host C:\absolute\path\tailremote-http-test.exe`.
The tests require Python 3 and the existing Windows build dependencies; no pip
packages, browser, clipboard changes, capture sessions, or production port are used.

`test_host_access` is the in-process C++ test for the approval gate and registry. Run it from
the same build (for example `ctest --test-dir "$env:LOCALAPPDATA\TailRemoteBuild-tailrtc\build-x64" -C Release -R test_host_access --output-on-failure`).
Run `test_cli_access`, `test_tls_identity`, and `test_tls_transport` the same way (or run the
full CTest suite) to cover the CLI device-add workflow, the certificate profile/fingerprint and
serial vectors, and the SChannel transport. `test_peers_auth` covers Serve/Direct peer discovery
under the approval gate, and `test_direct_network` covers the approval-only Direct status/URL
helpers.

## Coverage

The unittest cases cover fragmented and lowercase headers; sequential Keep-Alive including HEAD
stream alignment; Expect/Continue; small, empty, large fixed-length and chunked uploads with exact
byte verification; invalid chunks; FIN, RST, and chunked premature EOF cleanup after observing
real partial writes; large UTF-8 filename downloads; stalled downloads, independent connection
progress and file release; static MIME types, HEAD lengths and traversal; Host, Origin, forwarding
and Funnel checks; Direct approval-only behavior (pre-issued `tr_device`, waiting/401 markers,
pending cap, unknown/revoked cookies, per-device revocation, rejected legacy token paths),
file origin checks, configuration hot swap, rollback and disable; API size boundaries and
malformed JSON/framing; coalesced requests; and 20 concurrent mixed requests. Upload collision and
filename sanitization behavior is also checked.

The suite requires immediate final responses for rejected Expect requests and
connection closure after ambiguous framing or rejection with an unread body.
Unpadded fixed-length and chunked pipelines verify that prefetched bytes survive
request boundaries. The fixture uses a loopback Direct listener. It cannot exercise
the production SYSTEM tailscaled peer check.

The approval suite (`test_http_approval_contract.py`) covers the browser waiting/pairing page,
pre-issued `tr_device` cookie, local-key-only `/api/access` approval/deny/revoke, pending/denied
claims, per-IP request cap, hash-only `access.json`, unattended device administration (exact
201 response/cookie attributes, label/content-type/origin validation, no raw token in later state
or registry, revocation), self-enroll start/cancel without Serve, rejected legacy token paths
(`tr_direct`, `/T/`, `/t/`, `/api/auth`), revocation clearing devices, and pending cleanup when
Direct is disabled. The approval layer and URL/cookie/origin rules use the HTTPS Direct transport;
the suite pins the generated self-signed certificate in Python `ssl`, rejects plaintext and
untrusted verification, checks `#cert` fragments, `/api/tls` local-only access, and Secure cookie
attributes.

The Windows CI workflow runs `ctest` (which includes `test_host_access`, `test_cli_access`,
`test_peers_auth`, `test_direct_network`, `test_tls_identity`, and `test_tls_transport`) and then
both Python suites with `--host <tailremote-http-test.exe>`.

## Fixture hooks

`HostTestOptions` is ignored outside test mode. It overrides the local port and
web directory, reports the bound ephemeral port, isolates Transfer, and permits
in-memory `/api/direct` changes (normal test mode still forbids them). Transfer's
optional fixture directory bypasses Known Folders and stale production clipboard
file cleanup, and seeds the `known` token for a file named `文件 café.png` within
that directory. Normal construction preserves the existing behavior.

The HTTP launcher requires `TAILREMOTE_HTTP_TEST_ACCESS_FILE=<absolute path>` and refuses to start
without it; the per-test path keeps the registry away from ProgramData. Both Python contract suites
also set `TAILREMOTE_HTTP_TEST_TLS_DIR=<absolute path>` so the Direct listener's
`cert.der`/`key.pkcs8`/`meta.json` stay inside the per-test temporary directory instead of the
production data directory. `test_host_access` creates its own temporary registry and uses the
injected loopback-owner and live self-IP hooks to exercise `/enroll`, `/api/enroll/arm`,
`/api/enroll/exchange`, trusted-Serve classification, unattended add/revoke/limit/rollback, and
hash-only reload behavior without touching real Tailscale state.
