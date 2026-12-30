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

A third suite, `test_browser_e2e.py`, drives the same production test host through
Microsoft Edge (or another Chromium build) with Playwright. It covers the browser-only
layers the raw-TCP suites cannot: the Direct HTTPS waiting page, test-only acceptance
of the self-signed certificate, cookie handling and local approval reload, the `#cert`
fragment, the real SPA boot, legacy token surfaces, and the retired `/enroll` path
following the normal Direct gate.

From the repository root, in PowerShell:

```powershell
cmake -S windows -B "$env:LOCALAPPDATA\TailRemoteBuild-tailrtc\build-x64" -A x64 -DTAILREMOTE_BUILD_TESTS=ON -DTAILREMOTE_HTTP_TESTS=ON
cmake --build "$env:LOCALAPPDATA\TailRemoteBuild-tailrtc\build-x64" --config Release --target TailRemote tailremote-http-test test_host_access test_cli_access test_cli_commands test_peers_auth test_direct_network test_tls_identity test_tls_transport -j 4
python tests/windows/test_http_contract.py
python tests/windows/test_http_approval_contract.py
```

An alternate launcher is supported with `--host C:\absolute\path\tailremote-http-test.exe`.
The two raw-TCP suites require Python 3 and the existing Windows build dependencies;
no pip packages, browser, clipboard changes, capture sessions, or production port are
used. The browser E2E suite additionally requires Playwright and a Chromium-based
browser (see below).

`test_host_access` is the in-process C++ test for the approval gate and registry. Run it from
the same build (for example `ctest --test-dir "$env:LOCALAPPDATA\TailRemoteBuild-tailrtc\build-x64" -C Release -R test_host_access --output-on-failure`).
Run `test_cli_access`, `test_cli_commands`, `test_tls_identity`, and `test_tls_transport` the
same way (or run the full CTest suite) to cover the CLI device-add workflow, the remaining CLI
commands, the certificate profile/fingerprint and serial vectors, and the SChannel transport.
`test_peers_auth` covers Serve/Direct peer discovery under the approval gate, and
`test_direct_network` covers the approval-only Direct status/URL helpers. `test_peers_auth`
also pins that a request from the host's own tailnet IP follows the normal gate, claim, and
approved-device paths.

## Real-browser E2E (`test_browser_e2e.py`)

The suite starts `tailremote-http-test.exe` with per-test temporary Web/Transfer,
`local.key`, `access.json`, and Direct TLS directories, then uses Playwright to drive
Microsoft Edge (preinstalled on `windows-latest`) or another Chromium build. It accepts
the generated self-signed Direct certificate only in the explicitly configured test
browser context; a second context with normal verification must fail with a certificate
error. Approval is performed through the loopback local-admin API (`X-TailRemote-Local`
from the per-test key file), never by weakening the host's gate.

The browser checks cover:

- unapproved Direct navigation to `https://127.0.0.1:<port>/#cert=<sha256>` shows the
  server-rendered waiting page, pairing code, HttpOnly/Secure/SameSite=Lax long-lived
  `tr_device` cookie, and no SPA;
- the `#cert` fragment stays in `location.hash` and never appears in a browser HTTP
  request;
- local approval activates the already-issued cookie; the waiting page reloads into the
  real SPA served from `web/` (or the built `Web/` directory), which boots and can call
  `/api/status`, while `/api/access` and `/api/tls` remain 403 on Direct; a reload keeps
  the approved state;
- a pre-issued unattended `tr_device` cookie added to a fresh context loads the SPA
  directly without creating a pending request;
- legacy `?token=`, `tr_direct` cookie, `/T/<token>`, `/t/<token>`, and `/api/auth`
  surfaces do not authenticate;
- the retired `/enroll` path is no longer a special page: an unapproved Direct navigation
  gets the normal waiting page with a pairing code and pending request (no enrollment form
  or script), local approval activates the cookie, and the approved `/enroll` request falls
  through normal routing (404); the retired `/api/access/self-enroll/*` admin routes return
  404 and `/api/access` state has no `selfEnroll` object.

Tailscale Serve requests are covered in-process by `test_host_access`, which injects the
Serve authority and exercises the normal waiting page, claim, and approval flow for both
remote tailnet callers and the host's own tailnet IP. The browser suite drives the Direct
listener; `tailremote-http-test.exe` has no Tailscale Serve origin.

Local run from the repository root, in PowerShell:

```powershell
.\windows\build.ps1 -Architecture x64 -UnitTests -HttpTests
python -m pip install -r tests/windows/requirements-browser.txt
python tests/windows/test_browser_e2e.py `
  --host "$env:LOCALAPPDATA\TailRemoteBuild\build-x64\Release\tailremote-http-test.exe" `
  --web "$env:LOCALAPPDATA\TailRemoteBuild\build-x64\Release\Web"

# Alternate CTest-only build layout:
python tests/windows/test_browser_e2e.py --host "$env:LOCALAPPDATA\TailRemoteBuild-tailrtc\build-x64\Release\tailremote-http-test.exe"
```

`--browser msedge` is the default (Microsoft Edge is preinstalled on `windows-latest`).
Use `--browser chromium` after `python -m playwright install chromium`, or
`--browser chrome` for a local Chrome install. `--web` selects the Web assets directory
and defaults to the repository `web/` directory. `--headed` shows the browser for
debugging. A missing host executable, Web assets, Playwright, or browser fails the suite
with an explicit message; there is no skip path. The browser suite needs network access
only for `pip install` of the pinned `tests/windows/requirements-browser.txt`
(Playwright 1.66.1).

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
or registry, revocation), retired enrollment routes as ordinary paths, rejected legacy token paths
(`tr_direct`, `/T/`, `/t/`, `/api/auth`), revocation clearing devices, and pending cleanup when
Direct is disabled. The approval layer and URL/cookie/origin rules use the HTTPS Direct transport;
the suite pins the generated self-signed certificate in Python `ssl`, rejects plaintext and
untrusted verification, checks `#cert` fragments, `/api/tls` local-only access, and Secure cookie
attributes.

The Windows CI workflow runs `ctest` (which includes `test_host_access`, `test_cli_access`,
`test_cli_commands`, `test_peers_auth`, `test_direct_network`, `test_tls_identity`, and
`test_tls_transport`), then both raw-TCP Python suites with `--host <tailremote-http-test.exe>`,
then the browser E2E suite with Playwright and Microsoft Edge against the built
`Release\tailremote-http-test.exe` and `Release\Web` assets, and finally the Windows GUI
smoke/fuzzer (`tests/gui/windows_ui_smoke.ps1`) against the built
`Release\TailRemote.exe`. The browser and GUI steps fail explicitly when their
prerequisites are absent; neither is skipped. The GUI smoke opens real Win32 windows and
drives UIAutomation, so it needs an interactive desktop/window station; if the runner
session lacks one, that step fails rather than silently passing. Text assertions assume an
English (en-US) UI; control IDs, states, and request checks are locale-independent.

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
injected trusted-Serve proxy hook to exercise the normal Serve approval flow (including the
host's own tailnet IP), the retired enrollment paths, unattended add/revoke/limit/rollback,
and hash-only reload behavior without touching real Tailscale state.
