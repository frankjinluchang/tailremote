# Multi-client viewing and input control

Fork.13 lets multiple approved viewers watch the same host at once and arbitrates which live session may control it. This page is the reference for the wire protocol, session-token binding, status fields, and upgrade compatibility. For the security limits of approving devices and granting control, see [SECURITY.md](../SECURITY.md); for build and test commands, see [DEVELOPMENT.md](DEVELOPMENT.md).

## Behavior

- **Sessions.** Linux, macOS, Windows, and Android hosts accept multiple approved viewers. Each successful `POST /api/offer` creates an independent session; a new browser profile no longer displaces desktop sessions by `clientId`, and tabs in one browser profile no longer claim control from each other through a BroadcastChannel. Session caps are unchanged: 8 on Linux and Windows, 4 on Android, and memory-bound on macOS. `clientId` is an unauthenticated diagnostic label; Android does not parse it.
- **Lease.** The host keeps one input-control lease keyed by host session ID, host-global across Serve and Direct. Its owner is the current controller. A viewer is granted control automatically only when it is RTC-connected, no lease exists, and no other live connected session exists. Later viewers are watch-only. Any live connected viewer may Take control; only the holder may Release it. A holder release, holder disconnect, or holder session end clears the lease with no automatic handover, so another live viewer must Take control. Revoking the device, stopping sharing where the host provides it, or turning off Android's remote-control switch also clears standing control.
- **Scope.** Control covers viewer input (including Linux stylus/pen frames and Android remote input), Windows Ctrl+Alt+Del, clipboard writes and paste, file uploads, drop-target changes, display mutations, remote wake over Serve, and Linux password unlock under the rules below. A change of holder stops accepting the previous holder's input and cancels held input before the new state is broadcast. Non-holder input is dropped and counted. Watch-only viewers still receive video and audio, can use the read-only APIs and downloads, and can manage their own session.
- **Viewer UI.** Control status and buttons exist only in the web viewer; there is no host control card or host Release action. The viewer shows `Connecting…` until a valid control state arrives, then `You have control`, `Watch-only: <label> is controlling`, or `No one is controlling`, with Take or Release as appropriate. The host operator ends access or control by revoking the device, stopping sharing where the host provides it, or turning off Android's remote-control switch.
- **Memory.** The lease, epoch, live-session registry, counters, and rate limits are in host memory and reset on host restart. The epoch starts at 0 and increments by exactly 1 on every accepted lease change: auto-grant, a Take that changes the holder, a holder Release, holder disconnect or session end, and a standing clear. It does not change on hello, an idempotent holder Take, a denied or rate-limited frame, or a non-holder Release.

## Control labels

The controller label comes from the approved device name captured when the session is created. Later device renames do not update an existing session's label. Labels are sanitized before being sent in control state or exposed in status:

- Decode strict UTF-8; invalid UTF-8 or any forbidden scalar rejects the whole label (it is never stripped down).
- Allowed whitespace is space and U+0009 TAB. Other control characters (U+0000, C0 except TAB, DEL, C1), all format characters including bidi and zero-width characters, and U+2028/U+2029 reject the label.
- Spaces and tabs are collapsed to single spaces, leading and trailing whitespace is trimmed, and the result is limited to 64 Unicode scalars and 128 UTF-8 bytes, counting scalars rather than UTF-16 units or graphemes. No Unicode normalization is applied.
- An empty or rejected label becomes the literal `Another viewer`.

A label is self-asserted display text, never authentication or proof of identity. The host sanitizes labels for state and status, and the web viewer renders them as text with its own defensive validation; it never treats a label as HTML.

## Data-channel protocol

Control messages travel on the WebRTC data channel labeled `input`. It must be ordered and reliable, with no `maxRetransmits` or `maxPacketLifeTime`, and is never the `mouse` channel. Each frame is one SCTP text message. Viewer-to-host control frames are ASCII; host-to-viewer JSON is UTF-8 text, never binary. Binary frames on `input` remain the input protocol, and existing text messages such as `request-keyframe`, `video-ready`, and `sas` keep their existing meaning. There is no length prefix, concatenation, or newline delimiter: one JSON object per text message.

### Viewer to host

Each control frame is exactly 32 ASCII bytes: the keyword left-justified and padded with ASCII spaces (`0x20`). No NUL, newline, or other trailing bytes are accepted.

| Action | Keyword | Padding | Frame expression |
| --- | --- | --- | --- |
| hello | `input-control-hello` (19 bytes) | 13 spaces | `'input-control-hello' + ' '.repeat(13)` |
| take | `input-control-take` (18 bytes) | 14 spaces | `'input-control-take' + ' '.repeat(14)` |
| release | `input-control-release` (21 bytes) | 11 spaces | `'input-control-release' + ' '.repeat(11)` |

The receiver accepts only a 32-byte payload equal to one of those three frames. It never trims, case-folds, or prefix-matches. An unpadded keyword is non-exact and ignored. Any other text on `input` longer than 32 bytes, or any text beginning `input-control-` that is not one of the three exact frames, increments `invalidControlFrames` and is ignored. Accepted legacy strings and non-control text of 32 bytes or fewer are ignored without that counter.

The viewer sends `hello` as its first control text when `input` opens and again on each RTC connected transition. The host answers every accepted hello with the current state, even before the connection is RTC-connected, and broadcasts the granted state at the connect transition. An existing holder's Take is an idempotent no-op. A non-holder Release is denied with `input-control-denied` and changes no state.

### Host to viewer

The two control messages are JSON text:

```json
{"type":"input-control-state","protocol":1,"epoch":7,"youControl":true,"controller":{"label":"Work laptop","sinceMs":1767225600000}}
{"type":"input-control-denied","protocol":1,"action":"sas","epoch":7}
```

- `input-control-state`: `type` and `protocol` are required; `protocol` is the integer `1`. `youControl` is `true` exactly for the current holder. `controller` is `null` when no one holds the lease, otherwise an object with exactly `label` (the sanitized holder label, identical for every recipient) and `sinceMs` (UTC Unix epoch milliseconds when the holder acquired the lease). No session or grant ID appears in state.
- `input-control-denied`: `action` is `sas` (a denied Windows Ctrl+Alt+Del request) or `release` (a denied non-holder Release); `epoch` is the current host epoch. There is no code, message, or other field. A denied message never changes the viewer's control state.
- Host-to-viewer JSON has no 32-byte cap. A valid state longer than 32 bytes is accepted; its size is bounded only by the fixed envelope plus JSON escaping of the label.
- State sends to one recipient are serialized in order. A pending (not started) state may be coalesced to the newest epoch, but an in-flight state is never reordered or skipped. A valid hello receives a unicast current state, and each accepted lease change broadcasts tailored state to every live connected session.
- A viewer resets its highest seen epoch on each new RTC/input connection. It applies only valid `protocol:1` state with `epoch >= highestSeen`; a lower epoch is discarded and an equal epoch is applied idempotently.

Rate limits apply per host-global and per session: hello at most once per 500 ms; take and release share one limit of once per 250 ms; denied output at most once per 1000 ms per session; remote wake at most once per 1000 ms per session. Excess hello, take, or release frames are ignored and counted; excess denied output is suppressed and counted. A rate-limited remote wake returns `429`. A `sas` denial also sends the existing binary `sas-result {ok:false}` for a session that has never sent hello, so an old viewer does not hang; SAS is never triggered for a non-holder.

## Session tokens and HTTP binding

`POST /api/offer` returns the existing `sessionID` and `sdp` plus `sessionToken`, in a response with `Cache-Control: no-store`. The token is 32 CSPRNG bytes (256 bits) rendered as 64 lowercase hex characters, independent of `sessionID`. The host keeps it per session, compares it in constant time, and clears it when the session closes; the viewer keeps it in memory only. No other endpoint, status, log, error, URL, history entry, or BroadcastChannel discloses it. Browser JavaScript cannot guarantee secure memory clearing, so dropping the reference on session end is best-effort zeroization.

Every gated HTTP host action and every `/api/sessions/{id}` request must carry both headers:

```http
X-TailRemote-Session: <sessionID>
X-TailRemote-Session-Token: <sessionToken>
```

Request validation runs in this order:

1. A local/admin channel bypasses token and lease checks.
2. The platform's existing authentication runs.
3. Binding: both headers are present, `X-TailRemote-Session` names a live session, the caller's grant owns that session, the token matches in constant time, and for `/api/sessions/{id}` the path id equals the header id.
4. For controller-only host actions, the bound session must be the current holder.
5. Remote wake applies its rate limit.
6. The handler runs.

Any binding failure returns HTTP 403 `{"error":"Reload the viewer to use this action.","code":"viewer-reload-required"}` before the holder check or any side effect, and increments `reloadRequiredDenials`. A valid own live session that is not the holder returns HTTP 403 `{"error":"You do not have control.","code":"control-required"}` on a controller-only host action, increments the matching `gatedDenials` key, and has no side effect. `/api/sessions/{id}` routes never return `control-required`; they require the token but work watch-only.

### Route matrix

| Category | Routes |
| --- | --- |
| Controller-only host actions | Linux, macOS, Windows: `POST /api/clipboard`, `POST /api/files/upload`, `GET /api/drop-target`, `POST /api/drop-target`, `POST /api/wake` (Serve only), `POST /api/displays`, `DELETE /api/displays/{id}`, `POST /api/displays/{id}/mode`; Linux also `POST /api/displays/virtual` and `POST /api/unlock` under the normal live-session gate. Android has none. |
| Own-session routes (token, watch-only allowed) | Linux, macOS, Windows: `GET /api/sessions/{id}/stats`, `POST /api/sessions/{id}/stream`, `POST /api/sessions/{id}/audio`, `POST /api/sessions/{id}/display`, `DELETE /api/sessions/{id}`. Android: `GET /api/sessions/{id}/stats`, `POST /api/sessions/{id}/audio`, `POST /api/sessions/{id}/stream`, `DELETE /api/sessions/{id}`. |
| Read-only tokenless GETs | `/api/status`, `/api/device`, `/api/peers`, `GET /api/displays`, `GET /api/displays/{id}/modes`, `GET /api/clipboard`, `GET /api/files/download`. Exceptions: `GET /api/drop-target` and `GET /api/sessions/{id}/stats` are gated. |
| Local/admin only | Admin routes remain local/admin-only. `POST /api/update/install` is never token-gated and is not reachable from Serve or Direct. Linux and macOS remote return 404; remote Windows returns 401 before authentication and 404 after; the admin channel returns 409 when `autoInstall=false`, no update is available, or (on Linux) automatic installation is unavailable on the system. |

Windows Ctrl+Alt+Del (`sas`) is a data-channel request, not an HTTP route; it is accepted only from the holder and a non-holder receives `input-control-denied` without a trigger. Android has no gated HTTP host actions: no unlock, clipboard, file upload, display, wake, or Windows Ctrl+Alt+Del action, and no update/install route or update UI. Its control state travels over the data channel and needs no token, but its offer still issues a token for own-session routes. Android's JNI callback receives only payload bytes, with no channel label or text/binary flag, so control text is classified by payload; unknown or oversized text on any channel can increment `invalidControlFrames` (non-control text of 32 bytes or fewer is ignored).

`GET` and `POST /api/drop-target` require a same-origin request before any probe or registration. GET accepts a matching `Origin` or `Sec-Fetch-Site: same-origin`; POST keeps the existing `Origin` guard. Local/admin exemptions require only the channel predicate and never headers, `X-Forwarded-For`, or `Origin`; the Linux AF_UNIX socket, macOS admin socket, and Windows AdminSocket bypass token and lease checks. Android has an in-process UI and no local HTTP admin channel. Remote admin-only routes stay local/admin-only.

`POST /api/wake` over a remote viewer is available only on Serve, with a controlling token-bound session. Direct callers keep their existing `403 Tailnet access required`. Remote `peer` selection is ignored; only local/admin callers may send `peer`. A watch-only or old-viewer request gets 403 and sends no WoL packet. Authenticated peer WoL relay is a follow-up.

## Linux pre-session unlock

`POST /api/unlock` is the single explicit exception to token and holder binding. It applies only when the Linux host is locked and can unlock (`sessionLocked && canUnlock`) and no live RTC-connected session exists. The request requires an approved `tr_sess` cookie and a same-origin `Origin` (or `Sec-Fetch-Site: same-origin`) and is exempt only on the local/admin channel. It creates no session, token, lease, epoch change, or auto-grant. The existing PAM password check, per-grant limit of five failures per 60 seconds, `unlock_busy` protection, and a fork.13 host-wide ceiling of 20 failures per 60 seconds still apply; passwords are never logged.

A successful unlock returns `200 {}` with `Cache-Control: no-store`, after which the viewer performs the normal `/api/offer`. While locked, `/api/offer` still returns 409 `session-locked` and creates no session or token. If `canUnlock` is false, the viewer shows the host-locked message and no form. Once any live RTC-connected session exists, or the host is unlocked, `/api/unlock` uses the normal token and holder gate: a watch-only session gets 403 `control-required`, and a missing or invalid token gets 403 `viewer-reload-required`. macOS, Windows, and Android have no unlock route. Linux local/admin status also exposes top-level `unlockAudit`; remote status omits it.

## Status and retired routes

Every host's `GET /api/status` adds top-level `inputControl` with this shape (zero counters shown; an unheld lease has `"controller": null`):

```json
{
  "epoch": 0,
  "controller": null,
  "counters": {
    "inputDroppedNotController": 0,
    "controlTakeovers": 0,
    "controlReleases": 0,
    "gatedDenials": {
      "unlock": 0,
      "wake": 0,
      "clipboard": 0,
      "upload": 0,
      "dropTarget": 0,
      "display": 0
    },
    "reloadRequiredDenials": 0,
    "invalidControlFrames": 0,
    "rateLimited": 0
  }
}
```

A held lease has `"controller": {"label": "<sanitized>", "sinceMs": <uint>}`. The six `gatedDenials` keys are always present, zero where the host has no such route. Counters are host-global, start at 0, only increase, and reset on host restart. Counter increments:

- `inputDroppedNotController`: each non-holder binary input frame and each non-holder `sas` request.
- `controlTakeovers`: each accepted Take that changes the holder, excluding auto-grant, holder no-op, and denied or rate-limited requests.
- `controlReleases`: each accepted holder Release.
- `gatedDenials`: each 403 `control-required` HTTP response, keyed by action (`unlock`, `wake`, `clipboard`, `upload`, `dropTarget`, or `display`).
- `reloadRequiredDenials`: each 403 `viewer-reload-required` response on a gated or `/api/sessions/{id}` route.
- `invalidControlFrames`: each rejected text frame described under data-channel protocol.
- `rateLimited`: each rate-limit event, including suppressed denied output and a remote wake 429.

`inputControl` contains no session or grant ID. Remote `/api/status` omits `sessions[].id` on all hosts; local/admin status on Linux, macOS, and Windows retains them. Android has no local HTTP status. The remote status never includes session tokens. `GET` and `POST /api/control-state` are retired with no admin replacement: admin and remote Linux/macOS return 404, while remote Windows returns 401 before authentication and 404 after. Unauthenticated peer probes treat the non-200 result as "not reverse-controlling"; authenticated reverse-control is a follow-up.

## Upgrade compatibility

| Viewer | Host | Behavior |
| --- | --- | --- |
| New | New | The viewer starts in `Connecting…`, sends hello when `input` opens, and uses protocol mode if valid state arrives within 1.5 s. It sends session headers on every gated and session route. |
| New | Old | No control state arrives within 1.5 s after `input` opens, so the viewer enters legacy mode: no control UI, existing input behavior, and no token gating because the old host does not implement it. Later control JSON is ignored. Token absence is never treated as a host-generation signal. |
| Old | New | The old page has no token or hello. Its gated and `/api/sessions/{id}` HTTP calls return 403 `viewer-reload-required`, except locked pre-session Linux unlock. Its data-channel input and Ctrl+Alt+Del work only while it is the holder. The host auto-grants it when it is the first/only connected viewer, but it has no control UI and loses input when another viewer Takes. Video, initial audio, read-only GETs, downloads, and host-to-viewer clipboard continue; the session ends on RTC disconnect. Reload the page. |
| Old | Old | Existing legacy behavior; reload after the host is upgraded. |

The 1.5 s legacy timer starts when the `input` channel opens, not at offer or RTC connect. If no valid state arrives, the viewer stays in legacy mode for that connection and ignores any later control JSON. Token presence or absence is never used to detect the host generation.

Read-only `GET` traffic remains tokenless, and old viewers can still call it. Gated 403 responses do not tear down the session or core video. Old viewers keep receiving RTC media and host-to-viewer clipboard updates; their `/stream` or audio-toggle 403s are handled by the viewer's existing reconnect or preference-reset paths rather than closing the session. Reloading the old page creates a new session with a fresh token.

The same-profile BroadcastChannel tab claim is removed. Separate tabs of one browser profile each open their own session and arbitrate control through the host; they are not retired by each other. Handling for `session-replaced` and `direction-switched` remains in the viewer for peer and reverse-control compatibility, not for multi-tab viewing.

## Limitations and follow-ups

- Any live connected viewer of an approved device can Take control. There is no per-viewer permission tier, per-Take host approval, or automatic handover, and labels are self-asserted and can be chosen by the viewer. Revoking the device, or stopping sharing where the host provides it, is the supported way to remove control.
- The control UI is viewer-only. The host has no control card, controller label display, or Release button.
- Windows has no independent Stop-sharing or allow-switch route. There, control is cleared by holder Release, holder disconnect or session end, device revocation (which closes sessions), or stopping the host; the memory-only lease also clears on restart.
- A gate is evaluated before the handler's side effect. A request that has already passed the gate may finish if control changes while the handler is running.
- Virtual-display auto-match needs a live session token and control. Selecting a virtual display at cold load, before the first offer, or while watch-only does not auto-match it; press **Match my screen** after gaining control. Adding a virtual display while already controlling still auto-matches.
- Remote wake is Serve-only and requires a controlling session; Direct returns 403 `Tailnet access required`, remote `peer` selection is ignored, and authenticated peer WoL relay is a follow-up.
- Android exposes no gated HTTP host actions (unlock, clipboard, file upload, display, or wake) and no Windows Ctrl+Alt+Del action; the lease gates its remote input only.
- `GET`/`POST /api/control-state` is retired, and the unauthenticated peer probes fail open because the endpoint is nonfunctional. Authenticated reverse-control is a follow-up.
- Old hosts do not enforce tokens or the lease, and old cached viewers must be reloaded for gated and session-route enforcement. Direct's self-signed certificate remains vulnerable to active on-path attackers if the user clicks through the browser warning; that is the existing TLS trust limit in [SECURITY.md](../SECURITY.md#security-model).
