import AppKit
import Darwin
import Foundation

enum TailRemoteCLI {
    private static let notRunningMsg = "TailRemote is not running. Run `tailremote start` first."

    static func shouldHandle(_ args: [String]) -> Bool {
        guard args.count >= 2 else { return false }
        let first = args[1]
        if ["--headless", "--daemon", "--ui-smoke", "--ui-fuzz"].contains(first) {
            return false
        }
        if first.hasPrefix("-psn_") || first.hasPrefix("-Apple") || first.hasPrefix("-NS") {
            return false
        }
        return true
    }

    static func activateExistingIfRunning() {
        let myPID = ProcessInfo.processInfo.processIdentifier
        let existing = NSRunningApplication
            .runningApplications(withBundleIdentifier: "com.reddawn.tailremote")
            .contains { $0.processIdentifier != myPID }
        guard existing else { return }
        let status = (try? runOpen(["-a", resolveAppBundleURL().path])) ?? 0
        exit(status)
    }

    static func run(_ args: [String]) -> Never {
        let cmd = args[1]
        let rest = Array(args.dropFirst(2))

        let code: Int32
        switch cmd {
        case "--version":
            print(Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "dev")
            code = 0
        case "help", "--help", "-h":
            printHelp()
            code = 0
        case "start":
            code = runStart(args: rest)
        case "stop":
            code = runStop()
        case "url":
            code = runURL()
        case "status":
            code = runStatus()
        case "update":
            code = runUpdate()
        case "display":
            code = runDisplay(args: rest)
        case "direct":
            code = runDirect(args: rest)
        case "access":
            code = runAccess(args: rest)
        case "tls":
            code = runTLS(args: rest)
        case "wake":
            code = runWake(args: rest)
        default:
            printHelp()
            code = 2
        }
        exit(code)
    }

    @inline(never)
    private static func printHelp() {
        puts("""
        TailRemote - Remote desktop over Tailscale

        Usage:
          tailremote                         Open the TailRemote desktop window
          tailremote start [--headless]      Launch host in background and wait until ready
          tailremote stop                    Stop the running TailRemote host
          tailremote status                  Show host status, URL, displays, and online peers
          tailremote url                     Print this device's HTTPS remote desktop URL
          tailremote update                  Check for updates and install if available
          tailremote display add --width W --height H [--hidpi]
                                             Create a virtual display
          tailremote display remove          Remove the virtual display
          tailremote direct on [--port N]    Enable Direct Network (LAN / VPN) listener
          tailremote direct off              Disable Direct Network listener
          tailremote access list             List pending approvals and approved devices
          tailremote access pending          List pending device approval requests
          tailremote access devices          List approved devices
          tailremote access approve <id|code> Approve a pending device request
          tailremote access deny <id|code>   Deny a pending device request
          tailremote access revoke <id>      Revoke an approved device and close its sessions
          tailremote access device add --label <text> --unattended --cookie-out <path>
                                             Create an unattended device cookie file (0600)
          tailremote access enroll [--cancel] [--open]
                                             Approve this host's browser for Tailscale Serve
          tailremote tls show                Show the Direct HTTPS certificate and fingerprint
          tailremote tls export <path>       Save the Direct HTTPS certificate (PEM, 0600)
          tailremote tls rotate              Rotate the Direct HTTPS certificate and restart its listener
          tailremote wake <peer|mac>         Send Wake-on-LAN packet to an offline peer or MAC
          tailremote --help                  Show this help message

        Troubleshooting & agent guide: https://tailremote.com/SKILL.md
        """)
    }

    // MARK: - Commands

    @inline(never)
    private static func runStart(args: [String]) -> Int32 {
        if let status = fetchStatus(), rawStr(status, "url") != nil {
            return emitStatus(status, includePeers: false)
        }

        let appURL = resolveAppBundleURL()
        do {
            _ = try runOpen(["-g", "-a", appURL.path, "--args", "--headless"])
        } catch {
            return fail("Could not launch TailRemote: " + error.localizedDescription)
        }

        var lastStatus: NSDictionary?
        for _ in 0..<60 {
            if let status = fetchStatus() {
                lastStatus = status
                if let url = rawStr(status, "url"), !url.isEmpty {
                    return emitStatus(status, includePeers: false)
                }
                if let err = rawStr(status, "networkError"), !err.isEmpty {
                    return emitStatus(status, includePeers: false)
                }
            }
            Thread.sleep(forTimeInterval: 0.25)
        }
        if let lastStatus {
            return emitStatus(lastStatus, includePeers: false)
        }
        return fail("Timed out waiting for TailRemote host on 127.0.0.1:\(TSAccess.localPort).")
    }

    @inline(never)
    private static func runStop() -> Int32 {
        let running = NSRunningApplication.runningApplications(withBundleIdentifier: "com.reddawn.tailremote")
        let myPID = ProcessInfo.processInfo.processIdentifier
        var stopped = 0
        for app in running where app.processIdentifier != myPID {
            if app.terminate() { stopped += 1 }
        }
        puts(stopped > 0 ? "Stopped TailRemote." : "TailRemote is not running.")
        return 0
    }

    @inline(never)
    private static func runURL() -> Int32 {
        guard let status = fetchStatus() else {
            return fail(notRunningMsg)
        }
        guard let url = rawStr(status, "url"), !url.isEmpty else {
            return fail(rawStr(status, "networkError") ?? "Tailscale HTTPS URL is not ready yet.")
        }
        out(url)
        return 0
    }

    @inline(never)
    private static func runStatus() -> Int32 {
        guard let status = fetchStatus() else {
            fputs("Status:   Not running\n", stderr)
            emitPeers(stream: stderr)
            fputs("\nAction required:\n  - TailRemote is not running. Run `tailremote start`.\n", stderr)
            return 1
        }
        return emitStatus(status, includePeers: true)
    }

    @inline(never)
    private static func runUpdate() -> Int32 {
        switch localRequest(method: "POST", path: "/api/update/check", body: nil, timeout: 15) {
        case .notRunning:
            return fail(notRunningMsg)
        case .transportError(let message):
            return fail(message)
        case .response(let code, let data):
            guard code == 200, let obj = parseJSON(data) else {
                return fail(extractError(data) ?? "Could not check for updates.")
            }
            if (obj["ok"] as? Bool) == false {
                return fail(str(obj, "error") ?? "Could not check for updates.")
            }
            let update = dictVal(obj, "update")
            let current = rawStr(update, "current") ?? ""
            let available = rawStr(update, "available") ?? ""
            let state = rawStr(update, "state") ?? "idle"
            if available.isEmpty || available == current || state == "idle" {
                if current.isEmpty {
                    puts("Up to date.")
                } else {
                    out("Up to date (" + current + ").")
                }
                return 0
            }

            switch localRequest(method: "POST", path: "/api/update/install", body: nil, timeout: 15) {
            case .notRunning:
                return fail(notRunningMsg)
            case .transportError(let message):
                return fail(message)
            case .response(let installCode, let installData):
                guard installCode == 200 else {
                    return fail(extractError(installData) ?? "Could not start update.")
                }
                out("Updating " + current + " -> " + available + "...")
                return 0
            }
        }
    }

    @inline(never)
    private static func discoverPeerLines() -> (lines: [String], error: String?) {
        do {
            let nodes = try TSAccess.peersSync()
            let peers = try PeerDiscovery.discoverSync(recent: [:], nodes: nodes)
            var byID: [String: TSAccess.Node] = [:]
            for n in nodes { byID[n.ID] = n }
            var lines: [String] = []
            for peer in peers {
                let node = byID[peer.id]
                let url = node?.url?.absoluteString ?? ""
                var meta = ""
                if let os = node?.OS, !os.isEmpty { appendMeta(&meta, os) }
                appendMeta(&meta, peer.available ? "online" : "offline")
                if peer.available {
                    let path = peer.networkPath ?? ""
                    let ms = peer.latencyMs.map { String($0) + "ms" } ?? ""
                    if !path.isEmpty && !ms.isEmpty {
                        appendMeta(&meta, path + " " + ms)
                    } else if !path.isEmpty {
                        appendMeta(&meta, path)
                    } else if !ms.isEmpty {
                        appendMeta(&meta, ms)
                    }
                }
                var summary = peer.name + " (" + meta + ")"
                if !url.isEmpty { summary += ": " + url }
                lines.append(summary)
            }
            return (lines, nil)
        } catch {
            return ([], error.localizedDescription)
        }
    }

    @inline(never)
    private static func runDisplay(args: [String]) -> Int32 {
        guard let action = args.first else {
            return failC("Usage: tailremote display add --width W --height H [--hidpi] | remove")
        }
        switch action {
        case "add":
            let width = intFlag("--width", in: args) ?? 1920
            let height = intFlag("--height", in: args) ?? 1080
            let hiDPI = args.contains("--hidpi")
            let json = "{\"width\":" + String(width) + ",\"height\":" + String(height)
                + ",\"hiDPI\":" + (hiDPI ? "true" : "false") + "}"
            let result = localRequest(method: "POST", path: "/api/displays", body: Data(json.utf8))
            guard case .response(let code, let data) = result, code == 200,
                  let obj = parseJSON(data) else {
                return failRequest(result, fallback: "Could not create virtual display.")
            }
            let w = optInt(obj, "width") ?? width
            let h = optInt(obj, "height") ?? height
            let pw = optInt(obj, "pixelWidth") ?? w
            let ph = optInt(obj, "pixelHeight") ?? h
            outKV("Display:  ", dims(w, h) + " (" + dims(pw, ph) + " px)")
            return 0

        case "remove":
            var virtualID: String?
            if let status = fetchStatus() {
                for d in dictsVal(status, "displays") where boolVal(d, "isVirtual") {
                    virtualID = rawStr(d, "id")
                    break
                }
            }
            guard let id = virtualID else {
                return failC("No virtual display is active.")
            }
            let result = localRequest(method: "DELETE", path: "/api/displays/" + id, body: nil)
            guard case .response(let code, _) = result, code == 200 else {
                return failRequest(result, fallback: "Could not remove virtual display.")
            }
            puts("Display:  removed")
            return 0

        default:
            return fail("Unknown display subcommand: " + action)
        }
    }

    @inline(never)
    private static func runDirect(args: [String]) -> Int32 {
        guard let action = args.first else {
            return failC("Usage: tailremote direct on [--port N] | off")
        }
        var setEnabled: Bool?
        var setPort: Int?
        let json: String
        switch action {
        case "on":
            setEnabled = true
            setPort = intFlag("--port", in: args)
            if let p = setPort {
                json = "{\"enabled\":true,\"port\":" + String(p) + "}"
            } else {
                json = "{\"enabled\":true}"
            }
        case "off":
            setEnabled = false
            json = "{\"enabled\":false}"
        default:
            return fail("Unknown direct subcommand: " + action)
        }

        let result = localRequest(method: "POST", path: "/api/direct", body: Data(json.utf8), timeout: 10)
        switch result {
        case .notRunning:
            var cfg = SettingsStore.loadDirectNetwork()
            if let enabled = setEnabled { cfg.enabled = enabled }
            if let port = setPort {
                guard DirectNetworkConfig.isValidPort(port) else {
                    return failC("Direct port must be between 1024 and 65535 (excluding 7443 and 17581).")
                }
                cfg.port = UInt16(port)
            }
            var identity: HostTLSIdentity?
            if cfg.enabled {
                guard let deviceID = SettingsStore.localDeviceID else {
                    return fail("Could not determine this host's device ID for the Direct HTTPS certificate.")
                }
                do {
                    identity = try HostTLSIdentity.ensure(
                        directory: SettingsStore.defaultTLSDirectory,
                        deviceID: deviceID,
                        tailscaleHostname: nil
                    )
                } catch {
                    return fail(error.localizedDescription)
                }
            }
            do {
                try SettingsStore.saveDirectNetwork(cfg)
            } catch {
                return fail(error.localizedDescription)
            }
            let certSHA256 = identity?.sha256
            let urls = DirectNetwork.interfaces().map {
                DirectNetwork.baseURL(
                    ip: $0.address,
                    port: cfg.port,
                    certSHA256: certSHA256
                )
            }
            let state = cfg.enabled ? "enabled" : "disabled"
            outKV("Direct:   ", state + " (port " + String(cfg.port) + "; starts on next `tailremote start`)")
            if let identity {
                printCertificate(
                    sha256: identity.sha256,
                    shortCode: identity.shortCode,
                    notAfterText: localCertificateDate(identity.notAfterISO8601),
                    certPath: identity.certURL.path,
                    subject: nil
                )
            }
            if cfg.enabled, !urls.isEmpty { printSectionC("URLs:", urls) }
            return 0
        case .transportError(let message):
            return fail(message)
        case .response(let code, let data):
            guard code == 200, let obj = parseJSON(data) else {
                return fail(extractError(data) ?? "Could not update Direct Network settings.")
            }
            let enabled = boolVal(obj, "enabled")
            let port = optInt(obj, "port") ?? Int(DirectNetworkConfig.defaultPort)
            let state = enabled ? "enabled" : "disabled"
            outKV("Direct:   ", state + " (port " + String(port) + ")")
            let urls = strsVal(obj, "urls")
            if enabled, !urls.isEmpty { printSectionC("URLs:", urls) }
            if enabled, let tls = dictVal(obj, "tls") {
                let certPath = fetchTLSInfo()?.certPath
                printCertificate(tls: tls, certPath: certPath, includeSubject: false)
            }
            return 0
        }
    }

    private static let accessUsageLine = "Usage: tailremote access list|pending|devices [--json] | approve <id|code> [--json] | deny <id|code> [--json] | revoke <id> [--json] | device add --label <text> --unattended --cookie-out <path> [--json] | enroll [--cancel] [--open] [--json]"

    private static func failAccess(code: Int, data: Data?, fallback: String) -> Int32 {
        var message = extractError(data) ?? fallback
        if code == 403 {
            message += " Run this command as the user running TailRemote (for example: sudo -u <host-user> tailremote access ...)."
        }
        return fail(message)
    }

    private static func emitJSONData(_ data: Data) -> Int32 {
        guard let text = String(data: data, encoding: .utf8), !text.isEmpty else {
            return fail("The host returned an invalid JSON response.")
        }
        out(text)
        return 0
    }

    private static func emitJSONObject(_ object: [String: Any]) -> Int32 {
        guard let encoded = try? JSONSerialization.data(withJSONObject: object, options: []),
              let text = String(data: encoded, encoding: .utf8) else {
            return fail("Could not encode JSON output.")
        }
        out(text)
        return 0
    }

    @inline(never)
    private static func runAccess(args: [String]) -> Int32 {
        guard let action = args.first else {
            return failC(accessUsageLine)
        }
        let rest = Array(args.dropFirst())
        switch action {
        case "list":
            return runAccessList(rest, mode: .all)
        case "pending":
            return runAccessList(rest, mode: .pending)
        case "devices":
            return runAccessList(rest, mode: .devices)
        case "approve":
            return runAccessDecision(rest, approve: true)
        case "deny":
            return runAccessDecision(rest, approve: false)
        case "revoke":
            return runAccessRevoke(rest)
        case "device":
            return runAccessDevice(rest)
        case "enroll":
            return runAccessEnroll(rest)
        default:
            return failC(accessUsageLine)
        }
    }

    private enum AccessListMode {
        case all, pending, devices
    }

    private static func parseJSONFlag(_ args: [String]) -> (json: Bool, positional: [String], valid: Bool) {
        var json = false
        var positional: [String] = []
        for arg in args {
            if arg == "--json" {
                json = true
            } else if arg.hasPrefix("-") {
                return (json, positional, false)
            } else {
                positional.append(arg)
            }
        }
        return (json, positional, true)
    }

    private static func runAccessList(_ args: [String], mode: AccessListMode) -> Int32 {
        let parsed = parseJSONFlag(args)
        guard parsed.valid, parsed.positional.isEmpty else {
            return failC(accessUsageLine)
        }
        switch localRequest(method: "GET", path: "/api/access", body: nil) {
        case .notRunning:
            return fail(notRunningMsg)
        case .transportError(let message):
            return fail(message)
        case .response(let code, let data):
            guard code == 200, let object = parseJSON(data) else {
                return failAccess(code: code, data: data, fallback: "Could not load device approvals.")
            }
            if parsed.json {
                switch mode {
                case .all:
                    return emitJSONData(data ?? Data())
                case .pending:
                    return emitJSONObject(["pending": object["pending"] ?? [Any]()])
                case .devices:
                    return emitJSONObject(["devices": object["devices"] ?? [Any]()])
                }
            }
            let pending = dictsVal(object, "pending")
            let devices = dictsVal(object, "devices")
            switch mode {
            case .all:
                printAccessPending(pending)
                printAccessDevices(devices)
                if let enroll = dictVal(object, "selfEnroll"), boolVal(enroll, "active") {
                    let expiresAt = intVal(enroll, "expiresAt")
                    out("This browser enrollment: active until " + String(expiresAt))
                }
            case .pending:
                printAccessPending(pending)
            case .devices:
                printAccessDevices(devices)
            }
            return 0
        }
    }

    private static func printAccessPending(_ pending: [NSDictionary]) {
        if pending.isEmpty {
            puts("Pending requests: none")
            return
        }
        puts("Pending requests:")
        for item in pending {
            let id = rawStr(item, "id") ?? ""
            let code = rawStr(item, "code") ?? ""
            let ip = rawStr(item, "ip") ?? ""
            let name = rawStr(item, "name") ?? ""
            let ua = rawStr(item, "userAgent") ?? ""
            var line = "  - " + code + "  id=" + id + "  ip=" + ip
            if !name.isEmpty { line += "  name=" + name }
            if !ua.isEmpty { line += "  ua=" + ua }
            out(line)
        }
    }

    private static func printAccessDevices(_ devices: [NSDictionary]) {
        if devices.isEmpty {
            puts("Approved devices: none")
            return
        }
        puts("Approved devices:")
        for item in devices {
            let id = rawStr(item, "id") ?? ""
            let name = rawStr(item, "name") ?? ""
            let ip = rawStr(item, "ip") ?? ""
            let sessions = intVal(item, "activeSessions")
            let lastSeen = optInt(item, "lastSeen") ?? 0
            var line = "  - id=" + id
            if !name.isEmpty { line += "  name=" + name }
            if boolVal(item, "unattended") { line += "  [unattended]" }
            line += "  ip=" + ip + "  sessions=" + String(sessions)
            line += lastSeen == 0 ? "  lastSeen=never" : "  lastSeen=" + String(lastSeen)
            out(line)
        }
    }

    private static func runAccessDecision(_ args: [String], approve: Bool) -> Int32 {
        let parsed = parseJSONFlag(args)
        guard parsed.valid, parsed.positional.count == 1 else {
            return failC(accessUsageLine)
        }
        let argument = parsed.positional[0].trimmingCharacters(in: .whitespacesAndNewlines)
        guard !argument.isEmpty else {
            return failC(accessUsageLine)
        }
        let state: NSDictionary
        switch localRequest(method: "GET", path: "/api/access", body: nil) {
        case .notRunning:
            return fail(notRunningMsg)
        case .transportError(let message):
            return fail(message)
        case .response(let code, let data):
            guard code == 200, let object = parseJSON(data) else {
                return failAccess(code: code, data: data, fallback: "Could not load device approvals.")
            }
            state = object
        }
        let pending = dictsVal(state, "pending")
        var resolvedID: String?
        if pending.contains(where: { (rawStr($0, "id") ?? "") == argument }) {
            resolvedID = argument
        } else {
            let upper = argument.uppercased()
            let matches = pending.filter { ((rawStr($0, "code") ?? "").uppercased()) == upper }
            if matches.count == 1 {
                resolvedID = rawStr(matches[0], "id")
            } else if matches.isEmpty {
                return fail("No pending request matches id or pairing code '" + argument + "'.")
            } else {
                return fail("Multiple pending requests match pairing code '" + argument + "'. Use the request id.")
            }
        }
        guard let pendingID = resolvedID, HostAccessCrypto.isValidIdentifier(pendingID) else {
            return fail("Could not resolve the pending request.")
        }
        let action = approve ? "approve" : "deny"
        let path = "/api/access/pending/" + pendingID + "/" + action
        switch localRequest(method: "POST", path: path, body: nil) {
        case .notRunning:
            return fail(notRunningMsg)
        case .transportError(let message):
            return fail(message)
        case .response(let code, let data):
            guard code == 200 else {
                return failAccess(code: code, data: data, fallback: "Could not update device approval.")
            }
            if parsed.json {
                return emitJSONData(data ?? Data())
            }
            out(approve ? "Approved device." : "Denied request.")
            return 0
        }
    }

    private static func runAccessRevoke(_ args: [String]) -> Int32 {
        let parsed = parseJSONFlag(args)
        guard parsed.valid, parsed.positional.count == 1 else {
            return failC(accessUsageLine)
        }
        let identifier = parsed.positional[0].trimmingCharacters(in: .whitespacesAndNewlines)
        guard HostAccessCrypto.isValidIdentifier(identifier) else {
            return fail("Invalid device id. Use the id shown by `tailremote access devices`.")
        }
        let path = "/api/access/devices/" + identifier + "/revoke"
        switch localRequest(method: "POST", path: path, body: nil) {
        case .notRunning:
            return fail(notRunningMsg)
        case .transportError(let message):
            return fail(message)
        case .response(let code, let data):
            guard code == 200 else {
                return failAccess(code: code, data: data, fallback: "Could not revoke the device.")
            }
            if parsed.json {
                return emitJSONData(data ?? Data())
            }
            let closed = optInt(data.flatMap { parseJSON($0) }, "sessionsClosed") ?? 0
            out("Revoked device. Closed " + String(closed) + " active session(s).")
            return 0
        }
    }

    private static func runAccessDevice(_ args: [String]) -> Int32 {
        guard let subcommand = args.first, subcommand == "add" else {
            return failC("Usage: tailremote access device add --label <text> --unattended --cookie-out <path> [--json]")
        }
        let rest = Array(args.dropFirst())
        var label: String?
        var cookieOut: String?
        var unattended = false
        var json = false
        var index = 0
        while index < rest.count {
            let arg = rest[index]
            if arg == "--unattended" {
                unattended = true
                index += 1
            } else if arg == "--json" {
                json = true
                index += 1
            } else if arg == "--label" || arg == "--cookie-out" {
                guard index + 1 < rest.count else {
                    return failC("Usage: tailremote access device add --label <text> --unattended --cookie-out <path> [--json]")
                }
                if arg == "--label" {
                    guard label == nil else { return fail("Specify --label only once.") }
                    label = rest[index + 1]
                } else {
                    guard cookieOut == nil else { return fail("Specify --cookie-out only once.") }
                    cookieOut = rest[index + 1]
                }
                index += 2
            } else {
                return fail("Unknown argument: " + arg)
            }
        }
        guard unattended else {
            return fail("`access device add` requires --unattended.")
        }
        guard let rawLabel = label, let normalizedLabel = HostAccessCrypto.normalizeUnattendedLabel(rawLabel) else {
            return fail("Enter a device label of 1 to 128 UTF-8 bytes without control characters.")
        }
        guard let cookiePath = cookieOut, !cookiePath.isEmpty, cookiePath != "-", !cookiePath.contains("\0") else {
            return fail("Provide a cookie output file path with --cookie-out (stdout is not supported).")
        }
        let fd = Darwin.open(cookiePath, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else {
            let reason = String(cString: strerror(errno))
            return fail("Could not create cookie file at " + cookiePath + ": " + reason + ". It must not already exist or be a symlink.")
        }
        var closed = false
        var unlinkOnExit = true
        defer {
            if !closed { _ = Darwin.close(fd) }
            if unlinkOnExit { _ = Darwin.unlink(cookiePath) }
        }
        guard Darwin.fchmod(fd, 0o600) == 0 else {
            return fail("Could not set cookie file permissions.")
        }
        guard let body = try? JSONSerialization.data(withJSONObject: [
            "label": normalizedLabel,
            "unattended": true
        ], options: []) else {
            return fail("Could not encode the device request.")
        }
        let result = localRequest(method: "POST", path: "/api/access/devices", body: body, timeout: 10)
        switch result {
        case .notRunning:
            return fail(notRunningMsg)
        case .transportError(let message):
            return fail(message)
        case .response(let code, let data):
            guard code == 201 else {
                return failAccess(code: code, data: data, fallback: "Could not create the unattended device.")
            }
            guard let object = parseJSON(data),
                  let cookie = dictVal(object, "cookie"),
                  let token = rawStr(cookie, "value"),
                  HostAccessCrypto.isValidToken(token),
                  let device = dictVal(object, "device"),
                  let deviceID = rawStr(device, "id"),
                  HostAccessCrypto.isValidIdentifier(deviceID) else {
                return fail("The device may have been created, but the host response could not be verified. Run `tailremote access devices` and revoke the newest device if needed.")
            }
            var line = Array("tr_device=".utf8) + Array(token.utf8) + [UInt8(0x0A)]
            defer {
                for i in line.indices { line[i] = 0 }
            }
            let writeOK = writeAll(fd, line) && Darwin.fsync(fd) == 0
            let closeOK = Darwin.close(fd) == 0
            closed = true
            guard writeOK, closeOK else {
                return fail("The device may have been created, but the cookie file could not be written. Run `tailremote access devices` and revoke " + deviceID + " if needed.")
            }
            unlinkOnExit = false
            if json {
                return emitJSONObject([
                    "ok": true,
                    "device": device,
                    "cookieOut": cookiePath
                ])
            }
            let name = rawStr(device, "name") ?? normalizedLabel
            out("Device added: " + deviceID + " (" + name + ")")
            out("Cookie file: " + cookiePath)
            out("Set the tr_device cookie for the host HTTPS origin(s); it is HttpOnly, Secure, SameSite=Lax, Path=/, Max-Age=31536000.")
            out("The cookie file is as sensitive as a password; do not commit or share it. Revoke with `tailremote access revoke " + deviceID + "`.")
            return 0
        }
    }

    private static func writeAll(_ fd: Int32, _ bytes: [UInt8]) -> Bool {
        var offset = 0
        while offset < bytes.count {
            let written = bytes.withUnsafeBytes { raw -> Int in
                guard let base = raw.baseAddress else { return 0 }
                return Darwin.write(fd, base.advanced(by: offset), bytes.count - offset)
            }
            if written < 0 {
                if errno == EINTR { continue }
                return false
            }
            if written == 0 { return false }
            offset += written
        }
        return true
    }

    private static func runAccessEnroll(_ args: [String]) -> Int32 {
        var cancel = false
        var open = false
        var json = false
        for arg in args {
            switch arg {
            case "--cancel": cancel = true
            case "--open": open = true
            case "--json": json = true
            default: return failC(accessUsageLine)
            }
        }
        if cancel && open {
            return fail("Use --cancel or --open, not both.")
        }
        let path = cancel ? "/api/access/self-enroll/cancel" : "/api/access/self-enroll/start"
        switch localRequest(method: "POST", path: path, body: nil, timeout: 10) {
        case .notRunning:
            return fail(notRunningMsg)
        case .transportError(let message):
            return fail(message)
        case .response(let code, let data):
            guard code == 200 else {
                return failAccess(code: code, data: data, fallback: "Could not update browser enrollment.")
            }
            if cancel {
                if json { return emitJSONData(data ?? Data()) }
                out("Enrollment canceled.")
                return 0
            }
            guard let object = parseJSON(data),
                  let rawURL = rawStr(object, "url"),
                  let url = HostAccessSelfSource.validLoopbackEnrollURL(rawURL),
                  let expiresAt = optInt(object, "expiresAt") else {
                return fail("The host returned an invalid enrollment response.")
            }
            if json {
                return emitJSONData(data ?? Data())
            }
            out("Open this URL in a browser on this host to approve this browser:")
            out(url.absoluteString)
            out("Expires at " + String(expiresAt) + ".")
            if open {
                do {
                    guard try runOpen([url.absoluteString]) == 0 else {
                        return fail("Could not open the enrollment page.")
                    }
                } catch {
                    return fail("Could not open the enrollment page: " + error.localizedDescription)
                }
            }
            return 0
        }
    }

    @inline(never)
    private static func runTLS(args: [String]) -> Int32 {
        guard let action = args.first else {
            return failC("Usage: tailremote tls show | export <path> | rotate")
        }
        switch action {
        case "show":
            guard let info = fetchTLSInfo() else {
                return fail(notRunningMsg)
            }
            printCertificate(
                tls: info.tls,
                certPath: info.certPath,
                includeSubject: true
            )
            if let issuer = str(info.tls, "issuer") {
                outKV("Issuer:      ", issuer)
            }
            return 0
        case "export":
            guard args.count >= 2, !args[1].isEmpty else {
                return failC("Usage: tailremote tls export <path>")
            }
            guard let info = fetchTLSInfo(), let pem = info.certPem, !pem.isEmpty else {
                return fail(notRunningMsg)
            }
            let target = URL(fileURLWithPath: args[1])
            do {
                try writeAtomicPrivateFile(Data(pem.utf8), to: target)
            } catch {
                return fail("Could not save certificate: " + error.localizedDescription)
            }
            out("Saved certificate to " + target.path)
            printCertificate(tls: info.tls, certPath: target.path, includeSubject: false)
            return 0
        case "rotate":
            switch localRequest(method: "POST", path: "/api/tls/rotate", body: nil, timeout: 15) {
            case .notRunning:
                return fail(notRunningMsg)
            case .transportError(let message):
                return fail(message)
            case .response(let code, let data):
                guard code == 200, let obj = parseJSON(data), let tls = dictVal(obj, "tls") else {
                    return fail(extractError(data) ?? "Could not rotate the Direct HTTPS certificate.")
                }
                out("Rotated Direct HTTPS certificate.")
                printCertificate(
                    tls: tls,
                    certPath: rawStr(obj, "certPath"),
                    includeSubject: false
                )
                return 0
            }
        default:
            return failC("Usage: tailremote tls show | export <path> | rotate")
        }
    }

    @inline(never)
    private static func runWake(args: [String]) -> Int32 {
        var target: String?
        var broadcastOverride: String?
        var i = 0
        while i < args.count {
            let arg = args[i]
            if arg == "--broadcast" {
                guard i + 1 < args.count else {
                    return failC("Missing IPv4 address after --broadcast.")
                }
                broadcastOverride = args[i + 1]
                i += 2
            } else if arg == "--help" || arg == "-h" {
                puts("Usage: tailremote wake <peer|mac> [--broadcast <ip>]")
                return 0
            } else if arg.hasPrefix("-") {
                return fail("Unknown flag: " + arg)
            } else if target == nil {
                target = arg
                i += 1
            } else {
                return fail("Unexpected argument: " + arg)
            }
        }
        guard let target, !target.isEmpty else {
            return failC("Usage: tailremote wake <peer|mac> [--broadcast <ip>]")
        }
        if let broadcastOverride, !WakeOnLAN.isValidBroadcastIPv4(broadcastOverride) {
            return fail("Invalid broadcast IPv4 address: " + broadcastOverride)
        }

        let cached = WakeOnLAN.findCachedPeer(matching: target)
        let targetInterfaces = WakeOnLAN.resolveInterfaces(for: target, cached: cached)
        let rawMAC = WakeOnLAN.normalizeMAC(target)
        let localName = Host.current().localizedName ?? "this Mac"

        if targetInterfaces.isEmpty {
            if let rawMAC {
                do {
                    try WakeOnLAN.sendMagicPacket(mac: rawMAC, broadcast: broadcastOverride)
                    out("Wake packet sent via " + localName + " (" + rawMAC + ").")
                    return 0
                } catch {
                    return fail(error.localizedDescription)
                }
            }
            return fail("No cached MAC address found for '" + target + "'. Run `tailremote status` while the peer is online first, or pass a MAC address (XX:XX:XX:XX:XX:XX).")
        }

        do {
            let localLANs = WakeOnLAN.activeLANInterfaces()
            let hasLocalMatch = targetInterfaces.contains {
                WakeOnLAN.matchesSubnet(interfaces: localLANs, subnet: $0.subnet, ip: $0.ip)
            }
            let onlinePeers = hasLocalMatch ? [] : ((try? PeerDiscovery.discoverSync(recent: [:])) ?? [])
            let wakeResult = try WakeOnLAN.wakeInterfaces(
                targetInterfaces,
                broadcastOverride: broadcastOverride,
                onlinePeers: onlinePeers,
                localDeviceName: localName,
                localLANs: localLANs
            )
            out("Wake packet sent via " + wakeResult.via + " (" + wakeResult.mac + ").")
            return 0
        } catch {
            return fail(error.localizedDescription)
        }
    }

    // MARK: - Helpers

    @inline(never)
    private static func emitStatus(_ status: NSDictionary, includePeers: Bool) -> Int32 {
        let screenRecording = boolVal(status, "screenRecording")
        let accessibility = boolVal(status, "accessibility")
        let url = rawStr(status, "url")
        let networkError = rawStr(status, "networkError")
        let displays = dictsVal(status, "displays")
        let direct = dictVal(status, "direct")
        let directEnabled = boolVal(direct, "enabled")
        let directURLs = strsVal(direct, "urls")
        let directPort = optInt(direct, "port") ?? Int(DirectNetworkConfig.defaultPort)
        let update = dictVal(status, "update")
        let version = rawStr(update, "current") ?? rawStr(update, "currentVersion")
        let availableVersion = rawStr(update, "available")

        var actions: [String] = []
        if !screenRecording {
            actions.append("Enable Screen Recording for TailRemote in System Settings -> Privacy & Security -> Screen Recording.")
        }
        if !accessibility {
            actions.append("Enable Accessibility for TailRemote in System Settings -> Privacy & Security -> Accessibility.")
        }
        let tailscaleReady = url?.isEmpty == false && networkError == nil
        let directReady = directEnabled && boolVal(direct, "listening") && !directURLs.isEmpty && direct?["error"] == nil
        if !tailscaleReady && !directReady {
            actions.append(rawStr(direct, "error") ?? networkError ?? "Connect Tailscale and enable HTTPS on your tailnet, or enable Direct Network (`tailremote direct on`).")
        }
        if displays.isEmpty {
            actions.append("No display detected. Run `tailremote display add --width 1920 --height 1080 --hidpi` to create a virtual display.")
        }

        let ready = actions.isEmpty
        let sessions = dictsVal(status, "sessions")
        var hints: [String] = []
        if !sessions.isEmpty {
            var hasRelay = false
            var relayedRegions: [String] = []
            for sess in sessions {
                guard let path = rawStr(sess, "networkPath"), path.hasPrefix("relay:") else { continue }
                hasRelay = true
                let region = String(path.dropFirst(6)).trimmingCharacters(in: .whitespacesAndNewlines)
                if !region.isEmpty && !relayedRegions.contains(region) {
                    relayedRegions.append(region)
                }
            }
            if hasRelay {
                relayedRegions = relayedRegions.insertionSorted(by: <)
                let derp = relayedRegions.isEmpty ? "DERP" : "DERP (" + relayedRegions.joined(separator: ", ") + ")"
                hints.append("Active session is relayed via " + derp + ". Run `tailscale netcheck` and check proxy bypass (Tailscale app, 100.64.0.0/10, fd7a:115c:a1e0::/48), IPv6, or router UPnP/NAT-PMP.")
            }
        }

        outKV("Device:   ", rawStr(status, "name") ?? "Mac")
        if let version, !version.isEmpty {
            if let availableVersion, !availableVersion.isEmpty, availableVersion != version {
                outKV("Version:  ", version + " (" + availableVersion + " available; run `tailremote update`)")
            } else {
                outKV("Version:  ", version)
            }
        }
        let osVer = ProcessInfo.processInfo.operatingSystemVersion
        let osStr = String(osVer.majorVersion) + "." + String(osVer.minorVersion) + "." + String(osVer.patchVersion)
        #if arch(arm64)
        let arch = "arm64"
        #elseif arch(x86_64)
        let arch = "x86_64"
        #else
        let arch = "unknown"
        #endif
        let codecList = strsVal(status, "codecs").joined(separator: ",")
        outKV("Host:     ", "macOS " + osStr + " (" + arch + "), codecs=" + (codecList.isEmpty ? "none" : codecList))
        puts(ready ? "Status:   Ready" : "Status:   Action required")
        outKV("URL:      ", url ?? "(unavailable)")
        if directEnabled {
            printSection("Direct:   enabled (port " + String(directPort) + ")", directURLs)
        } else {
            puts("Direct:   disabled")
        }
        if let tls = dictVal(direct, "tls") {
            let certPath = fetchTLSInfo()?.certPath
            printCertificate(tls: tls, certPath: certPath, includeSubject: false)
        }
        if displays.isEmpty {
            puts("Displays: none")
        } else {
            var lines: [String] = []
            for d in displays { lines.append(formatDisplayLine(d)) }
            printSectionC("Displays:", lines)
        }
        let connections = optInt(status, "connections") ?? 0
        if !sessions.isEmpty {
            var lines: [String] = []
            for s in sessions { lines.append(formatSessionLine(s)) }
            printSectionC("Sessions:", lines)
        } else if connections > 0 {
            outKV("Sessions: ", String(connections))
        } else {
            puts("Sessions: none")
        }
        if let lastErr = str(status, "lastSessionError") {
            outKV("LastError: ", lastErr)
        }
        if let dispErr = str(status, "displayError") {
            outKV("DisplayErr: ", dispErr)
        }
        if includePeers {
            emitPeers(stream: stdout)
        }
        if !actions.isEmpty { printSectionC("\nAction required:", actions) }
        if !hints.isEmpty { printSectionC("\nHints:", hints) }
        if !actions.isEmpty || !hints.isEmpty {
            puts("\nHelp:     https://tailremote.com/SKILL.md")
        }
        return 0
    }

    @inline(never)
    private static func emitPeers(stream: UnsafeMutablePointer<FILE>) {
        let peers = discoverPeerLines()
        if let error = peers.error, !error.isEmpty {
            writeLine("Peers:    unavailable (" + error + ")", stream)
        } else if peers.lines.isEmpty {
            fputs("Peers:    none\n", stream)
        } else {
            printSectionC("Peers:", peers.lines, stream: stream)
        }
    }

    @inline(never) private static func parseJSON(_ data: Data?) -> NSDictionary? {
        data.flatMap { (try? JSONSerialization.jsonObject(with: $0)) as? NSDictionary }
    }
    @inline(never) private static func val(_ dict: NSDictionary?, _ key: UnsafePointer<CChar>) -> Any? {
        dict?[String(cString: key)]
    }
    @inline(never) private static func rawStr(_ dict: NSDictionary?, _ key: UnsafePointer<CChar>) -> String? {
        val(dict, key) as? String
    }
    @inline(never) private static func str(_ dict: NSDictionary?, _ key: UnsafePointer<CChar>) -> String? {
        guard let raw = (val(dict, key) as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty else { return nil }
        return raw
    }
    @inline(never) private static func boolVal(_ dict: NSDictionary?, _ key: UnsafePointer<CChar>) -> Bool {
        (val(dict, key) as? Bool) == true
    }
    @inline(never) private static func optInt(_ dict: NSDictionary?, _ key: UnsafePointer<CChar>) -> Int? {
        val(dict, key) as? Int
    }
    @inline(never) private static func intVal(_ dict: NSDictionary?, _ key: UnsafePointer<CChar>) -> Int {
        let v = val(dict, key)
        if let i = v as? Int { return i }
        if let d = v as? Double { return Int(d.rounded()) }
        return 0
    }
    @inline(never) private static func dictVal(_ dict: NSDictionary?, _ key: UnsafePointer<CChar>) -> NSDictionary? {
        val(dict, key) as? NSDictionary
    }
    @inline(never) private static func dictsVal(_ dict: NSDictionary?, _ key: UnsafePointer<CChar>) -> [NSDictionary] {
        val(dict, key) as? [NSDictionary] ?? []
    }
    @inline(never) private static func strsVal(_ dict: NSDictionary?, _ key: UnsafePointer<CChar>) -> [String] {
        val(dict, key) as? [String] ?? []
    }
    @inline(never) private static func appendMeta(_ dst: inout String, _ part: String) {
        if !dst.isEmpty { dst += ", " }
        dst += part
    }
    @inline(never) private static func appendMetaC(_ dst: inout String, _ part: UnsafePointer<CChar>) {
        appendMeta(&dst, String(cString: part))
    }
    @inline(never) private static func dims(_ w: Int, _ h: Int) -> String {
        String(w) + "x" + String(h)
    }
    @inline(never) private static func writeLine(_ line: String, _ stream: UnsafeMutablePointer<FILE>) {
        fputs(line, stream)
        fputc(0x0A, stream)
    }
    @inline(never) private static func out(_ line: String) { writeLine(line, stdout) }
    @inline(never) private static func outKV(_ prefix: UnsafePointer<CChar>, _ value: String) {
        fputs(prefix, stdout)
        writeLine(value, stdout)
    }

    @inline(never)
    private static func printSection(_ header: String, _ items: [String], stream: UnsafeMutablePointer<FILE> = stdout) {
        writeLine(header, stream)
        for item in items {
            fputs("  - ", stream)
            writeLine(item, stream)
        }
    }

    @inline(never)
    private static func printSectionC(_ header: UnsafePointer<CChar>, _ items: [String], stream: UnsafeMutablePointer<FILE> = stdout) {
        fputs(header, stream)
        fputc(0x0A, stream)
        for item in items {
            fputs("  - ", stream)
            writeLine(item, stream)
        }
    }

    @inline(never)
    private static func localCertificateDate(_ iso8601: String?) -> String? {
        guard let iso8601, !iso8601.isEmpty else { return nil }
        let parser = ISO8601DateFormatter()
        parser.formatOptions = [.withInternetDateTime]
        guard let date = parser.date(from: iso8601) else { return iso8601 }
        let formatter = DateFormatter()
        formatter.dateStyle = .medium
        formatter.timeStyle = .short
        return formatter.string(from: date)
    }

    @inline(never)
    private static func printCertificate(
        sha256: String,
        shortCode: String?,
        notAfterText: String?,
        certPath: String?,
        subject: String?
    ) {
        guard let normalized = HostTLSFingerprint.normalizeSHA256(sha256) else { return }
        var detail = "self-signed; SHA-256 " + HostTLSFingerprint.display(normalized)
        if let shortCode, !shortCode.isEmpty {
            detail += "; code " + shortCode
        }
        if let notAfterText, !notAfterText.isEmpty {
            detail += "; valid until " + notAfterText
        }
        outKV("Certificate: ", detail)
        if let certPath, !certPath.isEmpty {
            outKV("CertPath:    ", certPath)
        }
        if let subject, !subject.isEmpty {
            outKV("Subject:     ", subject)
        }
    }

    @inline(never)
    private static func printCertificate(
        tls: NSDictionary,
        certPath: String?,
        includeSubject: Bool
    ) {
        guard let sha256 = rawStr(tls, "certSha256") ?? rawStr(tls, "sha256") else { return }
        printCertificate(
            sha256: sha256,
            shortCode: rawStr(tls, "shortCode"),
            notAfterText: localCertificateDate(rawStr(tls, "notAfter")),
            certPath: certPath,
            subject: includeSubject ? rawStr(tls, "subject") : nil
        )
    }

    @inline(never)
    private static func formatDisplayLine(_ display: NSDictionary) -> String {
        let name = str(display, "name") ?? str(display, "id") ?? "Display"
        let width = intVal(display, "width"), height = intVal(display, "height")
        let pixelWidth = intVal(display, "pixelWidth"), pixelHeight = intVal(display, "pixelHeight")
        let hz = intVal(display, "refreshRate")

        var meta = ""
        if width > 0 && height > 0 { appendMeta(&meta, dims(width, height)) }
        if pixelWidth > 0 && pixelHeight > 0 && (pixelWidth != width || pixelHeight != height) {
            appendMeta(&meta, dims(pixelWidth, pixelHeight) + " px")
        }
        if hz > 0 { appendMeta(&meta, String(hz) + "Hz") }
        if boolVal(display, "primary") { appendMetaC(&meta, "primary") }
        if boolVal(display, "isVirtual") { appendMetaC(&meta, "virtual") }
        if boolVal(display, "hdr") { appendMetaC(&meta, "HDR") }
        if let gpu = str(display, "gpu") { appendMeta(&meta, gpu) }
        return meta.isEmpty ? name : name + " (" + meta + ")"
    }

    @inline(never)
    private static func formatSessionLine(_ session: NSDictionary) -> String {
        let width = intVal(session, "width"), height = intVal(session, "height")
        let fps = intVal(session, "fps")
        let isDirect = boolVal(session, "direct")

        var meta = ""
        if width > 0 && height > 0 { appendMeta(&meta, dims(width, height)) }
        if fps > 0 { appendMeta(&meta, String(fps) + "fps") }
        if let enc = str(session, "encoder") ?? str(session, "codec") { appendMeta(&meta, enc) }
        if let path = str(session, "networkPath") { appendMeta(&meta, path) }
        else if isDirect { appendMetaC(&meta, "direct") }
        if let state = str(session, "connectionState") { appendMeta(&meta, state) }
        if let ice = str(session, "iceState"), ice != "connected" { appendMeta(&meta, "ice=" + ice) }
        if session["framesEncoded"] is NSNumber { appendMeta(&meta, "frames=" + String(intVal(session, "framesEncoded"))) }
        if !meta.isEmpty { return meta }
        return str(session, "id") ?? "active"
    }

    private enum LocalRequestResult {
        case response(Int, Data?)
        case notRunning
        case transportError(String)
    }

    @inline(never)
    private static func failRequest(_ result: LocalRequestResult, fallback: UnsafePointer<CChar>) -> Int32 {
        if case .transportError(let msg) = result { return fail(msg) }
        if case .response(_, let data) = result, let err = extractError(data) { return fail(err) }
        return failC(fallback)
    }

    @inline(never)
    private static func fetchStatus() -> NSDictionary? {
        guard case .response(let code, let data) = localRequest(method: "GET", path: "/api/status", body: nil),
              code == 200 else { return nil }
        return parseJSON(data)
    }

    private struct TLSInfo {
        let tls: NSDictionary
        let certPem: String?
        let certPath: String?
    }

    @inline(never)
    private static func fetchTLSInfo() -> TLSInfo? {
        guard case .response(let code, let data) = localRequest(method: "GET", path: "/api/tls", body: nil),
              code == 200,
              let obj = parseJSON(data),
              let tls = dictVal(obj, "tls") else { return nil }
        return TLSInfo(
            tls: tls,
            certPem: rawStr(obj, "certPem"),
            certPath: rawStr(obj, "certPath")
        )
    }

    @inline(never)
    private static func localRequest(method: UnsafePointer<CChar>, path: String, body: Data?, timeout: TimeInterval = 5) -> LocalRequestResult {
        let localOrigin = "http://127.0.0.1:\(TSAccess.localPort)"
        guard let url = URL(string: localOrigin + path) else { return .transportError("Invalid local API URL.") }
        let methodStr = String(cString: method)
        var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: timeout)
        req.httpMethod = methodStr
        if let localKey = LocalKeyStore.read() {
            req.setValue(localKey, forHTTPHeaderField: LocalKeyStore.headerName)
        }
        if methodStr != "GET" && methodStr != "HEAD" {
            req.setValue(localOrigin, forHTTPHeaderField: "Origin")
        }
        if let body {
            req.httpBody = body
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        let sem = DispatchSemaphore(value: 0)
        var result: LocalRequestResult = .transportError("Could not reach local TailRemote host.")
        URLSession.shared.dataTask(with: req) { data, response, error in
            if let http = response as? HTTPURLResponse {
                result = .response(http.statusCode, data)
            } else if let urlErr = error as? URLError, urlErr.code == .cannotConnectToHost {
                result = .notRunning
            } else {
                result = .transportError(error?.localizedDescription ?? "Could not reach local TailRemote host.")
            }
            sem.signal()
        }.resume()
        sem.wait()
        return result
    }

    @inline(never)
    private static func runOpen(_ arguments: [String]) throws -> Int32 {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/open")
        proc.arguments = arguments
        try proc.run()
        proc.waitUntilExit()
        return proc.terminationStatus
    }

    @inline(never)
    private static func resolveAppBundleURL() -> URL {
        if let exec = Bundle.main.executableURL?.resolvingSymlinksInPath() {
            let bundle = exec.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            if bundle.pathExtension == "app" {
                return bundle
            }
        }
        let bundleURL = Bundle.main.bundleURL.resolvingSymlinksInPath()
        if bundleURL.pathExtension == "app" {
            return bundleURL
        }
        let systemApp = URL(fileURLWithPath: "/Applications/TailRemote.app")
        if FileManager.default.fileExists(atPath: systemApp.path) {
            return systemApp
        }
        return FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Applications/TailRemote.app")
    }

    @inline(never)
    private static func intFlag(_ flag: UnsafePointer<CChar>, in args: [String]) -> Int? {
        guard let idx = args.firstIndex(of: String(cString: flag)), idx + 1 < args.count else { return nil }
        return Int(args[idx + 1])
    }

    @inline(never)
    private static func extractError(_ data: Data?) -> String? {
        rawStr(parseJSON(data), "error")
    }

    @inline(never)
    private static func fail(_ message: String) -> Int32 {
        fputs("Error: ", stderr)
        writeLine(message, stderr)
        return 1
    }

    @inline(never)
    private static func failC(_ message: UnsafePointer<CChar>) -> Int32 {
        fputs("Error: ", stderr)
        fputs(message, stderr)
        fputc(0x0A, stderr)
        return 1
    }
}
