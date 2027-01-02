import AppKit
import Foundation
import XCTest
@testable import TailRemote

final class TSAccessTUNTests: XCTestCase {
    private var tempDir: URL!

    override func setUpWithError() throws {
        tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("TSAccessTUNTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        if let tempDir {
            try? FileManager.default.removeItem(at: tempDir)
        }
    }

    @MainActor
    private func makeHubState(
        directEnabled: Bool,
        shareTab: HubViewModel.ShareTab = .tailscale,
        accessLoaded: Bool = true,
        accessPending: [AccessPending] = [],
        accessDevices: [AccessDevice] = [],
        accessDenied: [AccessDeniedSource] = [],
        accessError: String? = nil,
        accessBusyID: String? = nil
    ) -> HubState {
        let tunError = TSAccess.AccessError.tunRequired.errorDescription
        return HubState(
            languageCode: "en",
            deviceName: "Test Mac",
            remoteURL: nil,
            networkError: tunError,
            displayError: nil,
            screenRecording: true,
            accessibility: true,
            launchAtLogin: false,
            lockScreenAccess: false,
            connections: 0,
            peers: [],
            incomingPeerIDs: [],
            connectingPeerIDs: [],
            wakingPeerIDs: [],
            peerWakeFeedback: [:],
            copiedPeerID: nil,
            discovering: false,
            discoveryError: tunError,
            copied: false,
            directEnabled: directEnabled,
            directPort: 7444,
            directInterfaces: [],
            selectedDirectAddress: "",
            directError: nil,
            directCopied: false,
            accessEnabled: true,
            accessLoaded: accessLoaded,
            accessPending: accessPending,
            accessDevices: accessDevices,
            accessDenied: accessDenied,
            accessMaxDevices: 64,
            accessError: accessError,
            accessBusyID: accessBusyID,
            shareTab: shareTab,
            aiCopiedTarget: nil,
            updaterState: .idle,
            appVersion: "2.1.0"
        )
    }

    private func statusJSON(
        backendState: String = "Running",
        tunField: String? = "\"TUN\": true",
        online: Bool = true,
        certDomains: [String] = ["mac.tailnet.ts.net"]
    ) -> Data {
        let tunFragment = tunField.map { ", \($0)" } ?? ""
        let certs = certDomains.map { "\"\($0)\"" }.joined(separator: ", ")
        let json = """
        {
          "BackendState": "\(backendState)"\(tunFragment),
          "Self": {
            "ID": "self-1",
            "DNSName": "mac.tailnet.ts.net.",
            "OS": "macOS",
            "Online": \(online ? "true" : "false"),
            "TailscaleIPs": ["100.64.0.1"]
          },
          "CertDomains": [\(certs)],
          "Peer": {}
        }
        """
        return Data(json.utf8)
    }

    private func makeScript(named name: String, body: String) throws -> String {
        let url = tempDir.appendingPathComponent(name)
        try Data(body.utf8).write(to: url)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: url.path)
        return url.path
    }

    func testValidateStatusRejectsUserspaceModeTUNFalse() {
        XCTAssertThrowsError(try TSAccess.validateStatus(data: statusJSON(tunField: "\"TUN\": false"))) { error in
            let accessError = error as? TSAccess.AccessError
            XCTAssertEqual(accessError, .tunRequired)
            XCTAssertEqual(accessError?.isTransient, false)
            XCTAssertTrue(error.localizedDescription.contains("TUN=false"))
            XCTAssertFalse(AITroubleshoot.isSimpleTailscalePrerequisite(error.localizedDescription))
        }
    }

    func testValidateStatusAcceptsTUNTrueAndOmittedOrNullTUN() throws {
        for tunField in ["\"TUN\": true", nil, "\"TUN\": null"] {
            let validated = try TSAccess.validateStatus(data: statusJSON(tunField: tunField))
            XCTAssertEqual(validated.url.absoluteString, "https://mac.tailnet.ts.net:\(TSAccess.remotePort)")
            XCTAssertEqual(validated.addresses, ["100.64.0.1"])
        }
    }

    func testValidateStatusOrderingPrecedenceWithTUNFalse() {
        XCTAssertThrowsError(try TSAccess.validateStatus(data: statusJSON(backendState: "Starting", tunField: "\"TUN\": false"))) { error in
            XCTAssertEqual(error as? TSAccess.AccessError, .reconnecting)
            XCTAssertTrue(TSAccess.isTransientError(error))
        }

        XCTAssertThrowsError(try TSAccess.validateStatus(data: statusJSON(backendState: "Stopped", tunField: "\"TUN\": false"))) { error in
            XCTAssertEqual(error.localizedDescription, "Connect to Tailscale.")
            XCTAssertFalse(TSAccess.isTransientError(error))
        }

        XCTAssertThrowsError(try TSAccess.validateStatus(data: statusJSON(tunField: "\"TUN\": false", online: false, certDomains: []))) { error in
            XCTAssertEqual(error as? TSAccess.AccessError, .tunRequired)
        }
    }

    func testConnectWithGraceDoesNotRetryTUNRequired() async {
        var attempts = 0
        var sleeps = 0

        do {
            _ = try await TSAccess.connectWithGrace(
                wasConnected: true,
                connect: {
                    attempts += 1
                    throw TSAccess.AccessError.tunRequired
                },
                sleep: { _ in
                    sleeps += 1
                }
            )
            XCTFail("Expected tunRequired error")
        } catch {
            XCTAssertEqual(error as? TSAccess.AccessError, .tunRequired)
        }

        XCTAssertEqual(attempts, 1)
        XCTAssertEqual(sleeps, 0)
    }

    func testConfigureAbortsBeforeServeWhenTUNFalseAndSucceedsWhenTUNTrue() throws {
        let logURL = tempDir.appendingPathComponent("calls.log")
        let statusFalse = String(decoding: statusJSON(tunField: "\"TUN\": false"), as: UTF8.self)
        let cliFalse = try makeScript(
            named: "ts-false",
            body: """
            #!/bin/sh
            echo "$@" >> "\(logURL.path)"
            if [ "$1" = "status" ]; then
              cat <<'EOF'
            \(statusFalse)
            EOF
              exit 0
            fi
            exit 1
            """
        )

        XCTAssertThrowsError(try TSAccess.configure(cli: cliFalse)) { error in
            XCTAssertEqual(error as? TSAccess.AccessError, .tunRequired)
        }
        let loggedCalls = try String(contentsOf: logURL, encoding: .utf8)
        XCTAssertEqual(loggedCalls.trimmingCharacters(in: .whitespacesAndNewlines), "status --json")

        let statusTrue = String(decoding: statusJSON(tunField: "\"TUN\": true"), as: UTF8.self)
        let serveJSON = """
        {
          "TCP": { "\(TSAccess.remotePort)": { "HTTPS": true } },
          "Web": {
            "mac.tailnet.ts.net:\(TSAccess.remotePort)": {
              "Handlers": { "/": { "Proxy": "\(TSAccess.localURL.absoluteString)" } }
            }
          }
        }
        """
        let cliTrue = try makeScript(
            named: "ts-true",
            body: """
            #!/bin/sh
            if [ "$1" = "status" ]; then
              cat <<'EOF'
            \(statusTrue)
            EOF
              exit 0
            fi
            if [ "$1" = "serve" ] && [ "$2" = "status" ]; then
              cat <<'EOF'
            \(serveJSON)
            EOF
              exit 0
            fi
            exit 1
            """
        )

        let access = try TSAccess.configure(cli: cliTrue)
        XCTAssertEqual(access.url.absoluteString, "https://mac.tailnet.ts.net:\(TSAccess.remotePort)")
    }

    @MainActor
    func testHubUIShowsConciseTUNErrorWithCopyForAIAndPreservesDirectNetworkReady() {
        _ = NSApplication.shared
        let model = HubViewModel(
            host: HostController(),
            onSyncTailnet: { $0() },
            onOpenPeer: { _ in },
            onPeersUpdated: { _ in },
            readRecent: { [:] }
        )
        let vc = HubViewController(model: model)
        _ = vc.view

        let lang = AppLanguage.shared
        let expectedSubtitle = lang.t("tailscale.tunRequired")

        func visibleLabels(in view: NSView) -> [String] {
            if view.isHidden { return [] }
            var out: [String] = []
            if let tf = view as? NSTextField, !tf.stringValue.isEmpty {
                out.append(tf.stringValue)
            }
            for child in view.subviews {
                out.append(contentsOf: visibleLabels(in: child))
            }
            return out
        }

        vc.render(makeHubState(directEnabled: false), force: true)
        XCTAssertEqual(vc.statusLabel.stringValue, lang.t("status.offline"))
        let tsLabels = visibleLabels(in: vc.tailscaleCard.view)
        XCTAssertTrue(tsLabels.contains(expectedSubtitle))
        XCTAssertTrue(tsLabels.contains(lang.t("ai.copy")))
        XCTAssertFalse(tsLabels.contains(lang.t("share.copyLink")))
        XCTAssertTrue(tsLabels.contains(lang.t("firewall.tailscale")))
        XCTAssertTrue(visibleLabels(in: vc.emptyCard).contains(expectedSubtitle))

        vc.render(makeHubState(directEnabled: true, shareTab: .direct), force: true)
        XCTAssertEqual(vc.statusLabel.stringValue, lang.t("status.ready"))
        XCTAssertTrue(visibleLabels(in: vc.directCard.view).contains(lang.t("firewall.direct")))
    }

    @MainActor
    func testHubUIFirewallNotesAndAccessCards() {
        _ = NSApplication.shared
        let model = HubViewModel(
            host: HostController(),
            onSyncTailnet: { $0() },
            onOpenPeer: { _ in },
            onPeersUpdated: { _ in },
            readRecent: { [:] }
        )
        let vc = HubViewController(model: model)
        _ = vc.view

        let lang = AppLanguage.shared
        let now = Date()
        let pending = AccessPending(
            id: "pending-1",
            code: "ABC123",
            name: "Browser Mac",
            platform: "macOS",
            transport: "serve",
            ip: "100.64.0.9",
            login: "owner@example.com",
            createdAt: now,
            expiresAt: now.addingTimeInterval(600)
        )
        let device = AccessDevice(
            id: "device-1",
            name: "Laptop",
            platform: "Linux",
            unattended: true,
            secure: true,
            transport: "direct",
            ip: "192.168.1.20",
            login: nil,
            createdAt: now,
            lastSeen: now,
            activeSessions: 2
        )
        let denied = [
            AccessDeniedSource(ip: "100.64.0.44", transport: .serve),
            AccessDeniedSource(ip: "192.168.1.77", transport: .direct)
        ]

        func visibleLabels(in view: NSView) -> [String] {
            if view.isHidden { return [] }
            var out: [String] = []
            if let tf = view as? NSTextField, !tf.stringValue.isEmpty {
                out.append(tf.stringValue)
            }
            for child in view.subviews {
                out.append(contentsOf: visibleLabels(in: child))
            }
            return out
        }

        vc.render(makeHubState(directEnabled: false, shareTab: .tailscale), force: true)
        XCTAssertTrue(visibleLabels(in: vc.tailscaleCard.view).contains(lang.t("firewall.tailscale")))

        vc.render(makeHubState(directEnabled: true, shareTab: .direct), force: true)
        XCTAssertTrue(visibleLabels(in: vc.directCard.view).contains(lang.t("firewall.direct")))

        vc.render(
            makeHubState(
                directEnabled: true,
                shareTab: .access,
                accessLoaded: true,
                accessPending: [pending],
                accessDevices: [device],
                accessDenied: denied
            ),
            force: true
        )
        XCTAssertTrue(vc.isAccessSectionVisible)
        XCTAssertEqual(vc.accessTabBtn.control.customAccessibilityLabel ?? "", "\(lang.t("access.title")) (1)")
        let labels = visibleLabels(in: vc.accessView.content)
        let joined = labels.joined(separator: "\n")
        XCTAssertTrue(labels.contains("ABC123"))
        XCTAssertTrue(labels.contains("Browser Mac"))
        XCTAssertTrue(joined.contains("macOS"))
        XCTAssertTrue(joined.contains("100.64.0.9"))
        XCTAssertTrue(joined.contains("192.168.1.20"))
        XCTAssertTrue(labels.contains(lang.t("access.approve")))
        XCTAssertFalse(labels.contains("Allow Once"))
        XCTAssertFalse(labels.contains("Always Trust"))
        XCTAssertTrue(labels.contains(lang.t("access.deny")))
        XCTAssertTrue(labels.contains(lang.t("access.revoke")))
        XCTAssertTrue(joined.contains(lang.t("access.unattended")))
        XCTAssertTrue(joined.contains(lang.t("access.sessions", ["count": "2"])))
        XCTAssertTrue(labels.contains(lang.t("access.deniedTitle")))
        XCTAssertTrue(labels.contains(lang.t("access.deniedInfo")))
        XCTAssertEqual(labels.filter { $0 == lang.t("access.deniedRemove") }.count, 2)
        XCTAssertTrue(labels.contains(lang.t("access.deniedTransportServe")))
        XCTAssertTrue(labels.contains(lang.t("access.deniedTransportDirect")))
        XCTAssertTrue(labels.contains("100.64.0.44"))
        XCTAssertTrue(labels.contains("192.168.1.77"))
        XCTAssertTrue(joined.contains("does not approve"))

        // Empty state and error state.
        vc.render(
            makeHubState(
                directEnabled: true,
                shareTab: .access,
                accessLoaded: true,
                accessError: "Device limit reached."
            ),
            force: true
        )
        let emptyLabels = visibleLabels(in: vc.accessView.content)
        XCTAssertTrue(emptyLabels.contains(lang.t("access.noPending")))
        XCTAssertTrue(emptyLabels.contains(lang.t("access.noDevices")))
        XCTAssertTrue(emptyLabels.contains(lang.t("access.noDenied")))
        XCTAssertTrue(emptyLabels.contains(lang.t("access.deniedInfo")))
        XCTAssertTrue(emptyLabels.contains("Device limit reached."))
    }

    @MainActor
    func testApprovalLabelsAreApproveOnlyAcrossLocales() {
        let codes = ["en", "zh-Hans", "zh-Hant", "ja", "ko", "de", "fr", "es", "pt"]
        let deniedKeys = [
            "access.deniedTitle",
            "access.noDenied",
            "access.deniedInfo",
            "access.deniedRemove",
            "access.deniedTransportServe",
            "access.deniedTransportDirect"
        ]
        for code in codes {
            let table = AppLanguage.strings[code] ?? [:]
            XCTAssertNotNil(table["access.approve"], code)
            XCTAssertNotNil(table["pair.approve"], code)
            XCTAssertNil(table["access.once"], code)
            XCTAssertNil(table["access.trust"], code)
            XCTAssertNil(table["pair.once"], code)
            XCTAssertNil(table["pair.trust"], code)
            for key in AppLanguage.pairKeys {
                XCTAssertNotNil(table[key], "\(code) missing \(key)")
            }
            XCTAssertTrue(table["pair.body"]?.contains("{ip}") ?? false, "\(code) pair.body ip")
            XCTAssertTrue(table["pair.body"]?.contains("{code}") ?? false, "\(code) pair.body code")
            for key in deniedKeys {
                XCTAssertNotNil(table[key], "\(code) missing \(key)")
                XCTAssertFalse(table[key]?.isEmpty ?? true, "\(code) empty \(key)")
            }
        }
        XCTAssertEqual(AppLanguage.strings["en"]?["access.approve"], "Approve")
        XCTAssertEqual(AppLanguage.strings["en"]?["pair.approve"], "Approve")
        XCTAssertEqual(AppLanguage.strings["en"]?["access.deniedTitle"], "Blocked sources")
        XCTAssertEqual(AppLanguage.strings["en"]?["access.deniedRemove"], "Remove")
        XCTAssertEqual(
            AppLanguage.strings["en"]?["access.deniedInfo"],
            "These sources were denied and are stored on disk until removed. Removing one only unblocks it so it can request access again; it does not approve it."
        )
        XCTAssertEqual(
            AppLanguage.strings["en"]?["pair.body"],
            "IP: {ip}\nPairing code: {code}\nDenying stores this IP on disk and blocks it until removed. Removing the block only lets the source ask again; it does not approve access."
        )
    }
}
