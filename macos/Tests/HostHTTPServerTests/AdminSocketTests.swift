import Darwin
import Foundation
import XCTest
@testable import TailRemote

private func capturedAdminSocketError(
    _ operation: () throws -> Void,
    file: StaticString = #filePath,
    line: UInt = #line
) -> AdminSocketError? {
    do {
        try operation()
        XCTFail("expected an admin socket error", file: file, line: line)
        return nil
    } catch let error as AdminSocketError {
        return error
    } catch {
        XCTFail("unexpected error: \(error)", file: file, line: line)
        return nil
    }
}

private func capturedAdminHTTPError(
    _ operation: () throws -> AdminHTTPResponse,
    file: StaticString = #filePath,
    line: UInt = #line
) -> AdminHTTPError? {
    do {
        _ = try operation()
        XCTFail("expected an admin HTTP error", file: file, line: line)
        return nil
    } catch let error as AdminHTTPError {
        return error
    } catch {
        XCTFail("unexpected error: \(error)", file: file, line: line)
        return nil
    }
}

private func startExpectingError(
    _ server: UnixAdminServer,
    file: StaticString = #filePath,
    line: UInt = #line
) -> AdminSocketError? {
    capturedAdminSocketError({
        try server.start(handler: { _ in HostResponse.error("unexpected request", status: 500) })
    }, file: file, line: line)
}

/// Leaves a bound, listening AF_UNIX socket path behind without a live listener.
private func makeStaleUnixSocket(at path: String) throws {
    let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else { throw SocketFailure("socket") }
    defer { _ = Darwin.close(fd) }
    let bound = UnixSocketAddress.withSockaddr(path: path) { address, length in
        Darwin.bind(fd, address, length)
    }
    guard bound == 0 else { throw SocketFailure("bind") }
    guard Darwin.listen(fd, 1) == 0 else { throw SocketFailure("listen") }
}

private func tcpHTTPRequest(
    port: UInt16,
    path: String,
    method: String = "GET",
    headers: [String: String] = [:],
    body: Data = Data()
) throws -> WireResponse {
    let client = try TCPClient(port: port)
    defer { client.close() }
    var fields = headers
    if !fields.keys.contains(where: { $0.lowercased() == "host" }) {
        fields["Host"] = "127.0.0.1:\(port)"
    }
    if !fields.keys.contains(where: { $0.lowercased() == "content-length" }) {
        fields["Content-Length"] = String(body.count)
    }
    if !fields.keys.contains(where: { $0.lowercased() == "connection" }) {
        fields["Connection"] = "close"
    }
    let head = "\(method) \(path) HTTP/1.1\r\n"
        + fields.map { "\($0.key): \($0.value)\r\n" }.joined()
        + "\r\n"
    try client.write(head)
    if !body.isEmpty { try client.write(body) }
    return try client.response(head: method == "HEAD")
}

/// A one-request raw AF_UNIX responder used to exercise client framing.
private final class ScriptedUnixServer {
    private let fd: Int32
    private let path: String

    init(path: String, response: Data, holdSeconds: TimeInterval = 0) throws {
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw SocketFailure("socket") }
        let bound = UnixSocketAddress.withSockaddr(path: path) { address, length in
            Darwin.bind(fd, address, length)
        }
        guard bound == 0 else {
            _ = Darwin.close(fd)
            throw SocketFailure("bind")
        }
        guard Darwin.listen(fd, 1) == 0 else {
            _ = Darwin.close(fd)
            _ = Darwin.unlink(path)
            throw SocketFailure("listen")
        }
        self.fd = fd
        self.path = path
        DispatchQueue.global(qos: .userInitiated).async {
            let client = Darwin.accept(fd, nil, nil)
            guard client >= 0 else { return }
            var noSignal: Int32 = 1
            _ = setsockopt(
                client,
                SOL_SOCKET,
                SO_NOSIGPIPE,
                &noSignal,
                socklen_t(MemoryLayout<Int32>.size)
            )
            var buffer = [UInt8](repeating: 0, count: 8192)
            buffer.withUnsafeMutableBytes { raw in
                _ = Darwin.recv(client, raw.baseAddress, raw.count, 0)
            }
            if holdSeconds > 0 {
                Thread.sleep(forTimeInterval: holdSeconds)
            }
            response.withUnsafeBytes { raw in
                guard let base = raw.baseAddress else { return }
                var sent = 0
                while sent < raw.count {
                    let count = Darwin.send(client, base.advanced(by: sent), raw.count - sent, 0)
                    if count <= 0 { break }
                    sent += count
                }
            }
            _ = Darwin.close(client)
        }
    }

    func stop() {
        _ = Darwin.close(fd)
        _ = Darwin.unlink(path)
    }
}

final class AdminSocketTests: XCTestCase {
    func testAdminSocketLocationResolutionAndValidation() throws {
        let key = AdminSocketLocation.environmentKey
        let settings = URL(fileURLWithPath: "/tmp/tr-admin-settings-\(UUID().uuidString)/settings.json")
        let explicit = URL(fileURLWithPath: "/tmp/tr-admin-explicit/admin.sock")
        let environmentPath = "/tmp/tr-admin-env/admin.sock"

        let explicitResolution = try AdminSocketLocation.hostSocket(
            port: 1234,
            settings: settings,
            explicitOverride: explicit,
            environment: [key: environmentPath]
        )
        XCTAssertEqual(explicitResolution.url.path, explicit.path)
        XCTAssertFalse(explicitResolution.createDirectoryIfNeeded)

        let environmentResolution = try AdminSocketLocation.hostSocket(
            port: 1234,
            settings: settings,
            environment: [key: environmentPath]
        )
        XCTAssertEqual(environmentResolution.url.path, environmentPath)
        XCTAssertFalse(environmentResolution.createDirectoryIfNeeded)

        let defaultResolution = try AdminSocketLocation.hostSocket(
            port: 1234,
            settings: settings,
            environment: [:]
        )
        XCTAssertEqual(
            defaultResolution.url.path,
            settings.deletingLastPathComponent().appendingPathComponent("admin-1234.sock").path
        )
        XCTAssertTrue(defaultResolution.createDirectoryIfNeeded)

        let emptyEnvironmentResolution = try AdminSocketLocation.hostSocket(
            port: 1234,
            settings: settings,
            environment: [key: ""]
        )
        XCTAssertTrue(emptyEnvironmentResolution.createDirectoryIfNeeded)

        guard let relativeFailure = capturedAdminSocketError({
            _ = try AdminSocketLocation.hostSocket(
                port: 1234,
                settings: settings,
                environment: [key: "relative.sock"]
            )
        }) else { return }
        XCTAssertEqual(relativeFailure, .invalidPath("relative.sock"))

        let nonFile = try XCTUnwrap(URL(string: "http://example.com/admin.sock"))
        guard let explicitFailure = capturedAdminSocketError({
            _ = try AdminSocketLocation.hostSocket(
                port: 1234,
                settings: settings,
                explicitOverride: nonFile,
                environment: [:]
            )
        }) else { return }
        XCTAssertEqual(explicitFailure, .invalidPath(nonFile.absoluteString))

        let maximumLength = AdminSocketLocation.maximumPathBytes - 1
        let longestValidPath = "/" + String(repeating: "a", count: maximumLength - 1)
        let longest = try AdminSocketLocation.hostSocket(
            port: 1234,
            settings: settings,
            environment: [key: longestValidPath]
        )
        XCTAssertEqual(longest.url.path, longestValidPath)

        let tooLongPath = "/" + String(repeating: "a", count: maximumLength)
        guard let tooLongFailure = capturedAdminSocketError({
            _ = try AdminSocketLocation.hostSocket(
                port: 1234,
                settings: settings,
                environment: [key: tooLongPath]
            )
        }) else { return }
        XCTAssertEqual(tooLongFailure, .pathTooLong(AdminSocketLocation.maximumPathBytes))

        XCTAssertEqual(
            AdminSocketLocation.clientSocketPath(port: 1234, environment: [key: environmentPath]),
            environmentPath
        )
    }

    func testClientOverrideParentValidationAcceptsPrivateAndRejectsInsecureParents() throws {
        let key = AdminSocketLocation.environmentKey
        let endpoint = try AdminTestSupport.makeEndpoint()
        defer {
            _ = Darwin.chmod(endpoint.directory.path, 0o700)
            AdminTestSupport.remove(endpoint)
        }
        let socketPath = endpoint.url.path
        let override = [key: socketPath]

        // A 0700 parent owned by the current user is accepted, even though it
        // sits under the root-owned /tmp -> /private/tmp symlink.
        XCTAssertNoThrow(
            try AdminSocketLocation.validateClientOverride(socketPath: socketPath, environment: override)
        )
        // Default discovery is not governed by the override validator, even
        // when the path would be rejected as an override.
        XCTAssertNoThrow(
            try AdminSocketLocation.validateClientOverride(
                socketPath: "/private/tr-admin-default.sock",
                environment: [:]
            )
        )
        // An explicit path that is not the environment override is not
        // validated as an override.
        XCTAssertNoThrow(
            try AdminSocketLocation.validateClientOverride(
                socketPath: "/tmp/tr-admin-explicit-\(UUID().uuidString).sock",
                environment: override
            )
        )

        // A root-owned sticky ancestor such as /private/tmp is traversable.
        let stickyDir = URL(fileURLWithPath: "/private/tmp")
            .appendingPathComponent("tr-admin-sticky-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try FileManager.default.createDirectory(
            at: stickyDir,
            withIntermediateDirectories: false,
            attributes: [.posixPermissions: 0o700]
        )
        defer { try? FileManager.default.removeItem(at: stickyDir) }
        let stickySocketPath = stickyDir.appendingPathComponent("admin.sock").path
        XCTAssertNoThrow(
            try AdminSocketLocation.validateClientOverride(
                socketPath: stickySocketPath,
                environment: [key: stickySocketPath]
            )
        )

        let insecureModes: [mode_t] = [0o775, 0o777, 0o755]
        for mode in insecureModes {
            XCTAssertEqual(Darwin.chmod(endpoint.directory.path, mode), 0)
            let failure = capturedAdminSocketError({
                try AdminSocketLocation.validateClientOverride(socketPath: socketPath, environment: override)
            })
            _ = Darwin.chmod(endpoint.directory.path, 0o700)
            guard let failure else { return }
            guard case .insecureDirectory(let reason) = failure else {
                XCTFail("expected insecureDirectory for mode \(String(format: "%o", UInt32(mode))), got \(failure)")
                return
            }
            XCTAssertTrue(reason.contains("TAILREMOTE_ADMIN_SOCKET parent"), reason)
        }

        let link = endpoint.directory.appendingPathComponent("link")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: endpoint.directory)
        let linkSocketPath = link.appendingPathComponent("admin.sock").path
        let linkOverride = [key: linkSocketPath]
        let linkFailure = capturedAdminSocketError({
            try AdminSocketLocation.validateClientOverride(socketPath: linkSocketPath, environment: linkOverride)
        })
        if let linkFailure {
            guard case .insecureDirectory(let reason) = linkFailure else {
                XCTFail("expected insecureDirectory for symlink parent, got \(linkFailure)")
                return
            }
            XCTAssertTrue(reason.contains("not a real directory"), reason)
        }

        // A group/world-writable ancestor owned by the current user is
        // rejected even when the socket's immediate parent is private 0700.
        let ancestor = endpoint.directory.appendingPathComponent("ancestor")
        let privateChild = ancestor.appendingPathComponent("private")
        try FileManager.default.createDirectory(
            at: privateChild,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        XCTAssertEqual(Darwin.chmod(ancestor.path, 0o777), 0)
        XCTAssertEqual(Darwin.chmod(privateChild.path, 0o700), 0)
        let ancestorSocketPath = privateChild.appendingPathComponent("admin.sock").path
        let ancestorOverride = [key: ancestorSocketPath]
        let ancestorFailure = capturedAdminSocketError({
            try AdminSocketLocation.validateClientOverride(
                socketPath: ancestorSocketPath,
                environment: ancestorOverride
            )
        })
        if let ancestorFailure {
            guard case .insecureDirectory(let reason) = ancestorFailure else {
                XCTFail("expected insecureDirectory for writable ancestor, got \(ancestorFailure)")
                return
            }
            XCTAssertTrue(reason.contains("must not be group/world-writable"), reason)
        }

        // A system-owned parent (root, 0755) is rejected: not owned by the
        // current user (or, when run as root, not 0700).
        let systemSocketPath = "/private/tr-admin-\(UUID().uuidString.prefix(8)).sock"
        let systemFailure = capturedAdminSocketError({
            try AdminSocketLocation.validateClientOverride(
                socketPath: systemSocketPath,
                environment: [key: systemSocketPath]
            )
        })
        if let systemFailure {
            guard case .insecureDirectory(let reason) = systemFailure else {
                XCTFail("expected insecureDirectory for system parent, got \(systemFailure)")
                return
            }
            XCTAssertTrue(reason.contains("TAILREMOTE_ADMIN_SOCKET parent"), reason)
        }

        // Relative components fail closed before any connect attempt.
        let relativeFailure = capturedAdminSocketError({
            try AdminSocketLocation.validateClientOverride(
                socketPath: "/tmp/../tr-admin.sock",
                environment: [key: "/tmp/../tr-admin.sock"]
            )
        })
        if let relativeFailure {
            guard case .insecureDirectory(let reason) = relativeFailure else {
                XCTFail("expected insecureDirectory for relative components, got \(relativeFailure)")
                return
            }
            XCTAssertTrue(reason.contains("relative components"), reason)
        }
    }

    func testAdminHTTPClientRejectsInsecureOverrideBeforeConnect() throws {
        let key = AdminSocketLocation.environmentKey
        let endpoint = try AdminTestSupport.makeEndpoint()
        defer {
            _ = Darwin.chmod(endpoint.directory.path, 0o700)
            AdminTestSupport.remove(endpoint)
        }
        let socketPath = endpoint.url.path

        // A private override without a live socket still maps to the existing
        // "not running" error after validation passes.
        let missing = capturedAdminHTTPError({
            try AdminHTTPClient.request(
                method: "GET",
                path: "/api/status",
                timeout: 1,
                socketPath: socketPath,
                environment: [key: socketPath]
            )
        })
        if let missing {
            XCTAssertEqual(missing, .unavailable)
        }

        XCTAssertEqual(Darwin.chmod(endpoint.directory.path, 0o777), 0)
        let insecure = capturedAdminHTTPError({
            try AdminHTTPClient.request(
                method: "GET",
                path: "/api/status",
                timeout: 1,
                socketPath: socketPath,
                environment: [key: socketPath]
            )
        })
        if let insecure {
            guard case .insecureOverride(let reason) = insecure else {
                XCTFail("expected insecureOverride before connect, got \(insecure)")
                return
            }
            XCTAssertTrue(reason.contains("TAILREMOTE_ADMIN_SOCKET"), reason)
        }
    }

    func testAdminRouteAllowlistIsExact() {
        let allowed: [(String, String)] = [
            ("GET", "/api/status"),
            ("GET", "/api/peers"),
            ("GET", "/api/access"),
            ("GET", "/api/direct/credentials"),
            ("POST", "/api/direct"),
            ("POST", "/api/update/check"),
            ("POST", "/api/update/install"),
            ("POST", "/api/displays"),
            ("POST", "/api/wake"),
            ("POST", "/api/access/devices"),
            ("POST", "/api/access/denied/remove"),
            ("POST", "/api/access/pending/abc123/approve"),
            ("POST", "/api/access/pending/abc123/deny"),
            ("POST", "/api/access/devices/device-1/revoke"),
            ("POST", "/api/displays/display-1/mode"),
            ("DELETE", "/api/access/devices/device-1"),
            ("DELETE", "/api/direct/credentials/device-1"),
            ("DELETE", "/api/displays/display-1")
        ]
        for (method, path) in allowed {
            XCTAssertTrue(AdminRoutePolicy.allows(method: method, path: path), "\(method) \(path)")
        }

        let denied: [(String, String)] = [
            ("GET", "/"),
            ("GET", "api/status"),
            ("GET", "/api/status/"),
            ("GET", "/api/status//"),
            ("GET", "/api/status?x=1"),
            ("GET", "/api/status/extra"),
            ("POST", "/api/status"),
            ("HEAD", "/api/status"),
            ("GET", "/api/access/"),
            ("POST", "/api/access"),
            ("GET", "/api/access/devices"),
            ("GET", "/api/access/devices/device-1/revoke"),
            ("GET", "/api/access/denied/remove"),
            ("DELETE", "/api/access/denied/remove"),
            ("POST", "/api/access/denied/remove/"),
            ("POST", "/api/access/denied/remove/extra"),
            ("POST", "/api/access/devices//revoke"),
            ("POST", "/api/access/pending//approve"),
            ("POST", "/api/access/pending/abc123/unknown"),
            ("GET", "/api/access/pending/abc123/approve"),
            ("DELETE", "/api/access/devices"),
            ("DELETE", "/api/access/devices/"),
            ("DELETE", "/api/direct/credentials"),
            ("DELETE", "/api/direct/credentials/"),
            ("GET", "/api/direct"),
            ("POST", "/api/direct/credentials"),
            ("DELETE", "/api/displays"),
            ("DELETE", "/api/displays/"),
            ("GET", "/api/displays/display-1/mode"),
            ("POST", "/api/displays//mode"),
            ("POST", "/api/wake/"),
            ("GET", "/api/device"),
            ("POST", "/api/offer"),
            ("POST", "/api/auth"),
            ("POST", "/api/files/upload"),
            ("POST", "/api/clipboard"),
            ("GET", "/api/control-state"),
            ("POST", "/api/control-state"),
            ("POST", "/api/sessions"),
            ("GET", "/api/files/download?token=known")
        ]
        for (method, path) in denied {
            XCTAssertFalse(AdminRoutePolicy.allows(method: method, path: path), "\(method) \(path)")
        }

        XCTAssertTrue(AdminRoutePolicy.isAdminOnly(method: "GET", path: "/api/access"))
        XCTAssertTrue(AdminRoutePolicy.isAdminOnly(method: "POST", path: "/api/access/devices"))
        XCTAssertTrue(AdminRoutePolicy.isAdminOnly(method: "POST", path: "/api/access/denied/remove"))
        XCTAssertTrue(AdminRoutePolicy.isAdminOnly(method: "POST", path: "/api/direct"))
        XCTAssertTrue(AdminRoutePolicy.isAdminOnly(method: "GET", path: "/api/direct/credentials"))
        XCTAssertTrue(AdminRoutePolicy.isAdminOnly(method: "POST", path: "/api/update/check"))
        XCTAssertTrue(AdminRoutePolicy.isAdminOnly(method: "POST", path: "/api/update/install"))
        XCTAssertTrue(AdminRoutePolicy.isAdminOnly(method: "GET", path: "/api/control-state"))
        XCTAssertTrue(AdminRoutePolicy.isAdminOnly(method: "POST", path: "/api/control-state"))
        XCTAssertFalse(AdminRoutePolicy.isAdminOnly(method: "GET", path: "/api/status"))
        XCTAssertFalse(AdminRoutePolicy.isAdminOnly(method: "GET", path: "/api/accessibility"))
        XCTAssertFalse(AdminRoutePolicy.isAdminOnly(method: "GET", path: "/api/director"))
    }

    func testDefaultAdminSocketCreatesPrivateDirectoryAndCleanSocket() async throws {
        // Keep the default `admin-<port>.sock` under the 104-byte sun_path limit.
        let token = String(UUID().uuidString.replacingOccurrences(of: "-", with: "").prefix(8)).lowercased()
        let root = URL(fileURLWithPath: "/tmp/tr-admin-def-\(token)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let settings = root.appendingPathComponent("cfg/settings.json")
        let resolution = try AdminSocketLocation.hostSocket(
            port: 17581,
            settings: settings,
            environment: [:]
        )
        XCTAssertTrue(resolution.createDirectoryIfNeeded)
        let directory = resolution.url.deletingLastPathComponent()
        XCTAssertEqual(resolution.url.lastPathComponent, "admin-17581.sock")

        let server = UnixAdminServer(
            path: resolution.url.path,
            createPrivateDirectory: resolution.createDirectoryIfNeeded
        )
        do {
            try server.start(handler: { _ in HostResponse.error("unexpected request", status: 500) })

            var directoryInfo = stat()
            XCTAssertEqual(Darwin.lstat(directory.path, &directoryInfo), 0)
            XCTAssertEqual(directoryInfo.st_mode & S_IFMT, S_IFDIR)
            XCTAssertEqual(directoryInfo.st_uid, geteuid())
            XCTAssertEqual(directoryInfo.st_mode & 0o777, 0o700)

            var socketInfo = stat()
            XCTAssertEqual(Darwin.lstat(resolution.url.path, &socketInfo), 0)
            XCTAssertEqual(socketInfo.st_mode & S_IFMT, S_IFSOCK)
            XCTAssertEqual(socketInfo.st_uid, geteuid())
            XCTAssertEqual(socketInfo.st_mode & 0o777, 0o600)

            var lockInfo = stat()
            let lockURL = directory.appendingPathComponent("admin-17581.lock")
            XCTAssertEqual(Darwin.lstat(lockURL.path, &lockInfo), 0)
            XCTAssertEqual(lockInfo.st_mode & S_IFMT, S_IFREG)
            XCTAssertEqual(lockInfo.st_mode & 0o777, 0o600)

            let live = try AdminTestSupport.request(
                socketURL: resolution.url,
                method: "GET",
                path: "/api/status"
            )
            XCTAssertEqual(live.status, 500)

            await server.stop()
            XCTAssertFalse(FileManager.default.fileExists(atPath: resolution.url.path))
            XCTAssertTrue(FileManager.default.fileExists(atPath: directory.path))
        } catch {
            await server.stop()
            throw error
        }
    }

    func testStaleSocketIsReportedUnavailableThenRecoveredByStart() async throws {
        let endpoint = try AdminTestSupport.makeEndpoint()
        defer { AdminTestSupport.remove(endpoint) }
        try makeStaleUnixSocket(at: endpoint.url.path)
        var staleInfo = stat()
        XCTAssertEqual(Darwin.lstat(endpoint.url.path, &staleInfo), 0)
        XCTAssertEqual(staleInfo.st_mode & S_IFMT, S_IFSOCK)

        guard let failure = capturedAdminHTTPError({
            try AdminHTTPClient.request(
                method: "GET",
                path: "/api/status",
                timeout: 1,
                socketPath: endpoint.url.path
            )
        }) else { return }
        XCTAssertEqual(failure, .unavailable)

        let server = UnixAdminServer(path: endpoint.url.path)
        let handler: UnixAdminServer.Handler = { _ in
            (try? HostResponse.json(["ok": true])) ?? .error("json failure", status: 500)
        }
        do {
            try server.start(handler: handler)
            let response = try AdminTestSupport.request(
                socketURL: endpoint.url,
                method: "GET",
                path: "/api/status"
            )
            XCTAssertEqual(response.status, 200)
            XCTAssertEqual(response.json["ok"] as? Bool, true)
            await server.stop()
            XCTAssertFalse(FileManager.default.fileExists(atPath: endpoint.url.path))
        } catch {
            await server.stop()
            throw error
        }
    }

    func testUnsafeSocketPathsAndInsecureDirectoriesAreRejected() throws {
        let regularEndpoint = try AdminTestSupport.makeEndpoint()
        defer { AdminTestSupport.remove(regularEndpoint) }
        try Data("keep".utf8).write(to: regularEndpoint.url)
        guard let regularFailure = startExpectingError(UnixAdminServer(path: regularEndpoint.url.path)) else { return }
        if case .unsafeSocketPath = regularFailure {} else {
            XCTFail("expected unsafeSocketPath for regular file, got \(regularFailure)")
        }
        XCTAssertEqual(try Data(contentsOf: regularEndpoint.url), Data("keep".utf8))

        let symlinkEndpoint = try AdminTestSupport.makeEndpoint()
        defer { AdminTestSupport.remove(symlinkEndpoint) }
        let target = symlinkEndpoint.directory.appendingPathComponent("target.sock")
        try Data("target".utf8).write(to: target)
        try FileManager.default.createSymbolicLink(at: symlinkEndpoint.url, withDestinationURL: target)
        guard let symlinkFailure = startExpectingError(UnixAdminServer(path: symlinkEndpoint.url.path)) else { return }
        if case .unsafeSocketPath = symlinkFailure {} else {
            XCTFail("expected unsafeSocketPath for symlink, got \(symlinkFailure)")
        }
        var linkInfo = stat()
        XCTAssertEqual(Darwin.lstat(symlinkEndpoint.url.path, &linkInfo), 0)
        XCTAssertEqual(linkInfo.st_mode & S_IFMT, S_IFLNK)
        XCTAssertEqual(try Data(contentsOf: target), Data("target".utf8))

        let sharedDirectoryEndpoint = try AdminTestSupport.makeEndpoint()
        defer {
            _ = Darwin.chmod(sharedDirectoryEndpoint.directory.path, 0o700)
            AdminTestSupport.remove(sharedDirectoryEndpoint)
        }
        XCTAssertEqual(Darwin.chmod(sharedDirectoryEndpoint.directory.path, 0o755), 0)
        guard let directoryFailure = startExpectingError(
            UnixAdminServer(path: sharedDirectoryEndpoint.url.path)
        ) else { return }
        if case .insecureDirectory = directoryFailure {} else {
            XCTFail("expected insecureDirectory, got \(directoryFailure)")
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: sharedDirectoryEndpoint.url.path))

        let missingParent = "/tmp/tr-admin-missing-\(UUID().uuidString)/admin.sock"
        guard let missingFailure = startExpectingError(UnixAdminServer(path: missingParent)) else { return }
        if case .parentMissing = missingFailure {} else {
            XCTFail("expected parentMissing, got \(missingFailure)")
        }

        let longPath = "/tmp/" + String(repeating: "a", count: 100)
        guard let longFailure = startExpectingError(UnixAdminServer(path: longPath)) else { return }
        if case .pathTooLong = longFailure {} else {
            XCTFail("expected pathTooLong, got \(longFailure)")
        }
    }

    func testSecondServerOnLiveSocketFailsWithoutReplacingPath() async throws {
        let endpoint = try AdminTestSupport.makeEndpoint()
        defer { AdminTestSupport.remove(endpoint) }
        let first = UnixAdminServer(path: endpoint.url.path)
        let handler: UnixAdminServer.Handler = { _ in
            (try? HostResponse.json(["ok": true])) ?? .error("json failure", status: 500)
        }
        do {
            try first.start(handler: handler)
            let second = UnixAdminServer(path: endpoint.url.path)
            guard let failure = startExpectingError(second) else {
                await first.stop()
                return
            }
            if case .alreadyRunning = failure {} else {
                XCTFail("expected alreadyRunning, got \(failure)")
            }
            let live = try AdminTestSupport.request(
                socketURL: endpoint.url,
                method: "GET",
                path: "/api/status"
            )
            XCTAssertEqual(live.status, 200)
            await first.stop()
            XCTAssertFalse(FileManager.default.fileExists(atPath: endpoint.url.path))
        } catch {
            await first.stop()
            throw error
        }
    }

    func testStopOnlyUnlinksTheSocketItCreated() async throws {
        let endpoint = try AdminTestSupport.makeEndpoint()
        defer { AdminTestSupport.remove(endpoint) }
        let server = UnixAdminServer(path: endpoint.url.path)
        do {
            try server.start(handler: { _ in HostResponse.error("unexpected request", status: 500) })
            XCTAssertEqual(Darwin.unlink(endpoint.url.path), 0)
            try makeStaleUnixSocket(at: endpoint.url.path)
            var replacement = stat()
            XCTAssertEqual(Darwin.lstat(endpoint.url.path, &replacement), 0)
            XCTAssertEqual(replacement.st_mode & S_IFMT, S_IFSOCK)

            await server.stop()

            var after = stat()
            XCTAssertEqual(Darwin.lstat(endpoint.url.path, &after), 0)
            XCTAssertEqual(after.st_mode & S_IFMT, S_IFSOCK)
            XCTAssertEqual(after.st_dev, replacement.st_dev)
            XCTAssertEqual(after.st_ino, replacement.st_ino)
        } catch {
            await server.stop()
            throw error
        }
    }

    func testUnixAdminServerRejectsUnexpectedPeerUID() async throws {
        let endpoint = try AdminTestSupport.makeEndpoint()
        defer { AdminTestSupport.remove(endpoint) }
        let server = UnixAdminServer(
            path: endpoint.url.path,
            expectedPeerUID: geteuid() &+ 1,
            timeout: 2
        )
        do {
            try server.start(handler: { _ in HostResponse.error("unexpected request", status: 500) })
            guard let failure = capturedAdminHTTPError({
                try AdminHTTPClient.request(
                    method: "GET",
                    path: "/api/status",
                    timeout: 2,
                    socketPath: endpoint.url.path
                )
            }) else {
                await server.stop()
                return
            }
            switch failure {
            case .protocolError, .ioError:
                break
            default:
                XCTFail("expected the peer UID mismatch to close the connection, got \(failure)")
            }
            await server.stop()
            XCTAssertFalse(FileManager.default.fileExists(atPath: endpoint.url.path))
        } catch {
            await server.stop()
            throw error
        }
    }

    func testAdminHTTPClientRoundTripAndRequestValidation() async throws {
        let endpoint = try AdminTestSupport.makeEndpoint()
        defer { AdminTestSupport.remove(endpoint) }

        guard let missingFailure = capturedAdminHTTPError({
            try AdminHTTPClient.request(
                method: "GET",
                path: "/api/status",
                timeout: 1,
                socketPath: endpoint.url.path
            )
        }) else { return }
        XCTAssertEqual(missingFailure, .unavailable)

        let server = UnixAdminServer(path: endpoint.url.path)
        let handler: UnixAdminServer.Handler = { request in
            let body = (try? await request.readBodyData(maxBytes: 1024)) ?? Data()
            let payload: [String: Any] = [
                "method": request.method,
                "path": request.path,
                "query": request.query["x"] ?? "",
                "host": request.headers["host"] ?? "",
                "origin": request.headers["origin"] ?? "",
                "localKey": request.headers["x-tailremote-local"] ?? "",
                "body": String(decoding: body, as: UTF8.self),
                "uidMatches": (request.peerUID ?? 0) == geteuid()
            ]
            return (try? HostResponse.json(payload)) ?? .error("json failure", status: 500)
        }
        do {
            try server.start(handler: handler)
            let response = try AdminHTTPClient.request(
                method: "POST",
                path: "/api/status?x=1",
                body: Data("{\"a\":1}".utf8),
                timeout: 2,
                socketPath: endpoint.url.path,
                headers: ["X-Custom": "yes"]
            )
            XCTAssertEqual(response.status, 200)
            XCTAssertEqual(response.headers["content-type"], "application/json")
            let object = try JSONSerialization.jsonObject(with: response.body)
            let json = try XCTUnwrap(object as? [String: Any])
            XCTAssertEqual(json["method"] as? String, "POST")
            XCTAssertEqual(json["path"] as? String, "/api/status")
            XCTAssertEqual(json["query"] as? String, "1")
            XCTAssertEqual(json["host"] as? String, "localhost")
            XCTAssertEqual(json["origin"] as? String, "")
            XCTAssertEqual(json["localKey"] as? String, "")
            XCTAssertEqual(json["body"] as? String, "{\"a\":1}")
            XCTAssertEqual(json["uidMatches"] as? Bool, true)

            guard let methodFailure = capturedAdminHTTPError({
                try AdminHTTPClient.request(
                    method: "GE T",
                    path: "/api/status",
                    socketPath: endpoint.url.path
                )
            }) else {
                await server.stop()
                return
            }
            if case .invalidRequest = methodFailure {} else {
                XCTFail("expected invalidRequest, got \(methodFailure)")
            }

            guard let pathFailure = capturedAdminHTTPError({
                try AdminHTTPClient.request(
                    method: "GET",
                    path: "api/status",
                    socketPath: endpoint.url.path
                )
            }) else {
                await server.stop()
                return
            }
            if case .invalidRequest = pathFailure {} else {
                XCTFail("expected invalidRequest, got \(pathFailure)")
            }

            guard let relativeSocketFailure = capturedAdminHTTPError({
                try AdminHTTPClient.request(
                    method: "GET",
                    path: "/api/status",
                    socketPath: "relative.sock"
                )
            }) else {
                await server.stop()
                return
            }
            if case .invalidPath = relativeSocketFailure {} else {
                XCTFail("expected invalidPath, got \(relativeSocketFailure)")
            }

            await server.stop()
            XCTAssertFalse(FileManager.default.fileExists(atPath: endpoint.url.path))
            guard let stoppedFailure = capturedAdminHTTPError({
                try AdminHTTPClient.request(
                    method: "GET",
                    path: "/api/status",
                    timeout: 1,
                    socketPath: endpoint.url.path
                )
            }) else { return }
            XCTAssertEqual(stoppedFailure, .unavailable)
        } catch {
            await server.stop()
            throw error
        }
    }

    func testAdminHTTPClientDecodesChunkedAndCloseDelimitedResponsesAndTimesOut() throws {
        let endpoint = try AdminTestSupport.makeEndpoint()
        defer { AdminTestSupport.remove(endpoint) }

        let chunkedPath = endpoint.directory.appendingPathComponent("chunked.sock").path
        let chunked = try ScriptedUnixServer(
            path: chunkedPath,
            response: Data(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n".utf8
            )
        )
        defer { chunked.stop() }
        let chunkedResponse = try AdminHTTPClient.request(
            method: "GET",
            path: "/api/status",
            timeout: 2,
            socketPath: chunkedPath
        )
        XCTAssertEqual(chunkedResponse.status, 200)
        XCTAssertEqual(chunkedResponse.headers["content-type"], "text/plain")
        XCTAssertEqual(String(decoding: chunkedResponse.body, as: UTF8.self), "hello world")

        let closePath = endpoint.directory.appendingPathComponent("close.sock").path
        let closeDelimited = try ScriptedUnixServer(
            path: closePath,
            response: Data("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nclose-body".utf8)
        )
        defer { closeDelimited.stop() }
        let closeResponse = try AdminHTTPClient.request(
            method: "GET",
            path: "/api/status",
            timeout: 2,
            socketPath: closePath
        )
        XCTAssertEqual(closeResponse.status, 200)
        XCTAssertEqual(String(decoding: closeResponse.body, as: UTF8.self), "close-body")

        let timeoutPath = endpoint.directory.appendingPathComponent("timeout.sock").path
        let slow = try ScriptedUnixServer(
            path: timeoutPath,
            response: Data(),
            holdSeconds: 0.6
        )
        defer { slow.stop() }
        guard let failure = capturedAdminHTTPError({
            try AdminHTTPClient.request(
                method: "GET",
                path: "/api/status",
                timeout: 0.2,
                socketPath: timeoutPath
            )
        }) else { return }
        if case .timeout = failure {} else {
            XCTFail("expected timeout, got \(failure)")
        }
    }

    func testServeAuthenticationIgnoresRetiredLocalKeyAndRejectsAdminRoutes() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("TailRemote-serve-retired-key-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }
        let webRoot = root.appendingPathComponent("Web")
        try FileManager.default.createDirectory(at: webRoot, withIntermediateDirectories: true)
        try Data("<!doctype html><title>serve</title>".utf8).write(to: webRoot.appendingPathComponent("index.html"))
        let endpoint = try AdminTestSupport.makeEndpoint()
        defer { AdminTestSupport.remove(endpoint) }
        let server = HostHTTPServer(
            webRoot: webRoot,
            port: 0,
            handler: { req in try .json(["local": req.local]) },
            createUpload: { _, _, _, _, _, _ in throw SocketFailure("unused") },
            downloadLookup: { _ in nil },
            tailscaleProxyVerifier: { _, _, _ in true },
            adminSocketURL: endpoint.url,
            settings: root.appendingPathComponent("settings.json")
        )
        let task = Task { try await server.run() }
        do {
            try await server.waitUntilListening()
            let boundPort = await server.listeningPort
            let port = try XCTUnwrap(boundPort)
            let host = "mac.tail.test:7443"
            await server.setRemoteURL(URL(string: "https://\(host)")!)
            let created = await server.addUnattendedDevice(label: "Serve Test", secure: true)
            let cookie = "tr_sess=" + (try created.get().cookieValue)
            let oldKey = String(repeating: "ab", count: 32)
            var headers = [
                "Host": host,
                "X-Forwarded-For": "100.64.0.9",
                "Cookie": cookie,
                "X-TailRemote-Local": oldKey
            ]
            let status = try tcpHTTPRequest(port: port, path: "/api/status", headers: headers)
            XCTAssertEqual(status.status, 200)
            XCTAssertEqual(status.json["local"] as? Bool, false)

            for (path, method) in [
                ("/api/access", "GET"),
                ("/api/access/devices", "POST"),
                ("/api/direct", "POST"),
                ("/api/direct/credentials", "GET"),
                ("/api/update/check", "POST")
            ] {
                let response = try tcpHTTPRequest(
                    port: port,
                    path: path,
                    method: method,
                    headers: headers,
                    body: method == "POST" ? Data("{}".utf8) : Data()
                )
                XCTAssertEqual(response.status, 404, "\(method) \(path) must stay local-only over Serve")
            }

            headers.removeValue(forKey: "Cookie")
            let unauthenticated = try tcpHTTPRequest(port: port, path: "/api/status", headers: headers)
            XCTAssertEqual(unauthenticated.status, 401)
            XCTAssertNotEqual(unauthenticated.json["local"] as? Bool, true)

            await server.stop()
            _ = try await task.value
            XCTAssertFalse(FileManager.default.fileExists(atPath: endpoint.url.path))
        } catch {
            await server.stop()
            task.cancel()
            _ = await task.result
            throw error
        }
    }

    func testAdminResponsesStripCookiesAndForceNoStore() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("TailRemote-admin-sanitize-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }
        let webRoot = root.appendingPathComponent("Web")
        try FileManager.default.createDirectory(at: webRoot, withIntermediateDirectories: true)
        try Data("<!doctype html><title>admin</title>".utf8).write(to: webRoot.appendingPathComponent("index.html"))
        let endpoint = try AdminTestSupport.makeEndpoint()
        defer { AdminTestSupport.remove(endpoint) }
        let server = HostHTTPServer(
            webRoot: webRoot,
            port: 0,
            handler: { _ in
                HostResponse(
                    status: 200,
                    type: "application/json",
                    body: Data("{}".utf8),
                    extraHeaders: [
                        "Set-Cookie": "tr_sess=secret; HttpOnly",
                        "Cache-Control": "public, max-age=60"
                    ]
                )
            },
            createUpload: { _, _, _, _, _, _ in throw SocketFailure("unused") },
            downloadLookup: { _ in nil },
            adminSocketURL: endpoint.url,
            settings: root.appendingPathComponent("settings.json")
        )
        let task = Task { try await server.run() }
        do {
            try await server.waitUntilListening()
            let response = try AdminTestSupport.request(
                socketURL: endpoint.url,
                method: "GET",
                path: "/api/status"
            )
            XCTAssertEqual(response.status, 200)
            XCTAssertNil(response.headers["set-cookie"])
            XCTAssertEqual(response.headers["cache-control"], "no-store")

            let boundPort = await server.listeningPort
            let port = try XCTUnwrap(boundPort)
            let tcp = try tcpHTTPRequest(
                port: port,
                path: "/api/status",
                headers: ["X-TailRemote-Local": String(repeating: "ab", count: 32)]
            )
            XCTAssertTrue(tcp.status == 403 || tcp.status == 404)
            XCTAssertNotEqual(tcp.json["local"] as? Bool, true)

            await server.stop()
            _ = try await task.value
            XCTAssertFalse(FileManager.default.fileExists(atPath: endpoint.url.path))
        } catch {
            await server.stop()
            task.cancel()
            _ = await task.result
            throw error
        }
    }
}
