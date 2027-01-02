import Darwin
import Foundation
import XCTest
@testable import TailRemote

final class LocalManagementAuthTests: XCTestCase {
    private var root: URL!

    override func setUp() async throws {
        root = FileManager.default.temporaryDirectory
            .appendingPathComponent("TailRemote-local-auth-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
    }

    override func tearDown() async throws {
        if let root {
            try? FileManager.default.removeItem(at: root)
        }
    }

    private func send(
        port: UInt16,
        path: String,
        method: String = "GET",
        headers: [String: String] = [:],
        body: Data = Data()
    ) throws -> WireResponse {
        let client = try TCPClient(port: port)
        var fields = headers
        if !fields.keys.contains(where: { $0.lowercased() == "host" }) {
            fields["Host"] = "127.0.0.1:\(port)"
        }
        if !fields.keys.contains(where: { $0.lowercased() == "content-length" }) {
            fields["Content-Length"] = String(body.count)
        }
        let head = "\(method) \(path) HTTP/1.1\r\n"
            + fields.map { "\($0.key): \($0.value)\r\n" }.joined()
            + "\r\n"
        try client.write(head)
        if !body.isEmpty { try client.write(body) }
        return try client.response(head: method == "HEAD")
    }

    func testLocalAdminRequiresUnixSocketAndRetiresLegacyLocalKey() async throws {
        let webRoot = root.appendingPathComponent("Web")
        try FileManager.default.createDirectory(at: webRoot, withIntermediateDirectories: true)
        try Data("<!doctype html><title>local</title>".utf8).write(to: webRoot.appendingPathComponent("index.html"))
        let settingsDirectory = root.appendingPathComponent("cfg")
        try FileManager.default.createDirectory(
            at: settingsDirectory,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        XCTAssertEqual(Darwin.chmod(settingsDirectory.path, 0o700), 0)
        let keyURL = settingsDirectory.appendingPathComponent("local.key")
        let legacyKey = String(repeating: "0123456789abcdef", count: 4)
        try Data(legacyKey.utf8).write(to: keyURL)
        XCTAssertEqual(Darwin.chmod(keyURL.path, 0o600), 0)

        let endpoint = try AdminTestSupport.makeEndpoint()
        defer { AdminTestSupport.remove(endpoint) }
        func admin(
            _ method: String = "GET",
            _ path: String,
            body: Data? = nil
        ) throws -> WireResponse {
            try AdminTestSupport.request(
                socketURL: endpoint.url,
                method: method,
                path: path,
                body: body
            )
        }

        let server = HostHTTPServer(
            webRoot: webRoot,
            port: 0,
            handler: { req in
                try .json(["path": req.path, "local": req.local, "method": req.method])
            },
            createUpload: { _, _, _, _, _, _ in throw SocketFailure("unused") },
            downloadLookup: { _ in nil },
            adminSocketURL: endpoint.url,
            settings: settingsDirectory.appendingPathComponent("settings.json")
        )
        let runTask = Task { try await server.run() }
        do {
            try await server.waitUntilListening()
            let boundPort = await server.listeningPort
            let port = try XCTUnwrap(boundPort)
            let origin = "http://127.0.0.1:\(port)"
            let oldHeader = "X-TailRemote-Local"

            // The legacy key file is retired once the host admin socket is live.
            XCTAssertFalse(FileManager.default.fileExists(atPath: keyURL.path))

            var socketInfo = stat()
            XCTAssertEqual(Darwin.lstat(endpoint.url.path, &socketInfo), 0)
            XCTAssertEqual(socketInfo.st_mode & S_IFMT, S_IFSOCK)
            XCTAssertEqual(socketInfo.st_uid, geteuid())
            XCTAssertEqual(socketInfo.st_mode & 0o777, 0o600)
            var directoryInfo = stat()
            XCTAssertEqual(Darwin.lstat(endpoint.directory.path, &directoryInfo), 0)
            XCTAssertEqual(directoryInfo.st_mode & S_IFMT, S_IFDIR)
            XCTAssertEqual(directoryInfo.st_mode & 0o777, 0o700)

            // TCP loopback no longer grants local management, even with the old header.
            XCTAssertEqual(try send(port: port, path: "/").status, 403)
            XCTAssertEqual(try send(port: port, path: "/api/status").status, 403)
            XCTAssertEqual(
                try send(port: port, path: "/api/status", headers: [oldHeader: legacyKey]).status,
                403
            )
            XCTAssertEqual(
                try send(
                    port: port,
                    path: "/api/update/install",
                    method: "POST",
                    headers: ["Origin": origin, oldHeader: legacyKey],
                    body: Data("{}".utf8)
                ).status,
                404
            )
            for (path, method) in [
                ("/api/access", "GET"),
                ("/api/access/devices", "POST"),
                ("/api/direct", "POST"),
                ("/api/update/check", "POST"),
                ("/api/control-state", "GET"),
                ("/api/control-state", "POST")
            ] {
                XCTAssertEqual(
                    try send(
                        port: port,
                        path: path,
                        method: method,
                        headers: ["Origin": origin, oldHeader: legacyKey],
                        body: method == "POST" ? Data("{}".utf8) : Data()
                    ).status,
                    404,
                    "\(method) \(path) must not be reachable over TCP loopback"
                )
            }

            let status = try admin("GET", "/api/status")
            XCTAssertEqual(status.status, 200)
            XCTAssertEqual(status.json["local"] as? Bool, true)
            XCTAssertEqual(status.json["path"] as? String, "/api/status")
            XCTAssertEqual(status.headers["cache-control"], "no-store")
            XCTAssertNil(status.headers["set-cookie"])

            let access = try admin("GET", "/api/access")
            XCTAssertEqual(access.status, 200)
            XCTAssertNil(access.headers["set-cookie"])
            XCTAssertEqual(access.headers["cache-control"], "no-store")

            let credentials = try admin("GET", "/api/direct/credentials")
            XCTAssertEqual(credentials.status, 200)
            XCTAssertNil(credentials.headers["set-cookie"])
            XCTAssertEqual(credentials.headers["cache-control"], "no-store")

            let direct = try admin("POST", "/api/direct", body: Data("{}".utf8))
            XCTAssertEqual(direct.status, 200)
            XCTAssertEqual(direct.json["local"] as? Bool, true)

            let install = try admin("POST", "/api/update/install", body: Data("{}".utf8))
            XCTAssertEqual(install.status, 200)
            XCTAssertEqual(install.json["local"] as? Bool, true)
            XCTAssertEqual(install.headers["cache-control"], "no-store")

            // Routes outside the exact local deliverable allowlist are not exposed.
            for (path, method) in [
                ("/api/device", "GET"),
                ("/api/offer", "POST"),
                ("/api/access", "POST"),
                ("/api/access/pending/abc123/approve", "GET"),
                ("/api/access/devices", "GET"),
                ("/api/session", "GET"),
                ("/api/control-state", "GET"),
                ("/api/control-state", "POST"),
                ("/index.html", "GET")
            ] {
                let response = try admin(method, path, body: method == "POST" ? Data("{}".utf8) : nil)
                XCTAssertEqual(response.status, 404, "\(method) \(path) must not be routed over the admin socket")
            }

            await server.stop()
            _ = await runTask.result
            XCTAssertFalse(FileManager.default.fileExists(atPath: endpoint.url.path))
            XCTAssertFalse(FileManager.default.fileExists(atPath: keyURL.path))
        } catch {
            await server.stop()
            _ = await runTask.result
            throw error
        }
    }

    func testLegacyLocalKeyCleanupPreservesSymlinksAndSharedFiles() throws {
        let directory = root.appendingPathComponent("secure")
        try FileManager.default.createDirectory(
            at: directory,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        XCTAssertEqual(Darwin.chmod(directory.path, 0o700), 0)
        let keyURL = directory.appendingPathComponent("local.key")

        // An owned, private regular file is removed.
        try Data("owned".utf8).write(to: keyURL)
        XCTAssertEqual(Darwin.chmod(keyURL.path, 0o600), 0)
        AdminSocketLocation.removeLegacyLocalKey(inDirectory: directory.path)
        XCTAssertFalse(FileManager.default.fileExists(atPath: keyURL.path))

        // A symlink at the legacy key path is never followed or removed.
        let target = root.appendingPathComponent("outside.key")
        try Data("outside".utf8).write(to: target)
        XCTAssertEqual(Darwin.chmod(target.path, 0o600), 0)
        try FileManager.default.createSymbolicLink(at: keyURL, withDestinationURL: target)
        AdminSocketLocation.removeLegacyLocalKey(inDirectory: directory.path)
        var linkInfo = stat()
        XCTAssertEqual(Darwin.lstat(keyURL.path, &linkInfo), 0)
        XCTAssertEqual(linkInfo.st_mode & S_IFMT, S_IFLNK)
        XCTAssertEqual(try Data(contentsOf: target), Data("outside".utf8))

        // A group/world-readable key file is not owned exclusively, so it is preserved.
        XCTAssertEqual(Darwin.unlink(keyURL.path), 0)
        try Data("shared".utf8).write(to: keyURL)
        XCTAssertEqual(Darwin.chmod(keyURL.path, 0o644), 0)
        AdminSocketLocation.removeLegacyLocalKey(inDirectory: directory.path)
        var sharedInfo = stat()
        XCTAssertEqual(Darwin.lstat(keyURL.path, &sharedInfo), 0)
        XCTAssertEqual(sharedInfo.st_mode & S_IFMT, S_IFREG)
        XCTAssertEqual(sharedInfo.st_mode & 0o777, 0o644)
        XCTAssertEqual(try Data(contentsOf: keyURL), Data("shared".utf8))
    }
}
