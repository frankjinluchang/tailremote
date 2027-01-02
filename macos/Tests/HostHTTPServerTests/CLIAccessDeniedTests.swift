import Darwin
import Foundation
import XCTest
@testable import TailRemote

final class CLIAccessDeniedTests: XCTestCase {
    private var root: URL!
    private var settings: URL!
    private var endpoint: AdminTestSupport.Endpoint!
    private var server: HostHTTPServer?
    private var serverTask: Task<Void, Error>?

    override func setUpWithError() throws {
        root = FileManager.default.temporaryDirectory
            .appendingPathComponent("TailRemote-cli-denied-\(UUID())", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        settings = root.appendingPathComponent("settings.json")
    }

    override func tearDown() async throws {
        await server?.stop()
        serverTask?.cancel()
        serverTask = nil
        if let endpoint { AdminTestSupport.remove(endpoint) }
        if let root { try? FileManager.default.removeItem(at: root) }
    }

    private func startServer() async throws {
        let endpoint = try AdminTestSupport.makeEndpoint()
        self.endpoint = endpoint
        let instance = HostHTTPServer(
            webRoot: root.appendingPathComponent("web"),
            port: 0,
            handler: { _ in try .json(["ok": true]) },
            createUpload: { _, _, _, _, _, _ in throw SocketFailure("unused") },
            downloadLookup: { _ in nil },
            adminSocketURL: endpoint.url,
            settings: settings,
            denied: DirectDenyList()
        )
        server = instance
        serverTask = Task { try await instance.run() }
        try await instance.waitUntilListening()
    }

    private func captureOutput(_ body: () -> Int32) throws -> (code: Int32, stdout: String, stderr: String) {
        fflush(stdout)
        fflush(stderr)
        let outPipe = Pipe()
        let errPipe = Pipe()
        let savedOut = dup(STDOUT_FILENO)
        let savedErr = dup(STDERR_FILENO)
        guard savedOut >= 0, savedErr >= 0 else {
            if savedOut >= 0 { close(savedOut) }
            if savedErr >= 0 { close(savedErr) }
            throw SocketFailure("could not duplicate stdout/stderr")
        }
        _ = dup2(outPipe.fileHandleForWriting.fileDescriptor, STDOUT_FILENO)
        _ = dup2(errPipe.fileHandleForWriting.fileDescriptor, STDERR_FILENO)
        outPipe.fileHandleForWriting.closeFile()
        errPipe.fileHandleForWriting.closeFile()
        let code = body()
        fflush(stdout)
        fflush(stderr)
        _ = dup2(savedOut, STDOUT_FILENO)
        _ = dup2(savedErr, STDERR_FILENO)
        close(savedOut)
        close(savedErr)
        let capturedOut = outPipe.fileHandleForReading.readDataToEndOfFile()
        let capturedErr = errPipe.fileHandleForReading.readDataToEndOfFile()
        return (code, String(decoding: capturedOut, as: UTF8.self), String(decoding: capturedErr, as: UTF8.self))
    }

    private func runCLI(_ args: [String]) throws -> (code: Int32, stdout: String, stderr: String) {
        try captureOutput { TailRemoteCLI.runAccess(args: args) }
    }

    func testDeniedListAndRemoveUseAdminSocketAndPersistRemoval() async throws {
        let credentials = DirectCredentials(settings: settings)
        try credentials.saveDeniedSource(ip: "192.168.1.20", transport: .direct)
        try credentials.saveDeniedSource(ip: "100.64.0.9", transport: .serve)
        try await startServer()

        let key = AdminSocketLocation.environmentKey
        let previous: String?
        if let raw = getenv(key) {
            previous = String(cString: raw)
        } else {
            previous = nil
        }
        setenv(key, endpoint.url.path, 1)
        defer {
            if let previous {
                setenv(key, previous, 1)
            } else {
                unsetenv(key)
            }
        }

        let listed = try runCLI(["denied", "list"])
        XCTAssertEqual(listed.code, 0)
        XCTAssertEqual(listed.stderr, "")
        XCTAssertEqual(
            listed.stdout,
            "Blocked sources:\n  - ip=100.64.0.9  transport=serve\n  - ip=192.168.1.20  transport=direct\n"
        )

        let listedJSON = try runCLI(["denied", "list", "--json"])
        XCTAssertEqual(listedJSON.code, 0)
        XCTAssertEqual(listedJSON.stderr, "")
        let listObject = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(listedJSON.stdout.utf8)) as? [String: Any]
        )
        let listRows = try XCTUnwrap(listObject["denied"] as? [[String: Any]])
        XCTAssertEqual(listRows.compactMap { $0["ip"] as? String }, ["100.64.0.9", "192.168.1.20"])
        XCTAssertEqual(listRows.compactMap { $0["transport"] as? String }, ["serve", "direct"])
        for row in listRows {
            XCTAssertEqual(Set(row.keys), Set(["ip", "transport"]))
        }

        let all = try runCLI(["list"])
        XCTAssertEqual(all.code, 0)
        XCTAssertTrue(all.stdout.contains("Blocked sources: 2\n"), all.stdout)
        XCTAssertTrue(all.stdout.contains("  - ip=100.64.0.9  transport=serve\n"), all.stdout)
        XCTAssertTrue(all.stdout.contains("  - ip=192.168.1.20  transport=direct\n"), all.stdout)

        let removed = try runCLI(["denied", "remove", "192.168.1.20", "--transport", "direct"])
        XCTAssertEqual(removed.code, 0)
        XCTAssertEqual(removed.stderr, "")
        XCTAssertEqual(removed.stdout, "Removed blocked source: 192.168.1.20 (direct).\n")
        XCTAssertEqual(credentials.deniedSources, [
            AccessDeniedSource(ip: "100.64.0.9", transport: .serve)
        ])

        let unknown = try runCLI(["denied", "remove", "192.168.1.20", "--transport", "direct"])
        XCTAssertNotEqual(unknown.code, 0)
        XCTAssertEqual(unknown.stdout, "")
        XCTAssertEqual(unknown.stderr, "Error: Unknown denied source.\n")

        let invalidTransport = try runCLI(["denied", "remove", "100.64.0.9", "--transport", "bogus"])
        XCTAssertNotEqual(invalidTransport.code, 0)
        XCTAssertEqual(invalidTransport.stdout, "")
        XCTAssertEqual(invalidTransport.stderr, "Error: Invalid deny-list request.\n")
        XCTAssertEqual(credentials.deniedSources, [
            AccessDeniedSource(ip: "100.64.0.9", transport: .serve)
        ])

        let invalidArgs = try runCLI(["denied", "remove", "100.64.0.9"])
        XCTAssertNotEqual(invalidArgs.code, 0)
        XCTAssertTrue(invalidArgs.stderr.contains("Usage: tailremote access denied"), invalidArgs.stderr)

        let removedJSON = try runCLI(["denied", "remove", "100.64.0.9", "--transport", "serve", "--json"])
        XCTAssertEqual(removedJSON.code, 0)
        XCTAssertEqual(removedJSON.stderr, "")
        let removeObject = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(removedJSON.stdout.utf8)) as? [String: Any]
        )
        XCTAssertEqual(removeObject["ok"] as? Bool, true)
        XCTAssertEqual(removeObject.count, 1)
        XCTAssertTrue(credentials.deniedSources.isEmpty)

        let emptyList = try runCLI(["denied", "list"])
        XCTAssertEqual(emptyList.code, 0)
        XCTAssertEqual(emptyList.stdout, "Blocked sources: none\n")
        XCTAssertEqual(emptyList.stderr, "")

        let emptyJSON = try runCLI(["denied", "list", "--json"])
        XCTAssertEqual(emptyJSON.code, 0)
        let emptyObject = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(emptyJSON.stdout.utf8)) as? [String: Any]
        )
        let emptyRows = try XCTUnwrap(emptyObject["denied"] as? [[String: Any]])
        XCTAssertTrue(emptyRows.isEmpty)
    }
}
