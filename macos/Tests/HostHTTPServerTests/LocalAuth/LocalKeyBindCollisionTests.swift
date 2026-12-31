import Darwin
import Foundation
import XCTest
@testable import TailRemote

final class LocalKeyBindCollisionTests: XCTestCase {
    func testFailedSecondHostDoesNotReplaceOrUnlinkRunningAdminSocket() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("TailRemote-bind-collision-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let webRoot = root.appendingPathComponent("Web")
        try FileManager.default.createDirectory(at: webRoot, withIntermediateDirectories: true)
        try Data("<!doctype html><title>collision</title>".utf8)
            .write(to: webRoot.appendingPathComponent("index.html"))

        let endpoint = try AdminTestSupport.makeEndpoint()
        defer { AdminTestSupport.remove(endpoint) }
        let settings = root.appendingPathComponent("settings.json")
        let handler: HostHTTPServer.Handler = { req in
            try .json(["local": req.local])
        }

        func server() -> HostHTTPServer {
            HostHTTPServer(
                webRoot: webRoot,
                port: 0,
                handler: handler,
                createUpload: { _, _, _, _, _, _ in throw SocketFailure("unused") },
                downloadLookup: { _ in nil },
                adminSocketURL: endpoint.url,
                settings: settings
            )
        }

        let first = server()
        let firstTask = Task { try await first.run() }
        do {
            try await first.waitUntilListening()
            let firstValue = await first.adminSocketURL
            let firstURL = try XCTUnwrap(firstValue)
            XCTAssertTrue(FileManager.default.fileExists(atPath: firstURL.path))
            let running = try AdminTestSupport.request(
                socketURL: firstURL,
                method: "GET",
                path: "/api/status"
            )
            XCTAssertEqual(running.status, 200)
            XCTAssertEqual(running.json["local"] as? Bool, true)

            let second = server()
            let secondTask = Task { try await second.run() }
            var startupFailed = false
            do {
                try await second.waitUntilListening()
            } catch {
                startupFailed = true
            }
            XCTAssertTrue(startupFailed, "a second host sharing the admin socket must fail startup")
            var taskFailed = false
            do {
                _ = try await secondTask.value
            } catch {
                taskFailed = true
            }
            XCTAssertTrue(taskFailed, "the rejected host must exit with an error")

            // The rejected host must neither unlink the live socket nor switch to TCP fallback.
            XCTAssertTrue(FileManager.default.fileExists(atPath: firstURL.path))
            let stillRunning = try AdminTestSupport.request(
                socketURL: firstURL,
                method: "GET",
                path: "/api/status"
            )
            XCTAssertEqual(stillRunning.status, 200)
            await second.stop()
            XCTAssertTrue(FileManager.default.fileExists(atPath: firstURL.path))
            let afterStop = try AdminTestSupport.request(
                socketURL: firstURL,
                method: "GET",
                path: "/api/status"
            )
            XCTAssertEqual(afterStop.status, 200)

            await first.stop()
            _ = try await firstTask.value
            XCTAssertFalse(FileManager.default.fileExists(atPath: firstURL.path),
                           "stopping the owning host removes its socket")
        } catch {
            await first.stop()
            _ = await firstTask.result
            throw error
        }
    }
}
