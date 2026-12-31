import Darwin
import Foundation
import XCTest
@testable import TailRemote

/// Real second-UID negative coverage for the macOS AF_UNIX admin socket.
///
/// Starts the production `UnixAdminServer` through `HostHTTPServer` as the
/// current user with the default `admin-<port>.sock` path inside a private
/// configuration directory, then uses passwordless `sudo -n` to run a Python
/// client that drops to the existing `nobody` UID before it connects. The
/// test-only chmod relaxations happen after startup; the default 0700/0600
/// modes are restored before the same-UID client round trip. CI sets
/// `TAILREMOTE_REQUIRE_CROSS_UID=1` so a missing passwordless sudo or
/// `nobody` account fails instead of skipping.
final class AdminCrossUIDTests: XCTestCase {
    private static let requireEnvironmentKey = "TAILREMOTE_REQUIRE_CROSS_UID"

    private static let clientScript = #"""
    import errno, json, os, pwd, socket, sys

    path = sys.argv[1]
    if os.geteuid() == 0:
        # Drop to an unprivileged UID before touching the socket so the
        # server's getpeereid check sees a foreign user. This also works when
        # sudoers only allows running commands as root, not arbitrary users.
        nobody = pwd.getpwnam("nobody")
        os.setgid(nobody.pw_gid & 0xFFFFFFFF)
        os.setuid(nobody.pw_uid & 0xFFFFFFFF)
    res = {
        "stat": False,
        "stat_errno": None,
        "connect": False,
        "errno": None,
        "send_errno": None,
        "recv_errno": None,
        "timed_out": False,
        "data": "",
    }
    try:
        os.stat(path)
        res["stat"] = True
    except OSError as exc:
        res["stat_errno"] = exc.errno

    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(4.0)
    try:
        sock.connect(path)
        res["connect"] = True
    except OSError as exc:
        res["errno"] = exc.errno
        print(json.dumps(res))
        sys.exit(0)

    try:
        sock.sendall(
            b"GET /api/status HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Connection: close\r\n\r\n"
        )
    except OSError as exc:
        res["send_errno"] = exc.errno

    chunks = []
    try:
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
    except socket.timeout:
        res["timed_out"] = True
    except OSError as exc:
        res["recv_errno"] = exc.errno
    finally:
        try:
            sock.close()
        except OSError:
            pass

    res["data"] = b"".join(chunks).decode("latin-1")
    print(json.dumps(res))
    """#

    private final class HandlerCounter: @unchecked Sendable {
        private let lock = NSLock()
        private var count = 0

        func increment() {
            lock.lock()
            count += 1
            lock.unlock()
        }

        func value() -> Int {
            lock.lock()
            defer { lock.unlock() }
            return count
        }
    }

    private func runSudo(_ arguments: [String]) -> (status: Int32, stdout: String, stderr: String) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
        process.arguments = arguments
        let outPipe = Pipe()
        let errPipe = Pipe()
        process.standardOutput = outPipe
        process.standardError = errPipe
        do {
            try process.run()
        } catch {
            return (127, "", "could not launch sudo: \(error.localizedDescription)")
        }
        process.waitUntilExit()
        let stdout = String(decoding: outPipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        let stderr = String(decoding: errPipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        return (process.terminationStatus, stdout, stderr)
    }

    private func sudoIsAvailable() -> Bool {
        runSudo(["-n", "/usr/bin/true"]).status == 0
    }

    /// Resolve a python3 that can drop to `nobody`; prefer the system
    /// interpreter and fall back to whatever `python3` the runner has on PATH.
    private func crossUIDPythonPath() -> String? {
        var candidates = ["/usr/bin/python3", "/usr/local/bin/python3", "/opt/homebrew/bin/python3"]
        if let path = ProcessInfo.processInfo.environment["PATH"] {
            for directory in path.split(separator: ":") {
                let candidate = String(directory) + "/python3"
                if !candidates.contains(candidate) {
                    candidates.append(candidate)
                }
            }
        }
        for candidate in candidates where FileManager.default.isExecutableFile(atPath: candidate) {
            let probe = runSudo([
                "-n", candidate, "-c",
                "import os, pwd; n = pwd.getpwnam('nobody'); os.setgid(n.pw_gid & 0xFFFFFFFF); os.setuid(n.pw_uid & 0xFFFFFFFF); print(os.getuid())"
            ])
            guard probe.status == 0,
                  let uid = Int(probe.stdout.trimmingCharacters(in: .whitespacesAndNewlines)),
                  uid != Int(geteuid()) else {
                continue
            }
            return candidate
        }
        return nil
    }

    private func runCrossUIDClient(python: String, socketPath: String) -> [String: Any]? {
        let result = runSudo(["-n", python, "-c", Self.clientScript, socketPath])
        guard result.status == 0 else {
            XCTFail("cross-UID client failed rc=\(result.status): \(result.stderr)")
            return nil
        }
        let lines = result.stdout.split(whereSeparator: { $0.isNewline }).map(String.init)
        guard let last = lines.last(where: { !$0.trimmingCharacters(in: .whitespaces).isEmpty }),
              let data = last.data(using: .utf8),
              let raw = try? JSONSerialization.jsonObject(with: data),
              let json = raw as? [String: Any] else {
            XCTFail("cross-UID client produced no JSON result: stdout=\(result.stdout) stderr=\(result.stderr)")
            return nil
        }
        return json
    }

    private func assertConnectDenied(
        _ result: [String: Any]?,
        label: String,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        guard let result else { return }
        XCTAssertEqual(
            result["connect"] as? Bool,
            false,
            "\(label): second UID unexpectedly connected: \(result)",
            file: file,
            line: line
        )
        let code = result["errno"] as? Int
        XCTAssertTrue(
            code == Int(EACCES) || code == Int(EPERM),
            "\(label): expected EACCES/EPERM on connect, got \(result)",
            file: file,
            line: line
        )
        XCTAssertTrue(
            (result["data"] as? String ?? "").isEmpty,
            "\(label): denied client received data: \(result)",
            file: file,
            line: line
        )
        XCTAssertNotEqual(
            result["timed_out"] as? Bool,
            true,
            "\(label): denied client timed out: \(result)",
            file: file,
            line: line
        )
    }

    func testSecondUIDCannotReachAdminSocketBeforeOrAfterTestRelaxations() async throws {
        let require = ProcessInfo.processInfo.environment[Self.requireEnvironmentKey] == "1"
        guard sudoIsAvailable() else {
            let message = "cross-UID admin socket test requires passwordless sudo "
                + "(set \(Self.requireEnvironmentKey)=1 to fail instead of skipping)"
            if require {
                XCTFail(message)
                return
            }
            throw XCTSkip(message)
        }
        guard let python = crossUIDPythonPath() else {
            let message = "cross-UID admin socket test could not run python3 as user nobody"
            if require {
                XCTFail(message)
                return
            }
            throw XCTSkip(message)
        }

        let endpoint = try AdminTestSupport.makeEndpoint()
        defer {
            _ = Darwin.chmod(endpoint.directory.path, 0o700)
            AdminTestSupport.remove(endpoint)
        }
        // The outer test root must be traversable for the second UID so the
        // actual private configuration directory below it is what gates access.
        XCTAssertEqual(Darwin.chmod(endpoint.directory.path, 0o755), 0)
        let webRoot = endpoint.directory.appendingPathComponent("Web")
        try FileManager.default.createDirectory(
            at: webRoot,
            withIntermediateDirectories: false,
            attributes: [.posixPermissions: 0o700]
        )
        let settings = endpoint.directory.appendingPathComponent("cfg/settings.json")
        let configDir = settings.deletingLastPathComponent()

        let counter = HandlerCounter()
        let server = HostHTTPServer(
            webRoot: webRoot,
            port: 0,
            handler: { _ in
                counter.increment()
                return (try? HostResponse.json(["ok": true])) ?? .error("json failure", status: 500)
            },
            createUpload: { _, _, _, _, _, _ in throw SocketFailure("unused") },
            downloadLookup: { _ in nil },
            settings: settings
        )
        let task = Task { try await server.run() }
        do {
            try await server.waitUntilListening()
            let adminURL = await server.adminSocketURL
            let socketURL = try XCTUnwrap(adminURL)
            let socketPath = socketURL.path
            XCTAssertEqual(socketURL.deletingLastPathComponent().path, configDir.path)

            var configInfo = stat()
            XCTAssertEqual(Darwin.lstat(configDir.path, &configInfo), 0)
            XCTAssertEqual(configInfo.st_mode & S_IFMT, S_IFDIR)
            XCTAssertEqual(configInfo.st_uid, geteuid())
            XCTAssertEqual(configInfo.st_mode & 0o777, 0o700)

            var socketInfo = stat()
            XCTAssertEqual(Darwin.lstat(socketPath, &socketInfo), 0)
            XCTAssertEqual(socketInfo.st_mode & S_IFMT, S_IFSOCK)
            XCTAssertEqual(socketInfo.st_uid, geteuid())
            XCTAssertEqual(socketInfo.st_mode & 0o777, 0o600)

            defer {
                _ = Darwin.chmod(configDir.path, 0o700)
                _ = Darwin.chmod(socketPath, 0o600)
            }

            // 1. Normal 0700 directory / 0600 socket: the second UID cannot
            // even stat the socket entry, and connect is denied.
            let normal = runCrossUIDClient(python: python, socketPath: socketPath)
            if let normal {
                XCTAssertEqual(
                    normal["stat"] as? Bool,
                    false,
                    "normal 0700/0600: second UID should not stat the socket: \(normal)"
                )
                let statErrno = normal["stat_errno"] as? Int
                XCTAssertTrue(
                    statErrno == Int(EACCES) || statErrno == Int(EPERM),
                    "normal 0700/0600: unexpected stat errno: \(normal)"
                )
            }
            assertConnectDenied(normal, label: "normal 0700/0600")

            // 2. Test-only runtime relaxation: the directory is traversable but
            // the socket stays 0600, so connect is still denied.
            XCTAssertEqual(Darwin.chmod(configDir.path, 0o755), 0)
            let exposedEntry = runCrossUIDClient(python: python, socketPath: socketPath)
            _ = Darwin.chmod(configDir.path, 0o700)
            if let exposedEntry {
                XCTAssertEqual(
                    exposedEntry["stat"] as? Bool,
                    true,
                    "0755 dir/0600 socket: second UID should stat the socket: \(exposedEntry)"
                )
            }
            assertConnectDenied(exposedEntry, label: "0755 dir/0600 socket")

            // 3. 0755 directory + 0666 socket: the foreign UID connects, but the
            // host's getpeereid check must close it before reading a request.
            XCTAssertEqual(Darwin.chmod(configDir.path, 0o755), 0)
            XCTAssertEqual(Darwin.chmod(socketPath, 0o666), 0)
            let connected = runCrossUIDClient(python: python, socketPath: socketPath)
            _ = Darwin.chmod(socketPath, 0o600)
            _ = Darwin.chmod(configDir.path, 0o700)
            if let connected {
                XCTAssertEqual(
                    connected["connect"] as? Bool,
                    true,
                    "0666 socket: second UID should connect: \(connected)"
                )
                XCTAssertNotEqual(
                    connected["timed_out"] as? Bool,
                    true,
                    "0666 socket: host did not close the foreign connection: \(connected)"
                )
                XCTAssertTrue(
                    (connected["data"] as? String ?? "").isEmpty,
                    "0666 socket: host returned data to a foreign UID: \(connected)"
                )
                let recvErrno = connected["recv_errno"] as? Int
                XCTAssertTrue(
                    recvErrno == nil || recvErrno == Int(ECONNRESET),
                    "0666 socket: unexpected receive error: \(connected)"
                )
            }
            XCTAssertEqual(counter.value(), 0, "foreign UID reached the admin handler")

            // Modes were restored to 0700/0600; a second attempt must be denied
            // again, and the same-UID admin client must still work.
            let restored = runCrossUIDClient(python: python, socketPath: socketPath)
            if let restored {
                XCTAssertEqual(
                    restored["stat"] as? Bool,
                    false,
                    "restored 0700 config directory must reject the second UID: \(restored)"
                )
            }
            assertConnectDenied(restored, label: "restored 0700/0600")

            let sameUID = try AdminTestSupport.request(
                socketURL: socketURL,
                method: "GET",
                path: "/api/status"
            )
            XCTAssertEqual(sameUID.status, 200)
            XCTAssertEqual(sameUID.json["ok"] as? Bool, true)
            XCTAssertEqual(counter.value(), 1)

            await server.stop()
            _ = try await task.value
            XCTAssertFalse(FileManager.default.fileExists(atPath: socketPath))
        } catch {
            await server.stop()
            task.cancel()
            _ = await task.result
            throw error
        }
    }
}
