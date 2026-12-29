#if !TAILREMOTE_RELEASE_APP
import Darwin
import Dispatch
import Foundation

/// Debug-only host process used by the Python integration tests under
/// `tests/macos/`. It runs the same HostController, HostAccessStore, local
/// admin key, and Direct HTTPS stack as the app without requiring an AppKit
/// window server session. Release builds do not compile this path.
@MainActor
enum TailRemoteTestHost {
    static func shouldHandle(_ args: [String]) -> Bool {
        args.count >= 2 && args[1] == "--test-host"
    }

    static func run() -> Never {
        guard let webRoot = resolveWebRoot() else {
            fail("web root is unavailable; set TAILREMOTE_WEB_ROOT or run from the app bundle")
        }
        let store = HostAccessStore(path: SettingsStore.defaultAccessURL)
        let host = HostController(accessStore: store)
        let transfer = host.transfer
        let server = HostHTTPServer(
            webRoot: webRoot,
            port: TSAccess.localPort,
            handler: { [host] request in
                await host.handle(request)
            },
            createUpload: { filename, destination, relativePath, transferId, isDirectory, destinationPath in
                try await HTTPFileIO.run {
                    try transfer.createUploadFileWithLease(
                        filename: filename,
                        destination: destination,
                        relativePath: relativePath,
                        transferId: transferId,
                        isDirectory: isDirectory,
                        destinationPath: destinationPath
                    )
                }
            },
            downloadLookup: { [host] token in
                await MainActor.run {
                    guard let entry = host.transfer.download(for: token) else { return nil }
                    return (entry.url, entry.name)
                }
            },
            accessStore: store,
            localKeyURL: LocalKeyStore.defaultURL,
            tlsDirectory: host.tlsDirectory
        )
        host.onDirectConfigChanged = { [server] config, tlsIdentity, done in
            Task {
                do {
                    try await server.configureDirect(config, tlsIdentity: tlsIdentity)
                    await MainActor.run { done(nil) }
                } catch {
                    await MainActor.run { done(error) }
                }
            }
        }
        host.startDirectTLSReaper()

        Task {
            do {
                try await server.run()
            } catch {
                fputs("test-host: HTTP listener failed: \(error.localizedDescription)\n", stderr)
                exit(1)
            }
        }
        Task { @MainActor in
            do {
                try await server.waitUntilListening()
                host.localPort = (await server.listeningPort) ?? TSAccess.localPort
                if host.directConfig.enabled {
                    host.updateDirect(enabled: true) { result in
                        if case .failure(let error) = result {
                            fputs("test-host: Direct Network failed: \(error.localizedDescription)\n", stderr)
                        }
                    }
                }
                print("TAILREMOTE_TEST_HOST_READY 127.0.0.1:\(host.localPort)")
                fflush(stdout)
            } catch {
                fputs("test-host: startup failed: \(error.localizedDescription)\n", stderr)
                exit(1)
            }
        }
        dispatchMain()
    }

    private static func resolveWebRoot() -> URL? {
        let candidate: URL
        if let raw = ProcessInfo.processInfo.environment["TAILREMOTE_WEB_ROOT"], !raw.isEmpty {
            guard raw.hasPrefix("/") else { return nil }
            candidate = URL(fileURLWithPath: raw, isDirectory: true)
        } else if let resources = Bundle.main.resourceURL {
            candidate = resources.appendingPathComponent("Web", isDirectory: true)
        } else {
            return nil
        }
        var isDirectory: ObjCBool = false
        let indexPath = candidate.appendingPathComponent("index.html").path
        guard FileManager.default.fileExists(atPath: indexPath, isDirectory: &isDirectory),
              !isDirectory.boolValue else {
            return nil
        }
        return candidate
    }

    private static func fail(_ message: String) -> Never {
        fputs("test-host: \(message)\n", stderr)
        exit(2)
    }
}
#endif
