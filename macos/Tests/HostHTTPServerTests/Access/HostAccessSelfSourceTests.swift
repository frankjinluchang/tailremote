import Foundation
import XCTest
@testable import TailRemote

final class HostAccessSelfSourceTests: XCTestCase {
    func testTailnetRangesIPv4AndIPv6() {
        XCTAssertTrue(HostAccessSelfSource.isTailnetIP("100.64.0.0"))
        XCTAssertTrue(HostAccessSelfSource.isTailnetIP("100.64.0.9"))
        XCTAssertTrue(HostAccessSelfSource.isTailnetIP("100.127.255.255"))
        XCTAssertTrue(HostAccessSelfSource.isTailnetIP(" 100.64.0.9 "))
        XCTAssertTrue(HostAccessSelfSource.isTailnetIP("::ffff:100.64.0.9"))
        XCTAssertFalse(HostAccessSelfSource.isTailnetIP("100.63.255.255"))
        XCTAssertFalse(HostAccessSelfSource.isTailnetIP("100.128.0.0"))
        XCTAssertFalse(HostAccessSelfSource.isTailnetIP("192.168.1.10"))
        XCTAssertFalse(HostAccessSelfSource.isTailnetIP(""))

        XCTAssertTrue(HostAccessSelfSource.isTailnetIP("fd7a:115c:a1e0::1"))
        XCTAssertTrue(HostAccessSelfSource.isTailnetIP("FD7A:115C:A1E0:FFFF::1"))
        XCTAssertFalse(HostAccessSelfSource.isTailnetIP("fd7a:115c:a1e1::1"))
        XCTAssertFalse(HostAccessSelfSource.isTailnetIP("fd7a:115c:a1df::1"))
        XCTAssertFalse(HostAccessSelfSource.isTailnetIP("2001:db8::1"))
    }

    func testCanonicalKeyNormalizesMappedAndIPv6Forms() {
        XCTAssertEqual(
            HostAccessSelfSource.canonicalKey("100.64.0.9"),
            HostAccessSelfSource.canonicalKey("::ffff:100.64.0.9")
        )
        XCTAssertEqual(
            HostAccessSelfSource.canonicalKey("fd7a:115c:a1e0::1"),
            HostAccessSelfSource.canonicalKey("FD7A:115C:A1E0:0:0:0:0:1")
        )
        XCTAssertNil(HostAccessSelfSource.canonicalKey("not-an-ip"))
        XCTAssertNil(HostAccessSelfSource.canonicalKey(""))
    }

    func testClassifyFailsClosedWithoutLiveEnumerationOrKnownSelfIPs() {
        XCTAssertEqual(
            HostAccessSelfSource.classify(callerIP: nil, cachedSelfIPs: ["100.64.0.1"], liveSelfIPs: ["100.64.0.1"]),
            .unverified
        )
        XCTAssertEqual(
            HostAccessSelfSource.classify(callerIP: "bad", cachedSelfIPs: ["100.64.0.1"], liveSelfIPs: ["100.64.0.1"]),
            .unverified
        )
        XCTAssertEqual(
            HostAccessSelfSource.classify(callerIP: "192.168.1.5", cachedSelfIPs: ["100.64.0.1"], liveSelfIPs: ["100.64.0.1"]),
            .unverified
        )
        XCTAssertEqual(
            HostAccessSelfSource.classify(callerIP: "100.64.0.9", cachedSelfIPs: ["100.64.0.9"], liveSelfIPs: nil),
            .unverified
        )
        XCTAssertEqual(
            HostAccessSelfSource.classify(callerIP: "100.64.0.9", cachedSelfIPs: [], liveSelfIPs: []),
            .unverified
        )
        XCTAssertEqual(
            HostAccessSelfSource.classify(callerIP: "100.64.0.9", cachedSelfIPs: [], liveSelfIPs: ["192.168.1.10"]),
            .unverified
        )
        XCTAssertEqual(
            HostAccessSelfSource.classify(callerIP: "100.64.0.9", cachedSelfIPs: ["192.168.1.10"], liveSelfIPs: ["10.0.0.2"]),
            .unverified
        )
    }

    func testClassifyUnionDistinguishesSelfSourceFromRemote() {
        XCTAssertEqual(
            HostAccessSelfSource.classify(
                callerIP: "100.64.0.9",
                cachedSelfIPs: ["100.64.0.1"],
                liveSelfIPs: ["100.64.0.9"]
            ),
            .selfSource
        )
        XCTAssertEqual(
            HostAccessSelfSource.classify(
                callerIP: "100.64.0.9",
                cachedSelfIPs: ["100.64.0.9"],
                liveSelfIPs: ["100.64.0.1"]
            ),
            .selfSource
        )
        XCTAssertEqual(
            HostAccessSelfSource.classify(
                callerIP: "100.64.0.99",
                cachedSelfIPs: ["100.64.0.1"],
                liveSelfIPs: ["100.64.0.2"]
            ),
            .remote
        )
        // A caller on the tailnet is not self merely because it is on the tailnet.
        XCTAssertEqual(
            HostAccessSelfSource.classify(
                callerIP: "100.64.0.99",
                cachedSelfIPs: [],
                liveSelfIPs: ["100.64.0.1"]
            ),
            .remote
        )
    }

    func testClassifyOverflowFailsClosedAndDuplicatesAreDeduped() {
        let many = (1...33).map { "100.64.0.\($0)" }
        XCTAssertEqual(
            HostAccessSelfSource.classify(callerIP: "100.64.0.99", cachedSelfIPs: [], liveSelfIPs: many),
            .unverified
        )
        // 32 unique addresses are allowed, even when repeated across cached + live.
        let exactly32 = (1...32).map { "100.64.0.\($0)" }
        XCTAssertEqual(
            HostAccessSelfSource.classify(
                callerIP: "100.64.0.99",
                cachedSelfIPs: exactly32,
                liveSelfIPs: exactly32 + ["100.64.0.1"]
            ),
            .remote
        )
        // A malformed entry does not consume one of the unique slots.
        XCTAssertEqual(
            HostAccessSelfSource.classify(
                callerIP: "100.64.0.99",
                cachedSelfIPs: Array(exactly32.dropLast()) + ["not-an-ip", "192.168.1.1"],
                liveSelfIPs: ["fd7a:115c:a1e0::1"]
            ),
            .remote
        )
    }

    func testServeOriginValidation() {
        XCTAssertEqual(HostAccessSelfSource.validServeOrigin("https://mac.tail.ts.net:7443"), "https://mac.tail.ts.net:7443")
        XCTAssertEqual(HostAccessSelfSource.validServeOrigin("https://mac.tail.ts.net"), "https://mac.tail.ts.net")
        XCTAssertNil(HostAccessSelfSource.validServeOrigin(nil))
        XCTAssertNil(HostAccessSelfSource.validServeOrigin(""))
        XCTAssertNil(HostAccessSelfSource.validServeOrigin("http://mac.tail.ts.net:7443"))
        XCTAssertNil(HostAccessSelfSource.validServeOrigin("https://"))
        XCTAssertNil(HostAccessSelfSource.validServeOrigin("https://mac.tail.ts.net:7443/"))
        XCTAssertNil(HostAccessSelfSource.validServeOrigin("https://mac.tail.ts.net:7443/path"))
        XCTAssertNil(HostAccessSelfSource.validServeOrigin("https://mac.tail.ts.net:7443?x=1"))
        XCTAssertNil(HostAccessSelfSource.validServeOrigin("https://mac.tail.ts.net:7443#frag"))
        XCTAssertNil(HostAccessSelfSource.validServeOrigin("https://user@mac.tail.ts.net:7443"))
        XCTAssertNil(HostAccessSelfSource.validServeOrigin("https://mac.tail.ts.net:7443\""))
        XCTAssertNil(HostAccessSelfSource.validServeOrigin("https://mac.tail.ts.net:7443 "))
        XCTAssertNil(HostAccessSelfSource.validServeOrigin("https://mac.tail.ts.net:7443\n"))
        XCTAssertNil(HostAccessSelfSource.validServeOrigin("https://" + String(repeating: "a", count: 320)))
        XCTAssertNil(HostAccessSelfSource.validServeOrigin("https://mác.tail.ts.net:7443"))
    }

    func testLoopbackEnrollURLValidation() {
        XCTAssertEqual(
            HostAccessSelfSource.validLoopbackEnrollURL("http://127.0.0.1:17581/enroll")?.absoluteString,
            "http://127.0.0.1:17581/enroll"
        )
        XCTAssertEqual(
            HostAccessSelfSource.validLoopbackEnrollURL("http://127.0.0.1:7444/enroll")?.absoluteString,
            "http://127.0.0.1:7444/enroll"
        )
        XCTAssertEqual(
            HostAccessSelfSource.validLoopbackEnrollURL("http://127.0.0.1:65535/enroll")?.absoluteString,
            "http://127.0.0.1:65535/enroll"
        )
        XCTAssertEqual(
            HostAccessSelfSource.validLoopbackEnrollURL("http://127.0.0.1:1/enroll")?.absoluteString,
            "http://127.0.0.1:1/enroll"
        )
        for invalid in [
            "",
            "https://127.0.0.1:17581/enroll",
            "http://localhost:17581/enroll",
            "http://127.0.0.2:17581/enroll",
            "http://127.0.0.1/enroll",
            "http://127.0.0.1:0/enroll",
            "http://127.0.0.1:65536/enroll",
            "http://127.0.0.1:17581/enroll/",
            "http://127.0.0.1:17581/other",
            "http://127.0.0.1:17581/",
            "http://127.0.0.1:17581/enroll?x=1",
            "http://127.0.0.1:17581/enroll#frag",
            "http://user@127.0.0.1:17581/enroll",
            "http://user:pass@127.0.0.1:17581/enroll",
            "not a url"
        ] {
            XCTAssertNil(HostAccessSelfSource.validLoopbackEnrollURL(invalid), invalid)
        }
    }
}
