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
}
