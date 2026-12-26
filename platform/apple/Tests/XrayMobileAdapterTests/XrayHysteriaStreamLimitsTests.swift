import XCTest
@testable import XrayMobileAdapter

final class XrayHysteriaStreamLimitsTests: XCTestCase {
    func testDefaultAndBoundaryLimits() throws {
        XCTAssertEqual(try XrayHysteriaStreamLimits().maxTcpStreams, 64)
        XCTAssertEqual(try XrayHysteriaStreamLimits().maxUdpSessions, 128)
        XCTAssertNoThrow(try XrayHysteriaStreamLimits(maxTcpStreams: 1, maxUdpSessions: 1))
        XCTAssertNoThrow(try XrayHysteriaStreamLimits(maxTcpStreams: 1024, maxUdpSessions: 128))
        XCTAssertThrowsError(try XrayHysteriaStreamLimits(maxTcpStreams: 0))
        XCTAssertThrowsError(try XrayHysteriaStreamLimits(maxTcpStreams: 1025))
        XCTAssertThrowsError(try XrayHysteriaStreamLimits(maxUdpSessions: 0))
        XCTAssertThrowsError(try XrayHysteriaStreamLimits(maxUdpSessions: 129))
    }
}
