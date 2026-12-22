import XCTest
@testable import XrayMobileAdapter

final class XrayNetworkChangeTests: XCTestCase {
    private let config = #"{"inbounds":[{"protocol":"socks","listen":"127.0.0.1","port":0,"settings":{"udp":false}}],"outbounds":[{"tag":"direct","protocol":"freedom"}]}"#

    /// A core with nothing live has nothing to move, however often the
    /// network is reported changed and in whichever state it is.
    func testReportOnACoreWithNothingLiveMovesNothing() throws {
        XCTAssertTrue(XrayCore.ffiInfo.supports(.networkChange))
        let nothing = XrayNetworkChangeResult(wireGuardAccepted: 0, quicAccepted: 0)
        let core = try XrayCore(configJSON: config)
        XCTAssertEqual(try core.networkChanged(), nothing)
        try core.start()
        for _ in 0..<16 {
            XCTAssertEqual(try core.networkChanged(), nothing)
        }
        try core.stop()
        XCTAssertEqual(try core.networkChanged(), nothing)
    }

    /// The report is a shared call: it may run beside itself and the data
    /// path, as path updates arrive on a queue of their own.
    func testConcurrentReportsAreSafe() throws {
        let core = try XrayCore(configJSON: config)
        try core.start()
        defer { try? core.stop() }
        let failures = Failures()
        DispatchQueue.concurrentPerform(iterations: 64) { _ in
            do {
                try core.networkChanged()
            } catch {
                failures.add()
            }
        }
        XCTAssertEqual(failures.count, 0)
    }
}

private final class Failures: @unchecked Sendable {
    private let lock = NSLock()
    private var failed = 0

    func add() {
        lock.lock()
        failed += 1
        lock.unlock()
    }

    var count: Int {
        lock.lock()
        defer { lock.unlock() }
        return failed
    }
}
