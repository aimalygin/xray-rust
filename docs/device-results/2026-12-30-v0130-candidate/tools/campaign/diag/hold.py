import sys
p=sys.argv[1]+'/platform/apple/Sources/XrayAppleClient/Debug/XrayProtocolDeviceProbe.swift'; s=open(p).read()
def once(a,b):
    global s
    assert s.count(a)==1,(s.count(a),a); s=s.replace(a,b)
once('''        let stress = ProcessInfo.processInfo.environment["XRAY_V012_FANOUT"] == "1"
''','''        if ProcessInfo.processInfo.environment["XRAY_DIAG_HOLD"] == "1" {
            // Three downloads stop reading after 4 MiB for 60 s; small exchanges and other downloads go on meanwhile.
            let size = 32 * 1024 * 1024, whole = Data(repeating: 42, count: size), part = Data(repeating: 42, count: 4 * 1024 * 1024)
            let began = clock.systemUptime
            emit(["event": "hold-start"])
            let pings = Task {
                while !Task.isCancelled {
                    let sent = clock.systemUptime
                    let reply = try? await ProbeExchange.run(host: host, port: port, request: Data("ping\\n".utf8), tcpLength: 2)
                    if Task.isCancelled { return }
                    emit(["event": "hold-ping", "at": sent - began, "latency": clock.systemUptime - sent, "ok": reply == Data("ok".utf8)])
                    try? await Task.sleep(nanoseconds: 300_000_000)
                }
            }
            await withTaskGroup(of: Void.self) { group in
                for flow in 0..<3 {
                    group.addTask {
                        let reply = try? await ProbeExchange.run(host: host, port: port, request: Data("down \\(size)\\n".utf8),
                                                                 tcpLength: size, timeout: 88, holdAfter: 4 * 1024 * 1024, hold: 60)
                        await self.emit(["event": "hold-flow", "flow": flow, "at": clock.systemUptime - began, "ok": reply == whole])
                    }
                }
                for start in [10.0, 30.0, 45.0] {
                    group.addTask {
                        try? await Task.sleep(nanoseconds: UInt64(start * 1e9))
                        await withTaskGroup(of: Void.self) { inner in
                            for _ in 0..<4 {
                                inner.addTask {
                                    let sent = clock.systemUptime
                                    let reply = try? await ProbeExchange.run(host: host, port: port, request: Data("down 4194304\\n".utf8),
                                                                             tcpLength: 4 * 1024 * 1024, timeout: 30)
                                    await self.emit(["event": "hold-other", "at": sent - began, "seconds": clock.systemUptime - sent, "ok": reply == part])
                                }
                            }
                        }
                    }
                }
            }
            pings.cancel()
            guard let stats = try await controller.runtimeStats(), let usage = try await controller.protocolProbeCPU() else { throw Failure.missingStats }
            emit(["event": "hold-end", "seconds": clock.systemUptime - began, "footprint": stats.physicalFootprintBytes,
                  "peak": usage["peakFootprint"] ?? 0, "dropped": stats.droppedPackets,
                  "sameRuntime": stats.runtimeIdentifier == initial.runtimeIdentifier])
            try await controller.stop()
            try await waitDisconnected()
            return
        }
        let stress = ProcessInfo.processInfo.environment["XRAY_V012_FANOUT"] == "1"
''')
once('''tcpLength: Int?, timeout: TimeInterval = 10) async throws -> Data {
        try await withCheckedThrowingContinuation { continuation in
            let exchange = ProbeExchange(host: host, port: port, request: request, tcpLength: tcpLength, completion: continuation)
''','''tcpLength: Int?, timeout: TimeInterval = 10,
                    holdAfter: Int? = nil, hold: TimeInterval = 0) async throws -> Data {
        try await withCheckedThrowingContinuation { continuation in
            let exchange = ProbeExchange(host: host, port: port, request: request, tcpLength: tcpLength, completion: continuation)
            exchange.holdAfter = holdAfter; exchange.hold = hold
''')
once('''    private var received = Data()
''','''    private var received = Data()
    private var holdAfter: Int?
    private var hold: TimeInterval = 0
''')
once('''    private func read() {
''','''    private func read() {
        if let at = holdAfter, received.count >= at {
            holdAfter = nil
            queue.asyncAfter(deadline: .now() + hold) { [self] in if completion != nil { read() } }
            return
        }
''')
s=s.replace('maximumLength: min(8192, tcpLength - received.count)','maximumLength: min(65536, tcpLength - received.count)')
open(p,'w').write(s)
