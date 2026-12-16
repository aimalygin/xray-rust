#if DEBUG && os(iOS)
import Foundation
import Network
@preconcurrency import NetworkExtension
import SwiftUI
import UIKit
import XrayAppleShared
import XrayMobileAdapter

/// Explicit, local development entry point. Normal launches never read the
/// fixture or touch the separate probe manager. No profile-store writes occur.
@available(iOS 15.0, *)
@MainActor
public struct XrayProtocolDeviceProbeView: View {
    @State private var status = "Preparing protocol checks…"
    @StateObject private var probe = ProtocolDeviceProbe()
    public init() {}
    public var body: some View {
        VStack(spacing: 16) {
            Text("Xray device checks").font(.headline)
            Text(status).multilineTextAlignment(.center)
        }
        .padding()
        .task { await probe.run { status = $0 } }
    }
}

@MainActor
@available(iOS 15.0, *)
private final class ProtocolDeviceProbe: ObservableObject {
    private struct Fixture: Decodable {
        enum Mode: String, Decodable {
            case smoke, transitions, lifecycle, resources
            case udpSweep = "udp-sweep"
            case lockWake = "lock-wake"
            case transitionsReset = "transitions-reset"
        }
        let cases: [Profile]
        let tcpPort: UInt16
        let udpPort: UInt16
        let mode: Mode?
        let probeHost: String?
        let loadSeconds: Int?
        let udpPayloadSizes: [Int]?
        let udpRepeats: Int?
        let redactionMarker: String?
        let invalidImports: [InvalidImport]?
        /// Links imported on their own, one per profile-import transition.
        let imports: [LinkImport]?
        var trafficHost: String { probeHost ?? "v07-probe.test" }
    }
    private struct Profile: Decodable {
        let format: String
        let label: String?
        let expectFakeDNS: Bool?
        /// Absent when the case has no share link: only its JSON is used.
        let text: String?
        let configJSON: String
        let serverAddress: String
        /// False for outbounds without a UDP relay (HTTP CONNECT): UDP checks
        /// then require that no datagram is answered instead of an echo.
        let udp: Bool?
        /// Waited after every connect. The reverse bridge opens its first
        /// tunnel two seconds after the core starts.
        let settleSeconds: Double?
        /// IPv4 and IPv6 datagram sizes, when the default 1392 and 1372 bytes
        /// exceed what the outbound carries (a MASQUE tunnel's 1280-byte packets).
        let udpPayloadBytes: [Int]?
        /// TUN sniffing (v0.11): instead of the traffic sweep, each probe
        /// connects to an address, sends first bytes that name a host, and
        /// must be echoed or refused.
        let sniffProbes: [SniffProbe]?
        /// WireGuard without keepAlive (v0.11): after lock/wake the tunnel
        /// stays up this long with no flow, so its device closes, and traffic
        /// must then pass again on the same runtime.
        let idleRestartSeconds: Double?
    }
    private struct SniffProbe: Decodable {
        let transition: String
        let host: String
        /// Base64 of the first bytes: an HTTP request or a TLS ClientHello.
        let payload: String
        /// "echo" or "refused".
        let expect: String
    }
    private struct LinkImport: Decodable {
        let transition: String
        let format: String
        let text: String
        let serverAddress: String
    }
    private struct InvalidImport: Decodable {
        let scenario: String
        let format: String
        let text: String
    }
    private enum Failure: Int, CustomNSError {
        case configuration, mismatch, missingStats, shutdown, budget, retainedFlows
        case transitionTimeout, unexpectedRuntimeRestart
        case transitionFailure
        static var errorDomain: String { "XrayProtocolDeviceProbe" }
        var errorCode: Int { rawValue }
    }
    private static let managerName = "Xray v0.7 Device Probe"
    private let controller = NetworkExtensionTunnelController(managerDescription: managerName)
    private let documents = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
    private var rows: [[String: Any]] = []
    private var label = "setup"
    private var udpExpected = true
    private var expectsFakeDNS = false
    private var settleSeconds = 0.0
    private var udpPayloadBytes = [1392, 1372]

    func run(update: (String) -> Void) async {
        if ProcessInfo.processInfo.environment["XRAY_STARTUP_PROBE_DEVICE_CHECK"] == "1" {
            await XrayStartupProbeDeviceCheck().run(update: update)
            return
        }
        let priorIdleTimer = UIApplication.shared.isIdleTimerDisabled
        UIApplication.shared.isIdleTimerDisabled = true
        defer { UIApplication.shared.isIdleTimerDisabled = priorIdleTimer }
        var passed = false
        do {
            let input = documents.appendingPathComponent("v07-probe.json")
            let size = try input.resourceValues(forKeys: [.fileSizeKey]).fileSize ?? 0
            guard (1...524_288).contains(size) else { throw Failure.configuration }
            let fixture = try JSONDecoder().decode(Fixture.self, from: Data(contentsOf: input))
            guard (1...16).contains(fixture.cases.count), fixture.tcpPort > 0, fixture.udpPort > 0 else {
                throw Failure.configuration
            }
            let labels = fixture.trafficHost.split(separator: ".", omittingEmptySubsequences: false)
            guard fixture.trafficHost.hasSuffix(".test"), fixture.trafficHost.utf8.count <= 253,
                  labels.allSatisfy({ !$0.isEmpty && $0.utf8.count <= 63 && $0.utf8.allSatisfy {
                      (97...122).contains($0) || (48...57).contains($0) || $0 == 45
                  } }) else { throw Failure.configuration }
            let info = XrayCore.ffiInfo
            emit(["event": "abi", "major": info.version.major, "minor": info.version.minor])
            try invalidImports(fixture)
            try linkImports(fixture)
            try await cleanup()
            for item in fixture.cases {
                label = item.label ?? item.format
                udpExpected = item.udp ?? true
                expectsFakeDNS = item.expectFakeDNS ?? false
                settleSeconds = item.settleSeconds ?? 0
                udpPayloadBytes = item.udpPayloadBytes ?? [1392, 1372]
                guard (0...30).contains(settleSeconds), udpPayloadBytes.count == 2,
                      udpPayloadBytes.allSatisfy({ (1...4096).contains($0) }) else { throw Failure.configuration }
                update("\(label): import and VPN startup")
                if let text = item.text {
                    // Exercise the actual Swift -> FFI -> Rust import on the device.
                    _ = try Self.importedServerAddress(text, format: item.format)
                    emit(["event": "import", "result": "passed"])
                } else {
                    // No share link exists for this case; its JSON is the profile.
                    emit(["event": "import", "result": "not-applicable"])
                }
                // The provider reads this JSON from the keychain unchanged; a
                // saved importer profile is migrated there, as in production.
                let profile = XrayClientProfile(
                    name: Self.managerName,
                    providerBundleIdentifier: XrayClientProfile.defaultProviderBundleIdentifier(
                        hostBundleIdentifier: Bundle.main.bundleIdentifier),
                    serverAddress: item.serverAddress, configJSON: item.configJSON,
                    debugLoggingEnabled: false, useTunFileDescriptor: true, tunRuntimeProfile: .mobile)
                if let trial = ProcessInfo.processInfo.environment["XRAY_V012_TRIAL"] {
                    try await tunTrial(fixture, profile: profile, trial: trial, update: update)
                    try await cleanup()
                    continue
                }
                if let probes = item.sniffProbes {
                    try await sniffing(fixture, probes: probes, profile: profile, update: update)
                    try await cleanup()
                    continue
                }
                if fixture.mode == .udpSweep {
                    try await udpSweep(fixture, profile: profile, update: update)
                    try await cleanup()
                    continue
                }
                if fixture.mode == .lifecycle || fixture.mode == .resources {
                    if fixture.mode == .lifecycle { try await lifecycle(fixture, profile: profile, update: update) }
                    else { try await resources(fixture, profile: profile, update: update) }
                    try await cleanup()
                    continue
                }
                if let mode = fixture.mode, mode != .smoke {
                    try await transitions(fixture, item: item, profile: profile, update: update)
                    try await cleanup()
                    continue
                }
                for cycle in 1...3 {
                    update("\(label): TCP, UDP and DNS — cycle \(cycle)/3")
                    let started = Date()
                    try await startAndSettle(profile)
                    emit(["event": "connected", "cycle": cycle,
                          "seconds": Date().timeIntervalSince(started)])
                    try await traffic(fixture)
                    try await sample(cycle: cycle, stage: "after-traffic")
                    try await closeActiveFlows(fixture, cycle: cycle)
                    try await traffic(fixture)
                    emit(["event": "traffic-after-close", "cycle": cycle, "result": "passed"])
                    try await sample(cycle: cycle, stage: "after-recovery")
                    try await controller.stop()
                    try await waitDisconnected()
                    emit(["event": "disconnected", "cycle": cycle, "result": "passed"])
                }
                try await cleanup()
            }
            passed = true
        } catch {
            // Error domains/codes are enough to locate failures; config/key
            // material and untrusted server messages never enter the report.
            let error = error as NSError
            emit(["event": "failure", "domain": error.domain, "code": error.code])
            try? await sample(cycle: 0, stage: "failure")
        }
        do { try await cleanup() }
        catch { passed = false; emit(["event": "cleanup", "result": "failed"]) }
        do {
            let input = documents.appendingPathComponent("v07-probe.json")
            if FileManager.default.fileExists(atPath: input.path) {
                try FileManager.default.removeItem(at: input)
            }
        } catch { passed = false; emit(["event": "fixture-removal", "result": "failed"]) }
        emit(["event": "complete", "result": passed ? "passed" : "failed"])
        update(passed ? "Checks passed. Test VPN removed." : "A check failed. See the device report.")
    }

    /// VLESS links go through the SDK's own importer, every other format
    /// through Swift -> FFI -> Rust.
    private static func importedServerAddress(_ text: String, format: String) throws -> String {
        if format == "vless" { return try XrayVlessURLImporter.profile(from: text).serverAddress }
        guard let format = XrayProfileFormat(rawValue: format) else { throw Failure.configuration }
        return try XrayProfileImporter.profile(from: text, format: format).serverAddress
    }

    private func startAndSettle(_ profile: XrayClientProfile) async throws {
        try await controller.start(profile: profile)
        if settleSeconds > 0 { try await Task.sleep(nanoseconds: UInt64(settleSeconds * 1_000_000_000)) }
    }

    /// Each link kind must import and name the server it was written for.
    /// Nothing connects with these profiles.
    private func linkImports(_ fixture: Fixture) throws {
        guard let inputs = fixture.imports, !inputs.isEmpty else { return }
        guard inputs.count <= 8 else { throw Failure.configuration }
        for input in inputs {
            label = input.transition
            guard try Self.importedServerAddress(input.text, format: input.format) == input.serverAddress else {
                throw Failure.mismatch
            }
            emit(["event": "link-import", "transition": input.transition, "format": input.format,
                  "result": "passed"])
        }
        label = "setup"
    }

    /// Malformed links must be rejected, and neither the error nor its
    /// description may echo the fixture's marker (a stand-in credential).
    private func invalidImports(_ fixture: Fixture) throws {
        guard let inputs = fixture.invalidImports, !inputs.isEmpty else { return }
        guard let marker = fixture.redactionMarker, marker.utf8.count >= 16, inputs.count <= 8 else {
            throw Failure.configuration
        }
        for input in inputs {
            label = input.scenario
            guard input.text.contains(marker),
                  input.format == "vless" || XrayProfileFormat(rawValue: input.format) != nil else {
                throw Failure.configuration
            }
            var rejected = false
            do { _ = try Self.importedServerAddress(input.text, format: input.format) }
            catch {
                rejected = true
                guard !String(reflecting: error).contains(marker),
                      !(error as NSError).localizedDescription.contains(marker) else { throw Failure.mismatch }
            }
            guard rejected else { throw Failure.mismatch }
            emit(["event": "invalid-import-redaction", "format": input.format, "result": "passed"])
        }
        label = "setup"
    }

    /// One tunnel start per case; each probe opens its own TCP flow to an
    /// address, so only the name in its first bytes can route it.
    private func sniffing(_ fixture: Fixture, probes: [SniffProbe], profile: XrayClientProfile,
                          update: (String) -> Void) async throws {
        guard (1...8).contains(probes.count) else { throw Failure.configuration }
        let decoded: [(SniffProbe, Data)] = try probes.map { probe in
            guard let payload = Data(base64Encoded: probe.payload), (1...8192).contains(payload.count),
                  probe.expect == "echo" || probe.expect == "refused",
                  IPv4Address(probe.host) != nil || IPv6Address(probe.host) != nil,
                  !probe.transition.isEmpty, probe.transition.utf8.count <= 64 else { throw Failure.configuration }
            return (probe, payload)
        }
        update("\(label): TUN sniffing")
        let started = Date()
        try await startAndSettle(profile)
        emit(["event": "connected", "cycle": 1, "seconds": Date().timeIntervalSince(started)])
        for (probe, payload) in decoded {
            let exchangeStarted = ProcessInfo.processInfo.systemUptime
            emit(["event": "sniff-start", "transition": probe.transition, "expected": probe.expect])
            do {
                let reply = try await ProbeExchange.run(host: probe.host, port: fixture.tcpPort, request: payload,
                                                        tcpLength: payload.count,
                                                        timeout: probe.expect == "echo" ? 10 : 5)
                guard probe.expect == "echo", reply == payload else {
                    emit(["event": probe.expect == "echo" ? "sniff-mismatch" : "sniff-unexpected-echo",
                          "transition": probe.transition])
                    throw Failure.mismatch
                }
                emit(["event": "sniff", "transition": probe.transition, "expected": "echo", "result": "passed",
                      "exchangeSeconds": ProcessInfo.processInfo.systemUptime - exchangeStarted])
            } catch let error as Failure {
                throw error
            } catch {
                // A refusal is a flow closed, reset or left unanswered with
                // nothing echoed; part of an echo is neither.
                let detail = error as NSError
                guard probe.expect == "refused", !ProbeExchange.receivedSome(error) else {
                    emit(["event": "sniff-failed", "transition": probe.transition, "expected": probe.expect,
                          "domain": detail.domain, "code": detail.code])
                    throw Failure.mismatch
                }
                emit(["event": "sniff", "transition": probe.transition, "expected": "refused", "result": "passed",
                      "domain": detail.domain, "code": detail.code,
                      "exchangeSeconds": ProcessInfo.processInfo.systemUptime - exchangeStarted])
            }
        }
        try await sample(cycle: 1, stage: "after-sniffing")
        try await controller.stop()
        try await waitDisconnected()
        emit(["event": "disconnected", "cycle": 1, "result": "passed"])
    }

    private func udpSweep(_ fixture: Fixture, profile: XrayClientProfile,
                          update: (String) -> Void) async throws {
        guard udpExpected else { throw Failure.configuration }
        let sizes = fixture.udpPayloadSizes ?? [32, 1200, 1300, 1340, 1350, 1360, 1372, 1392, 1420, 1450]
        let repeats = fixture.udpRepeats ?? 2
        guard (1...16).contains(sizes.count), (1...3).contains(repeats),
              sizes.allSatisfy({ (1...4096).contains($0) }) else { throw Failure.configuration }
        try await startAndSettle(profile)
        try await sample(cycle: 0, stage: "udp-sweep-start")
        var failures = 0
        for host in ["198.51.100.7", "2001:db8::7"] {
            for size in sizes {
                for attempt in 1...repeats {
                    update("\(label): UDP \(size) bytes — \(attempt)/\(repeats)")
                    let payload = Data((0..<size).map { UInt8($0 % 251) })
                    let started = ProcessInfo.processInfo.systemUptime
                    emit(["event": "udp-size-start", "host": host, "bytes": size,
                          "attempt": attempt, "timeoutSeconds": 2])
                    do {
                        let reply = try await ProbeExchange.run(host: host, port: fixture.udpPort,
                            request: payload, tcpLength: nil, timeout: 2)
                        guard reply == payload else { throw Failure.mismatch }
                        emit(["event": "udp-size-result", "host": host, "bytes": size,
                              "attempt": attempt, "result": "passed",
                              "exchangeSeconds": ProcessInfo.processInfo.systemUptime - started])
                    } catch {
                        failures += 1
                        let detail = error as NSError
                        emit(["event": "udp-size-result", "host": host, "bytes": size,
                              "attempt": attempt, "result": "failed", "domain": detail.domain,
                              "code": detail.code,
                              "exchangeSeconds": ProcessInfo.processInfo.systemUptime - started])
                    }
                }
            }
        }
        try await sample(cycle: 0, stage: "udp-sweep-end")
        try await controller.stop()
        try await waitDisconnected()
        emit(["event": "udp-sweep-complete", "attempts": sizes.count * repeats * 2,
              "failures": failures])
        guard failures == 0 else { throw Failure.mismatch }
    }

    private func lifecycle(_ fixture: Fixture, profile: XrayClientProfile,
                           update: (String) -> Void) async throws {
        for cycle in 1...3 {
            update("\(label): отмена подключения — \(cycle)/3")
            let task = Task { try await controller.start(profile: profile) }
            var observedConnecting = false
            for _ in 0..<500 {
                let status = await controller.currentStatus()
                if status == .connecting { observedConnecting = true; break }
                if status == .connected { break }
                try await Task.sleep(nanoseconds: 10_000_000)
            }
            let cancelledAt = ProcessInfo.processInfo.systemUptime
            task.cancel()
            var cancelled = false
            do { try await task.value }
            catch is CancellationError { cancelled = true }
            // A race that already connected is not cancellation evidence.
            guard observedConnecting, cancelled else {
                emit(["event": "cancel-missed", "cycle": cycle, "observedConnecting": observedConnecting,
                      "cancellationError": cancelled])
                try await controller.stop()
                throw Failure.configuration
            }
            try await waitDisconnected()
            try await Task.sleep(nanoseconds: 1_000_000_000)
            let settled = await controller.currentStatus()
            guard settled == .disconnected || settled == .invalid else { throw Failure.shutdown }
            emit(["event": "startup-cancelled", "cycle": cycle, "result": "passed",
                  "seconds": ProcessInfo.processInfo.systemUptime - cancelledAt])
            try await startAndSettle(profile)
            try await traffic(fixture)
            try await sample(cycle: cycle, stage: "after-cancel-restart")
            try await controller.stop()
            try await waitDisconnected()
        }
        for cycle in 1...5 {
            update("\(label): быстрый перезапуск — \(cycle)/5")
            let start = ProcessInfo.processInfo.systemUptime
            try await startAndSettle(profile)
            try await traffic(fixture)
            try await sample(cycle: cycle, stage: "rapid-restart")
            try await controller.stop()
            try await waitDisconnected()
            emit(["event": "rapid-restart", "cycle": cycle, "result": "passed",
                  "seconds": ProcessInfo.processInfo.systemUptime - start])
        }
    }

    private func tunTrial(_ fixture: Fixture, profile: XrayClientProfile, trial: String,
                          update: (String) -> Void) async throws {
        try await startAndSettle(profile)
        try await Task.sleep(nanoseconds: 5_000_000_000)
        guard let base = try await controller.protocolProbeCPU(), let mtu = base["mtu"],
              let workers = base["workers"], "\(Int(mtu))-\(Int(workers))" == trial,
              let initial = try await controller.runtimeStats() else { throw Failure.mismatch }
        let port = fixture.tcpPort
        let host = "198.51.100.7"
        let clock = ProcessInfo.processInfo
        emit(["event": "tun-ready", "trial": trial, "values": base, "footprint": initial.physicalFootprintBytes])
        let stress = ProcessInfo.processInfo.environment["XRAY_V012_FANOUT"] == "1"
        let stages = stress ? Array(repeating: ("down", 96), count: 3)
            : [("up", 1), ("up", 64), ("down", 8), ("down", 8), ("down", 8)]
        for (index, spec) in stages.enumerated() {
            let (direction, flows) = spec
            let stage = "\(trial)-\(index)-\(direction)-\(flows)"
            update("TUN \(trial) · \(direction) × \(flows)")
            let length = stress ? 1024 * 1024 : 32 * 1024 * 1024 / flows
            let body = Data(repeating: 42, count: length)
            var request = Data("\(direction) \(length)\n".utf8)
            if direction == "up" { request.append(body) }
            let payload = request
            let expected = direction == "up" ? Data("ok".utf8) : body
            let ping = Data("ping\n".utf8)
            let idleStart = clock.systemUptime
            guard try await ProbeExchange.run(host: host, port: port, request: ping, tcpLength: 2)
                == Data("ok".utf8) else { throw Failure.mismatch }
            let idle = clock.systemUptime - idleStart
            guard let before = try await controller.protocolProbeCPU() else { throw Failure.missingStats }
            let started = clock.systemUptime
            let monitor = Task {
                while !Task.isCancelled {
                    do {
                        try await Task.sleep(nanoseconds: 300_000_000)
                        let sent = clock.systemUptime
                        let response = try await ProbeExchange.run(host: host, port: port, request: ping, tcpLength: 2)
                        guard !Task.isCancelled else { return }
                        let elapsed = clock.systemUptime - sent
                        guard response == Data("ok".utf8), let stats = try await controller.runtimeStats()
                        else { throw Failure.missingStats }
                        emit(["event": "tun-sample", "stage": stage, "latency": elapsed,
                              "at": sent - started, "footprint": stats.physicalFootprintBytes,
                              "dropped": stats.droppedPackets, "runtime": stats.runtimeIdentifier])
                    } catch {
                        if !Task.isCancelled { emit(["event": "tun-ping-failed", "stage": stage]) }
                        return
                    }
                }
            }
            defer { monitor.cancel() }
            try await withThrowingTaskGroup(of: Void.self) { group in
                for _ in 0..<flows {
                    group.addTask {
                        let reply = try await ProbeExchange.run(host: host, port: port, request: payload,
                                                               tcpLength: expected.count, timeout: 90)
                        guard reply == expected else { throw Failure.mismatch }
                    }
                }
                try await group.waitForAll()
            }
            let seconds = clock.systemUptime - started
            monitor.cancel()
            guard let after = try await controller.protocolProbeCPU(), before["pid"] == after["pid"],
                  let stats = try await controller.runtimeStats(), initial.runtimeIdentifier == stats.runtimeIdentifier
            else { throw Failure.unexpectedRuntimeRestart }
            emit(["event": "tun-result", "stage": stage, "bytes": length * flows, "seconds": seconds,
                  "idle": idle, "before": before, "after": after, "footprint": stats.physicalFootprintBytes,
                  "thermal": clock.thermalState.rawValue, "dropped": stats.droppedPackets])
            try await Task.sleep(nanoseconds: 2_000_000_000)
            try await sample(cycle: index, stage: stage)
        }
        try await controller.stop()
        try await waitDisconnected()
    }

    private func resources(_ fixture: Fixture, profile: XrayClientProfile,
                           update: (String) -> Void) async throws {
        let seconds = fixture.loadSeconds ?? 20
        guard (5...60).contains(seconds) else { throw Failure.configuration }
        try await startAndSettle(profile)
        try await traffic(fixture)
        try await verifyConnectionClosure(cycle: 0, allowEmpty: true)
        try await Task.sleep(nanoseconds: 5_000_000_000)
        guard let baseline = try await controller.runtimeStats() else { throw Failure.missingStats }
        let runtime = baseline.runtimeIdentifier
        try await resourceSample(cycle: 0, stage: "baseline")
        for cycle in 1...2 {
            for concurrency in [1, 8] {
                let stage = "load-\(concurrency)"
                update("\(label): нагрузка \(concurrency) соединений — \(cycle)/2")
                guard let before = try await controller.protocolProbeCPU() else { throw Failure.missingStats }
                let started = ProcessInfo.processInfo.systemUptime
                let deadline = started + Double(seconds)
                let bytes = try await withThrowingTaskGroup(of: Int.self, returning: Int.self) { group in
                    for lane in 0..<concurrency {
                        group.addTask {
                            try await ProbeExchange.load(host: lane % 2 == 0 ? "198.51.100.7" : "2001:db8::7",
                                port: fixture.tcpPort, seconds: Double(seconds))
                        }
                    }
                    while ProcessInfo.processInfo.systemUptime < deadline {
                        try await resourceSample(cycle: cycle, stage: stage)
                        try await Task.sleep(nanoseconds: 1_000_000_000)
                    }
                    var total = 0
                    for try await count in group { total += count }
                    return total
                }
                guard let after = try await controller.protocolProbeCPU(),
                      let stats = try await controller.runtimeStats(),
                      stats.runtimeIdentifier == runtime,
                      before["pid"] == after["pid"], bytes > 0,
                      let startCPU = before["userSeconds"], let endCPU = after["userSeconds"],
                      let startSystem = before["systemSeconds"], let endSystem = after["systemSeconds"],
                      let startTime = before["uptime"], let endTime = after["uptime"], endTime > startTime
                else { throw Failure.unexpectedRuntimeRestart }
                emit(["event": "load-result", "cycle": cycle, "concurrency": concurrency,
                      "seconds": endTime - startTime, "echoedBytes": bytes,
                      "userCPUSeconds": endCPU - startCPU, "systemCPUSeconds": endSystem - startSystem,
                      "result": "passed", "runtime": runtime])
                try await verifyConnectionClosure(cycle: cycle, allowEmpty: true)
                for _ in 0..<5 {
                    try await Task.sleep(nanoseconds: 1_000_000_000)
                    try await resourceSample(cycle: cycle, stage: "recovery-\(concurrency)")
                }
                guard let recovered = try await controller.runtimeStats(),
                      recovered.runtimeIdentifier == runtime,
                      recovered.physicalFootprintBytes <= baseline.physicalFootprintBytes + 8 * 1024 * 1024,
                      recovered.threadCount <= baseline.threadCount + 8
                else { throw Failure.budget }
            }
        }
        try await traffic(fixture)
        try await controller.stop()
        try await waitDisconnected()
        emit(["event": "resource-complete", "result": "passed"])
    }

    private func resourceSample(cycle: Int, stage: String) async throws {
        try await sample(cycle: cycle, stage: stage)
        guard let cpu = try await controller.protocolProbeCPU() else { throw Failure.missingStats }
        emit(["event": "cpu-sample", "cycle": cycle, "stage": stage, "values": cpu,
              "thermalState": ProcessInfo.processInfo.thermalState.rawValue])
    }

    private func transitions(_ fixture: Fixture, item: Profile, profile: XrayClientProfile,
                             update: (String) -> Void) async throws {
        guard let config = try JSONSerialization.jsonObject(with: Data(item.configJSON.utf8)) as? [String: Any],
              let outbound = (config["outbounds"] as? [[String: Any]])?.first,
              let settings = outbound["settings"] as? [String: Any] else { throw Failure.configuration }
        let port: UInt16?
        if item.format == "wireguard" {
            let endpoint = ((settings["peers"] as? [[String: Any]])?.first?["endpoint"] as? String) ?? ""
            port = endpoint.split(separator: ":").last.flatMap { UInt16($0) }
        } else {
            // The flat form, or VLESS's older "vnext" list.
            let server = (settings["vnext"] as? [[String: Any]])?.first ?? settings
            port = (server["port"] as? NSNumber).flatMap { UInt16(exactly: $0.intValue) }
        }
        guard let port, port > 0 else { throw Failure.configuration }
        let signals = XrayDeviceProbeSignals { [weak self] in self?.emit($0) }
        signals.start(host: item.serverAddress, port: port)
        defer { signals.stop() }
        update("\(label): включите Wi-Fi и оставьте приложение открытым")
        try await waitForSignal {
            signals.carrier == "wifi" && signals.carrierRoute == "wifi" && signals.active
                && ProcessInfo.processInfo.systemUptime - signals.carrierRouteChangedAt >= 3
        }
        try await startAndSettle(profile)
        emit(["event": "connected", "cycle": 1])
        guard let initial = try await controller.runtimeStats() else { throw Failure.missingStats }
        try await recover(fixture, stage: "wifi-baseline", since: signals.carrierRouteChangedAt)
        var transitionFailed = false
        for interface in fixture.mode == .lockWake ? [] : ["cellular", "wifi"] {
            let instruction = interface == "cellular"
                ? "Отключите Wi-Fi, дождитесь LTE/5G и вернитесь в Xray"
                : "Включите Wi-Fi и вернитесь в Xray"
            update("\(label): \(instruction)")
            emit(["event": "action-required", "action": interface])
            try await waitForSignal { signals.carrier == interface && signals.active }
            let changedAt = signals.carrierChangedAt
            do {
                try await recover(fixture, stage: interface, since: changedAt)
                guard signals.carrier == interface else { throw Failure.transitionTimeout }
                try await sameRuntime(initial.runtimeIdentifier)
            } catch {
                transitionFailed = true
                let error = error as NSError
                emit(["event": "transition-failed", "stage": interface,
                      "domain": error.domain, "code": error.code])
                try? await sample(cycle: 1, stage: "\(interface)-failure")
                if fixture.mode == .transitionsReset, interface == "cellular", item.format == "wireguard" {
                    // Diagnostic only: preserve the failed automatic recovery
                    // verdict even if explicitly closing connections helps.
                    update("\(label): проверка пересоздания соединений, оставьте LTE/5G включённым")
                    emit(["event": "diagnostic-connection-close", "stage": "cellular"])
                    do {
                        _ = try await controller.closeActiveConnections()
                        let resetAt = ProcessInfo.processInfo.systemUptime
                        try await recover(fixture, stage: "cellular-after-connection-close", since: resetAt)
                        guard signals.carrier == "cellular" else { throw Failure.transitionTimeout }
                        try await sameRuntime(initial.runtimeIdentifier)
                    } catch {
                        let error = error as NSError
                        emit(["event": "diagnostic-reset-failed", "domain": error.domain, "code": error.code])
                    }
                }
                // Still test return to Wi-Fi after cellular failure. A failed
                // Wi-Fi recovery cannot provide a useful lock/wake baseline.
                if interface == "wifi" { throw Failure.transitionFailure }
            }
        }
        signals.resetLockObservation()
        update("\(label): заблокируйте iPhone на 30 секунд, затем разблокируйте и вернитесь в Xray")
        emit(["event": "action-required", "action": "lock-30-seconds"])
        try await waitForSignal {
            guard let locked = signals.lockedAt, let unlocked = signals.unlockedAt else { return false }
            return unlocked - locked >= 15 && signals.active
        }
        let unlockedAt = signals.unlockedAt!
        emit(["event": "lock-interval", "seconds": unlockedAt - signals.lockedAt!])
        try await recover(fixture, stage: "after-unlock", since: unlockedAt)
        try await sameRuntime(initial.runtimeIdentifier)
        if let idle = item.idleRestartSeconds {
            guard (300...900).contains(idle) else { throw Failure.configuration }
            // No flow from the probe now; the fixture blocks every other one.
            // The relay's log shows the device that answers afterwards is new
            // (scripts/check-v011-wireguard-restart.py, from this row's time).
            update("\(label): оставьте приложение открытым, проверка простоя \(Int(idle / 60)) мин")
            emit(["event": "idle-start", "seconds": idle])
            try await Task.sleep(nanoseconds: UInt64(idle * 1_000_000_000))
            let resumedAt = ProcessInfo.processInfo.systemUptime
            try await recover(fixture, stage: "after-idle", since: resumedAt)
            try await sameRuntime(initial.runtimeIdentifier)
            emit(["event": "idle-restart", "transition": "idle-device-restart", "result": "passed"])
        }
        try await closeActiveFlows(fixture, cycle: 1)
        try await controller.stop()
        try await waitDisconnected()
        emit(["event": "disconnected", "cycle": 1, "result": "passed"])
        if transitionFailed { throw Failure.transitionFailure }
    }

    private func waitForSignal(_ ready: () -> Bool) async throws {
        let deadline = ProcessInfo.processInfo.systemUptime + 180
        while !ready() {
            guard ProcessInfo.processInfo.systemUptime < deadline else { throw Failure.transitionTimeout }
            try await Task.sleep(nanoseconds: 200_000_000)
        }
    }

    private func sameRuntime(_ identifier: String) async throws {
        guard let current = try await controller.runtimeStats(), current.runtimeIdentifier == identifier else {
            throw Failure.unexpectedRuntimeRestart
        }
    }

    private func recover(_ fixture: Fixture, stage: String, since: TimeInterval) async throws {
        let attemptStart = ProcessInfo.processInfo.systemUptime
        let deadline = attemptStart + 45
        var retries = 0
        while true {
            do {
                try await traffic(fixture, deadline: deadline)
                emit(["event": "transition-recovered", "stage": stage, "result": "passed",
                      "secondsSincePathOrUnlock": ProcessInfo.processInfo.systemUptime - since,
                      "activeRecoverySeconds": ProcessInfo.processInfo.systemUptime - attemptStart,
                      "retries": retries])
                try await sample(cycle: 1, stage: stage)
                return
            } catch {
                guard ProcessInfo.processInfo.systemUptime < deadline else { throw error }
                retries += 1
                emit(["event": "recovery-retry", "stage": stage, "attempt": retries])
                try await Task.sleep(nanoseconds: 500_000_000)
            }
        }
    }

    private func traffic(_ fixture: Fixture, deadline: TimeInterval? = nil) async throws {
        func timeout() throws -> TimeInterval {
            let remaining = (deadline ?? (ProcessInfo.processInfo.systemUptime + 10)) - ProcessInfo.processInfo.systemUptime
            guard remaining > 0 else { throw Failure.transitionTimeout }
            return min(10, remaining)
        }
        if expectsFakeDNS { try await dnsAnchor(fixture, timeout: try timeout()) }
        for host in ["198.51.100.7", "2001:db8::7", fixture.trafficHost] {
            let exchangeStarted = ProcessInfo.processInfo.systemUptime
            emit(["event": "tcp-start", "host": host])
            let payload = Data((0..<65_536).map { UInt8($0 % 251) })
            let reply = try await ProbeExchange.run(host: host, port: fixture.tcpPort,
                                                   request: payload, tcpLength: payload.count, timeout: try timeout())
            guard reply == payload else { throw Failure.mismatch }
            emit(["event": "tcp", "host": host, "bytes": payload.count, "result": "passed",
                  "exchangeSeconds": ProcessInfo.processInfo.systemUptime - exchangeStarted])
        }
        for (host, count) in [("198.51.100.7", udpPayloadBytes[0]), ("2001:db8::7", udpPayloadBytes[1])] {
            let payload = Data((0..<count).map { UInt8($0 % 251) })
            let started = ProcessInfo.processInfo.systemUptime
            // Evidence transition ids; the v0.9 profile names HTTP's refusals.
            let family = host.contains(":") ? "ipv6" : "ipv4"
            if !udpExpected {
                // Negative control: the outbound has no UDP relay, so an echo
                // would mean the datagram bypassed it. Silence or an error is
                // the fail-closed result; the error class is retained.
                emit(["event": "udp-refusal-start", "host": host, "bytes": count])
                do {
                    _ = try await ProbeExchange.run(host: host, port: fixture.udpPort, request: payload,
                                                    tcpLength: nil, timeout: min(3, try timeout()))
                    emit(["event": "udp-unexpected-reply", "host": host])
                    throw Failure.mismatch
                } catch let error as Failure {
                    throw error
                } catch {
                    let detail = error as NSError
                    emit(["event": "udp-refused", "host": host, "transition": "\(family)-udp-refused",
                          "result": "passed", "domain": detail.domain,
                          "code": detail.code, "exchangeSeconds": ProcessInfo.processInfo.systemUptime - started])
                }
                continue
            }
            emit(["event": "udp-start", "host": host, "bytes": count])
            let reply: Data
            do {
                reply = try await ProbeExchange.run(host: host, port: fixture.udpPort,
                                                   request: payload, tcpLength: nil, timeout: try timeout())
            } catch {
                let detail = error as NSError
                emit(["event": "udp-failed", "host": host, "domain": detail.domain,
                      "code": detail.code, "exchangeSeconds": ProcessInfo.processInfo.systemUptime - started])
                throw error
            }
            guard reply == payload else { throw Failure.mismatch }
            emit(["event": "udp", "host": host, "bytes": count, "result": "passed",
                  "transition": "\(family)-udp",
                  "exchangeSeconds": ProcessInfo.processInfo.systemUptime - started])
        }
        try await dnsAnchor(fixture, timeout: try timeout())
    }

    private func dnsAnchor(_ fixture: Fixture, timeout: TimeInterval) async throws {
        let id = UInt16.random(in: 1...UInt16.max)
        var query = Data([UInt8(id >> 8), UInt8(id & 255), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0])
        for part in fixture.trafficHost.split(separator: ".") { query.append(UInt8(part.utf8.count)); query.append(contentsOf: part.utf8) }
        query.append(contentsOf: [0, 0, 1, 0, 1])
        let reply = try await ProbeExchange.run(host: "198.18.0.1", port: 53, request: query, tcpLength: nil, timeout: timeout)
        guard reply.count == query.count + 16, reply.prefix(2) == query.prefix(2),
              reply[2] & 0x80 != 0, reply[3] & 15 == 0, reply[6] == 0, reply[7] == 1 else { throw Failure.mismatch }
        let address = reply.suffix(4)
        guard expectsFakeDNS ? address.prefix(2) == Data([198, 19]) : address == Data([198, 51, 100, 7])
        else { throw Failure.mismatch }
        emit(["event": expectsFakeDNS ? "dns-fakeip-anchor" : "dns-anchor", "result": "passed"])
    }

    private func sample(cycle: Int, stage: String) async throws {
        if let events = try await controller.protocolProbeNetworkEvents() {
            emit(["event": "network-observer", "stage": stage, "events": events])
        }
        guard let stats = try await controller.runtimeStats() else { throw Failure.missingStats }
        guard stats.physicalFootprintBytes > 0, stats.physicalFootprintBytes < 45 * 1024 * 1024,
              stats.tunFdReadLoopExits == 0, stats.tunFdWriteLoopExits == 0 else { throw Failure.budget }
        emit(["event": "sample", "cycle": cycle, "stage": stage,
              "rss": stats.residentMemoryBytes, "footprint": stats.physicalFootprintBytes,
              "threads": stats.threadCount, "tcp": stats.activeTCPFlows, "udp": stats.activeUDPFlows,
              "inboundPackets": stats.inboundPackets, "outboundPackets": stats.outboundPackets,
              "droppedPackets": stats.droppedPackets,
              "tunFDReadLoopExits": stats.tunFdReadLoopExits,
              "tunFDWriteLoopExits": stats.tunFdWriteLoopExits,
              "runtime": stats.runtimeIdentifier])

    }

    /// An outbound without UDP (HTTP CONNECT) leaves no association open after
    /// the traffic sweep, so hold one idle TCP echo flow for the close request
    /// to cancel. The fixture echo drops a flow only after 10 s without data,
    /// so the flow must end within 5 s of the close request to count.
    private func closeActiveFlows(_ fixture: Fixture, cycle: Int) async throws {
        guard !udpExpected else { return try await verifyConnectionClosure(cycle: cycle) }
        let tcpPort = fixture.tcpPort
        let held = Task { () -> (TimeInterval, Error?) in
            do {
                // One byte echoed, two awaited: the flow stays open and idle.
                _ = try await ProbeExchange.run(host: "198.51.100.7", port: tcpPort,
                                                request: Data([0x68]), tcpLength: 2, timeout: 20)
                return (ProcessInfo.processInfo.systemUptime, nil)
            } catch {
                return (ProcessInfo.processInfo.systemUptime, error)
            }
        }
        try await Task.sleep(nanoseconds: 1_000_000_000)
        emit(["event": "held-tcp-flow", "cycle": cycle, "host": "198.51.100.7"])
        let closeRequested = ProcessInfo.processInfo.systemUptime
        try await verifyConnectionClosure(cycle: cycle)
        let (endedAt, error) = await held.value
        let seconds = endedAt - closeRequested
        guard let error, seconds >= 0, seconds < 5 else {
            emit(["event": "held-tcp-flow-survived", "cycle": cycle, "seconds": seconds])
            throw Failure.retainedFlows
        }
        let detail = error as NSError
        emit(["event": "held-tcp-flow-closed", "cycle": cycle, "result": "passed",
              "domain": detail.domain, "code": detail.code, "seconds": seconds])
    }

    private func verifyConnectionClosure(cycle: Int, allowEmpty: Bool = false) async throws {
        guard let requested = try await controller.protocolProbeConnectionIDs(close: true),
              allowEmpty || !requested.isEmpty else { throw Failure.missingStats }
        let closed = Set(requested)
        let start = ProcessInfo.processInfo.systemUptime
        emit(["event": "connection-close-request", "cycle": cycle, "ids": requested])
        try await Task.sleep(nanoseconds: 2_000_000_000)
        while true {
            guard let current = try await controller.protocolProbeConnectionIDs() else { throw Failure.missingStats }
            let remaining = closed.intersection(current)
            if remaining.isEmpty {
                emit(["event": "connection-close-verified", "cycle": cycle,
                      "closedIDs": requested, "newIDs": current,
                      "seconds": ProcessInfo.processInfo.systemUptime - start])
                // iOS can create fresh background/DNS work after the one-shot
                // close request. Record totals, but verify the requested IDs.
                try await sample(cycle: cycle, stage: "after-close")
                return
            }
            guard ProcessInfo.processInfo.systemUptime - start < 10 else {
                emit(["event": "connection-close-retained", "cycle": cycle, "ids": remaining.sorted()])
                throw Failure.retainedFlows
            }
            try await Task.sleep(nanoseconds: 200_000_000)
        }
    }

    private func waitDisconnected() async throws {
        for _ in 0..<100 {
            let status = await controller.currentStatus()
            if status == .disconnected || status == .invalid { return }
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        throw Failure.shutdown
    }

    private func cleanup() async throws {
        let managers = try await NETunnelProviderManager.loadAllFromPreferences()
        for manager in managers where manager.localizedDescription == Self.managerName {
            guard let configuration = manager.protocolConfiguration as? NETunnelProviderProtocol,
                  configuration.providerBundleIdentifier == XrayClientProfile.defaultProviderBundleIdentifier(
                    hostBundleIdentifier: Bundle.main.bundleIdentifier) else { throw Failure.configuration }
            manager.connection.stopVPNTunnel()
            try await waitDisconnected()
            let reference = configuration.providerConfiguration?[XrayTunnelProviderMessage.providerConfigReferenceKey] as? String
            try await manager.removeFromPreferences()
            if let reference { try XrayKeychainConfigStore().remove(reference: reference) }
        }
    }

    private func emit(_ values: [String: Any]) {
        var row = values
        row["protocol"] = label
        row["time"] = ISO8601DateFormatter().string(from: Date())
        rows.append(row)
        if let data = try? JSONSerialization.data(withJSONObject: row, options: [.sortedKeys]),
           let line = String(data: data, encoding: .utf8) { print("XRAY_V07_DEVICE \(line)") }
        if let data = try? JSONSerialization.data(withJSONObject: rows, options: [.prettyPrinted, .sortedKeys]) {
            try? data.write(to: documents.appendingPathComponent("v07-result.json"), options: [.atomic, .completeFileProtectionUnlessOpen])
        }
    }
}

/// Serial-queue completion, bounded read size and a wall-clock timeout prevent
/// failed peers from retaining an app-side connection or continuation.
private final class ProbeExchange: @unchecked Sendable {
    private enum Failure: Int, CustomNSError {
        case timeout, closed, oversized
        /// The peer closed after part of the expected bytes.
        case partial
        static var errorDomain: String { "XrayProtocolDeviceProbe.Network" }
        var errorCode: Int { rawValue }
    }
    /// Whether a failed exchange had received any bytes.
    static func receivedSome(_ error: Error) -> Bool { (error as? Failure) == .partial }
    private let connection: NWConnection
    private let queue = DispatchQueue(label: "org.xrayrust.v07-probe")
    private let request: Data
    private let tcpLength: Int?
    private var received = Data()
    private var loadDeadline: TimeInterval?
    private var totalBytes = 0
    private var loadCompletion: CheckedContinuation<Int, Error>?
    private var completion: CheckedContinuation<Data, Error>?

    private init(host: String, port: UInt16, request: Data, tcpLength: Int?, completion: CheckedContinuation<Data, Error>?) {
        self.request = request; self.tcpLength = tcpLength; self.completion = completion
        connection = NWConnection(host: NWEndpoint.Host(host), port: NWEndpoint.Port(rawValue: port)!,
                                  using: tcpLength == nil ? .udp : .tcp)
    }
    static func run(host: String, port: UInt16, request: Data, tcpLength: Int?, timeout: TimeInterval = 10) async throws -> Data {
        try await withCheckedThrowingContinuation { continuation in
            let exchange = ProbeExchange(host: host, port: port, request: request, tcpLength: tcpLength, completion: continuation)
            exchange.start(timeout: timeout)
        }
    }
    static func load(host: String, port: UInt16, seconds: TimeInterval) async throws -> Int {
        try await withCheckedThrowingContinuation { continuation in
            let exchange = ProbeExchange(host: host, port: port,
                request: Data((0..<65_536).map { UInt8($0 % 251) }), tcpLength: 65_536, completion: nil)
            exchange.loadCompletion = continuation
            exchange.loadDeadline = ProcessInfo.processInfo.systemUptime + seconds
            exchange.start(timeout: seconds + 10)
        }
    }
    private func start(timeout: TimeInterval) {
        connection.stateUpdateHandler = { [self] state in
            switch state {
            case .ready:
                connection.send(content: request, completion: .contentProcessed { [self] error in
                    if let error { finish(.failure(error)) } else { read() }
                })
            case .failed(let error): finish(.failure(error))
            case .waiting(let error): print("XRAY_V07_NETWORK waiting=\(error)")
            case .cancelled: finish(.failure(Failure.closed))
            default: break
            }
        }
        connection.start(queue: queue)
        queue.asyncAfter(deadline: .now() + timeout) { [weak self] in
            guard let self else { return }
            finish(.failure(received.isEmpty ? Failure.timeout : Failure.partial))
        }
    }
    private func read() {
        if let tcpLength {
            connection.receive(minimumIncompleteLength: 1, maximumLength: min(8192, tcpLength - received.count)) { [self] data, _, closed, error in
                if let error { finish(.failure(error)); return }
                if let data { received.append(data) }
                if received.count == tcpLength { finish(.success(received)) }
                else if closed { finish(.failure(received.isEmpty ? Failure.closed : Failure.partial)) }
                else { read() }
            }
        } else {
            connection.receiveMessage { [self] data, _, _, error in
                if let error { finish(.failure(error)) }
                else if let data, data.count <= 4096 { finish(.success(data)) }
                else { finish(.failure(Failure.oversized)) }
            }
        }
    }
    private func finishLoad(_ result: Result<Int, Error>) {
        guard let completion = loadCompletion else { return }
        loadCompletion = nil
        connection.stateUpdateHandler = nil
        connection.cancel()
        completion.resume(with: result)
    }
    private func finish(_ result: Result<Data, Error>) {
        if let loadCompletion {
            switch result {
            case .success(let data):
                guard data == request else { finishLoad(.failure(Failure.oversized)); return }
                totalBytes += data.count
                if ProcessInfo.processInfo.systemUptime < (loadDeadline ?? 0), totalBytes < 512 * 1024 * 1024 {
                    received.removeAll(keepingCapacity: true)
                    connection.send(content: request, completion: .contentProcessed { [self] error in
                        if let error { finishLoad(.failure(error)) } else { read() }
                    })
                    return
                }
                finishLoad(.success(totalBytes))
            case .failure(let error): finishLoad(.failure(error))
            }
            // Keep the continuation alive until finishLoad resumes it.
            _ = loadCompletion
            return
        }
        guard let completion else { return }
        self.completion = nil
        connection.stateUpdateHandler = nil
        connection.cancel()
        completion.resume(with: result)
    }
}
#endif
