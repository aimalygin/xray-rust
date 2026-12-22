#if canImport(NetworkExtension)
import CoreFoundation
import Darwin
import Dispatch
import Foundation
@preconcurrency import NetworkExtension
import XrayAppleShared
import XrayMobileAdapter

public enum XrayPacketTunnelProviderError: Error, LocalizedError, CustomNSError {
    case missingConfigJSON
    case invalidStartupProbeConfiguration
    case invalidDNSConfiguration
    case invalidDNSRoutingTopology
    case outboundServerResolutionFailed
    case dnsBootstrapTimedOut
    case startSuperseded
    case invalidGeodataConfiguration
    case startupProbeTimedOut
    /// The core stopped reading or writing the borrowed utun descriptor, so the tunnel would
    /// move no packets; the provider cancels the tunnel with this error.
    case tunFileDescriptorStopped

    public static let errorDomain = "XrayAppleTunnel.XrayPacketTunnelProviderError"

    public var errorCode: Int {
        switch self {
        case .missingConfigJSON:
            return 0
        case .invalidStartupProbeConfiguration:
            return 1
        case .invalidDNSConfiguration:
            return 2
        case .invalidDNSRoutingTopology:
            return 3
        case .outboundServerResolutionFailed:
            return 4
        case .dnsBootstrapTimedOut:
            return 5
        case .startSuperseded:
            return 6
        case .invalidGeodataConfiguration:
            return 7
        case .startupProbeTimedOut:
            return 8
        case .tunFileDescriptorStopped:
            return 9
        }
    }

    public var errorDescription: String? {
        switch self {
        case .missingConfigJSON:
            return "Missing Xray JSON configuration."
        case .invalidStartupProbeConfiguration:
            return "Startup probe requires an explicit HTTP or HTTPS URL and a valid timeout."
        case .invalidDNSConfiguration:
            return "DNS requires enabled dns.fakeIp, at least one dns.servers upstream, or explicit IP servers; fake-IP cannot be combined with explicit servers."
        case .invalidDNSRoutingTopology:
            return "Fake-IP without dns.servers cannot use Freedom or WireGuard as the default or from a TUN domain-capable routing rule."
        case .outboundServerResolutionFailed:
            return "A proxy or DNS bootstrap hostname could not be resolved before tunnel DNS interception was enabled."
        case .dnsBootstrapTimedOut:
            return "DNS bootstrap resolution exceeded the overall preflight deadline."
        case .startSuperseded:
            return "Tunnel start was superseded by a newer lifecycle request."
        case .invalidGeodataConfiguration:
            return "Geodata requires both an App Group identifier and an existing safe relative directory without symbolic links."
        case .startupProbeTimedOut:
            return "Startup probe preflight exceeded its deadline."
        case .tunFileDescriptorStopped:
            return "The core stopped moving packets over the tunnel's utun descriptor."
        }
    }
}

enum XrayPacketTunnelStartupProbeConfiguration: Equatable {
    case disabled
    case enabled(XrayStartupProbeOptions)
    case invalid

    var logDescription: String {
        switch self {
        case .disabled:
            return "disabled"
        case .enabled:
            return "enabled"
        case .invalid:
            return "invalid"
        }
    }

    var options: XrayStartupProbeOptions? {
        guard case let .enabled(options) = self else {
            return nil
        }
        return options
    }
}

enum XrayPacketTunnelDNSConfiguration: Equatable {
    case system
    case custom([String])
    case invalid

    var logDescription: String {
        switch self {
        case .system:
            return "system"
        case let .custom(servers):
            return "custom(\(servers.count))"
        case .invalid:
            return "invalid"
        }
    }
}

enum XrayPacketTunnelResolvedDNSConfiguration: Equatable {
    case localDNSAnchor
    case custom([String])

    var logDescription: String {
        switch self {
        case .localDNSAnchor:
            return "localDnsAnchor"
        case let .custom(servers):
            return "custom(\(servers.count))"
        }
    }
}

final class XrayPacketTunnelLifecycle<Resource> {
    struct Token: Equatable {
        fileprivate let generation: UInt64
    }

    private let lock = NSRecursiveLock()
    private let stopResource: (Resource) -> Void
    private var generation: UInt64 = 0
    private var activeResource: Resource?
    private var pendingStartCancellation: (generation: UInt64, cancel: () -> Void)?

    init(stopResource: @escaping (Resource) -> Void) {
        self.stopResource = stopResource
    }

    func beginStart() -> Token {
        lock.lock()
        generation &+= 1
        let cancellation = pendingStartCancellation?.cancel
        pendingStartCancellation = nil
        let resource = activeResource
        activeResource = nil
        let token = Token(generation: generation)
        lock.unlock()

        cancellation?()
        if let resource {
            stopResource(resource)
        }
        return token
    }

    func isCurrent(_ token: Token) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return token.generation == generation
    }

    @discardableResult
    func install(_ resource: Resource, for token: Token) -> Bool {
        lock.lock()
        guard token.generation == generation, activeResource == nil else {
            lock.unlock()
            stopResource(resource)
            return false
        }
        activeResource = resource
        lock.unlock()
        return true
    }

    @discardableResult
    func performStartStep(for token: Token, _ body: () -> Void) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard token.generation == generation else {
            return false
        }
        body()
        return true
    }

    @discardableResult
    func finishStart(for token: Token, _ body: () -> Void) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard token.generation == generation, activeResource != nil else {
            return false
        }
        body()
        return true
    }

    @discardableResult
    func cancelStart(_ token: Token) -> Bool {
        lock.lock()
        guard token.generation == generation else {
            lock.unlock()
            return false
        }
        generation &+= 1
        let cancellation = pendingStartCancellation?.cancel
        pendingStartCancellation = nil
        lock.unlock()
        cancellation?()
        return true
    }

    @discardableResult
    func registerPendingStartCancellation(
        for token: Token,
        _ cancellation: @escaping () -> Void
    ) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard token.generation == generation,
              pendingStartCancellation == nil,
              activeResource == nil
        else {
            return false
        }
        pendingStartCancellation = (token.generation, cancellation)
        return true
    }

    @discardableResult
    func clearPendingStartCancellation(for token: Token) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard pendingStartCancellation?.generation == token.generation else {
            return false
        }
        pendingStartCancellation = nil
        return true
    }

    func stop() {
        lock.lock()
        generation &+= 1
        let cancellation = pendingStartCancellation?.cancel
        pendingStartCancellation = nil
        let resource = activeResource
        activeResource = nil
        lock.unlock()

        cancellation?()
        if let resource {
            stopResource(resource)
        }
    }

    @discardableResult
    func stop(ifCurrent token: Token) -> Bool {
        lock.lock()
        guard token.generation == generation else {
            lock.unlock()
            return false
        }
        generation &+= 1
        let cancellation = pendingStartCancellation?.cancel
        pendingStartCancellation = nil
        let resource = activeResource
        activeResource = nil
        lock.unlock()

        cancellation?()
        if let resource {
            stopResource(resource)
        }
        return true
    }

    func active() -> Resource? {
        lock.lock()
        defer { lock.unlock() }
        return activeResource
    }
}

final class XrayPacketTunnelWorkGate: @unchecked Sendable {
    private let lock = NSLock()
    private var isOccupied = false
    private var waiter: (() -> Void)?

    func tryAcquire() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard !isOccupied else {
            return false
        }
        isOccupied = true
        return true
    }

    /// Acquires the gate now and returns true, or returns false and hands the gate to `onAcquired`
    /// when the holder releases it. A later waiter replaces an earlier one, which then never runs,
    /// so at most one piece of work waits behind a blocked holder.
    func acquireOrWait(_ onAcquired: @escaping () -> Void) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard isOccupied else {
            isOccupied = true
            return true
        }
        waiter = onAcquired
        return false
    }

    func release() {
        lock.lock()
        let next = waiter
        waiter = nil
        isOccupied = next != nil
        lock.unlock()
        next?()
    }
}

final class XrayPacketTunnelBoundedTask<Output>: @unchecked Sendable {
    typealias Work = (_ shouldContinue: @escaping () -> Bool) throws -> Output
    typealias Completion = (Result<Output, Error>) -> Void

    private enum State: Equatable {
        case initialized
        case running
        case finished
    }

    private let lock = NSLock()
    private let deadline: DispatchTime
    private let workQueue: DispatchQueue
    private let workGate: XrayPacketTunnelWorkGate?
    private let timerQueue: DispatchQueue
    private let completionQueue: DispatchQueue
    private let timeoutError: Error
    private var completion: Completion?
    private var state = State.initialized
    private var timer: DispatchSourceTimer?
    private var workItem: DispatchWorkItem?

    init(
        deadline: DispatchTime,
        workQueue: DispatchQueue,
        workGate: XrayPacketTunnelWorkGate? = nil,
        timerQueue: DispatchQueue,
        completionQueue: DispatchQueue,
        timeoutError: Error,
        completion: @escaping Completion
    ) {
        self.deadline = deadline
        self.workQueue = workQueue
        self.workGate = workGate
        self.timerQueue = timerQueue
        self.completionQueue = completionQueue
        self.timeoutError = timeoutError
        self.completion = completion
    }

    @discardableResult
    func start(_ work: @escaping Work) -> Bool {
        lock.lock()
        guard state == .initialized else {
            lock.unlock()
            return false
        }

        let timer = DispatchSource.makeTimerSource(queue: timerQueue)
        timer.schedule(deadline: deadline)
        timer.setEventHandler { [weak self] in
            guard let self else {
                return
            }
            self.finish(.failure(self.timeoutError))
        }

        let workGate = self.workGate
        let workItem = DispatchWorkItem { [weak self, workGate] in
            defer { workGate?.release() }
            guard let self else {
                return
            }
            guard self.shouldContinue() else {
                self.finish(.failure(self.timeoutError))
                return
            }
            let result = Result {
                try work { [weak self] in
                    self?.shouldContinue() == true
                }
            }
            self.finish(result, enforceDeadline: true)
        }

        state = .running
        self.timer = timer
        timer.resume()
        self.workItem = workItem
        // A busy gate runs the work once its holder leaves, if the deadline still allows it;
        // the work item itself checks that and releases the gate.
        let workQueue = self.workQueue
        let acquiredWorker = workGate?.acquireOrWait { workQueue.async(execute: workItem) } ?? true
        if acquiredWorker {
            workQueue.async(execute: workItem)
        }
        lock.unlock()
        return acquiredWorker
    }

    func cancel(with error: Error) {
        finish(.failure(error))
    }

    func shouldContinue() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return state != .finished && DispatchTime.now() < deadline
    }

    private func finish(
        _ result: Result<Output, Error>,
        enforceDeadline: Bool = false
    ) {
        lock.lock()
        guard state != .finished else {
            lock.unlock()
            return
        }
        let finalResult: Result<Output, Error>
        if enforceDeadline, DispatchTime.now() >= deadline {
            finalResult = .failure(timeoutError)
        } else {
            finalResult = result
        }
        state = .finished
        timer?.setEventHandler {}
        timer?.cancel()
        timer = nil
        workItem = nil
        let completion = self.completion
        self.completion = nil
        lock.unlock()

        if let completion {
            completionQueue.async {
                completion(finalResult)
            }
        }
    }
}

@available(iOSApplicationExtension 15.0, tvOSApplicationExtension 17.0, macOSApplicationExtension 13.0, *)
enum XrayPacketTunnelStartupProbePreflight {
    private static let startupProbeWorkQueue = DispatchQueue(
        label: "org.xrayrust.apple.packet-tunnel.startup-probe.worker",
        qos: .userInitiated
    )
    private static let timerQueue = DispatchQueue(
        label: "org.xrayrust.apple.packet-tunnel.startup-probe.deadline",
        qos: .userInitiated
    )

    static func start<Resource>(
        resolvedConfig: XrayPacketTunnelProvider.ResolvedConfig,
        lifecycle: XrayPacketTunnelLifecycle<Resource>,
        lifecycleToken: XrayPacketTunnelLifecycle<Resource>.Token,
        diagnosticLogDirectory: URL?,
        completionQueue: DispatchQueue,
        applyNetworkSettings: @escaping (XrayPacketTunnelProvider.ResolvedConfig) -> Void,
        completionHandler: @escaping (Error?) -> Void
    ) {
        guard let options = resolvedConfig.startupProbeConfiguration.options else {
            if !lifecycle.performStartStep(for: lifecycleToken, { applyNetworkSettings(resolvedConfig) }) {
                completionHandler(XrayPacketTunnelProviderError.startSuperseded)
            }
            return
        }

        // A separate unstarted core preserves the full config and DNS policy.
        // It never discovers/borrows utun or starts listeners and packet I/O.
        let probeLifecycle = XrayPacketTunnelLifecycle<XrayCore> { try? $0.stop() }
        let probeToken = probeLifecycle.beginStart()
        let task = XrayPacketTunnelBoundedTask<XrayPacketTunnelProvider.ResolvedConfig>(
            deadline: .now() + .milliseconds(Int(options.timeoutMs)) + .seconds(5),
            workQueue: Self.startupProbeWorkQueue,
            timerQueue: Self.timerQueue,
            completionQueue: completionQueue,
            timeoutError: XrayPacketTunnelProviderError.startupProbeTimedOut
        ) { result in
            // Also cancels native work if the outer deadline won the race.
            probeLifecycle.stop()
            _ = lifecycle.clearPendingStartCancellation(for: lifecycleToken)
            guard lifecycle.isCurrent(lifecycleToken) else {
                completionHandler(XrayPacketTunnelProviderError.startSuperseded)
                return
            }
            switch result {
            case let .success(preparedConfig):
                if !lifecycle.performStartStep(for: lifecycleToken, { applyNetworkSettings(preparedConfig) }) {
                    completionHandler(XrayPacketTunnelProviderError.startSuperseded)
                }
            case let .failure(error):
                if lifecycle.cancelStart(lifecycleToken) {
                    XrayAppleLog.configureFileLogging(directory: nil)
                }
                XrayAppleLog.error(
                    "PacketTunnelProvider",
                    "Startup probe failed before network settings: \(error.localizedDescription)"
                )
                completionHandler(error)
            }
        }
        guard lifecycle.registerPendingStartCancellation(for: lifecycleToken, {
            task.cancel(with: XrayPacketTunnelProviderError.startSuperseded)
            probeLifecycle.stop()
        }) else {
            task.cancel(with: XrayPacketTunnelProviderError.startSuperseded)
            return
        }
        task.start { shouldContinue in
            guard shouldContinue() else {
                throw XrayPacketTunnelProviderError.startupProbeTimedOut
            }
            let core = try XrayPacketTunnelProvider.makeCore(
                resolvedConfig: resolvedConfig,
                borrowedDarwinTunFileDescriptor: nil,
                diagnosticLogDirectory: diagnosticLogDirectory
            )
            guard probeLifecycle.install(core, for: probeToken) else {
                throw XrayPacketTunnelProviderError.startSuperseded
            }
            defer { probeLifecycle.stop() }
            try core.preflightStartupProbe()
            guard shouldContinue() else {
                throw XrayPacketTunnelProviderError.startupProbeTimedOut
            }
            var preparedConfig = resolvedConfig
            preparedConfig.startupProbeConfiguration = .disabled
            return preparedConfig
        }
    }
}

private final class XrayWeakReference<Value: AnyObject>: @unchecked Sendable {
    weak var value: Value?

    init(_ value: Value) {
        self.value = value
    }
}

struct XrayPacketTunnelResourceSnapshot: Equatable {
    var residentMemoryBytes: UInt64
    var physicalFootprintBytes: UInt64
    var threadCount: UInt64

    static func current() -> Self {
        Self(
            residentMemoryBytes: currentResidentMemoryBytes(),
            physicalFootprintBytes: currentPhysicalFootprintBytes(),
            threadCount: currentThreadCount()
        )
    }

    private static func currentResidentMemoryBytes() -> UInt64 {
        var info = mach_task_basic_info_data_t()
        var count = mach_msg_type_number_t(
            MemoryLayout<mach_task_basic_info_data_t>.size / MemoryLayout<natural_t>.size
        )
        let result = withUnsafeMutablePointer(to: &info) { pointer in
            pointer.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(
                    mach_task_self_,
                    task_flavor_t(MACH_TASK_BASIC_INFO),
                    $0,
                    &count
                )
            }
        }
        guard result == KERN_SUCCESS else {
            return 0
        }
        return UInt64(info.resident_size)
    }

    private static func currentPhysicalFootprintBytes() -> UInt64 {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(
            MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<natural_t>.size
        )
        let result = withUnsafeMutablePointer(to: &info) { pointer in
            pointer.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(
                    mach_task_self_,
                    task_flavor_t(TASK_VM_INFO),
                    $0,
                    &count
                )
            }
        }
        guard result == KERN_SUCCESS else {
            return 0
        }
        return UInt64(info.phys_footprint)
    }

    private static func currentThreadCount() -> UInt64 {
        var threads: thread_act_array_t?
        var count: mach_msg_type_number_t = 0
        guard task_threads(mach_task_self_, &threads, &count) == KERN_SUCCESS else {
            return 0
        }
        if let threads {
            let address = vm_address_t(UInt(bitPattern: threads))
            let size = vm_size_t(Int(count) * MemoryLayout<thread_t>.stride)
            vm_deallocate(mach_task_self_, address, size)
        }
        return UInt64(count)
    }
}

@available(iOSApplicationExtension 15.0, tvOSApplicationExtension 17.0, macOSApplicationExtension 13.0, *)
open class XrayPacketTunnelProvider: NEPacketTunnelProvider {
    private static let defaultStartupProbeTimeoutMs: UInt64 = 5_000
    private static let maximumStartupProbeTimeoutMs: UInt64 = 60_000
    private static let dnsBootstrapTimeout: DispatchTimeInterval = .seconds(5)
    private static let maximumCustomDNSServers = 8
    private static let maximumDNSHostAliasDepth = 8
    private static let maximumDNSServerTimeoutMs: UInt64 = 4_611_686_018_427
    private static let dnsServerObjectFields: Set<String> = [
        "address", "port", "domains", "expectedIPs", "expectIPs", "unexpectedIPs",
        "tag", "timeoutMs", "skipFallback", "queryStrategy", "finalQuery",
    ]
    private static let dnsServerIPPolicyFields = [
        "expectedIPs", "expectIPs", "unexpectedIPs",
    ]
    static let tunnelRemoteAddress = "198.18.0.1"
    static let tunnelLocalIPv4Address = "198.18.0.2"
    static let tunnelLocalIPv6Address = "fd00:7872::2"
    private static let debugStatsHandler: @Sendable (XrayCore) -> Void = {
        logDebugStats($0)
    }
    private static let dnsBootstrapWorkQueue = DispatchQueue(
        label: "org.xrayrust.apple.packet-tunnel.dns-bootstrap.worker",
        qos: .userInitiated
    )
    private static let dnsBootstrapTimerQueue = DispatchQueue(
        label: "org.xrayrust.apple.packet-tunnel.dns-bootstrap.deadline",
        qos: .userInitiated
    )
    private static let dnsBootstrapWorkGate = XrayPacketTunnelWorkGate()
    private let debugStatsQueue = DispatchQueue(
        label: "org.xrayrust.apple.packet-tunnel.debug-stats"
    )
    private let dnsBootstrapCompletionQueue = DispatchQueue(
        label: "org.xrayrust.apple.packet-tunnel.dns-bootstrap.completion",
        qos: .userInitiated
    )
    // Not `lazy`: `activeCore` reads it from any thread, and the first access
    // to a lazy property is not synchronized.
    private let lifecycle = XrayPacketTunnelLifecycle<XrayPacketTunnelRuntime> {
        $0.stop()
    }

    /// Override to bound concurrent streams on each Hysteria2 QUIC session.
    /// Called once per configured start, before DNS bootstrap and network settings.
    /// Returning nil preserves the core defaults (64 TCP streams / 128 UDP sessions).
    /// Throwing fails startup; settings are immutable for the running tunnel.
    open func hysteriaStreamLimits() throws -> XrayHysteriaStreamLimits? { nil }

    /// Override to run the TUN at another MTU (ABI 1.16). Called once per configured start,
    /// before DNS bootstrap and network settings. The provider gives the interface and the core
    /// the same value, falling back to 1500 when the library lacks `TUN_MTU`. Returning nil
    /// keeps 1500. Larger MTUs cost Network Extension memory: about 3 KiB per TCP flow at 9000.
    open func tunMtu() throws -> XrayTunMtu? { nil }

    /// Override to run the core's runtime on this many worker threads, 1...64 (ABI 1.18).
    /// Called once per configured start, before DNS bootstrap and network settings. Every core
    /// the start creates uses it: the checks before network settings, the startup-probe
    /// preflight and the data path. A count outside 1...64 fails startup before network
    /// settings. Returning nil keeps the library's default.
    open func runtimeWorkerThreads() throws -> UInt32? { nil }

    /// Override to opt into host admission for new TCP/UDP flows in either TUN backend.
    /// Called once per configured start, before DNS bootstrap and network settings.
    /// Returning nil preserves the original path without admission callbacks.
    /// The callback runs concurrently on bounded native workers, not the packet loop;
    /// keep it short and never call core/provider lifecycle methods from it.
    /// Avoid retaining the provider in the callback. A timeout bounds the decision,
    /// not callback execution. Apple does not supply an Android-style UID lookup.
    open func tunAdmissionOptions() throws -> XrayTunAdmissionOptions? { nil }

    /// Answers an app message that the provider does not handle itself.
    ///
    /// Called from `handleAppMessage` with the active data-path core, after the
    /// built-in close-connections request and before the stats request. The
    /// message is the app's bytes as sent and need not be text. Return the
    /// response data, or `nil` to fall through to the built-in handling (an
    /// unknown message then gets no response). Keep the work short, and do
    /// not start, stop or replace `core` from here.
    open func handleCustomAppMessage(_ messageData: Data, core: XrayCore) -> Data? { nil }

    /// The core of the running data path, or `nil` before a start has finished
    /// and after a stop. It can be read from any thread, so a subclass can take
    /// the core's snapshots on a timer of its own, for example counting
    /// connections per outbound while the app is closed, which
    /// `handleCustomAppMessage(_:core:)` reaches only when the app asks. Do not
    /// start, stop or replace the core through it, and do not keep it past
    /// `stopTunnel(with:completionHandler:)`: read it again on each use.
    public var activeCore: XrayCore? { lifecycle.active()?.core }

    static func resolvingHostOptions(
        _ config: ResolvedConfig,
        hysteriaStreamLimits: () throws -> XrayHysteriaStreamLimits?,
        tunAdmissionOptions: () throws -> XrayTunAdmissionOptions?,
        tunMtu: () throws -> XrayTunMtu? = { nil },
        runtimeWorkerThreads: () throws -> UInt32? = { nil }
    ) throws -> ResolvedConfig {
        var resolved = config
        resolved.hysteriaStreamLimits = try hysteriaStreamLimits()
        resolved.tunAdmission = try tunAdmissionOptions()
        resolved.tunMtu = try tunMtu().map(XrayCore.supportedTunMtu) ?? .standard
        resolved.runtimeWorkerThreads = try runtimeWorkerThreads()
        return resolved
    }

    open override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        let dnsBootstrapDeadline = DispatchTime.now() + Self.dnsBootstrapTimeout
        let optionKeys = options?.keys.sorted().joined(separator: ",") ?? "none"
        XrayAppleLog.info(
            "PacketTunnelProvider",
            "startTunnel invoked optionKeys=\(optionKeys)"
        )
        let lifecycleToken = lifecycle.beginStart()

        let resolvedConfig: ResolvedConfig?
        do {
            resolvedConfig = try Self.resolvedStartConfiguration(
                options: options,
                protocolConfiguration: protocolConfiguration
            )
        } catch {
            if lifecycle.cancelStart(lifecycleToken) {
                XrayAppleLog.configureFileLogging(directory: nil)
            }
            XrayAppleLog.error(
                "PacketTunnelProvider",
                "Invalid explicit geodata configuration"
            )
            completionHandler(error)
            return
        }
        guard var resolvedConfig else {
            if lifecycle.cancelStart(lifecycleToken) {
                XrayAppleLog.configureFileLogging(directory: nil)
            }
            XrayAppleLog.error("PacketTunnelProvider", "Missing config JSON")
            completionHandler(XrayPacketTunnelProviderError.missingConfigJSON)
            return
        }
        if case .invalid = resolvedConfig.startupProbeConfiguration {
            if lifecycle.cancelStart(lifecycleToken) {
                XrayAppleLog.configureFileLogging(directory: nil)
            }
            XrayAppleLog.error(
                "PacketTunnelProvider",
                "Invalid explicit startup probe configuration"
            )
            completionHandler(
                XrayPacketTunnelProviderError.invalidStartupProbeConfiguration
            )
            return
        }
        if case .invalid = resolvedConfig.dnsConfiguration {
            if lifecycle.cancelStart(lifecycleToken) {
                XrayAppleLog.configureFileLogging(directory: nil)
            }
            XrayAppleLog.error(
                "PacketTunnelProvider",
                "Invalid explicit DNS server configuration"
            )
            completionHandler(XrayPacketTunnelProviderError.invalidDNSConfiguration)
            return
        }
        do {
            resolvedConfig = try Self.resolvingHostOptions(
                resolvedConfig,
                hysteriaStreamLimits: hysteriaStreamLimits,
                tunAdmissionOptions: tunAdmissionOptions,
                tunMtu: tunMtu,
                runtimeWorkerThreads: runtimeWorkerThreads
            )
        } catch {
            if lifecycle.cancelStart(lifecycleToken) {
                XrayAppleLog.configureFileLogging(directory: nil)
            }
            XrayAppleLog.error("PacketTunnelProvider", "Invalid host runtime options")
            completionHandler(error)
            return
        }
        startDNSBootstrapPreflight(
            resolvedConfig: resolvedConfig,
            deadline: dnsBootstrapDeadline,
            lifecycleToken: lifecycleToken,
            completionHandler: completionHandler
        )
    }

    private func startDNSBootstrapPreflight(
        resolvedConfig: ResolvedConfig,
        deadline: DispatchTime,
        lifecycleToken: XrayPacketTunnelLifecycle<XrayPacketTunnelRuntime>.Token,
        completionHandler: @escaping (Error?) -> Void
    ) {
        let task = XrayPacketTunnelBoundedTask<ResolvedConfig>(
            deadline: deadline,
            workQueue: Self.dnsBootstrapWorkQueue,
            workGate: Self.dnsBootstrapWorkGate,
            timerQueue: Self.dnsBootstrapTimerQueue,
            completionQueue: dnsBootstrapCompletionQueue,
            timeoutError: XrayPacketTunnelProviderError.dnsBootstrapTimedOut
        ) { [weak self] result in
            guard let self else {
                completionHandler(CocoaError(.userCancelled))
                return
            }
            _ = self.lifecycle.clearPendingStartCancellation(for: lifecycleToken)
            guard self.lifecycle.isCurrent(lifecycleToken) else {
                XrayAppleLog.info(
                    "PacketTunnelProvider",
                    "Ignoring superseded DNS bootstrap preflight result"
                )
                completionHandler(XrayPacketTunnelProviderError.startSuperseded)
                return
            }
            switch result {
            case let .success(preparedConfig):
                self.startStartupProbePreflight(
                    resolvedConfig: preparedConfig,
                    lifecycleToken: lifecycleToken,
                    completionHandler: completionHandler
                )
            case let .failure(error):
                if self.lifecycle.cancelStart(lifecycleToken) {
                    XrayAppleLog.configureFileLogging(directory: nil)
                }
                XrayAppleLog.error(
                    "PacketTunnelProvider",
                    "Config validation or DNS bootstrap failed before network settings: \(error.localizedDescription)"
                )
                completionHandler(error)
            }
        }

        guard lifecycle.registerPendingStartCancellation(
            for: lifecycleToken,
            { task.cancel(with: XrayPacketTunnelProviderError.startSuperseded) }
        ) else {
            task.cancel(with: XrayPacketTunnelProviderError.startSuperseded)
            return
        }

        task.start { shouldContinue in
            guard shouldContinue() else {
                throw XrayPacketTunnelProviderError.dnsBootstrapTimedOut
            }
            try Self.validateConfigBeforeApplyingNetworkSettings(
                resolvedConfig.json,
                dnsConfiguration: resolvedConfig.dnsConfiguration,
                geodataSelection: resolvedConfig.geodataSelection,
                runtimeWorkerThreads: resolvedConfig.runtimeWorkerThreads
            )
            guard shouldContinue() else {
                throw XrayPacketTunnelProviderError.dnsBootstrapTimedOut
            }
            let preparedConfig = try Self.configPinningOutboundServerAddresses(
                resolvedConfig,
                shouldContinue: shouldContinue
            )
            guard shouldContinue() else {
                throw XrayPacketTunnelProviderError.dnsBootstrapTimedOut
            }
            try Self.validateConfigBeforeApplyingNetworkSettings(
                preparedConfig.json,
                dnsConfiguration: preparedConfig.dnsConfiguration,
                geodataSelection: preparedConfig.geodataSelection,
                runtimeWorkerThreads: preparedConfig.runtimeWorkerThreads
            )
            return preparedConfig
        }
    }

    private func startStartupProbePreflight(
        resolvedConfig: ResolvedConfig,
        lifecycleToken: XrayPacketTunnelLifecycle<XrayPacketTunnelRuntime>.Token,
        completionHandler: @escaping (Error?) -> Void
    ) {
        XrayPacketTunnelStartupProbePreflight.start(
            resolvedConfig: resolvedConfig,
            lifecycle: lifecycle,
            lifecycleToken: lifecycleToken,
            diagnosticLogDirectory: Self.diagnosticLogDirectory(
                debugLoggingEnabled: resolvedConfig.debugLoggingEnabled
            ),
            completionQueue: dnsBootstrapCompletionQueue,
            applyNetworkSettings: { [weak self] preparedConfig in
                guard let self else {
                    completionHandler(CocoaError(.userCancelled))
                    return
                }
                self.applyNetworkSettingsAndStartRuntime(
                    resolvedConfig: preparedConfig,
                    lifecycleToken: lifecycleToken,
                    completionHandler: completionHandler
                )
            },
            completionHandler: completionHandler
        )
    }

    private func applyNetworkSettingsAndStartRuntime(
        resolvedConfig: ResolvedConfig,
        lifecycleToken: XrayPacketTunnelLifecycle<XrayPacketTunnelRuntime>.Token,
        completionHandler: @escaping (Error?) -> Void
    ) {
        guard lifecycle.isCurrent(lifecycleToken) else {
            completionHandler(XrayPacketTunnelProviderError.startSuperseded)
            return
        }
        guard let resolvedDNSConfiguration = Self.resolvedDNSConfiguration(
            configJSON: resolvedConfig.json,
            explicit: resolvedConfig.dnsConfiguration
        ) else {
            if lifecycle.cancelStart(lifecycleToken) {
                XrayAppleLog.configureFileLogging(directory: nil)
            }
            XrayAppleLog.error(
                "PacketTunnelProvider",
                "DNS unavailable: enable dns.fakeIp, configure dns.servers, or configure explicit IP servers"
            )
            completionHandler(XrayPacketTunnelProviderError.invalidDNSConfiguration)
            return
        }
        XrayAppleLog.info(
            "PacketTunnelProvider",
            "Resolved config source=\(resolvedConfig.source) bytes=\(resolvedConfig.json.utf8.count) debugLogging=\(resolvedConfig.debugLoggingEnabled) useTunFileDescriptor=\(resolvedConfig.useTunFileDescriptor) tunRuntimeProfile=\(resolvedConfig.tunRuntimeProfile.rawValue) startupProbe=\(resolvedConfig.startupProbeConfiguration.logDescription) dns=\(resolvedDNSConfiguration.logDescription)"
        )
        let diagnosticLogDirectory = Self.diagnosticLogDirectory(
            debugLoggingEnabled: resolvedConfig.debugLoggingEnabled
        )
        XrayAppleLog.configureFileLogging(directory: diagnosticLogDirectory)
        if resolvedConfig.debugLoggingEnabled {
            XrayAppleLog.info(
                "PacketTunnelProvider",
                "Config summary \(Self.configSummary(resolvedConfig.json))"
            )
        }

        let settingsCompletion: (Error?) -> Void = { [weak self] error in
            guard let self else {
                XrayAppleLog.error("PacketTunnelProvider", "Provider released before network settings completed")
                completionHandler(CocoaError(.userCancelled))
                return
            }
            guard self.lifecycle.isCurrent(lifecycleToken) else {
                XrayAppleLog.info(
                    "PacketTunnelProvider",
                    "Ignoring superseded network settings callback"
                )
                completionHandler(XrayPacketTunnelProviderError.startSuperseded)
                return
            }
            if let error {
                XrayAppleLog.error(
                    "PacketTunnelProvider",
                    "setTunnelNetworkSettings failed: \(error.localizedDescription)"
                )
                _ = self.lifecycle.cancelStart(lifecycleToken)
                XrayAppleLog.configureFileLogging(directory: nil)
                completionHandler(error)
                return
            }
            XrayAppleLog.info("PacketTunnelProvider", "Tunnel network settings applied")

            do {
                let runtime = try self.makeRuntime(
                    resolvedConfig: resolvedConfig,
                    diagnosticLogDirectory: diagnosticLogDirectory,
                    lifecycleToken: lifecycleToken
                )
                guard self.lifecycle.install(runtime, for: lifecycleToken) else {
                    completionHandler(XrayPacketTunnelProviderError.startSuperseded)
                    return
                }
                let didFinish = self.lifecycle.finishStart(for: lifecycleToken) {
                    runtime.startNetworkObservation()
                    let providerReference = XrayWeakReference(self)
                    runtime.startTunFdLoopWatch(queue: self.debugStatsQueue) {
                        providerReference.value?.handleTunFdLoopStopped(lifecycleToken: lifecycleToken)
                    }
                    if resolvedConfig.debugLoggingEnabled {
                        runtime.startDebugStatsLogging(
                            queue: self.debugStatsQueue,
                            handler: Self.debugStatsHandler
                        )
                    }
                    XrayAppleLog.info(
                        "PacketTunnelProvider",
                        "startTunnel completed successfully"
                    )
                    completionHandler(nil)
                }
                if !didFinish {
                    completionHandler(XrayPacketTunnelProviderError.startSuperseded)
                }
            } catch {
                XrayAppleLog.error(
                    "PacketTunnelProvider",
                    "startTunnel failed: \(error.localizedDescription)"
                )
                if self.lifecycle.cancelStart(lifecycleToken) {
                    XrayAppleLog.configureFileLogging(directory: nil)
                }
                completionHandler(error)
            }
        }
        // Serialize the settings submission with stop/new-start invalidation.
        let didApplySettings = lifecycle.performStartStep(for: lifecycleToken) {
            setTunnelNetworkSettings(
                Self.networkSettings(
                    excludingServerAddresses: resolvedConfig.excludedServerAddresses,
                    resolvedDNSConfiguration: resolvedDNSConfiguration,
                    mtu: resolvedConfig.tunMtu
                ),
                completionHandler: settingsCompletion
            )
        }
        if !didApplySettings {
            completionHandler(XrayPacketTunnelProviderError.startSuperseded)
        }
    }

    open override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        XrayAppleLog.info(
            "PacketTunnelProvider",
            "stopTunnel invoked reason=\(reason.xrayDescription)"
        )
        lifecycle.stop()
        XrayAppleLog.configureFileLogging(directory: nil)
        completionHandler()
    }

    open override func handleAppMessage(
        _ messageData: Data,
        completionHandler: ((Data?) -> Void)?
    ) {
        XrayAppleLog.info(
            "PacketTunnelProvider",
            "handleAppMessage bytes=\(messageData.count)"
        )
        guard let runtime = lifecycle.active() else {
            XrayAppleLog.info("PacketTunnelProvider", "App message ignored or stats unavailable")
            completionHandler?(nil)
            return
        }
        // The built-in requests are text. A message that is not text, as one
        // of a subclass's own binary protocol, names none of them and still
        // reaches `handleCustomAppMessage`.
        let request = String(data: messageData, encoding: .utf8)
        let core = runtime.core

#if DEBUG
        if request == XrayTunnelProviderMessage.protocolProbeNetworkEventsRequest {
            completionHandler?(try? JSONSerialization.data(withJSONObject: runtime.networkDiagnosticEvents))
            return
        }
        if request == XrayTunnelProviderMessage.protocolProbeConnectionIDsRequest
            || request == XrayTunnelProviderMessage.protocolProbeCloseConnectionIDsRequest {
            do {
                // Only opaque lifecycle IDs leave the extension; never targets.
                let ids = try core.connectionSnapshot().connections.map(\.id).sorted()
                guard ids.count <= 256 else { completionHandler?(nil); return }
                if request == XrayTunnelProviderMessage.protocolProbeCloseConnectionIDsRequest {
                    for id in ids { try? core.closeConnection(id: id) }
                }
                completionHandler?(try JSONEncoder().encode(ids))
            } catch { completionHandler?(nil) }
            return
        }
#endif

        if request == XrayTunnelProviderMessage.closeConnectionsRequest {
            do {
                let snapshot = try core.connectionSnapshot()
                var closedConnections: UInt64 = 0
                for connection in snapshot.connections {
                    do {
                        try core.closeConnection(id: connection.id)
                        closedConnections += 1
                    } catch {
                        XrayAppleLog.info(
                            "PacketTunnelProvider",
                            "Connection already closed before close request completed"
                        )
                    }
                }
                XrayAppleLog.info(
                    "PacketTunnelProvider",
                    "Requested closure for \(closedConnections) active connection(s)"
                )
                completionHandler?(
                    try XrayTunnelProviderMessage.encodeCloseConnectionsResponse(
                        closedConnections
                    )
                )
            } catch {
                XrayAppleLog.error(
                    "PacketTunnelProvider",
                    "Failed to close active connections"
                )
                completionHandler?(nil)
            }
            return
        }

        if request != XrayTunnelProviderMessage.statsRequest,
           let response = handleCustomAppMessage(messageData, core: core) {
            completionHandler?(response)
            return
        }

        guard request == XrayTunnelProviderMessage.statsRequest,
              let stats = try? core.stats()
        else {
            XrayAppleLog.info("PacketTunnelProvider", "App message ignored or stats unavailable")
            completionHandler?(nil)
            return
        }

        let resourceSnapshot = XrayPacketTunnelResourceSnapshot.current()
        let runtimeStats = XrayClientRuntimeStats(
            inboundPackets: stats.inboundPackets,
            outboundPackets: stats.outboundPackets,
            droppedPackets: stats.droppedPackets,
            tcpOpenEvents: stats.tcpOpenEvents,
            tcpOpenDurationMsTotal: stats.tcpOpenDurationMsTotal,
            tcpOpenDurationMsMax: stats.tcpOpenDurationMsMax,
            tcpFirstByteEvents: stats.tcpFirstByteEvents,
            tcpFirstByteDurationMsTotal: stats.tcpFirstByteDurationMsTotal,
            tcpFirstByteDurationMsMax: stats.tcpFirstByteDurationMsMax,
            tcp443OpenEvents: stats.tcp443OpenEvents,
            tcp443OpenDurationMsTotal: stats.tcp443OpenDurationMsTotal,
            tcp443OpenDurationMsMax: stats.tcp443OpenDurationMsMax,
            tcp443FirstByteEvents: stats.tcp443FirstByteEvents,
            tcp443FirstByteDurationMsTotal: stats.tcp443FirstByteDurationMsTotal,
            tcp443FirstByteDurationMsMax: stats.tcp443FirstByteDurationMsMax,
            activeTCPFlows: stats.activeTCPFlows,
            activeUDPFlows: stats.activeUDPFlows,
            residentMemoryBytes: resourceSnapshot.residentMemoryBytes,
            physicalFootprintBytes: resourceSnapshot.physicalFootprintBytes,
            threadCount: resourceSnapshot.threadCount,
            runtimeIdentifier: runtime.identifier,
            udpFlowLimit: stats.udpFlowLimit,
            udpBudgetDrops: stats.udpBudgetDrops,
            udpEvictedFlows: stats.udpEvictedFlows,
            udpChannelDroppedPackets: stats.udpChannelDroppedPackets,
            udpRemoteOpenEvents: stats.udpRemoteOpenEvents,
            udpRemoteUDP443OpenEvents: stats.udpRemoteUDP443OpenEvents,
            udpRemoteWrittenBytes: stats.udpRemoteWrittenBytes,
            udpRemoteReadBytes: stats.udpRemoteReadBytes,
            udpOpenErrors: stats.udpOpenErrors,
            udpVisionUDP443Rejections: stats.udpVisionUDP443Rejections,
            udpRemoteWriteErrors: stats.udpRemoteWriteErrors,
            udpRemoteReadErrors: stats.udpRemoteReadErrors,
            udpRemoteClosedEvents: stats.udpRemoteClosedEvents,
            udpQuicBlockedPackets: stats.udpQuicBlockedPackets,
            inboundQueueDepth: stats.inboundQueueDepth,
            outboundQueueDepth: stats.outboundQueueDepth,
            inboundQueueMaxPackets: stats.inboundQueueMaxPackets,
            outboundQueueMaxPackets: stats.outboundQueueMaxPackets,
            tunFdWriteBatches: stats.tunFdWriteBatches,
            tunFdWriteBatchPackets: stats.tunFdWriteBatchPackets,
            tunFdWriteBatchMaxPackets: stats.tunFdWriteBatchMaxPackets,
            tunFdReadLoopExits: stats.tunFdReadLoopExits,
            tunFdWriteLoopExits: stats.tunFdWriteLoopExits,
            tunFdTransientIoErrors: stats.tunFdTransientIoErrors,
            udpOversizeDatagrams: stats.udpOversizeDatagrams
        )
        XrayAppleLog.info(
            "PacketTunnelProvider",
            "Returning stats inbound=\(runtimeStats.inboundPackets) outbound=\(runtimeStats.outboundPackets) dropped=\(runtimeStats.droppedPackets)"
        )
        completionHandler?(try? XrayTunnelProviderMessage.encodeStatsResponse(runtimeStats))
    }

    static func packetIOBackend(
        discoveredTunFileDescriptor: Int32?,
        useTunFileDescriptor: Bool = true
    ) -> XrayPacketTunnelIOBackend {
        guard useTunFileDescriptor, let discoveredTunFileDescriptor else {
            return .packetFlowPump
        }
        return .darwinUtunFileDescriptor(discoveredTunFileDescriptor)
    }

    struct GeodataSelection: Equatable {
        var directory: URL?
        var policy: XrayGeodataSearchPolicy
    }

    static func geodataSelection(
        providerConfiguration: [String: Any]?,
        bundleResourceURL: URL? = Bundle.main.resourceURL,
        appGroupContainerURL: (String) -> URL? = {
            FileManager.default.containerURL(
                forSecurityApplicationGroupIdentifier: $0
            )
        },
        fileManager: FileManager = .default
    ) throws -> GeodataSelection {
        let appGroupValue = providerConfiguration?[
            XrayTunnelProviderMessage.providerGeodataAppGroupIdentifierKey
        ]
        let relativeDirectoryValue = providerConfiguration?[
            XrayTunnelProviderMessage.providerGeodataRelativeDirectoryKey
        ]
        guard appGroupValue != nil || relativeDirectoryValue != nil else {
            return GeodataSelection(
                directory: bundleResourceURL,
                policy: .fallbackToDefaults
            )
        }
        guard let rawAppGroupIdentifier = appGroupValue as? String,
              let rawRelativeDirectory = relativeDirectoryValue as? String
        else {
            throw XrayPacketTunnelProviderError.invalidGeodataConfiguration
        }

        let appGroupIdentifier = rawAppGroupIdentifier.trimmingCharacters(
            in: .whitespacesAndNewlines
        )
        let relativeDirectory = rawRelativeDirectory.trimmingCharacters(
            in: .whitespacesAndNewlines
        )
        guard !appGroupIdentifier.isEmpty,
              let components = safeRelativeGeodataPathComponents(relativeDirectory),
              let containerURL = appGroupContainerURL(appGroupIdentifier),
              containerURL.isFileURL,
              isExistingDirectoryWithoutSymbolicLink(
                  containerURL,
                  fileManager: fileManager
              )
        else {
            throw XrayPacketTunnelProviderError.invalidGeodataConfiguration
        }

        var directoryURL = containerURL
        for component in components {
            directoryURL.appendPathComponent(component, isDirectory: true)
            guard isExistingDirectoryWithoutSymbolicLink(
                directoryURL,
                fileManager: fileManager
            ) else {
                throw XrayPacketTunnelProviderError.invalidGeodataConfiguration
            }
        }
        return GeodataSelection(
            directory: directoryURL.standardizedFileURL,
            policy: .exclusive
        )
    }

    static func safeRelativeGeodataPathComponents(_ path: String) -> [String]? {
        guard !path.isEmpty,
              !NSString(string: path).isAbsolutePath,
              !path.unicodeScalars.contains(where: { $0.value == 0 })
        else {
            return nil
        }
        let components = path.split(
            separator: "/",
            omittingEmptySubsequences: false
        ).map(String.init)
        guard !components.isEmpty,
              components.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." })
        else {
            return nil
        }
        return components
    }

    private static func isExistingDirectoryWithoutSymbolicLink(
        _ url: URL,
        fileManager: FileManager
    ) -> Bool {
        guard let attributes = try? fileManager.attributesOfItem(atPath: url.path),
              let type = attributes[.type] as? FileAttributeType
        else {
            return false
        }
        return type == .typeDirectory
    }

    struct ResolvedConfig {
        var json: String
        var source: String
        var serverAddress: String?
        var excludedServerAddresses: [String] = []
        var debugLoggingEnabled: Bool
        var useTunFileDescriptor: Bool
        var tunRuntimeProfile: XrayTunRuntimeProfileSetting
        var startupProbeConfiguration: XrayPacketTunnelStartupProbeConfiguration
        var dnsConfiguration: XrayPacketTunnelDNSConfiguration
        var hysteriaStreamLimits: XrayHysteriaStreamLimits? = nil
        var tunAdmission: XrayTunAdmissionOptions? = nil
        var tunMtu: XrayTunMtu = .standard
        var runtimeWorkerThreads: UInt32? = nil
        var geodataSelection = GeodataSelection(
            directory: Bundle.main.resourceURL,
            policy: .fallbackToDefaults
        )
    }

    static func resolvedStartConfiguration(
        options: [String: NSObject]?,
        protocolConfiguration: NEVPNProtocol,
        secureConfigStore: XraySecureConfigStoring = XrayKeychainConfigStore(),
        bundleResourceURL: URL? = Bundle.main.resourceURL,
        appGroupContainerURL: (String) -> URL? = {
            FileManager.default.containerURL(
                forSecurityApplicationGroupIdentifier: $0
            )
        },
        fileManager: FileManager = .default
    ) throws -> ResolvedConfig? {
        guard var resolvedConfig = configJSON(
            options: options,
            protocolConfiguration: protocolConfiguration,
            secureConfigStore: secureConfigStore
        ) else {
            return nil
        }
        let providerConfiguration = (protocolConfiguration as? NETunnelProviderProtocol)?
            .providerConfiguration
        resolvedConfig.geodataSelection = try geodataSelection(
            providerConfiguration: providerConfiguration,
            bundleResourceURL: bundleResourceURL,
            appGroupContainerURL: appGroupContainerURL,
            fileManager: fileManager
        )
        return resolvedConfig
    }

    static func configJSON(
        options: [String: NSObject]?,
        protocolConfiguration: NEVPNProtocol,
        secureConfigStore: XraySecureConfigStoring = XrayKeychainConfigStore()
    ) -> ResolvedConfig? {
        let tunnelProtocol = protocolConfiguration as? NETunnelProviderProtocol
        let serverAddress = tunnelProtocol?.serverAddress
        let isDebugLoggingEnabled = debugLoggingEnabled(
            options: options,
            providerConfiguration: tunnelProtocol?.providerConfiguration
        )
        let shouldUseTunFileDescriptor = tunFileDescriptorEnabled(
            options: options,
            providerConfiguration: tunnelProtocol?.providerConfiguration
        )
        let selectedTunRuntimeProfile = tunRuntimeProfile(
            options: options,
            providerConfiguration: tunnelProtocol?.providerConfiguration
        )
        let selectedStartupProbeConfiguration = startupProbeConfiguration(
            options: options,
            providerConfiguration: tunnelProtocol?.providerConfiguration
        )
        let selectedDNSConfiguration = dnsConfiguration(
            options: options,
            providerConfiguration: tunnelProtocol?.providerConfiguration
        )

        let optionReference = stringValue(
            options?[XrayTunnelProviderMessage.configReferenceOptionKey]
        )
        let providerReference = stringValue(
            tunnelProtocol?.providerConfiguration?[
                XrayTunnelProviderMessage.providerConfigReferenceKey
            ]
        )
        guard let configReference = optionReference ?? providerReference else {
            return nil
        }
        let storedConfigJSON: String
        do {
            guard let storedConfig = try secureConfigStore.configJSON(
                reference: configReference
            ) else {
                XrayAppleLog.error(
                    "PacketTunnelProvider",
                    "Secure configuration reference could not be resolved"
                )
                return nil
            }
            // A profile an SDK importer saved before 0.11.0 sniffs without
            // `routeOnly`, which TUN's sniffing of TCP flows to real addresses
            // would turn into dialing each such flow by the name it sends.
            if let migratedConfig = XrayVlessURLImporter
                .configJSONAddingRouteOnlyToImportedSniffing(storedConfig)
            {
                XrayAppleLog.info(
                    "PacketTunnelProvider",
                    "Added routeOnly to the TUN sniffing of a profile an SDK importer built before 0.11.0"
                )
                storedConfigJSON = migratedConfig
            } else {
                storedConfigJSON = storedConfig
            }
        } catch {
            XrayAppleLog.error(
                "PacketTunnelProvider",
                "Failed to load secure configuration: \(error.localizedDescription)"
            )
            return nil
        }
        return ResolvedConfig(
            json: storedConfigJSON,
            source: optionReference == nil ? "providerConfigurationReference" : "startOptionReference",
            serverAddress: serverAddress,
            debugLoggingEnabled: isDebugLoggingEnabled,
            useTunFileDescriptor: shouldUseTunFileDescriptor,
            tunRuntimeProfile: selectedTunRuntimeProfile,
            startupProbeConfiguration: selectedStartupProbeConfiguration,
            dnsConfiguration: selectedDNSConfiguration
        )
    }

    static func configPinningOutboundServerAddresses(
        _ resolvedConfig: ResolvedConfig,
        shouldContinue: () -> Bool = { true },
        resolveAddress: (String) -> [String]? = { systemIPAddresses($0) }
    ) throws -> ResolvedConfig {
        guard shouldContinue() else {
            throw XrayPacketTunnelProviderError.dnsBootstrapTimedOut
        }
        guard let data = resolvedConfig.json.data(using: .utf8),
              var root = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        else {
            return resolvedConfig
        }

        var requiredDomains: [String] = []
        var seenRequiredDomains = Set<String>()
        var excludedCarrierDomains = Set<String>()
        var protectedDNSDomains = Set<String>()
        var excludedAddresses = resolvedConfig.excludedServerAddresses
        guard excludedAddresses.allSatisfy({ !isTunnelOwnedIPAddress($0) }) else {
            throw XrayPacketTunnelProviderError.outboundServerResolutionFailed
        }
        var seenExcludedAddresses = Set(excludedAddresses)
        if let serverAddress = resolvedConfig.serverAddress,
           let address = canonicalIPAddress(serverAddress)
        {
            guard !isTunnelOwnedIPAddress(address) else {
                throw XrayPacketTunnelProviderError.outboundServerResolutionFailed
            }
            appendBootstrapAddress(
                address,
                to: &excludedAddresses,
                seen: &seenExcludedAddresses
            )
        }
        let outbounds = root["outbounds"] as? [[String: Any]] ?? []
        for outbound in outbounds {
            for rawAddress in try outboundBootstrapAddresses(outbound) {
                if let address = canonicalIPAddress(rawAddress) {
                    guard !isTunnelOwnedIPAddress(address) else {
                        throw XrayPacketTunnelProviderError.outboundServerResolutionFailed
                    }
                    appendBootstrapAddress(
                        address,
                        to: &excludedAddresses,
                        seen: &seenExcludedAddresses
                    )
                    continue
                }
                guard let domain = canonicalDNSBootstrapDomain(rawAddress) else {
                    throw XrayPacketTunnelProviderError.outboundServerResolutionFailed
                }

                // Preserve the exact configured carrier address for routing and
                // TLS metadata. Only the dns.hosts lookup key is canonical.
                appendBootstrapDomain(
                    domain,
                    to: &requiredDomains,
                    seen: &seenRequiredDomains
                )
                excludedCarrierDomains.insert(domain)
            }
        }

        var dns = root["dns"] as? [String: Any] ?? [:]
        if let servers = dns["servers"] as? [Any] {
            for rawServer in servers {
                guard let upstream = dnsBootstrapUpstream(from: rawServer) else {
                    throw XrayPacketTunnelProviderError.outboundServerResolutionFailed
                }
                switch upstream {
                case .ip, .xrayInternal:
                    // DNS endpoints never become carrier exclusions. Routed
                    // mode uses the Xray router; local mode relies on the
                    // provider-process Network Extension policy. `localhost`
                    // and `fakedns` have no endpoint at all.
                    continue
                case let .domain(domain, port, rejectsTunnelOwnedAddress):
                    appendBootstrapDomain(
                        domain,
                        to: &requiredDomains,
                        seen: &seenRequiredDomains
                    )
                    if rejectsTunnelOwnedAddress || port == 53 {
                        protectedDNSDomains.insert(domain)
                    }
                }
            }
        }

        guard !requiredDomains.isEmpty else {
            var prepared = resolvedConfig
            prepared.excludedServerAddresses = excludedAddresses
            return prepared
        }

        let rawHosts = dns["hosts"]
        guard rawHosts == nil || rawHosts is [String: Any] else {
            throw XrayPacketTunnelProviderError.outboundServerResolutionFailed
        }
        var hosts = rawHosts as? [String: Any] ?? [:]
        var exactMappings = try canonicalExactDNSHostMappings(hosts)
        for domain in requiredDomains {
            guard shouldContinue() else {
                throw XrayPacketTunnelProviderError.dnsBootstrapTimedOut
            }
            let addresses = try bootstrapIPAddresses(
                for: domain,
                exactMappings: &exactMappings,
                shouldContinue: shouldContinue,
                resolveAddress: resolveAddress
            )
            if excludedCarrierDomains.contains(domain) || protectedDNSDomains.contains(domain) {
                guard addresses.allSatisfy({ !isTunnelOwnedIPAddress($0) }) else {
                    throw XrayPacketTunnelProviderError.outboundServerResolutionFailed
                }
            }
            if excludedCarrierDomains.contains(domain) {
                for address in addresses {
                    appendBootstrapAddress(
                        address,
                        to: &excludedAddresses,
                        seen: &seenExcludedAddresses
                    )
                }
            }
        }

        for key in hosts.keys.filter({ isExactDNSHostKey($0) }) {
            hosts.removeValue(forKey: key)
        }
        for (domain, target) in exactMappings {
            hosts["full:\(domain)"] = target.jsonValue
        }
        dns["hosts"] = hosts
        root["dns"] = dns
        let pinnedData = try JSONSerialization.data(withJSONObject: root, options: [.sortedKeys])
        guard let pinnedJSON = String(data: pinnedData, encoding: .utf8) else {
            throw XrayPacketTunnelProviderError.outboundServerResolutionFailed
        }

        var prepared = resolvedConfig
        prepared.json = pinnedJSON
        prepared.excludedServerAddresses = excludedAddresses
        return prepared
    }

    // Only extracts carrier hosts. Core validation still owns the protocol
    // schema; credentials and inner WireGuard addresses never enter DNS lookup.
    private static func outboundBootstrapAddresses(_ outbound: [String: Any]) throws -> [String] {
        let protocolName = (outbound["protocol"] as? String)?.lowercased()
        guard ["vless", "vmess", "trojan", "shadowsocks", "socks", "http", "hysteria", "wireguard"].contains(protocolName) else { return [] }
        guard let settings = outbound["settings"] as? [String: Any] else {
            throw XrayPacketTunnelProviderError.outboundServerResolutionFailed
        }
        switch protocolName {
        case "vless", "vmess":
            // As the core and Xray-core read both protocols: a non-null address
            // is the simplified form, the server is these fields and vnext is
            // not read; otherwise the server is the vnext entry.
            if let address = settings["address"] as? String { return [address] }
            guard let servers = settings["vnext"] as? [[String: Any]] else {
                throw XrayPacketTunnelProviderError.outboundServerResolutionFailed
            }
            return try servers.map { server in
                guard let address = server["address"] as? String else {
                    throw XrayPacketTunnelProviderError.outboundServerResolutionFailed
                }
                return address
            }
        case "trojan", "shadowsocks", "socks", "http":
            let address: String
            if let flatAddress = settings["address"] as? String {
                address = flatAddress
            } else {
                guard let servers = settings["servers"] as? [[String: Any]], servers.count == 1,
                      let serverAddress = servers[0]["address"] as? String else {
                    throw XrayPacketTunnelProviderError.outboundServerResolutionFailed
                }
                address = serverAddress
            }
            if protocolName == "socks" || protocolName == "http" {
                // Match the core parser for lookup/exclusions only; preserve
                // the original settings and TLS metadata in the prepared JSON.
                let host = address.hasPrefix("[") && address.hasSuffix("]")
                    ? String(address.dropFirst().dropLast()) : address
                return [host.trimmingCharacters(in: .whitespacesAndNewlines)]
            }
            return [address]
        case "hysteria":
            guard let address = settings["address"] as? String else {
                throw XrayPacketTunnelProviderError.outboundServerResolutionFailed
            }
            return [address]
        default:
            guard let peers = settings["peers"] as? [[String: Any]],
                  (1...8).contains(peers.count) else {
                throw XrayPacketTunnelProviderError.outboundServerResolutionFailed
            }
            return try peers.map { peer in
                guard let endpoint = peer["endpoint"] as? String,
                      endpoint.utf8.count <= 260,
                      let separator = endpoint.lastIndex(of: ":") else {
                    throw XrayPacketTunnelProviderError.outboundServerResolutionFailed
                }
                let port = endpoint[endpoint.index(after: separator)...]
                guard !port.isEmpty, port.utf8.allSatisfy({ (48...57).contains($0) }),
                      let number = UInt16(port), number != 0 else {
                    throw XrayPacketTunnelProviderError.outboundServerResolutionFailed
                }
                let host = String(endpoint[..<separator])
                if host.hasPrefix("["), host.hasSuffix("]") {
                    let address = String(host.dropFirst().dropLast())
                    guard address.contains(":"), !address.contains("%"),
                          address == address.trimmingCharacters(in: .whitespacesAndNewlines),
                          canonicalIPAddress(address) != nil else {
                        throw XrayPacketTunnelProviderError.outboundServerResolutionFailed
                    }
                    return address
                }
                guard !host.isEmpty, host.utf8.count <= 253,
                      host.utf8.allSatisfy({
                          (48...57).contains($0) || (65...90).contains($0)
                              || (97...122).contains($0) || [45, 46, 95].contains($0)
                      }) else {
                    throw XrayPacketTunnelProviderError.outboundServerResolutionFailed
                }
                return host
            }
        }
    }

    private static func appendBootstrapDomain(
        _ domain: String,
        to domains: inout [String],
        seen: inout Set<String>
    ) {
        if seen.insert(domain).inserted {
            domains.append(domain)
        }
    }

    private static func appendBootstrapAddress(
        _ address: String,
        to addresses: inout [String],
        seen: inout Set<String>
    ) {
        if seen.insert(address).inserted {
            addresses.append(address)
        }
    }

    private static func dnsBootstrapDomain(fromServer server: String) -> String? {
        if isNonzeroIPLiteralDNSServer(server) {
            return nil
        }
        if let separator = server.lastIndex(of: ":"),
           !server[..<separator].contains(":"),
           UInt16(server[server.index(after: separator)...]) != nil
        {
            return canonicalDNSBootstrapDomain(String(server[..<separator]))
        }
        return canonicalDNSBootstrapDomain(server)
    }

    private static func dnsBootstrapIPAddress(fromServer server: String) -> String? {
        if let address = canonicalIPAddress(server) {
            return address
        }
        if server.first == "[", let closingBracket = server.lastIndex(of: "]") {
            let addressStart = server.index(after: server.startIndex)
            let portSeparator = server.index(after: closingBracket)
            guard portSeparator < server.endIndex,
                  server[portSeparator] == ":",
                  server.index(after: portSeparator) < server.endIndex,
                  let port = UInt16(server[server.index(after: portSeparator)...]),
                  port != 0
            else {
                return nil
            }
            return canonicalIPAddress(String(server[addressStart..<closingBracket]))
        }
        guard let separator = server.lastIndex(of: ":"),
              !server[..<separator].contains(":"),
              let port = UInt16(server[server.index(after: separator)...]),
              port != 0
        else {
            return nil
        }
        return canonicalIPAddress(String(server[..<separator]))
    }

    private enum DNSBootstrapUpstream: Equatable {
        case ip(String, port: UInt16)
        case domain(String, port: UInt16, rejectsTunnelOwnedAddress: Bool)
        /// Xray-core's `localhost`, which the core answers from its own
        /// bootstrap resolver, or `fakedns`, which it maps onto fake-IP:
        /// no wire server, so nothing to resolve before the tunnel starts.
        case xrayInternal
    }

    private static func isXrayInternalDNSServer(_ address: String) -> Bool {
        address.caseInsensitiveCompare("localhost") == .orderedSame ||
            address.caseInsensitiveCompare("fakedns") == .orderedSame
    }

    private static func dnsBootstrapUpstream(from rawServer: Any) -> DNSBootstrapUpstream? {
        if let server = rawServer as? String {
            if hasDNSTCPURLScheme(server) {
                return dnsTCPBootstrapUpstream(from: server)
            }
            if isXrayInternalDNSServer(server) {
                return .xrayInternal
            }
            guard server == server.trimmingCharacters(in: .whitespacesAndNewlines),
                  isNonzeroDNSServer(server),
                  let port = dnsBootstrapPort(fromServer: server)
            else {
                return nil
            }
            if let address = dnsBootstrapIPAddress(fromServer: server) {
                guard port != 53 || !isTunnelOwnedIPAddress(address) else {
                    return nil
                }
                return .ip(address, port: port)
            }
            return dnsBootstrapDomain(fromServer: server).map {
                .domain($0, port: port, rejectsTunnelOwnedAddress: false)
            }
        }

        guard let server = rawServer as? [String: Any],
              Set(server.keys).isSubset(of: dnsServerObjectFields),
              dnsServerIPPolicyStringListsAreValid(server),
              dnsServerTagIsValid(server),
              dnsServerTimeoutIsValid(server),
              let address = server["address"] as? String,
              !address.isEmpty,
              address == address.trimmingCharacters(in: .whitespacesAndNewlines)
        else {
            return nil
        }
        let port: UInt16
        if let rawPort = server["port"] {
            guard isJSONUInt32(rawPort),
                  let number = rawPort as? NSNumber,
                  number.uint64Value <= UInt64(UInt16.max)
            else {
                return nil
            }
            // Match Xray classic DNS: an explicit zero selects port 53.
            port = number.uint16Value == 0 ? 53 : number.uint16Value
        } else {
            port = 53
        }
        if hasDNSTCPURLScheme(address) {
            // Xray validates the sibling object `port` as uint16, but takes
            // the TCP endpoint entirely from the URL and preserves both.
            return dnsTCPBootstrapUpstream(from: address)
        }

        if let canonicalAddress = canonicalIPAddress(address) {
            guard port != 53 || !isTunnelOwnedIPAddress(canonicalAddress) else {
                return nil
            }
            return .ip(canonicalAddress, port: port)
        }
        if isXrayInternalDNSServer(address) {
            return .xrayInternal
        }
        guard !address.contains(":"),
              let domain = canonicalDNSBootstrapDomain(address)
        else {
            return nil
        }
        return .domain(domain, port: port, rejectsTunnelOwnedAddress: false)
    }

    private static func hasDNSTCPURLScheme(_ server: String) -> Bool {
        guard let separator = server.firstIndex(of: ":") else {
            return false
        }
        let scheme = String(server[..<separator])
        return scheme.caseInsensitiveCompare("tcp") == .orderedSame ||
            scheme.caseInsensitiveCompare("tcp+local") == .orderedSame ||
            scheme.caseInsensitiveCompare("tls") == .orderedSame ||
            isDNSHTTP2Scheme(scheme) ||
            scheme.caseInsensitiveCompare("quic+local") == .orderedSame
    }

    private static func isDNSHTTP2Scheme(_ scheme: String) -> Bool {
        scheme.caseInsensitiveCompare("https") == .orderedSame ||
            scheme.caseInsensitiveCompare("https+local") == .orderedSame ||
            scheme.caseInsensitiveCompare("h2c") == .orderedSame ||
            scheme.caseInsensitiveCompare("h2c+local") == .orderedSame
    }

    private static func dnsTCPBootstrapUpstream(
        from server: String
    ) -> DNSBootstrapUpstream? {
        guard server.unicodeScalars.allSatisfy({ scalar in
            !CharacterSet.whitespacesAndNewlines.contains(scalar) &&
                !CharacterSet.controlCharacters.contains(scalar)
        }),
              let schemeSeparator = server.firstIndex(of: ":"),
              hasDNSTCPURLScheme(server)
        else {
            return nil
        }
        let scheme = String(server[..<schemeSeparator])
        let isHTTP2 = isDNSHTTP2Scheme(scheme)
        let defaultPort: UInt16
        if isHTTP2 {
            defaultPort = 443
        } else if scheme.caseInsensitiveCompare("tls") == .orderedSame ||
                    scheme.caseInsensitiveCompare("quic+local") == .orderedSame {
            defaultPort = 853
        } else {
            defaultPort = 53
        }
        let authorityPrefix = server.index(after: schemeSeparator)
        guard server[authorityPrefix...].hasPrefix("//") else {
            return nil
        }
        let authorityStart = server.index(authorityPrefix, offsetBy: 2)
        let remainder = String(server[authorityStart...])
        let authorityEnd = isHTTP2
            ? (remainder.firstIndex(where: { "/?".contains($0) }) ?? remainder.endIndex)
            : remainder.endIndex
        let authority = String(remainder[..<authorityEnd])
        let pathAndQuery = String(remainder[authorityEnd...])
        guard !authority.isEmpty,
              !authority.contains(where: { "@\\%".contains($0) })
        else {
            return nil
        }
        if isHTTP2 {
            guard !remainder.contains("#"),
                  pathAndQuery.isEmpty || pathAndQuery.hasPrefix("/") || pathAndQuery.hasPrefix("?"),
                  pathAndQuery.unicodeScalars.allSatisfy({ $0.value <= 0x7f }),
                  !pathAndQuery.contains("\\")
            else {
                return nil
            }
        } else {
            guard pathAndQuery.isEmpty,
                  !authority.contains(where: { "/?#".contains($0) })
            else {
                return nil
            }
        }

        let host: String
        let port: UInt16
        if authority.first == "[" {
            guard let closingBracket = authority.firstIndex(of: "]"),
                  closingBracket > authority.startIndex,
                  authority[authority.index(after: closingBracket)...].firstIndex(of: "]") == nil
            else {
                return nil
            }
            let hostStart = authority.index(after: authority.startIndex)
            host = String(authority[hostStart..<closingBracket])
            guard host.contains(":"), canonicalIPAddress(host) != nil else {
                return nil
            }
            let remainderStart = authority.index(after: closingBracket)
            let remainder = authority[remainderStart...]
            if remainder.isEmpty {
                port = defaultPort
            } else {
                guard remainder.first == ":",
                      let parsedPort = dnsTCPURLPort(
                          remainder[remainder.index(after: remainder.startIndex)...]
                      )
                else {
                    return nil
                }
                port = parsedPort
            }
        } else {
            guard !authority.contains("["), !authority.contains("]") else {
                return nil
            }
            let separators = authority.indices.filter { authority[$0] == ":" }
            guard separators.count <= 1 else {
                return nil
            }
            if let separator = separators.first {
                host = String(authority[..<separator])
                let portStart = authority.index(after: separator)
                guard let parsedPort = dnsTCPURLPort(authority[portStart...])
                else {
                    return nil
                }
                port = parsedPort
            } else {
                host = authority
                port = defaultPort
            }
            guard !host.isEmpty else {
                return nil
            }
        }

        if let address = canonicalIPAddress(host) {
            guard !isTunnelOwnedIPAddress(address) else {
                return nil
            }
            return .ip(address, port: port)
        }
        guard !host.contains(":"),
              let domain = canonicalDNSBootstrapDomain(host)
        else {
            return nil
        }
        return .domain(domain, port: port, rejectsTunnelOwnedAddress: true)
    }

    private static func dnsTCPURLPort(_ rawPort: Substring) -> UInt16? {
        guard !rawPort.isEmpty,
              rawPort.unicodeScalars.allSatisfy({ scalar in
                  scalar.value >= 48 && scalar.value <= 57
              }),
              let port = UInt16(rawPort),
              port != 0
        else {
            return nil
        }
        return port
    }

    private static func dnsServerIPPolicyStringListsAreValid(
        _ server: [String: Any]
    ) -> Bool {
        for field in dnsServerIPPolicyFields {
            guard let rawValue = server[field] else {
                continue
            }
            if rawValue is NSNull {
                continue
            }
            if rawValue is String {
                continue
            }
            guard let values = rawValue as? [Any],
                  values.allSatisfy({ $0 is String })
            else {
                return false
            }
        }
        return true
    }

    private static func dnsServerTimeoutIsValid(_ server: [String: Any]) -> Bool {
        guard let rawValue = server["timeoutMs"] else {
            return true
        }
        if rawValue is NSNull {
            return true
        }
        return isJSONUInt64(rawValue, maximum: maximumDNSServerTimeoutMs)
    }

    private static func dnsServerTagIsValid(_ server: [String: Any]) -> Bool {
        guard let rawValue = server["tag"] else {
            return true
        }
        return rawValue is NSNull || rawValue is String
    }

    private static func dnsBootstrapPort(fromServer server: String) -> UInt16? {
        if canonicalIPAddress(server) != nil {
            return 53
        }
        if server.first == "[", let closingBracket = server.lastIndex(of: "]") {
            let portSeparator = server.index(after: closingBracket)
            guard portSeparator < server.endIndex,
                  server[portSeparator] == ":",
                  server.index(after: portSeparator) < server.endIndex,
                  let port = UInt16(server[server.index(after: portSeparator)...]),
                  port != 0
            else {
                return nil
            }
            return port
        }
        if let separator = server.lastIndex(of: ":") {
            guard !server[..<separator].contains(":"),
                  let port = UInt16(server[server.index(after: separator)...]),
                  port != 0
            else {
                return nil
            }
            return port
        }
        return server.isEmpty ? nil : 53
    }

    private static func canonicalDNSBootstrapDomain(_ rawDomain: String) -> String? {
        var domain = rawDomain.trimmingCharacters(in: .whitespacesAndNewlines)
        while domain.last == "." {
            domain.removeLast()
        }
        guard !domain.isEmpty,
              !isIPAddress(domain, family: AF_INET),
              !isIPAddress(domain, family: AF_INET6)
        else {
            return nil
        }
        return domain.lowercased()
    }

    private enum DNSBootstrapHostTarget: Equatable {
        case alias(String)
        case addresses([String])

        var jsonValue: Any {
            switch self {
            case let .alias(domain):
                return domain
            case let .addresses(addresses):
                return addresses
            }
        }
    }

    private static func canonicalExactDNSHostMappings(
        _ hosts: [String: Any]
    ) throws -> [String: DNSBootstrapHostTarget] {
        var mappings: [String: DNSBootstrapHostTarget] = [:]
        for key in hosts.keys.sorted() where isExactDNSHostKey(key) {
            guard let domain = exactDNSHostIdentity(key),
                  let rawTarget = hosts[key],
                  let target = canonicalDNSHostTarget(rawTarget)
            else {
                throw XrayPacketTunnelProviderError.outboundServerResolutionFailed
            }
            if let existing = mappings[domain], existing != target {
                throw XrayPacketTunnelProviderError.outboundServerResolutionFailed
            }
            mappings[domain] = target
        }
        return mappings
    }

    private static func isExactDNSHostKey(_ key: String) -> Bool {
        key.hasPrefix("full:") || !key.contains(":")
    }

    private static func exactDNSHostIdentity(_ key: String) -> String? {
        guard isExactDNSHostKey(key) else {
            return nil
        }
        let domain = key.hasPrefix("full:")
            ? String(key.dropFirst("full:".count))
            : key
        return canonicalDNSBootstrapDomain(domain)
    }

    private static func canonicalDNSHostTarget(_ rawTarget: Any) -> DNSBootstrapHostTarget? {
        if let rawTarget = rawTarget as? String {
            let target = rawTarget.trimmingCharacters(in: .whitespacesAndNewlines)
            if let address = canonicalIPAddress(target) {
                return .addresses([address])
            }
            return canonicalDNSBootstrapDomain(target).map(DNSBootstrapHostTarget.alias)
        }
        guard let rawAddresses = rawTarget as? [Any], !rawAddresses.isEmpty else {
            return nil
        }
        var addresses: [String] = []
        var seen = Set<String>()
        for rawAddress in rawAddresses {
            guard let rawAddress = rawAddress as? String,
                  let address = canonicalIPAddress(rawAddress)
            else {
                return nil
            }
            if seen.insert(address).inserted {
                addresses.append(address)
            }
        }
        return .addresses(addresses)
    }

    private static func bootstrapIPAddresses(
        for domain: String,
        exactMappings: inout [String: DNSBootstrapHostTarget],
        shouldContinue: () -> Bool,
        resolveAddress: (String) -> [String]?
    ) throws -> [String] {
        var current = domain
        var visited = Set<String>()
        for depth in 0 ..< maximumDNSHostAliasDepth {
            guard shouldContinue() else {
                throw XrayPacketTunnelProviderError.dnsBootstrapTimedOut
            }
            guard visited.insert(current).inserted else {
                throw XrayPacketTunnelProviderError.outboundServerResolutionFailed
            }
            guard let target = exactMappings[current] else {
                guard shouldContinue() else {
                    throw XrayPacketTunnelProviderError.dnsBootstrapTimedOut
                }
                guard let resolvedAddresses = resolveAddress(current),
                      let addresses = canonicalBootstrapIPAddresses(resolvedAddresses)
                else {
                    throw XrayPacketTunnelProviderError.outboundServerResolutionFailed
                }
                exactMappings[current] = .addresses(addresses)
                return addresses
            }
            switch target {
            case let .addresses(addresses):
                return addresses
            case let .alias(alias):
                guard depth + 1 < maximumDNSHostAliasDepth else {
                    throw XrayPacketTunnelProviderError.outboundServerResolutionFailed
                }
                current = alias
            }
        }
        throw XrayPacketTunnelProviderError.outboundServerResolutionFailed
    }

    private static func canonicalBootstrapIPAddresses(_ rawAddresses: [String]) -> [String]? {
        guard !rawAddresses.isEmpty else {
            return nil
        }
        var addresses: [String] = []
        var seen = Set<String>()
        for rawAddress in rawAddresses {
            guard let address = canonicalIPAddress(rawAddress) else {
                return nil
            }
            if seen.insert(address).inserted {
                addresses.append(address)
            }
        }
        return addresses
    }

    private static func systemIPAddresses(_ domain: String) -> [String]? {
        var hints = addrinfo()
        // AF_UNSPEC preserves getaddrinfo's reachability ordering and allows
        // DNS64 to return a synthesized IPv6 address on IPv6-only networks.
        hints.ai_family = AF_UNSPEC
        var result: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(domain, nil, &hints, &result) == 0, let result else {
            return nil
        }
        defer { freeaddrinfo(result) }

        var addresses: [String] = []
        var seen = Set<String>()
        var cursor: UnsafeMutablePointer<addrinfo>? = result
        while let current = cursor {
            let info = current.pointee
            if info.ai_family == AF_INET, let address = info.ai_addr {
                var ipv4 = address.withMemoryRebound(
                    to: sockaddr_in.self,
                    capacity: 1
                ) { $0.pointee.sin_addr }
                var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                if inet_ntop(AF_INET, &ipv4, &buffer, socklen_t(INET_ADDRSTRLEN)) != nil {
                    let address = String(cString: buffer)
                    if seen.insert(address).inserted {
                        addresses.append(address)
                    }
                }
            } else if info.ai_family == AF_INET6, let address = info.ai_addr {
                let socketAddress = address.withMemoryRebound(
                    to: sockaddr_in6.self,
                    capacity: 1
                ) { $0.pointee }
                if socketAddress.sin6_scope_id == 0 {
                    var ipv6 = socketAddress.sin6_addr
                    var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                    if inet_ntop(AF_INET6, &ipv6, &buffer, socklen_t(INET6_ADDRSTRLEN)) != nil {
                        let address = String(cString: buffer)
                        if seen.insert(address).inserted {
                            addresses.append(address)
                        }
                    }
                }
            }
            cursor = info.ai_next
        }
        return addresses.isEmpty ? nil : addresses
    }

    static func debugLoggingEnabled(
        options: [String: NSObject]?,
        providerConfiguration: [String: Any]?
    ) -> Bool {
        if let optionValue = options?[XrayTunnelProviderMessage.debugLoggingOptionKey],
           let isEnabled = boolValue(optionValue) {
            return isEnabled
        }

        if let configurationValue = providerConfiguration?[
            XrayTunnelProviderMessage.providerDebugLoggingKey
        ],
            let isEnabled = boolValue(configurationValue) {
            return isEnabled
        }

        return false
    }

    static func diagnosticLogDirectory(
        debugLoggingEnabled: Bool,
        baseDirectory: URL = FileManager.default.urls(
            for: .cachesDirectory,
            in: .userDomainMask
        ).first ?? URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
    ) -> URL? {
        guard debugLoggingEnabled else {
            return nil
        }
        return baseDirectory
            .resolvingSymlinksInPath()
            .appendingPathComponent("XrayRustLogs", isDirectory: true)
    }

    static func configSummary(_ json: String) -> String {
        guard let data = json.data(using: .utf8),
              let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else {
            return "invalidJSON"
        }

        let inbounds = (root["inbounds"] as? [[String: Any]] ?? []).map { inbound in
            let tag = inbound["tag"] as? String ?? "untagged"
            let protocolName = inbound["protocol"] as? String ?? "unknown"
            return "\(tag):\(protocolName)"
        }

        let outbounds = (root["outbounds"] as? [[String: Any]] ?? []).map { outbound in
            outboundSummary(outbound)
        }

        let routing = root["routing"] as? [String: Any]
        let routingRules = (routing?["rules"] as? [Any])?.count ?? 0
        let dnsFakeIP = dnsFakeIPSummary(root)

        return "inbounds=\(inbounds.isEmpty ? "none" : inbounds.joined(separator: ",")) outbounds=\(outbounds.isEmpty ? "none" : outbounds.joined(separator: ", ")) routingRules=\(routingRules) dnsFakeIp=\(dnsFakeIP)"
    }

    private static func dnsFakeIPSummary(_ root: [String: Any]) -> String {
        let dns = root["dns"] as? [String: Any]
        let fakeIP = dns?["fakeIp"] as? [String: Any]
        return fakeIP?["enabled"] as? Bool == true ? "enabled" : "disabled"
    }

    private static func outboundSummary(_ outbound: [String: Any]) -> String {
        let tag = outbound["tag"] as? String ?? "untagged"
        let protocolName = outbound["protocol"] as? String ?? "unknown"
        guard protocolName == "vless" else {
            return "\(tag):\(protocolName)"
        }

        let settings = outbound["settings"] as? [String: Any]
        let vnext = settings?["vnext"] as? [[String: Any]]
        let firstServer = vnext?.first
        let users = firstServer?["users"] as? [[String: Any]]
        let flow = users?.first?["flow"] as? String ?? "none"
        let streamSettings = outbound["streamSettings"] as? [String: Any]
        let network = streamSettings?["network"] as? String ?? "unknown"
        let security = streamSettings?["security"] as? String ?? "unknown"

        return "\(tag):\(protocolName) network=\(network) security=\(security) flow=\(flow)"
    }

    static func tunFileDescriptorEnabled(
        options: [String: NSObject]?,
        providerConfiguration: [String: Any]?
    ) -> Bool {
        if let optionValue = options?[XrayTunnelProviderMessage.useTunFileDescriptorOptionKey],
           let isEnabled = boolValue(optionValue) {
            return isEnabled
        }

        if let configurationValue = providerConfiguration?[
            XrayTunnelProviderMessage.providerUseTunFileDescriptorKey
        ],
            let isEnabled = boolValue(configurationValue) {
            return isEnabled
        }

        return true
    }

    static func tunRuntimeProfile(
        options: [String: NSObject]?,
        providerConfiguration: [String: Any]?
    ) -> XrayTunRuntimeProfileSetting {
        if let optionValue = options?[XrayTunnelProviderMessage.tunRuntimeProfileOptionKey],
           let profile = tunRuntimeProfileValue(optionValue) {
            return profile
        }

        if let configurationValue = providerConfiguration?[
            XrayTunnelProviderMessage.providerTunRuntimeProfileKey
        ],
            let profile = tunRuntimeProfileValue(configurationValue) {
            return profile
        }

        return .default
    }

    static func startupProbeConfiguration(
        options: [String: NSObject]?,
        providerConfiguration: [String: Any]?
    ) -> XrayPacketTunnelStartupProbeConfiguration {
        let enabledValue = options?[
            XrayTunnelProviderMessage.startupProbeEnabledOptionKey
        ] ?? providerConfiguration?[
            XrayTunnelProviderMessage.providerStartupProbeEnabledKey
        ]
        guard let enabledValue else {
            return .disabled
        }
        guard let isEnabled = boolValue(enabledValue) else {
            return .invalid
        }
        guard isEnabled else {
            return .disabled
        }

        let urlValue = options?[
            XrayTunnelProviderMessage.startupProbeURLOptionKey
        ] ?? providerConfiguration?[
            XrayTunnelProviderMessage.providerStartupProbeURLKey
        ]
        guard let url = stringValue(urlValue), isValidStartupProbeURL(url) else {
            return .invalid
        }
        let timeoutValue = options?[
            XrayTunnelProviderMessage.startupProbeTimeoutMsOptionKey
        ] ?? providerConfiguration?[
            XrayTunnelProviderMessage.providerStartupProbeTimeoutMsKey
        ]
        let timeoutMs: UInt64
        if let timeoutValue {
            guard let explicitTimeoutMs = uint64Value(timeoutValue),
                  explicitTimeoutMs <= maximumStartupProbeTimeoutMs
            else {
                return .invalid
            }
            timeoutMs = explicitTimeoutMs
        } else {
            timeoutMs = defaultStartupProbeTimeoutMs
        }
        let outboundTag: String?
        if let optionValue = options?[
            XrayTunnelProviderMessage.startupProbeOutboundTagOptionKey
        ] {
            guard let explicitOutboundTag = stringValue(optionValue) else {
                return .invalid
            }
            outboundTag = explicitOutboundTag
        } else if let providerValue = providerConfiguration?[
            XrayTunnelProviderMessage.providerStartupProbeOutboundTagKey
        ] {
            guard let explicitOutboundTag = stringValue(providerValue) else {
                return .invalid
            }
            outboundTag = explicitOutboundTag
        } else {
            outboundTag = nil
        }

        return .enabled(
            XrayStartupProbeOptions(
                url: url,
                timeoutMs: timeoutMs,
                outboundTag: outboundTag
            )
        )
    }

    static func dnsConfiguration(
        options: [String: NSObject]?,
        providerConfiguration: [String: Any]?
    ) -> XrayPacketTunnelDNSConfiguration {
        if let optionValue = options?[XrayTunnelProviderMessage.dnsServersOptionKey] {
            return dnsConfiguration(value: optionValue)
        }
        if let providerValue = providerConfiguration?[
            XrayTunnelProviderMessage.providerDNSServersKey
        ] {
            return dnsConfiguration(value: providerValue)
        }
        return .system
    }

    static func networkSettings(
        excludingServerAddresses serverAddresses: [String] = [],
        resolvedDNSConfiguration: XrayPacketTunnelResolvedDNSConfiguration,
        mtu: XrayTunMtu = .standard
    ) -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: tunnelRemoteAddress)
        settings.mtu = NSNumber(value: mtu.value)

        let ipv4Settings = NEIPv4Settings(
            addresses: [tunnelLocalIPv4Address],
            subnetMasks: ["255.255.255.0"]
        )
        ipv4Settings.includedRoutes = [NEIPv4Route.default()]
        let ipv4ExcludedRoutes = ipv4ExcludedRoutes(for: serverAddresses)
        if !ipv4ExcludedRoutes.isEmpty {
            XrayAppleLog.info(
                "PacketTunnelProvider",
                "Excluding \(ipv4ExcludedRoutes.count) bootstrap IPv4 /32 route(s) from tunnel"
            )
            ipv4Settings.excludedRoutes = ipv4ExcludedRoutes
        }
        settings.ipv4Settings = ipv4Settings

        // Full-tunnel means both address families. Leaving IPv6 unadvertised
        // here silently bypasses the VPN for IPv6 literals and AAAA results.
        // The Rust TUN path understands IPv6 TCP/UDP, while the proxy server's
        // own bootstrap address is excluded below to avoid routing recursion.
        // iOS can accept /128 but leave IPv6 unavailable (ENETDOWN). Use /120
        // for the local interface, as WireGuardKit does; endpoint exclusions
        // below must remain exact /128 routes.
        let ipv6Settings = NEIPv6Settings(
            addresses: [tunnelLocalIPv6Address],
            networkPrefixLengths: [120]
        )
        ipv6Settings.includedRoutes = [NEIPv6Route.default()]
        let ipv6ExcludedRoutes = ipv6ExcludedRoutes(for: serverAddresses)
        if !ipv6ExcludedRoutes.isEmpty {
            XrayAppleLog.info(
                "PacketTunnelProvider",
                "Excluding \(ipv6ExcludedRoutes.count) bootstrap IPv6 /128 route(s) from tunnel"
            )
            ipv6Settings.excludedRoutes = ipv6ExcludedRoutes
        }
        settings.ipv6Settings = ipv6Settings

        // A full tunnel must install an explicit DNS destination. Otherwise
        // the system resolver can be routed into the tunnel and blackhole.
        // In locally handled DNS modes (fake-IP or raw forwarding) the
        // tunnel-local address is an interception anchor, not an upstream.
        let servers: [String]
        switch resolvedDNSConfiguration {
        case .localDNSAnchor:
            servers = [tunnelRemoteAddress]
        case let .custom(custom):
            servers = custom
        }
        let dnsSettings = NEDNSSettings(servers: servers)
        dnsSettings.matchDomains = [""]
        settings.dnsSettings = dnsSettings
        return settings
    }

    static func resolvedDNSConfiguration(
        configJSON: String,
        explicit: XrayPacketTunnelDNSConfiguration
    ) -> XrayPacketTunnelResolvedDNSConfiguration? {
        let hasFakeIP = fakeIPDNSIsAvailable(configJSON)
        if fakeIPDNSIsEnabled(configJSON), !hasFakeIP {
            return nil
        }
        let hasConfiguredUpstream = configuredDNSUpstreamIsAvailable(configJSON)
        switch explicit {
        case let .custom(servers) where !hasFakeIP:
            return .custom(servers)
        case .custom:
            return nil
        case .invalid:
            return nil
        case .system:
            return hasFakeIP || hasConfiguredUpstream ? .localDNSAnchor : nil
        }
    }

    static func validateConfigBeforeApplyingNetworkSettings(
        _ configJSON: String,
        dnsConfiguration: XrayPacketTunnelDNSConfiguration = .system,
        geodataSelection: GeodataSelection = GeodataSelection(
            directory: Bundle.main.resourceURL,
            policy: .fallbackToDefaults
        ),
        runtimeWorkerThreads: UInt32? = nil
    ) throws {
        _ = try XrayCore(
            configJSON: configJSON,
            geodataSearchDirectory: geodataSelection.directory,
            geodataSearchPolicy: geodataSelection.policy,
            runtimeWorkerThreads: runtimeWorkerThreads
        )
        let explicitDNS: XrayMobileExplicitDNSConfiguration
        switch dnsConfiguration {
        case .system:
            explicitDNS = .system
        case .custom:
            explicitDNS = .custom
        case .invalid:
            explicitDNS = .invalid
        }
        do {
            try XrayMobileDNSPreflight.validate(
                configJSON,
                explicitDNS: explicitDNS
            )
        } catch XrayMobileDNSPreflightError.unavailable {
            throw XrayPacketTunnelProviderError.invalidDNSConfiguration
        } catch XrayMobileDNSPreflightError.unsafeFakeIPFreedomRouting,
                XrayMobileDNSPreflightError.unsafeFakeIPWireguardRouting {
            throw XrayPacketTunnelProviderError.invalidDNSRoutingTopology
        }
    }

    private static func fakeIPDNSIsAvailable(_ configJSON: String) -> Bool {
        guard let data = configJSON.data(using: .utf8),
              let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let dns = root["dns"] as? [String: Any],
              let fakeIP = dns["fakeIp"] as? [String: Any],
              Set(fakeIP.keys).isSubset(of: ["enabled", "ipv4Pool", "poolSize", "ttl"]),
              isJSONBooleanTrue(fakeIP["enabled"]),
              let ipv4Pool = fakeIP["ipv4Pool"] as? String
        else {
            return false
        }
        if let ttl = fakeIP["ttl"], !isJSONUInt32(ttl) {
            return false
        }
        if let poolSize = fakeIP["poolSize"],
           !isJSONUInt32(poolSize) || (poolSize as? NSNumber)?.uint64Value == 0
        {
            return false
        }
        return !usesIPv6OnlyDNSQueryStrategy(dns["queryStrategy"])
            && isValidIPv4Pool(ipv4Pool)
    }

    private static func fakeIPDNSIsEnabled(_ configJSON: String) -> Bool {
        guard let data = configJSON.data(using: .utf8),
              let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let dns = root["dns"] as? [String: Any],
              let fakeIP = dns["fakeIp"] as? [String: Any]
        else {
            return false
        }
        return isJSONBooleanTrue(fakeIP["enabled"])
    }

    private static func usesIPv6OnlyDNSQueryStrategy(_ rawStrategy: Any?) -> Bool {
        guard let strategy = (rawStrategy as? String)?.lowercased() else {
            return false
        }
        return [
            "useip6", "useipv6", "use_ip6", "use_ipv6", "use_ip_v6",
            "use-ip6", "use-ipv6", "use-ip-v6",
        ].contains(strategy)
    }

    private static func configuredDNSUpstreamIsAvailable(_ configJSON: String) -> Bool {
        guard let data = configJSON.data(using: .utf8),
              let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let dns = root["dns"] as? [String: Any],
              let servers = dns["servers"] as? [Any]
        else {
            return false
        }
        return !servers.isEmpty && servers.allSatisfy { rawServer in
            dnsBootstrapUpstream(from: rawServer) != nil
        }
    }

    private static func isNonzeroDNSServer(_ server: String) -> Bool {
        if isNonzeroIPLiteralDNSServer(server) {
            return true
        }
        if server.contains(":") {
            let components = server.split(separator: ":", omittingEmptySubsequences: false)
            guard components.count == 2,
                  !components[0].isEmpty,
                  let port = UInt16(components[1]),
                  port > 0
            else {
                return false
            }
            return true
        }
        return !server.isEmpty
    }

    private static func isNonzeroIPLiteralDNSServer(_ server: String) -> Bool {
        // Bare IP literals use the Rust parser's default DNS port 53.
        if isIPAddress(server, family: AF_INET) || isIPAddress(server, family: AF_INET6) {
            return true
        }

        // Brackets are required for an IPv6 SocketAddr with an explicit port.
        if server.first == "[", let closingBracket = server.lastIndex(of: "]") {
            let addressStart = server.index(after: server.startIndex)
            let portSeparator = server.index(after: closingBracket)
            guard portSeparator < server.endIndex,
                  server[portSeparator] == ":",
                  server.index(after: portSeparator) < server.endIndex,
                  closingBracket > addressStart,
                  isIPv6SocketAddressLiteral(String(server[addressStart..<closingBracket])),
                  let port = UInt16(server[server.index(after: portSeparator)...]),
                  port != 0
            else {
                return false
            }
            return true
        }

        // An unbracketed SocketAddr can only be IPv4; domain:port stays domain-only.
        guard let separator = server.lastIndex(of: ":"),
              !server[..<separator].contains(":"),
              isIPAddress(String(server[..<separator]), family: AF_INET),
              let port = UInt16(server[server.index(after: separator)...]),
              port != 0
        else {
            return false
        }
        return true
    }

    private static func isIPv6SocketAddressLiteral(_ address: String) -> Bool {
        if isIPAddress(address, family: AF_INET6) {
            return true
        }
        guard let scopeSeparator = address.lastIndex(of: "%"),
              scopeSeparator > address.startIndex,
              address.index(after: scopeSeparator) < address.endIndex,
              UInt32(address[address.index(after: scopeSeparator)...]) != nil
        else {
            return false
        }
        return isIPAddress(String(address[..<scopeSeparator]), family: AF_INET6)
    }

    private static func isJSONBooleanTrue(_ value: Any?) -> Bool {
        guard let number = value as? NSNumber,
              CFGetTypeID(number) == CFBooleanGetTypeID()
        else {
            return false
        }
        return number.boolValue
    }

    private static func isJSONUInt32(_ value: Any) -> Bool {
        isJSONUInt64(value, maximum: UInt64(UInt32.max))
    }

    private static func isJSONUInt64(_ value: Any, maximum: UInt64) -> Bool {
        guard let number = value as? NSNumber,
              CFGetTypeID(number) != CFBooleanGetTypeID()
        else {
            return false
        }
        let integerEncodings = "cislqCISLQ"
        guard let encoding = String(cString: number.objCType).first,
              integerEncodings.contains(encoding)
        else {
            return false
        }
        guard let numericValue = UInt64(number.stringValue) else {
            return false
        }
        return numericValue <= maximum
    }

    private static func isValidIPv4Pool(_ value: String) -> Bool {
        let components = value.split(
            separator: "/",
            maxSplits: 1,
            omittingEmptySubsequences: false
        )
        guard let address = components.first,
              isIPAddress(String(address), family: AF_INET)
        else {
            return false
        }
        if components.count == 1 {
            return true
        }
        guard let prefix = UInt8(components[1]) else {
            return false
        }
        return prefix <= 32
    }

    private static func dnsConfiguration(value: Any) -> XrayPacketTunnelDNSConfiguration {
        let rawServers: [Any]
        switch value {
        case let values as NSArray:
            rawServers = values.map { $0 }
        case let value as NSString:
            rawServers = [String(value)]
        case let value as String:
            rawServers = [value]
        default:
            return .invalid
        }

        guard !rawServers.isEmpty, rawServers.count <= maximumCustomDNSServers else {
            return .invalid
        }

        var servers: [String] = []
        var seenServers = Set<String>()
        for rawServer in rawServers {
            guard let server = stringValue(rawServer),
                  let address = canonicalIPAddress(server)
            else {
                return .invalid
            }
            if seenServers.insert(address).inserted {
                servers.append(address)
            }
        }
        return servers.isEmpty ? .invalid : .custom(servers)
    }

    private static func isValidStartupProbeURL(_ rawURL: String) -> Bool {
        guard !rawURL.contains("#") else {
            return false
        }

        let remainder: Substring
        if rawURL.hasPrefix("https://") {
            remainder = rawURL.dropFirst("https://".count)
        } else if rawURL.hasPrefix("http://") {
            remainder = rawURL.dropFirst("http://".count)
        } else {
            return false
        }

        let authorityEnd = remainder.firstIndex { character in
            character == "/" || character == "?"
        } ?? remainder.endIndex
        let authority = remainder[..<authorityEnd]
        guard !authority.isEmpty,
              !authority.contains("@"),
              !authority.hasPrefix(":"),
              !authority.hasPrefix("["),
              !containsASCIIWhitespaceOrControl(authority)
        else {
            return false
        }

        let authorityParts = authority.split(
            separator: ":",
            maxSplits: 2,
            omittingEmptySubsequences: false
        )
        switch authorityParts.count {
        case 1:
            break
        case 2:
            let host = authorityParts[0]
            let port = authorityParts[1]
            guard !host.isEmpty,
                  !port.isEmpty,
                  port.unicodeScalars.allSatisfy({
                      $0.value >= 0x30 && $0.value <= 0x39
                  }),
                  UInt16(port) != nil
            else {
                return false
            }
        default:
            return false
        }

        let requestTarget = remainder[authorityEnd...]
        guard requestTarget.isEmpty
                || requestTarget.hasPrefix("/")
                || requestTarget.hasPrefix("?"),
              !containsASCIIWhitespaceOrControl(requestTarget)
        else {
            return false
        }
        return true
    }

    private static func containsASCIIWhitespaceOrControl(
        _ value: some StringProtocol
    ) -> Bool {
        value.unicodeScalars.contains { scalar in
            scalar.isASCII && (scalar.value <= 0x20 || scalar.value == 0x7F)
        }
    }

    private static func ipv4ExcludedRoutes(for serverAddresses: [String]) -> [NEIPv4Route] {
        var seen = Set<String>()
        return serverAddresses.compactMap { rawAddress in
            guard let address = canonicalIPAddress(rawAddress),
                  isIPAddress(address, family: AF_INET),
                  !isTunnelOwnedIPAddress(address),
                  seen.insert(address).inserted
            else {
                return nil
            }
            return NEIPv4Route(
                destinationAddress: address,
                subnetMask: "255.255.255.255"
            )
        }
    }

    private static func ipv6ExcludedRoutes(for serverAddresses: [String]) -> [NEIPv6Route] {
        var seen = Set<String>()
        return serverAddresses.compactMap { rawAddress in
            guard let address = canonicalIPAddress(rawAddress),
                  isIPAddress(address, family: AF_INET6),
                  !isTunnelOwnedIPAddress(address),
                  seen.insert(address).inserted
            else {
                return nil
            }
            return NEIPv6Route(
                destinationAddress: address,
                networkPrefixLength: 128
            )
        }
    }

    private static func canonicalIPAddress(_ rawAddress: String) -> String? {
        let address = rawAddress.trimmingCharacters(in: .whitespacesAndNewlines)
        var ipv4 = in_addr()
        if address.withCString({ inet_pton(AF_INET, $0, &ipv4) }) == 1 {
            var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            guard inet_ntop(AF_INET, &ipv4, &buffer, socklen_t(INET_ADDRSTRLEN)) != nil else {
                return nil
            }
            return String(cString: buffer)
        }

        var ipv6 = in6_addr()
        if address.withCString({ inet_pton(AF_INET6, $0, &ipv6) }) == 1 {
            let bytes = withUnsafeBytes(of: &ipv6) { Array($0) }
            if bytes.count == 16,
               bytes[..<10].allSatisfy({ $0 == 0 }),
               bytes[10] == 0xFF,
               bytes[11] == 0xFF
            {
                return "\(bytes[12]).\(bytes[13]).\(bytes[14]).\(bytes[15])"
            }
            var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            guard inet_ntop(AF_INET6, &ipv6, &buffer, socklen_t(INET6_ADDRSTRLEN)) != nil else {
                return nil
            }
            return String(cString: buffer)
        }
        return nil
    }

    private static func isTunnelOwnedIPAddress(_ rawAddress: String) -> Bool {
        guard let address = canonicalIPAddress(rawAddress) else {
            return false
        }
        if address == tunnelRemoteAddress ||
            address == tunnelLocalIPv4Address ||
            address == tunnelLocalIPv6Address
        {
            return true
        }
        return false
    }

    private static func isIPAddress(_ address: String, family: Int32) -> Bool {
        var storage = sockaddr_storage()
        return withUnsafeMutablePointer(to: &storage) { pointer in
            address.withCString { rawAddress in
                inet_pton(family, rawAddress, pointer) == 1
            }
        }
    }

    private static func boolValue(_ value: Any) -> Bool? {
        switch value {
        case let value as Bool:
            return value
        case let value as NSNumber:
            return value.boolValue
        case let value as NSString:
            return boolValue(String(value))
        case let value as String:
            let normalizedValue = value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            switch normalizedValue {
            case "1", "true", "yes":
                return true
            case "0", "false", "no":
                return false
            default:
                return nil
            }
        default:
            return nil
        }
    }

    private static func tunRuntimeProfileValue(_ value: Any) -> XrayTunRuntimeProfileSetting? {
        switch value {
        case let value as NSString:
            return XrayTunRuntimeProfileSetting(configurationValue: String(value))
        case let value as String:
            return XrayTunRuntimeProfileSetting(configurationValue: value)
        default:
            return nil
        }
    }

    private static func stringValue(_ value: Any?) -> String? {
        let raw: String?
        switch value {
        case let value as NSString:
            raw = String(value)
        case let value as String:
            raw = value
        default:
            raw = nil
        }

        let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed?.isEmpty == false ? trimmed : nil
    }

    private static func uint64Value(_ value: Any?) -> UInt64? {
        switch value {
        case let value as NSNumber where value.int64Value > 0:
            return UInt64(value.int64Value)
        case let value as NSString:
            return uint64Value(String(value))
        case let value as String:
            let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
            return UInt64(trimmed).flatMap { $0 > 0 ? $0 : nil }
        default:
            return nil
        }
    }

    static func makeCore(
        resolvedConfig: ResolvedConfig,
        borrowedDarwinTunFileDescriptor: Int32?,
        diagnosticLogDirectory: URL?
    ) throws -> XrayCore {
        if let borrowedDarwinTunFileDescriptor {
            return try XrayCore(
                configJSON: resolvedConfig.json,
                borrowedDarwinTunFileDescriptor: borrowedDarwinTunFileDescriptor,
                collectTcpTimings: resolvedConfig.debugLoggingEnabled,
                tunRuntimeProfile: XrayCore.tunRuntimeProfile(
                    named: resolvedConfig.tunRuntimeProfile.rawValue
                ),
                dnsBootstrapMode: .staticOnly,
                geodataSearchDirectory: resolvedConfig.geodataSelection.directory,
                geodataSearchPolicy: resolvedConfig.geodataSelection.policy,
                startupProbe: resolvedConfig.startupProbeConfiguration.options,
                fileLogDirectory: diagnosticLogDirectory,
                hysteriaStreamLimits: resolvedConfig.hysteriaStreamLimits,
                tunAdmission: resolvedConfig.tunAdmission,
                tunMtu: resolvedConfig.tunMtu,
                runtimeWorkerThreads: resolvedConfig.runtimeWorkerThreads
            )
        }
        return try XrayCore(
            configJSON: resolvedConfig.json,
            collectTcpTimings: resolvedConfig.debugLoggingEnabled,
            tunRuntimeProfile: XrayCore.tunRuntimeProfile(
                named: resolvedConfig.tunRuntimeProfile.rawValue
            ),
            dnsBootstrapMode: .staticOnly,
            geodataSearchDirectory: resolvedConfig.geodataSelection.directory,
            geodataSearchPolicy: resolvedConfig.geodataSelection.policy,
            startupProbe: resolvedConfig.startupProbeConfiguration.options,
            fileLogDirectory: diagnosticLogDirectory,
            hysteriaStreamLimits: resolvedConfig.hysteriaStreamLimits,
            tunAdmission: resolvedConfig.tunAdmission,
            tunMtu: resolvedConfig.tunMtu,
            runtimeWorkerThreads: resolvedConfig.runtimeWorkerThreads
        )
    }

    private func makeRuntime(
        resolvedConfig: ResolvedConfig,
        diagnosticLogDirectory: URL?,
        lifecycleToken: XrayPacketTunnelLifecycle<XrayPacketTunnelRuntime>.Token
    ) throws -> XrayPacketTunnelRuntime {
        let backend = Self.packetIOBackend(
            discoveredTunFileDescriptor: XrayDarwinTunFileDescriptor.discoverUtunFileDescriptor(),
            useTunFileDescriptor: resolvedConfig.useTunFileDescriptor
        )
        XrayAppleLog.info("PacketTunnelProvider", "Creating XrayCore")
        let core: XrayCore
        let pump: XrayPacketTunnelPump?
        switch backend {
        case let .darwinUtunFileDescriptor(fd):
            let interfaceName = XrayDarwinTunFileDescriptor.interfaceName(for: fd) ?? "unknown"
            XrayAppleLog.info(
                "PacketTunnelProvider",
                "Using Darwin utun file descriptor for packet I/O fd=\(fd) interface=\(interfaceName)"
            )
            core = try Self.makeCore(
                resolvedConfig: resolvedConfig,
                borrowedDarwinTunFileDescriptor: fd,
                diagnosticLogDirectory: diagnosticLogDirectory
            )
            pump = nil
        case .packetFlowPump:
            if resolvedConfig.useTunFileDescriptor {
                XrayAppleLog.info(
                    "PacketTunnelProvider",
                    "No Darwin utun fd found; using packetFlow pump for packet I/O"
                )
            } else {
                XrayAppleLog.info(
                    "PacketTunnelProvider",
                    "Darwin utun fd disabled; using packetFlow pump for packet I/O"
                )
            }
            core = try Self.makeCore(
                resolvedConfig: resolvedConfig,
                borrowedDarwinTunFileDescriptor: nil,
                diagnosticLogDirectory: diagnosticLogDirectory
            )
            let providerReference = XrayWeakReference(self)
            pump = XrayPacketTunnelPump(
                provider: self,
                core: core,
                terminalFailureHandler: { error in
                    providerReference.value?.handlePacketPumpTerminalFailure(
                        error,
                        lifecycleToken: lifecycleToken
                    )
                }
            )
        }

        do {
            XrayAppleLog.info("PacketTunnelProvider", "Starting XrayCore")
            try core.start()
            if let pump {
                XrayAppleLog.info("PacketTunnelProvider", "Starting packet pump")
                pump.start()
            }
            return XrayPacketTunnelRuntime(core: core, pump: pump)
        } catch {
            pump?.stop()
            try? core.stop()
            throw error
        }
    }

    private func handlePacketPumpTerminalFailure(
        _ error: XrayPacketTunnelPumpError,
        lifecycleToken: XrayPacketTunnelLifecycle<XrayPacketTunnelRuntime>.Token
    ) {
        guard lifecycle.stop(ifCurrent: lifecycleToken) else {
            XrayAppleLog.info(
                "PacketTunnelProvider",
                "Ignoring terminal failure from a superseded packet pump"
            )
            return
        }
        XrayAppleLog.error(
            "PacketTunnelProvider",
            "Packet pump failed permanently; cancelling the tunnel: \(error.localizedDescription)"
        )
        cancelTunnelWithError(error)
        XrayAppleLog.configureFileLogging(directory: nil)
    }

    private func handleTunFdLoopStopped(
        lifecycleToken: XrayPacketTunnelLifecycle<XrayPacketTunnelRuntime>.Token
    ) {
        // A stop or a newer start has already taken the runtime; it is not this watch's to end.
        guard lifecycle.stop(ifCurrent: lifecycleToken) else {
            return
        }
        XrayAppleLog.error(
            "PacketTunnelProvider",
            "The core stopped pumping the utun descriptor; cancelling the tunnel"
        )
        cancelTunnelWithError(XrayPacketTunnelProviderError.tunFileDescriptorStopped)
        XrayAppleLog.configureFileLogging(directory: nil)
    }

    private static func logDebugStats(_ core: XrayCore) {
        do {
            let stats = try core.stats()
            for message in stats.debugLogMessages() {
                XrayAppleLog.info("PacketTunnelProvider", message)
            }
            for event in try core.pollTcpSlowFlowEvents() {
                XrayAppleLog.info("PacketTunnelProvider", event.debugLogMessage())
            }
            for event in try core.pollTcpFlowSummaryEvents() {
                XrayAppleLog.info("PacketTunnelProvider", event.debugLogMessage())
            }
            for event in try core.pollTcpRemoteWriteSlowEvents() {
                XrayAppleLog.info("PacketTunnelProvider", event.debugLogMessage())
            }
            for event in try core.pollTcpOpenErrorEvents() {
                XrayAppleLog.info("PacketTunnelProvider", event.debugLogMessage())
            }
            for event in try core.pollUdpSlowFlowEvents() {
                XrayAppleLog.info("PacketTunnelProvider", event.debugLogMessage())
            }
            for event in try core.pollUdpResponseGapEvents() {
                XrayAppleLog.info("PacketTunnelProvider", event.debugLogMessage())
            }
            for event in try core.pollUdpQuicBlockedEvents() {
                XrayAppleLog.info("PacketTunnelProvider", event.debugLogMessage())
            }
        } catch {
            XrayAppleLog.error(
                "PacketTunnelProvider",
                "Failed to read debug stats: \(error.localizedDescription)"
            )
        }
    }
}

@available(iOSApplicationExtension 15.0, tvOSApplicationExtension 17.0, macOSApplicationExtension 13.0, *)
private final class XrayPacketTunnelRuntime: @unchecked Sendable {
    let core: XrayCore
    let identifier = UUID().uuidString.lowercased()

    private let lock = NSLock()
    private var pump: XrayPacketTunnelPump?
    private var debugStatsTimer: DispatchSourceTimer?
    private var tunFdLoopWatch: XrayTunFdLoopWatch?
    private var networkObserver: XrayPacketTunnelNetworkObserver?
    private var isStopped = false
    private let usesTunFileDescriptor: Bool

    init(core: XrayCore, pump: XrayPacketTunnelPump?) {
        self.core = core
        self.pump = pump
        usesTunFileDescriptor = pump == nil
    }

#if DEBUG
    private func recordNetworkRebind() {
        lock.lock()
        defer { lock.unlock() }
        networkObserver?.recordApplied()
    }

    var networkDiagnosticEvents: [[String: String]] {
        lock.lock()
        defer { lock.unlock() }
        return networkObserver?.diagnosticEvents ?? []
    }
#endif

    func startNetworkObservation() {
        lock.lock()
        defer { lock.unlock() }
        guard !isStopped, networkObserver == nil else { return }
        networkObserver = XrayPacketTunnelNetworkObserver { [weak self] in
            guard let core = self?.runningCore() else { return }
#if DEBUG
            self?.recordNetworkRebind()
#endif
            // One call from ABI 1.20: it also retires the pooled connections
            // and cached DNS answers of the network that went away. An older
            // library only moves the carriers that can move.
            let ffi = XrayCore.ffiInfo
            if ffi.version.minor >= 20, ffi.supports(.networkChange) {
                do {
                    let result = try core.networkChanged()
                    if result.wireGuardAccepted > 0 {
                        XrayAppleLog.info("PacketTunnelProvider", "Network change: requested WireGuard carrier rebind count=\(result.wireGuardAccepted)")
                    }
                    if result.quicAccepted > 0 {
                        XrayAppleLog.info("PacketTunnelProvider", "Network change: requested Hysteria carrier rebind count=\(result.quicAccepted)")
                    }
                } catch {
                    XrayAppleLog.error("PacketTunnelProvider", "Network change report failed")
                }
                return
            }
            do {
                let accepted = try core.rebindWireGuard()
                if accepted > 0 {
                    XrayAppleLog.info("PacketTunnelProvider", "Network change: requested WireGuard carrier rebind count=\(accepted)")
                }
            } catch {
                XrayAppleLog.error("PacketTunnelProvider", "WireGuard carrier rebind request failed")
            }
            do {
                let accepted = try core.rebindHysteria()
                if accepted > 0 {
                    XrayAppleLog.info("PacketTunnelProvider", "Network change: requested Hysteria carrier rebind count=\(accepted)")
                }
            } catch {
                XrayAppleLog.error("PacketTunnelProvider", "Hysteria carrier rebind request failed")
            }
        }
    }

    /// On the utun descriptor backend, calls `onStopped` once if the core gives up on the descriptor.
    func startTunFdLoopWatch(queue: DispatchQueue, onStopped: @escaping () -> Void) {
        lock.lock()
        defer { lock.unlock() }
        guard !isStopped, usesTunFileDescriptor, tunFdLoopWatch == nil else {
            return
        }
        tunFdLoopWatch = XrayTunFdLoopWatch(
            queue: queue,
            loopExits: { [weak self] in
                guard let stats = try? self?.runningCore()?.stats() else {
                    return nil
                }
                return stats.tunFdReadLoopExits &+ stats.tunFdWriteLoopExits
            },
            onStopped: onStopped
        )
    }

    func startDebugStatsLogging(
        queue: DispatchQueue,
        handler: @escaping @Sendable (XrayCore) -> Void
    ) {
        lock.lock()
        defer { lock.unlock() }
        guard !isStopped, debugStatsTimer == nil else {
            return
        }

        XrayAppleLog.info("PacketTunnelProvider", "Debug stats logging enabled")
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 5, repeating: 5)
        timer.setEventHandler { [weak self] in
            guard let self, let core = self.runningCore() else {
                return
            }
            handler(core)
        }
        debugStatsTimer = timer
        timer.resume()
    }

    func stop() {
        let timer: DispatchSourceTimer?
        let pump: XrayPacketTunnelPump?
        let observer: XrayPacketTunnelNetworkObserver?
        lock.lock()
        if isStopped {
            lock.unlock()
            return
        }
        isStopped = true
        timer = debugStatsTimer
        debugStatsTimer = nil
        let fdLoopWatch = tunFdLoopWatch
        tunFdLoopWatch = nil
        pump = self.pump
        self.pump = nil
        observer = networkObserver
        networkObserver = nil
        lock.unlock()

        observer?.stop()
        fdLoopWatch?.cancel()
        timer?.setEventHandler {}
        timer?.cancel()
        XrayAppleLog.info("PacketTunnelProvider", "Stopping packet pump")
        pump?.stop()
        XrayAppleLog.info("PacketTunnelProvider", "Packet pump stopped; stopping XrayCore")
        do {
            try core.stop()
            XrayAppleLog.info("PacketTunnelProvider", "XrayCore stopped")
        } catch {
            XrayAppleLog.error(
                "PacketTunnelProvider",
                "Failed to stop XrayCore: \(error.localizedDescription)"
            )
        }
    }

    private func runningCore() -> XrayCore? {
        lock.lock()
        defer { lock.unlock() }
        return isStopped ? nil : core
    }
}

/// Notices that the core gave up on a borrowed utun descriptor. Its read and write loops stop on an
/// error that means the descriptor is gone and only count that they did, so the tunnel would stay
/// up and move no packets. This reads the count every `interval` and reports the first stop once;
/// a count that cannot be read, as while the core stops, is not a stop. One timer with leeway keeps
/// the Network Extension's wakeups and memory low.
final class XrayTunFdLoopWatch: @unchecked Sendable {
    private let lock = NSLock()
    private var timer: DispatchSourceTimer?

    init(
        queue: DispatchQueue,
        interval: DispatchTimeInterval = .seconds(2),
        leeway: DispatchTimeInterval = .seconds(1),
        loopExits: @escaping () -> UInt64?,
        onStopped: @escaping () -> Void
    ) {
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + interval, repeating: interval, leeway: leeway)
        timer.setEventHandler { [weak self] in
            guard let self, (loopExits() ?? 0) > 0, self.cancel() else {
                return
            }
            onStopped()
        }
        self.timer = timer
        timer.resume()
    }

    deinit {
        cancel()
    }

    /// Ends the watch; returns false if it had already ended.
    @discardableResult
    func cancel() -> Bool {
        lock.lock()
        let timer = self.timer
        self.timer = nil
        lock.unlock()
        guard let timer else {
            return false
        }
        timer.setEventHandler {}
        timer.cancel()
        return true
    }
}

enum XrayPacketTunnelIOBackend: Equatable {
    case darwinUtunFileDescriptor(Int32)
    case packetFlowPump
}

@available(iOSApplicationExtension 15.0, tvOSApplicationExtension 17.0, macOSApplicationExtension 13.0, *)
private extension NEProviderStopReason {
    var xrayDescription: String {
        switch self {
        case .none:
            return "none"
        case .userInitiated:
            return "userInitiated"
        case .providerFailed:
            return "providerFailed"
        case .noNetworkAvailable:
            return "noNetworkAvailable"
        case .unrecoverableNetworkChange:
            return "unrecoverableNetworkChange"
        case .providerDisabled:
            return "providerDisabled"
        case .authenticationCanceled:
            return "authenticationCanceled"
        case .configurationFailed:
            return "configurationFailed"
        case .idleTimeout:
            return "idleTimeout"
        case .configurationDisabled:
            return "configurationDisabled"
        case .configurationRemoved:
            return "configurationRemoved"
        case .superceded:
            return "superceded"
        case .userLogout:
            return "userLogout"
        case .userSwitch:
            return "userSwitch"
        case .connectionFailed:
            return "connectionFailed"
        case .sleep:
            return "sleep"
        case .appUpdate:
            return "appUpdate"
        case .internalError:
            return "internalError"
        @unknown default:
            return "unknown"
        }
    }
}
#endif
