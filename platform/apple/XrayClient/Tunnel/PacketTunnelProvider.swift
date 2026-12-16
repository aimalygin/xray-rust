import XrayAppleTunnel
#if DEBUG
import Darwin
import XrayMobileAdapter
import Foundation
#endif

@available(iOSApplicationExtension 15.0, tvOSApplicationExtension 17.0, *)
final class PacketTunnelProvider: XrayPacketTunnelProvider {
#if DEBUG
    private var trialMtu: XrayTunMtu?
    private var trialWorkers: UInt32?

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        trialMtu = nil
        trialWorkers = nil
        if let selection = options?["v012-trial"] as? String {
            let fields = selection.split(separator: "-", omittingEmptySubsequences: false)
            guard fields.count == 2, let mtu = UInt32(fields[0]), [1500, 4000].contains(mtu),
                  let workers = UInt32(fields[1]), [2, 6].contains(workers) else {
                completionHandler(CocoaError(.coderInvalidValue))
                return
            }
            trialMtu = try? XrayTunMtu(mtu)
            trialWorkers = workers
        }
        super.startTunnel(options: options, completionHandler: completionHandler)
    }

    override func tunMtu() throws -> XrayTunMtu? { trialMtu }
    override func runtimeWorkerThreads() throws -> UInt32? { trialWorkers }

    // The kernel retains transient peaks between client samples for this process.
    private func lifetimeFootprintPeak() -> Double {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(
            MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<natural_t>.size
        )
        let result = withUnsafeMutablePointer(to: &info) { pointer in
            pointer.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
            }
        }
        guard result == KERN_SUCCESS else { return 0 }
        return Double(info.ledger_phys_footprint_peak)
    }

    // Reference-app instrumentation only. CPU belongs to this extension,
    // including all live and terminated threads; no SDK or FFI ABI change.
    override func handleAppMessage(_ data: Data, completionHandler: ((Data?) -> Void)?) {
        guard data == Data("v08-process-cpu".utf8) else {
            super.handleAppMessage(data, completionHandler: completionHandler)
            return
        }
        var usage = rusage()
        guard getrusage(RUSAGE_SELF, &usage) == 0 else { completionHandler?(nil); return }
        let user = Double(usage.ru_utime.tv_sec) + Double(usage.ru_utime.tv_usec) / 1_000_000
        let system = Double(usage.ru_stime.tv_sec) + Double(usage.ru_stime.tv_usec) / 1_000_000
        completionHandler?(try? JSONSerialization.data(withJSONObject: [
            "userSeconds": user, "systemSeconds": system,
            "uptime": ProcessInfo.processInfo.systemUptime, "pid": Double(getpid()),
            "peakFootprint": lifetimeFootprintPeak(),
            "mtu": Double(activeCore?.tunMtu.value ?? 0), "workers": Double(trialWorkers ?? 0)
        ]))
    }
#endif
}
