import Foundation
import Darwin

/// A one-shot authorization gate. Cancellation cannot interrupt a submitted CoreWLAN call.
final class ManualAssociationAttempt {
    private let lock = NSLock()
    private var cancelled = false
    private var started = false

    var isCancelled: Bool {
        lock.lock(); defer { lock.unlock() }
        return cancelled
    }

    func cancel() {
        lock.lock(); defer { lock.unlock() }
        cancelled = true
    }

    func beginOnce() -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard !cancelled, !started else { return false }
        started = true
        return true
    }
}

/// Optional local IPv4 gateway measurements, bound to WiFi (not Ethernet or a VPN).
/// All operations are read-only; no external host is contacted.
final class GatewayProbe {
    struct Result {
        let postReachable: Bool?
        let summary: String
    }

    private let interfaceName: String
    private let lock = NSLock()
    private let group = DispatchGroup()
    private var gateway: String?
    private var stopRequested = false
    private var samples = 0
    private var failures = 0
    private var lastSuccess: TimeInterval?
    private var gapStart: TimeInterval?
    private var maxGap: TimeInterval = 0

    init(interfaceName: String) { self.interfaceName = interfaceName }

    func prepare() -> String {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/sbin/route")
        p.arguments = ["-n", "get", "default"]
        let out = Pipe()
        p.standardOutput = out
        p.standardError = FileHandle.nullDevice
        do {
            try p.run()
            let data = out.fileHandleForReading.readDataToEndOfFile()
            p.waitUntilExit()
            guard p.terminationStatus == 0 else { return "no IPv4 default route" }
            let lines = String(decoding: data, as: UTF8.self).components(separatedBy: .newlines)
            func value(_ key: String) -> String? {
                for line in lines {
                    let trimmed = line.trimmingCharacters(in: .whitespaces)
                    if trimmed.hasPrefix(key + ":") {
                        return String(trimmed.dropFirst(key.count + 1)).trimmingCharacters(in: .whitespaces)
                    }
                }
                return nil
            }
            guard value("interface") == interfaceName, let address = value("gateway") else {
                return "default route is not on WiFi; measurement unavailable"
            }
            var ipv4 = in_addr()
            guard address.withCString({ inet_pton(AF_INET, $0, &ipv4) }) == 1 else {
                return "no numeric IPv4 gateway"
            }
            guard ping(address) == true else { return "gateway did not respond at baseline; measurement unavailable" }
            gateway = address
            lastSuccess = ProcessInfo.processInfo.systemUptime
            return "baseline reachable"
        } catch { return "gateway lookup unavailable" }
    }

    func start() {
        guard let address = gateway else { return }
        group.enter()
        DispatchQueue.global(qos: .utility).async {
            defer { self.group.leave() }
            let deadline = ProcessInfo.processInfo.systemUptime + 20
            while ProcessInfo.processInfo.systemUptime < deadline {
                self.lock.lock()
                let stop = self.stopRequested
                self.lock.unlock()
                if stop { break }
                let began = ProcessInfo.processInfo.systemUptime
                let result = self.ping(address)
                self.record(result, began: began)
                Thread.sleep(forTimeInterval: 0.25)
            }
        }
    }

    func finish() -> Result {
        lock.lock()
        stopRequested = true
        lock.unlock()
        group.wait()
        guard let address = gateway else { return Result(postReachable: nil, summary: "outage not measured") }
        let began = ProcessInfo.processInfo.systemUptime
        let post = ping(address)
        record(post, began: began)
        // These are sampled gaps, not continuous packet-level outage measurements.
        let gapText: String
        if let open = gapStart {
            let lower = max(0, ProcessInfo.processInfo.systemUptime - open)
            gapText = String(format: "unrecovered sampled gap ≥ %.2f s", lower)
        } else if failures > 0 {
            gapText = String(format: "largest observed failed-probe window %.2f s", maxGap)
        } else {
            gapText = "no failed probes observed"
        }
        let after = post.map { $0 ? "reachable" : "unreachable" } ?? "unavailable"
        return Result(postReachable: post, summary: "\(failures)/\(samples) failed probes; \(gapText); after: \(after)")
    }

    private func record(_ result: Bool?, began: TimeInterval) {
        guard let result = result else { return }
        samples += 1
        let now = ProcessInfo.processInfo.systemUptime
        if result {
            if let start = gapStart { maxGap = max(maxGap, now - start) }
            gapStart = nil
            lastSuccess = now
        } else {
            failures += 1
            if gapStart == nil { gapStart = began }
        }
    }

    private func ping(_ address: String) -> Bool? {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/sbin/ping")
        p.arguments = ["-n", "-b", interfaceName, "-c", "1", "-W", "500", "-t", "1", address]
        p.standardOutput = FileHandle.nullDevice
        p.standardError = FileHandle.nullDevice
        do {
            try p.run()
            p.waitUntilExit()
            switch p.terminationStatus {
            case 0: return true
            case 2: return false
            default: return nil
            }
        } catch { return nil }
    }
}
