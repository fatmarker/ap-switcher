import Foundation

/// Pure, bounded session buffer. Never performs a Wi-Fi operation.
/// Adjacent sampled BSSID changes are not proof of uninterrupted roaming.
struct PassiveRoamRecording {
    let interfaceName: String
    let ssid: String
    let ssidData: Data
    let startedAt: Date
    let startUptime: TimeInterval
    let limit: Int
    private(set) var samples: [String] = []
    private(set) var transitions = 0
    private(set) var changesAcrossGap = 0
    private(set) var unassociatedSamples = 0
    private var previousMatchingBSSID: String?
    private var hadGap = false

    init(interfaceName: String, ssid: String, ssidData: Data,
         startedAt: Date = Date(), startUptime: TimeInterval = ProcessInfo.processInfo.systemUptime,
         limit: Int = 1800) {
        self.interfaceName = interfaceName
        self.ssid = ssid
        self.ssidData = ssidData
        self.startedAt = startedAt
        self.startUptime = startUptime
        self.limit = max(1, limit)
    }

    var isFull: Bool { samples.count >= limit }

    mutating func append(interfaceName: String?, ssid: String?, bssid: String?,
                         channel: Int?, rssi: Int?, connected: Bool,
                         uptime: TimeInterval = ProcessInfo.processInfo.systemUptime) {
        guard !isFull else { return }
        let prefix = String(format: "+%.3f s", max(0, uptime - startUptime))
        guard connected else {
            unassociatedSamples += 1
            hadGap = true
            samples.append("\(prefix) | not associated / interface unavailable")
            return
        }
        guard interfaceName == self.interfaceName, ssid == self.ssid,
              let id = bssid, !id.isEmpty else {
            hadGap = true
            samples.append("\(prefix) | different network/interface or identity unavailable (redacted)")
            return
        }
        let normalized = id.lowercased()
        var marker = ""
        if let previous = previousMatchingBSSID, previous != normalized {
            if hadGap {
                changesAcrossGap += 1
                marker = " | AP changed across sampled gap"
            } else {
                transitions += 1
                marker = " | AP changed between adjacent matching samples"
            }
        }
        previousMatchingBSSID = normalized
        hadGap = false
        let channelText = channel.map { String($0) } ?? "?"
        let rssiText = rssi.map { String($0) } ?? "?"
        samples.append("\(prefix) | \(normalized) | ch \(channelText) | \(rssiText) dBm\(marker)")
    }

    func report(endedAt: Date, reason: String, nativeHistory: String) -> String {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return ([
            "Mode: Passive macOS roaming recording — no app scans or association requests",
            "OS: \(ProcessInfo.processInfo.operatingSystemVersionString)",
            "Start UTC: \(formatter.string(from: startedAt))",
            "End UTC: \(formatter.string(from: endedAt))",
            "Interface: \(interfaceName)",
            "Network: starting SSID only (name omitted)",
            "End reason: \(reason)",
            "Samples: \(samples.count); adjacent AP changes: \(transitions); AP changes across sampled gaps: \(changesAcrossGap); unavailable/disconnected samples: \(unassociatedSamples)",
            "Sampling: approximately 1 s, actual elapsed times below. Brief disconnections may be missed; AP change alone does not establish a native roam.",
            "=== Sample timeline ==="
        ] + samples + ["", "=== Native CoreWLAN roam history ===", nativeHistory,
                       "No active probe, gateway traffic, credential lookup, or settings modification requested by recorder."])
            .joined(separator: "\n")
    }
}
