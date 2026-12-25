import Foundation
import Combine
import CoreWLAN
import CoreLocation

class WiFiMonitor: ObservableObject {
    @Published var signalStrength: Int = 0
    @Published var noiseLevel: Int = 0
    @Published var ssid: String = "Unknown"
    @Published var bssid: String = ""
    @Published var channel: Int = 0
    @Published var channelBand: String = ""
    @Published var isConnected: Bool = false
    @Published var hasLocationAccess: Bool = false
    @Published var locationAuthorized: Bool = false
    /// Master enable switch. When false, all polling/scanning/roaming halts.
    @Published var monitoringEnabled: Bool = true
    @Published private(set) var preferredModeEnabled: Bool = true
    @Published private(set) var preferredBSSIDs: Set<String> = []
    @Published var isRoaming: Bool = false
    @Published private(set) var preferredMinimumRSSI: Int = -70
    @Published var pollInterval: TimeInterval = 5
    @Published private(set) var scanStatus = "Select Scan APs to discover nearby access points."
    @Published private(set) var scanInFlight = false
    @Published var roamHistory: [RoamEvent] = []
    @Published var availableAPs: [AccessPoint] = []
    @Published var signalHistory: [SignalSample] = []
    @Published var lastCheckTime: Date = Date()
    @Published var lastScanTime: Date = Date()
    
    
    private var timer: Timer?
    private let wifiClient = CWWiFiClient.shared()
    private let clLocationManager = CLLocationManager()
    private let historyWindow: TimeInterval = 5 * 60
    private var scanGeneration: Int = 0
    private var timersPaused = false
    
    private struct DifferentialSnapshot {
        let date: Date
        let ssid: String
        let bestBSSID: String
        let bestRSSI: Int
        let secondBSSID: String
        let secondRSSI: Int
    }
    
    private var differentialSnapshot: DifferentialSnapshot?
    
    var maxHistorySamples: Int {
        max(1, Int(historyWindow / max(1, pollInterval)))
    }

    var appBuildInfo: String {
        let version = (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String) ?? "?"
        let build = (Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String) ?? "?"
        let ts = (Bundle.main.object(forInfoDictionaryKey: "BuildTimestamp") as? String)
        let suffix = ts.map { " (\($0))" } ?? ""
        return "\(version) (\(build))\(suffix)"
    }
    
    struct SignalSample: Identifiable {
        let id = UUID()
        let date: Date
        let rssi: Int
        let noise: Int
    }
    
    struct RoamEvent: Identifiable {
        let id = UUID()
        let date: Date
        let fromBSSID: String
        let toBSSID: String
        let signalBefore: Int
        let signalAfter: Int
    }
    
    struct AccessPoint: Identifiable, Equatable {
        var id: String { bssid }
        let ssid: String
        let bssid: String
        let rssi: Int
        let channel: Int
        let band: String
        let isCurrent: Bool
    }
    
    var signalIcon: String {
        if !isConnected { return "wifi.slash" }
        switch signalStrength {
        case -50...0: return "wifi"
        case -65...(-51): return "wifi"
        case -75...(-66): return "wifi.exclamationmark"
        default: return "wifi.exclamationmark"
        }
    }

    /// Menu bar icon. Swaps to an "in progress" icon during roaming.
    var menuBarIcon: String {
        if isRoaming { return "arrow.triangle.2.circlepath" }
        return signalIcon
    }
    
    var signalText: String {
        if !isConnected { return "--" }
        return "\(signalStrength)"
    }
    
    /// Short label for the menu bar: AP name (max 3 chars) or dBm number
    var menuBarLabel: String {
        if !isConnected { return "--" }
        if isRoaming { return "🔄" }
        if let name = apNames[bssid], !name.isEmpty {
            return String(name.prefix(3))
        }
        return "\(signalStrength)"
    }
    
    var signalQuality: String {
        if !isConnected { return "Disconnected" }
        switch signalStrength {
        case -30...0: return "Excellent"
        case -50...(-31): return "Very Good"
        case -60...(-51): return "Good"
        case -70...(-61): return "Fair"
        case -80...(-71): return "Weak"
        default: return "Very Weak"
        }
    }
    
    var snr: Int {
        signalStrength - noiseLevel
    }
    
    /// Only returns APs matching the current SSID. Returns empty if no location access.
    var sameNetworkAPs: [AccessPoint] {
        guard hasLocationAccess else { return [] }
        if ssid != "Unknown" && ssid != "Not Connected" && !ssid.hasPrefix("WiFi (") {
            return availableAPs.filter { $0.ssid == ssid }
        }
        return []
    }
    
    var preferenceStatus: String {
        guard monitoringEnabled else { return "Monitoring off · macOS in control" }
        if preferredModeEnabled && isConnected && preferredBSSIDs.contains(bssid) {
            return signalStrength >= preferredMinimumRSSI
                ? "Connected to a starred AP · macOS in control"
                : "Starred AP below minimum · macOS in control"
        }
        return "Safe mode · macOS in control; association disabled"
    }

    func setPreferred(_ preferred: Bool, forBSSID id: String) {
        guard !id.isEmpty, id != "Unknown" else { return }
        var updated = preferredBSSIDs
        if preferred { updated.insert(id) }
        else { updated.remove(id) }
        preferredBSSIDs = updated
        saveSettings()
    }

    func setPreferredModeEnabled(_ enabled: Bool) {
        preferredModeEnabled = enabled
        saveSettings()
    }

    func setPreferredMinimumRSSI(_ value: Int) {
        preferredMinimumRSSI = min(-40, max(-90, value))
        saveSettings()
    }

    private func clearScanResults() {
        availableAPs = []
        differentialSnapshot = nil
    }

    /// Delta (dB) between best and next-best AP on this network.
    ///
    /// This is a hybrid value:
    /// - best/next-best are snapped from the last full scan
    /// - the connected AP's RSSI is live-updated from `checkWiFi()`
    ///
    /// This makes the displayed differential "tick" with current RSSI changes even
    /// when we aren't scanning continuously.
    var bestVsNextBestDelta: Int? {
        guard let snap = differentialSnapshot else { return nil }
        // Ensure we don't show a stale snapshot for a different SSID.
        guard snap.ssid == ssid else { return nil }
        
        var best = snap.bestRSSI
        var second = snap.secondRSSI
        
        // If the current connection is one of the top-2 from the last scan, use the
        // live RSSI for that entry so the delta changes as signalStrength changes.
        if bssid == snap.bestBSSID {
            best = signalStrength
        } else if bssid == snap.secondBSSID {
            second = signalStrength
        }
        
        return best - second
    }
    
    init() {
        UserDefaults.standard.register(defaults: [
            "monitoringEnabled": true,
            "preferredModeEnabled": true
        ])
        loadSettings()
        if monitoringEnabled {
            startMonitoring()
        }
    }
    
    func startMonitoring() {
        guard monitoringEnabled else { return }
        checkWiFi()
        rescheduleTimers()
    }

    func stopMonitoring() {
        timer?.invalidate()
        timer = nil
        scanGeneration &+= 1
        clearScanResults()
        scanStatus = "Monitoring off."
    }

    func pauseTimers() {
        timersPaused = true
        scanGeneration &+= 1
        timer?.invalidate()
        timer = nil
        if scanInFlight { scanStatus = "Scan results discarded. Scan again if needed." }
    }

    func resumeTimers() {
        timersPaused = false
        if monitoringEnabled {
            rescheduleTimers()
            checkWiFi()
        }
    }

    private func rescheduleTimers() {
        guard monitoringEnabled, !timersPaused else { return }
        timer?.invalidate()
        timer = Timer.scheduledTimer(withTimeInterval: max(1, pollInterval), repeats: true) { [weak self] _ in
            self?.checkWiFi()
        }
    }

    func applyPollInterval(_ value: TimeInterval) {
        pollInterval = max(1, value)
        saveSettings()
        rescheduleTimers()
    }

    func setMonitoringEnabled(_ enabled: Bool) {
        monitoringEnabled = enabled
        saveSettings()
        if enabled {
            startMonitoring()
        } else {
            stopMonitoring()
        }
    }
    
    func checkWiFi() {
        guard monitoringEnabled, !timersPaused, !scanInFlight else { return }
        lastCheckTime = Date()
        let previousSSID = ssid
        let auth = clLocationManager.authorizationStatus
        locationAuthorized = (auth == .authorizedAlways || auth == .authorized || auth.rawValue == 4)

        guard let interface = wifiClient.interface() else {
            resetConnection("No WiFi Interface")
            return
        }
        let rssi = interface.rssiValue()
        let ch = interface.wlanChannel()
        let currentSSID = interface.ssid()
        let currentBSSID = interface.bssid()
        guard rssi != 0, ch != nil else {
            resetConnection("Not Connected")
            return
        }
        signalStrength = rssi
        noiseLevel = interface.noiseMeasurement()
        channel = ch?.channelNumber ?? 0
        channelBand = ch.map { bandName(for: $0) } ?? ""
        isConnected = true
        hasLocationAccess = currentSSID != nil
        ssid = currentSSID ?? "WiFi (\(channelBand))"
        bssid = currentBSSID ?? ""
        if previousSSID != ssid || !hasLocationAccess || bssid.isEmpty {
            clearScanResults()
            scanStatus = "Select Scan APs to discover nearby access points."
        }
        if hasLocationAccess, !bssid.isEmpty, !availableAPs.contains(where: { $0.bssid == bssid }) {
            availableAPs.append(AccessPoint(ssid: ssid, bssid: bssid, rssi: rssi,
                channel: channel, band: channelBand, isCurrent: true))
        }
        signalHistory.append(SignalSample(date: Date(), rssi: rssi, noise: noiseLevel))
        if signalHistory.count > maxHistorySamples {
            signalHistory.removeFirst(signalHistory.count - maxHistorySamples)
        }
        refreshCurrentAPFlag()
    }

    private func resetConnection(_ label: String) {
        isConnected = false
        ssid = label
        bssid = ""
        hasLocationAccess = false
        signalStrength = 0
        noiseLevel = 0
        channel = 0
        channelBand = ""
        clearScanResults()
        scanStatus = "Not connected. Rejoin WiFi using macOS."
    }

    private func bandName(for channel: CWChannel) -> String {
        switch channel.channelBand {
        case .band2GHz: return "2.4GHz"
        case .band5GHz: return "5GHz"
        case .band6GHz: return "6GHz"
        default: return "?"
        }
    }

    /// Only called by the explicit Scan APs button. No association is performed.
    func scanForAPs() {
        guard monitoringEnabled, !timersPaused, !scanInFlight else { return }
        checkWiFi()
        guard isConnected, hasLocationAccess, !bssid.isEmpty,
              let interface = wifiClient.interface(),
              let capturedSSID = interface.ssid() else {
            scanStatus = "Connect to WiFi and grant Location access before scanning."
            return
        }
        scanInFlight = true
        scanStatus = "Scanning for access points…"
        lastScanTime = Date()
        let generation = scanGeneration
        DispatchQueue.global(qos: .utility).async { [weak self] in
            guard let self = self else { return }
            do {
                let networks = try interface.scanForNetworks(withName: nil)
                var byBSSID: [String: AccessPoint] = [:]
                for network in networks {
                    guard network.ssid == capturedSSID,
                          let id = network.bssid, !id.isEmpty else { continue }
                    let ch = network.wlanChannel
                    let ap = AccessPoint(ssid: capturedSSID, bssid: id,
                        rssi: network.rssiValue, channel: ch?.channelNumber ?? 0,
                        band: ch.map { self.bandName(for: $0) } ?? "?", isCurrent: false)
                    if let existing = byBSSID[id], existing.rssi >= ap.rssi { continue }
                    byBSSID[id] = ap
                }
                let results = byBSSID.values.sorted { $0.channel == $1.channel
                    ? $0.bssid < $1.bssid : $0.channel < $1.channel }
                DispatchQueue.main.async {
                    self.scanInFlight = false
                    guard self.monitoringEnabled, !self.timersPaused,
                          self.scanGeneration == generation else { return }
                    self.checkWiFi()
                    guard self.isConnected, self.ssid == capturedSSID, self.hasLocationAccess else {
                        self.scanStatus = "Connection changed during scan. Results discarded."
                        return
                    }
                    self.availableAPs = results
                    if !self.availableAPs.contains(where: { $0.bssid == self.bssid }), !self.bssid.isEmpty {
                        self.availableAPs.append(AccessPoint(ssid: self.ssid, bssid: self.bssid,
                            rssi: self.signalStrength, channel: self.channel, band: self.channelBand, isCurrent: true))
                    }
                    self.refreshCurrentAPFlag()
                    let sorted = self.availableAPs.sorted { $0.rssi > $1.rssi }
                    if sorted.count >= 2 {
                        self.differentialSnapshot = DifferentialSnapshot(date: Date(), ssid: capturedSSID,
                            bestBSSID: sorted[0].bssid, bestRSSI: sorted[0].rssi,
                            secondBSSID: sorted[1].bssid, secondRSSI: sorted[1].rssi)
                    } else { self.differentialSnapshot = nil }
                    self.scanStatus = results.isEmpty ? "No additional APs found." : "Scan complete."
                }
            } catch {
                let message = error.localizedDescription
                DispatchQueue.main.async {
                    self.scanInFlight = false
                    guard self.monitoringEnabled, self.scanGeneration == generation else { return }
                    self.checkWiFi()
                    self.scanStatus = "Scan failed: \(message)"
                }
            }
        }
    }

    private func refreshCurrentAPFlag() {
        let currentBSSID = bssid
        availableAPs = availableAPs.map { ap in
            AccessPoint(
                ssid: ap.ssid,
                bssid: ap.bssid,
                rssi: ap.bssid == currentBSSID ? signalStrength : ap.rssi,
                channel: ap.channel,
                band: ap.band,
                isCurrent: ap.bssid == currentBSSID
            )
        }
    }

    // MARK: - AP Naming
    
    /// Map of BSSID -> friendly name, persisted in UserDefaults
    @Published var apNames: [String: String] = [:]
    
    func nameForAP(_ ap: AccessPoint) -> String? {
        apNames[ap.bssid]
    }
    
    func setName(_ name: String, forBSSID bssid: String) {
        let trimmed = String(name.trimmingCharacters(in: .whitespaces).prefix(64))
        if trimmed.isEmpty {
            apNames.removeValue(forKey: bssid)
        } else {
            apNames[bssid] = trimmed
        }
        saveSettings()
    }
    
    func acronymForBSSID(_ bssid: String, maxLen: Int = 4) -> String {
        let limit = max(1, maxLen)
        if let name = apNames[bssid], !name.isEmpty {
            let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty {
                return String(trimmed.prefix(limit)).uppercased()
            }
        }
        if bssid.isEmpty { return "--" }
        // Fallback: last 4 hex chars of BSSID (e.g. ":A1B2")
        let cleaned = bssid.replacingOccurrences(of: ":", with: "")
        return String(cleaned.suffix(min(limit, cleaned.count))).uppercased()
    }
    
    // MARK: - Settings Persistence
    
    private func loadSettings() {
        monitoringEnabled = UserDefaults.standard.bool(forKey: "monitoringEnabled")
        preferredModeEnabled = UserDefaults.standard.bool(forKey: "preferredModeEnabled")
        preferredBSSIDs = Set(UserDefaults.standard.stringArray(forKey: "preferredBSSIDs") ?? [])
        if let saved = UserDefaults.standard.object(forKey: "preferredMinimumRSSI") as? Int {
            preferredMinimumRSSI = min(-40, max(-90, saved))
        }
        if let saved = UserDefaults.standard.dictionary(forKey: "apNames") as? [String: String] {
            apNames = saved
        }
        if let savedPoll = UserDefaults.standard.object(forKey: "pollInterval") as? Double {
            pollInterval = max(1, savedPoll)
        }
    }

    func saveSettings() {
        UserDefaults.standard.set(monitoringEnabled, forKey: "monitoringEnabled")
        UserDefaults.standard.set(preferredMinimumRSSI, forKey: "preferredMinimumRSSI")
        UserDefaults.standard.set(preferredModeEnabled, forKey: "preferredModeEnabled")
        UserDefaults.standard.set(preferredBSSIDs.sorted(), forKey: "preferredBSSIDs")
        UserDefaults.standard.set(apNames, forKey: "apNames")
        UserDefaults.standard.set(pollInterval, forKey: "pollInterval")
    }
}
