import Foundation
import Combine
import CoreWLAN
import CoreLocation
import ForcedAssociationBridge

class WiFiMonitor: ObservableObject {
    @Published var signalStrength: Int = 0
    @Published var noiseLevel: Int = 0
    @Published var ssid: String = "Unknown"
    @Published var bssid: String = ""
    @Published var channel: Int = 0
    @Published var channelBand: String = ""
    @Published private(set) var currentSecurityLabel = "Unknown"
    @Published var isConnected: Bool = false
    @Published var hasLocationAccess: Bool = false
    @Published var locationAuthorized: Bool = false
    /// Master enable switch. When false, all polling/scanning/roaming halts.
    @Published var monitoringEnabled: Bool = true
    @Published private(set) var preferredModeEnabled: Bool = true
    @Published private(set) var preferredBSSIDs: Set<String> = []
    @Published private(set) var isRoaming: Bool = false
    @Published private(set) var associationLockedOut = false
    @Published private(set) var autoJoinLiveAttempted = false
    @Published private(set) var forceBSSIDEnabled = false
    @Published private(set) var coreWiFiDryRunEnabled = true
    @Published private(set) var directCoreWiFiEnabled = false
    @Published private(set) var nativeEAPOLEnabled = false
    @Published private(set) var forcedAvailabilityStatus = "Connect to WiFi to check runtime support."
    @Published private(set) var associationStatus = "CoreWiFi dry run only. No association will be submitted."
    @Published private(set) var lastAssociationReport = ""
    @Published private(set) var passiveRecordingActive = false
    @Published private(set) var passiveRecordingStatus = "Record a naturally occurring macOS roam without connecting or scanning."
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
    private var scannedNetworks: [String: CWNetwork] = [:]
    private var completedScanAt: TimeInterval?
    private let scanLifetime: TimeInterval = 60
    private var associationAttempt: ManualAssociationAttempt?
    private var passiveRecording: PassiveRoamRecording?
    private var effectivePollInterval: TimeInterval { passiveRecordingActive ? 1 : max(1, pollInterval) }
    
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
        max(1, Int(historyWindow / effectivePollInterval))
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
        var securityLabel: String = "Unknown"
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
        return "macOS in control · preferences are not enforced"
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
        scannedNetworks = [:]
        completedScanAt = nil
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
        finishPassiveRecording(reason: "Monitoring disabled", readNativeHistory: false, restoreTimer: false)
        timer?.invalidate()
        timer = nil
        scanGeneration &+= 1
        associationAttempt?.cancel()
        clearScanResults()
        scanStatus = "Monitoring off."
    }

    func pauseTimers() {
        finishPassiveRecording(reason: "Monitoring paused", readNativeHistory: false, restoreTimer: false)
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
        guard monitoringEnabled, !timersPaused, !associationLockedOut else { return }
        timer?.invalidate()
        timer = Timer.scheduledTimer(withTimeInterval: effectivePollInterval, repeats: true) { [weak self] _ in
            self?.checkWiFi()
        }
    }

    func applyPollInterval(_ value: TimeInterval) {
        pollInterval = max(1, value)
        saveSettings()
        rescheduleTimers()
    }

    func setMonitoringEnabled(_ enabled: Bool) {
        guard !enabled || !associationLockedOut else { return }
        monitoringEnabled = enabled
        saveSettings()
        if enabled {
            startMonitoring()
        } else {
            stopMonitoring()
        }
    }
    
    func checkWiFi() {
        guard monitoringEnabled, !timersPaused, !scanInFlight, !isRoaming, !associationLockedOut else { return }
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
        let currentSecurity = interface.security()
        currentSecurityLabel = AssociationSecurity.label(for: currentSecurity)
        forcedAvailabilityStatus = AssociationAuthentication.forcedAvailability(interface: interface, security: currentSecurity)
            ?? "Runtime method and signature available (not proof of authorization or enforcement)."
        hasLocationAccess = currentSSID != nil
        ssid = currentSSID ?? "WiFi (\(channelBand))"
        bssid = currentBSSID ?? ""
        if previousSSID != ssid || !hasLocationAccess || bssid.isEmpty {
            clearScanResults()
            scanStatus = "Select Scan APs to discover nearby access points."
        }
        if hasLocationAccess, !bssid.isEmpty, !availableAPs.contains(where: { $0.bssid == bssid }) {
            availableAPs.append(AccessPoint(ssid: ssid, bssid: bssid, rssi: rssi,
                channel: channel, band: channelBand, isCurrent: true, securityLabel: currentSecurityLabel))
        }
        signalHistory.append(SignalSample(date: Date(), rssi: rssi, noise: noiseLevel))
        if signalHistory.count > maxHistorySamples {
            signalHistory.removeFirst(signalHistory.count - maxHistorySamples)
        }
        refreshCurrentAPFlag()
        recordPassiveSample(interfaceName: interface.interfaceName, ssid: currentSSID,
                            bssid: currentBSSID, channel: channel, rssi: rssi, connected: true)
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
        currentSecurityLabel = "Unknown"
        forcedAvailabilityStatus = "Connect to WiFi to check runtime support."
        clearScanResults()
        scanStatus = "Not connected. Rejoin WiFi using macOS."
        recordPassiveSample(interfaceName: nil, ssid: nil, bssid: nil,
                            channel: nil, rssi: nil, connected: false)
    }

    var canStartPassiveRecording: Bool {
        monitoringEnabled && !timersPaused && !scanInFlight && !isRoaming &&
        !associationLockedOut && !passiveRecordingActive && isConnected &&
        hasLocationAccess && !bssid.isEmpty
    }

    func startPassiveRecording() {
        guard canStartPassiveRecording else { return }
        checkWiFi()
        guard canStartPassiveRecording, let interface = wifiClient.interface(),
              let name = interface.interfaceName, let bytes = interface.ssidData(),
              !bytes.isEmpty, interface.ssid() == ssid, interface.bssid() == bssid else {
            passiveRecordingStatus = "Connection changed or identity unavailable. Try again."
            return
        }
        // Use the existing poll loop, never start an additional scanner or
        // change the configured polling preference. Clear stale connect targets.
        clearScanResults()
        scanStatus = "Scanning and association disabled while recording."
        setCoreWiFiDryRunEnabled(true)
        passiveRecording = PassiveRoamRecording(interfaceName: name, ssid: ssid, ssidData: bytes)
        passiveRecordingActive = true
        passiveRecordingStatus = "Recording at approximately one-second intervals. Walk normally, then Stop recording."
        rescheduleTimers()
        checkWiFi()
    }

    func stopPassiveRecording() {
        guard passiveRecordingActive else { return }
        checkWiFi()
        finishPassiveRecording(reason: "Stopped by user", readNativeHistory: true, restoreTimer: true)
    }

    private func recordPassiveSample(interfaceName: String?, ssid: String?, bssid: String?,
                                     channel: Int?, rssi: Int?, connected: Bool) {
        guard var recording = passiveRecording else { return }
        recording.append(interfaceName: interfaceName, ssid: ssid, bssid: bssid,
                         channel: channel, rssi: rssi, connected: connected)
        passiveRecording = recording
        if recording.isFull {
            finishPassiveRecording(reason: "Sample limit reached", readNativeHistory: true, restoreTimer: true)
        }
    }

    private func finishPassiveRecording(reason: String, readNativeHistory: Bool, restoreTimer: Bool) {
        guard let recording = passiveRecording else { return }
        let end = Date()
        passiveRecording = nil
        passiveRecordingActive = false
        // Query history only at a session boundary, on the same thread as
        // ordinary CoreWLAN polling. No concurrent scan or live association.
        var history = "Native roam history not queried (monitoring paused/stopped)."
        if readNativeHistory {
            if let interface = wifiClient.interface(), interface.interfaceName == recording.interfaceName {
                history = APSWReadNativeRoamHistory(interface, recording.ssidData, recording.startedAt, end)
            } else {
                history = "Native roam history unavailable: original interface not available."
            }
        }
        lastAssociationReport = recording.report(endedAt: end, reason: reason, nativeHistory: history)
        passiveRecordingStatus = "Recording finished. Copy diagnostics to export the samples and native history."
        scanStatus = "Select Scan APs to discover nearby access points."
        if restoreTimer { rescheduleTimers() }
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
        guard monitoringEnabled, !timersPaused, !scanInFlight, !isRoaming, !associationLockedOut,
              !passiveRecordingActive else { return }
        checkWiFi()
        guard isConnected, hasLocationAccess, !bssid.isEmpty,
              let interface = wifiClient.interface(),
              let capturedSSID = interface.ssid() else {
            scanStatus = "Connect to WiFi and grant Location access before scanning."
            return
        }
        scannedNetworks = [:]
        completedScanAt = nil
        scanInFlight = true
        scanStatus = "Scanning for access points…"
        lastScanTime = Date()
        let generation = scanGeneration
        DispatchQueue.global(qos: .utility).async { [weak self] in
            guard let self = self else { return }
            do {
                let networks = try interface.scanForNetworks(withName: nil)
                var byBSSID: [String: AccessPoint] = [:]
                var networksByBSSID: [String: CWNetwork] = [:]
                for network in networks {
                    guard network.ssid == capturedSSID,
                          let id = network.bssid, !id.isEmpty else { continue }
                    let ch = network.wlanChannel
                    let ap = AccessPoint(ssid: capturedSSID, bssid: id,
                        rssi: network.rssiValue, channel: ch?.channelNumber ?? 0,
                        band: ch.map { self.bandName(for: $0) } ?? "?", isCurrent: false,
                        securityLabel: AssociationSecurity.advertisedLabel(for: network))
                    if let existing = byBSSID[id], existing.rssi >= ap.rssi { continue }
                    byBSSID[id] = ap
                    networksByBSSID[id] = network
                }
                let results = byBSSID.values.sorted { $0.channel == $1.channel
                    ? $0.bssid < $1.bssid : $0.channel < $1.channel }
                let freshNetworks = networksByBSSID
                let scanCompleted = ProcessInfo.processInfo.systemUptime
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
                    self.scannedNetworks = freshNetworks
                    self.completedScanAt = scanCompleted
                    if !self.availableAPs.contains(where: { $0.bssid == self.bssid }), !self.bssid.isEmpty {
                        self.availableAPs.append(AccessPoint(ssid: self.ssid, bssid: self.bssid,
                            rssi: self.signalStrength, channel: self.channel, band: self.channelBand, isCurrent: true,
                            securityLabel: self.currentSecurityLabel))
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

    // Experimental mode is intentionally not persisted across app launches.
    func setForceBSSIDEnabled(_ enabled: Bool) {
        guard !coreWiFiDryRunEnabled, !directCoreWiFiEnabled, !nativeEAPOLEnabled, !isRoaming, !scanInFlight, !associationLockedOut, !passiveRecordingActive else { return }
        forceBSSIDEnabled = enabled
    }

    // Default to the non-associating experiment on every launch.
    func setCoreWiFiDryRunEnabled(_ enabled: Bool) {
        guard !isRoaming, !scanInFlight, !associationLockedOut, !passiveRecordingActive else { return }
        coreWiFiDryRunEnabled = enabled
        if enabled {
            forceBSSIDEnabled = false
            directCoreWiFiEnabled = false
            nativeEAPOLEnabled = false
        }
        associationStatus = enabled
            ? "CoreWiFi dry run only. No association will be submitted."
            : "Live manual association enabled. Switching may interrupt WiFi."
    }

    func setDirectCoreWiFiEnabled(_ enabled: Bool) {
        guard !coreWiFiDryRunEnabled, !isRoaming, !scanInFlight, !associationLockedOut, !passiveRecordingActive else { return }
        directCoreWiFiEnabled = enabled
        if enabled {
            forceBSSIDEnabled = false
            nativeEAPOLEnabled = false
        }
        associationStatus = enabled
            ? "Experimental direct CoreWiFi selected. One explicit request only."
            : "Live manual association enabled. Switching may interrupt WiFi."
    }

    func setNativeEAPOLEnabled(_ enabled: Bool) {
        guard !coreWiFiDryRunEnabled, !isRoaming, !scanInFlight, !associationLockedOut, !passiveRecordingActive else { return }
        nativeEAPOLEnabled = enabled
        if enabled {
            forceBSSIDEnabled = false
            directCoreWiFiEnabled = false
        }
        associationStatus = enabled
            ? "Experimental native EAPOL selected. One explicit enterprise request only."
            : "Live manual association enabled. Switching may interrupt WiFi."
    }

    /// Eligibility is checked again after the user presses Connect.
    func canManuallyConnect(_ ap: AccessPoint) -> Bool {
        guard monitoringEnabled, !timersPaused, !scanInFlight, !isRoaming,
              !associationLockedOut, !passiveRecordingActive, isConnected, hasLocationAccess, !bssid.isEmpty,
              ap.ssid == ssid, ap.bssid != bssid, scannedNetworks[ap.bssid] != nil,
              let completed = completedScanAt else { return false }
        return ProcessInfo.processInfo.systemUptime - completed <= scanLifetime
    }

    var canInspectAutoJoin: Bool {
        monitoringEnabled && !timersPaused && !scanInFlight && !isRoaming &&
        !associationLockedOut && !passiveRecordingActive && coreWiFiDryRunEnabled &&
        isConnected && hasLocationAccess && !bssid.isEmpty
    }

    /// Independent local preflight; no selected AP or scan required.
    /// No path from this method to any AutoJoin or association submission.
    func inspectAutoJoin() {
        guard canInspectAutoJoin else { return }
        checkWiFi()
        guard canInspectAutoJoin, let interface = wifiClient.interface(),
              let name = interface.interfaceName, let originalSSID = interface.ssid(),
              let originalBSSID = interface.bssid(), originalSSID == ssid,
              originalBSSID == bssid else {
            associationStatus = "AutoJoin dry run not started: connection identity unavailable or changed."
            return
        }
        let attempt = ManualAssociationAttempt()
        associationAttempt = attempt
        isRoaming = true
        associationStatus = "Inspecting local AutoJoin best/manual parameters…"
        lastAssociationReport = ""
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else { return }
            let security = interface.security()
            let details: String
            if attempt.isCancelled || interface.ssid() != originalSSID ||
                interface.bssid() != originalBSSID {
                details = "FAIL: Original link changed or inspection cancelled."
            } else {
                details = APSWInspectAutoJoinParameters(interface, name)
            }
            let observed = interface.bssid()
            let unchanged = interface.ssid() == originalSSID &&
                observed == originalBSSID && interface.security() == security
            let passed = details.hasPrefix("PASS:") && unchanged && !attempt.isCancelled
            let report = [
                "Time: \(ISO8601DateFormatter().string(from: Date()))",
                "OS: \(ProcessInfo.processInfo.operatingSystemVersionString)",
                "Mode: AutoJoin DRY RUN — no request submitted",
                "Interface: \(name)",
                "Original BSSID: \(originalBSSID)",
                "Security: \(AssociationSecurity.label(for: security))",
                details,
                "Observed after inspection: \(observed ?? "unavailable")",
                "Original link identity unchanged at final check: \(unchanged ? "yes" : "no")",
                "Outcome: \(passed ? "Dry-run preflight passed" : "Dry-run preflight incomplete or failed")",
                "No scan, profile lookup, credentials, gateway probes, or association requested."
            ].joined(separator: "\n")
            DispatchQueue.main.async {
                guard self.associationAttempt === attempt else { return }
                self.associationAttempt = nil
                self.isRoaming = false
                self.lastAssociationReport = report
                self.associationStatus = passed
                    ? "AutoJoin dry run passed. No request submitted."
                    : "AutoJoin dry run did not pass. No request submitted."
                self.checkWiFi()
            }
        }
    }

    var canRunLiveAutoJoin: Bool {
        canInspectAutoJoin && !autoJoinLiveAttempted &&
        currentSecurityLabel == "WPA2 Enterprise"
    }

    /// One explicitly confirmed experiment per app launch. CoreWiFi selects
    /// the destination itself; do not claim a target or enforce a preference.
    func runLiveAutoJoin() {
        guard canRunLiveAutoJoin else { return }
        let originalBSSID = bssid
        let originalSSID = ssid
        checkWiFi()
        guard canRunLiveAutoJoin, bssid == originalBSSID, ssid == originalSSID,
              let interface = wifiClient.interface(), let name = interface.interfaceName,
              let originalBytes = interface.ssidData(), !originalBytes.isEmpty,
              interface.ssid() == originalSSID, interface.bssid() == originalBSSID,
              interface.security() == .wpa2Enterprise else {
            associationStatus = "AutoJoin not started: original WPA2 Enterprise connection changed."
            return
        }
        let security = interface.security()
        let attempt = ManualAssociationAttempt()
        associationAttempt = attempt
        autoJoinLiveAttempted = true
        isRoaming = true
        clearScanResults()
        scanStatus = "Scan again after the AutoJoin experiment."
        associationStatus = "Preparing one live AutoJoin request…"
        lastAssociationReport = ""
        let startedAt = Date()
        DispatchQueue.main.asyncAfter(deadline: .now() + 10) { [weak self] in
            guard let self = self, self.associationAttempt === attempt else { return }
            self.associationStatus = "Waiting for AutoJoin or diagnostics. No retry. Quit if WiFi cannot recover."
        }
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else { return }
            let probe = GatewayProbe(interfaceName: name)
            let events = AssociationEventTrace(interfaceName: name)
            var submitted = false
            var start = ProcessInfo.processInfo.systemUptime
            var apiDuration: TimeInterval?
            var baseline = "not started"
            var before = "not queried"
            var after = "not queried"
            var details = "FAIL: Original link changed or experiment cancelled. No AutoJoin request submitted."
            var observations: [String] = []
            var previous: String?
            var stableCount = 0
            var lastValidBSSID: String?
            func originalLinkMatches() -> Bool {
                !attempt.isCancelled && interface.interfaceName == name &&
                interface.ssidData() == originalBytes && interface.bssid() == originalBSSID &&
                interface.security() == security
            }
            if originalLinkMatches() {
                before = APSWReadCoreWiFiStatus(interface)
                baseline = probe.prepare()
                events.start(client: self.wifiClient)
                details = APSWSubmitAutoJoin(interface, name) {
                    guard originalLinkMatches(), attempt.beginOnce() else { return false }
                    submitted = true
                    DispatchQueue.main.async {
                        guard self.associationAttempt === attempt else { return }
                        self.associationStatus = "One live AutoJoin request in progress…"
                    }
                    probe.start()
                    start = ProcessInfo.processInfo.systemUptime
                    return true
                }
                if submitted {
                    apiDuration = ProcessInfo.processInfo.systemUptime - start
                    // Observe even when the API reports an error, since a
                    // request may have partially changed the connection.
                    let deadline = ProcessInfo.processInfo.systemUptime + 8
                    while !attempt.isCancelled && ProcessInfo.processInfo.systemUptime < deadline {
                        let current = interface.bssid()
                        let same = interface.ssidData() == originalBytes && interface.security() == security
                        let valid = same && !(current ?? "").isEmpty
                        let sample = valid ? "\(current ?? "") / Ch \(interface.wlanChannel()?.channelNumber ?? 0)" : "original enterprise network not verified"
                        if sample != previous {
                            observations.append(String(format: "+%.0f ms: %@", (ProcessInfo.processInfo.systemUptime - start) * 1000, sample))
                            previous = sample
                        }
                        if valid, current == lastValidBSSID { stableCount += 1 }
                        else { stableCount = valid ? 1 : 0 }
                        lastValidBSSID = valid ? current : nil
                        Thread.sleep(forTimeInterval: 0.25)
                    }
                }
            }
            let measurement = submitted ? probe.finish() :
                GatewayProbe.Result(postReachable: nil, summary: "outage not measured; no request submitted")
            let eventReport = events.finish(client: self.wifiClient)
            if submitted { after = APSWReadCoreWiFiStatus(interface) }
            let actual = interface.bssid()
            let sameNetwork = interface.ssidData() == originalBytes &&
                interface.security() == security && !(actual ?? "").isEmpty
            let stable = sameNetwork && actual == lastValidBSSID && stableCount >= 2
            let changed = stable && actual != originalBSSID
            let apiOK = details.hasPrefix("PASS: AutoJoin API returned success.")
            let success = submitted && apiOK && stable && !attempt.isCancelled && measurement.postReachable != false
            let outcome: String
            if !submitted { outcome = "Not submitted" }
            else if !success { outcome = "API failure, cancellation, or original network/gateway not verified" }
            else if changed { outcome = "Different BSSID verified on original network; causality and authentication continuity unverified" }
            else { outcome = "Original BSSID retained at final verification" }
            let apiText = apiDuration.map { String(format: "%.0f ms", $0 * 1000) } ?? "not submitted"
            let report = [
                "Start UTC: \(ISO8601DateFormatter().string(from: startedAt))",
                "End UTC: \(ISO8601DateFormatter().string(from: Date()))",
                "OS: \(ProcessInfo.processInfo.operatingSystemVersionString)",
                "Mode: LIVE AutoJoin (best/manual; no preferred channels, target profile or target BSSID)",
                "Interface: \(name) · Security: \(AssociationSecurity.label(for: security))",
                "Original BSSID: \(originalBSSID)",
                "Final BSSID: \(sameNetwork ? (actual ?? "unavailable") : "original network not verified")",
                "API duration: \(apiText)",
                details,
                "Native status BEFORE (cached): \(before)",
                "Native status AFTER (cached): \(after)",
                "Gateway: \(baseline); \(measurement.summary)",
                "Post-call BSSID samples: \(observations.isEmpty ? "none" : observations.joined(separator: "; "))",
                "WiFi events: \(eventReport)",
                "Outcome: \(outcome)",
                "No explicit credentials, saved-profile edits, retries or fallback. Gateway probes are sampled; neither they nor BSSID changes prove EAP session retention."
            ].joined(separator: "\n")
            NSLog("%@", report)
            DispatchQueue.main.async {
                guard self.associationAttempt === attempt else { return }
                self.associationAttempt = nil
                self.isRoaming = false
                self.lastAssociationReport = report
                if submitted && !success {
                    self.associationLockedOut = true
                    self.setMonitoringEnabled(false)
                    self.associationStatus = "AutoJoin failed or connection not verified. Monitoring stopped. Rejoin using macOS if necessary."
                } else {
                    self.associationStatus = outcome + ". Restart required for another live AutoJoin test."
                    self.checkWiFi()
                }
            }
        }
    }

    /// Inspect underlying objects and construct LOCAL parameters only.
    /// No credentials, gateway probes, association, or fallback.
    private func inspectCoreWiFi(_ ap: AccessPoint) {
        guard coreWiFiDryRunEnabled, canManuallyConnect(ap) else {
            associationStatus = "Dry run not started. Scan again while connected."
            return
        }
        let originalBSSID = bssid
        let originalSSID = ssid
        checkWiFi()
        guard canManuallyConnect(ap), bssid == originalBSSID, ssid == originalSSID,
              let interface = wifiClient.interface(),
              let interfaceName = interface.interfaceName,
              let network = scannedNetworks[ap.bssid],
              network.bssid == ap.bssid, network.ssid == originalSSID,
              let ssidData = network.ssidData, !ssidData.isEmpty,
              let scanCompleted = completedScanAt else {
            associationStatus = "Connection changed or scan data unavailable. Scan again."
            return
        }
        let lifetime = scanLifetime
        let attempt = ManualAssociationAttempt()
        associationAttempt = attempt
        isRoaming = true
        scannedNetworks = [:]
        completedScanAt = nil
        associationStatus = "Inspecting CoreWiFi objects and remembered profile locally…"
        lastAssociationReport = ""
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else { return }
            let security = interface.security()
            let kind = AssociationSecurity.kind(for: security)
            var details: String
            if attempt.isCancelled || interface.ssid() != originalSSID ||
                interface.bssid() != originalBSSID ||
                ProcessInfo.processInfo.systemUptime - scanCompleted > lifetime {
                details = "FAIL: Original link changed, scan expired, or dry run cancelled."
            } else if !AssociationSecurity.permits(current: security,
                                                   targetSupportsCurrent: network.supportsSecurity(security)) {
                details = "FAIL: Unsupported or mismatched security."
            } else {
                // Dummy credentials are used only to exercise local setters/getters.
                // The inspection entry points never submit an association.
                details = APSWInspectCoreWiFiParameters(interface, network, interfaceName,
                    ap.bssid, ssidData, kind == .enterprise, kind == .personal)
                if kind == .enterprise && !attempt.isCancelled &&
                    interface.ssid() == originalSSID && interface.bssid() == originalBSSID &&
                    interface.security() == security &&
                    ProcessInfo.processInfo.systemUptime - scanCompleted <= lifetime {
                    details += "\n\n" + APSWInspectNativeEAPOLReference(interface, network, ssidData)
                }
            }
            let finalBSSID = interface.bssid()
            let unchanged = interface.ssid() == originalSSID && finalBSSID == originalBSSID
                && interface.security() == security
            let passed = details.hasPrefix("PASS:") && unchanged && !attempt.isCancelled
            let report = [
                "Time: \(ISO8601DateFormatter().string(from: Date()))",
                "OS: \(ProcessInfo.processInfo.operatingSystemVersionString)",
                "Mode: CoreWiFi DRY RUN — no association submitted",
                "Interface: \(interfaceName)",
                "From: \(originalBSSID) · Requested: \(ap.bssid) (Ch \(ap.channel), \(ap.rssi) dBm at scan)",
                "Security: \(AssociationSecurity.label(for: security))",
                details,
                "Observed after inspection: \(finalBSSID ?? "unavailable")",
                "Original link identity unchanged at final check: \(unchanged ? "yes" : "no")",
                "Outcome: \(passed ? "Dry-run preflight passed" : "Dry-run preflight incomplete or failed")",
                "Profile recovery is read-only and dry-run only. No Keychain lookup, real credentials, system profile writes, gateway probes or association submitted."
            ].joined(separator: "\n")
            DispatchQueue.main.async {
                guard self.associationAttempt === attempt else { return }
                self.associationAttempt = nil
                self.isRoaming = false
                self.lastAssociationReport = report
                self.associationStatus = passed
                    ? "CoreWiFi dry run passed. No association submitted."
                    : "CoreWiFi dry run did not pass. No association submitted."
                // A failed inspection is not a failed live association.
                // Do not disable monitoring or lock out the process.
                self.checkWiFi()
            }
        }
    }

    /// The ONLY association entry point. No timer, preference edit or scan calls it.
    func manualConnect(_ ap: AccessPoint) {
        if coreWiFiDryRunEnabled {
            inspectCoreWiFi(ap)
            return
        }
        guard canManuallyConnect(ap) else {
            associationStatus = "Connection not attempted. Scan again while connected."
            return
        }
        let originalBSSID = bssid
        let originalSSID = ssid
        let originalRSSI = signalStrength
        checkWiFi()
        guard canManuallyConnect(ap), bssid == originalBSSID, ssid == originalSSID,
              let interface = wifiClient.interface(),
              let interfaceName = interface.interfaceName,
              let network = scannedNetworks[ap.bssid],
              network.bssid == ap.bssid, network.ssid == originalSSID,
              let scanCompleted = completedScanAt else {
            associationStatus = "Connection changed. Scan again before trying."
            return
        }

        let forceBSSID = forceBSSIDEnabled
        let direct = directCoreWiFiEnabled
        let nativeEAPOL = nativeEAPOLEnabled
        let requestedChannel = ap.channel
        let requestedRSSI = ap.rssi
        let attempt = ManualAssociationAttempt()
        associationAttempt = attempt
        isRoaming = true
        // Consume scan results: each manual attempt requires a new explicit scan.
        scannedNetworks = [:]
        completedScanAt = nil
        associationStatus = nativeEAPOL
            ? "Checking native enterprise authentication reference…"
            : "Checking security and saved WiFi credentials…"
        lastAssociationReport = ""
        let target = ap.bssid
        DispatchQueue.main.asyncAfter(deadline: .now() + 10) { [weak self] in
            guard let self = self, self.associationAttempt === attempt else { return }
            self.associationStatus = "Still waiting for credential authorization or CoreWLAN. No retry will be made. Quit AP Switcher if WiFi cannot recover."
        }

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else { return }
            let probe = GatewayProbe(interfaceName: interfaceName)
            let events = AssociationEventTrace(interfaceName: interfaceName)
            var observations: [String] = []
            var lastObservation: String?
            var baseline = "not started"
            var authenticationReport = "not checked"
            var directReport = "not applicable"
            var eapolReport = "not applicable"
            var nativeBefore = "not applicable"
            var nativeAfter = "not applicable"
            var errorText: String?
            var verified = false
            var invoked = false
            var apiDuration: TimeInterval?
            var targetDuration: TimeInterval?
            var actual: String?
            let start = ProcessInfo.processInfo.systemUptime
            // Credential lookup is read-only and happens before any WiFi mutation.
            // Keep credential material scoped to this block; never publish or log it.
            do {
                guard !attempt.isCancelled,
                      interface.ssid() == originalSSID, interface.bssid() == originalBSSID else {
                    throw AssociationPreflightError("Original connection changed or monitoring disabled.")
                }
                let security = interface.security()
                authenticationReport = "Current: \(AssociationSecurity.label(for: security)); target: \(AssociationSecurity.advertisedLabel(for: network))"
                if forceBSSID, let reason = AssociationAuthentication.forcedAvailability(interface: interface, security: security) {
                    throw AssociationPreflightError("Forced BSSID unavailable: \(reason) No fallback was attempted.")
                }
                if direct {
                    guard let ssidData = network.ssidData, !ssidData.isEmpty else {
                        throw AssociationPreflightError("Missing target SSID data.")
                    }
                    let kind = AssociationSecurity.kind(for: security)
                    directReport = APSWInspectCoreWiFiParameters(interface, network, interfaceName,
                        target, ssidData, kind == .enterprise, kind == .personal)
                    guard kind != .unsupported, directReport.hasPrefix("PASS:") else {
                        throw AssociationPreflightError("Direct CoreWiFi dry-run preflight failed. See diagnostics.")
                    }
                }
                let authentication: AssociationAuthentication?
                var nativeSSID: Data?
                if nativeEAPOL {
                    guard AssociationSecurity.kind(for: security) == .enterprise,
                          AssociationSecurity.permits(current: security, targetSupportsCurrent: network.supportsSecurity(security)),
                          let targetSSID = network.ssidData, !targetSSID.isEmpty,
                          interface.ssidData() == targetSSID else {
                        throw AssociationPreflightError("Native EAPOL requires an exact same-SSID enterprise target with matching security.")
                    }
                    nativeSSID = targetSSID
                    authentication = nil
                    authenticationReport += "; SSID-scoped native EAPOL reference; no app Keychain lookup or explicit credentials"
                    eapolReport = APSWInspectNativeEAPOLReference(interface, network, targetSSID)
                    guard eapolReport.contains("Native EAPOL preflight: PASS (local only)") else {
                        throw AssociationPreflightError("Native EAPOL local preflight failed. See diagnostics.")
                    }
                    nativeBefore = APSWReadCoreWiFiStatus(interface)
                } else {
                    let saved = try AssociationAuthentication.prepare(
                        currentSecurity: security, target: network,
                        cancelled: { attempt.isCancelled }
                    )
                    authentication = saved
                    authenticationReport += "; \(saved.reportLabel)"
                }
                guard !attempt.isCancelled,
                      ProcessInfo.processInfo.systemUptime - scanCompleted <= self.scanLifetime,
                      interface.ssid() == originalSSID, interface.bssid() == originalBSSID,
                      interface.security() == security else {
                    throw AssociationPreflightError("Connection changed, scan expired or monitoring disabled during credential check. Scan again.")
                }
                var prepared: APSWCoreWiFiPreparation?
                if direct {
                    guard let authentication = authentication else {
                        throw AssociationPreflightError("Direct CoreWiFi credentials unavailable.")
                    }
                    let local = try authentication.prepareDirectCoreWiFi(interface: interface,
                        target: network, interfaceName: interfaceName, bssid: target)
                    directReport = local.report
                    guard local.ready else {
                        throw AssociationPreflightError("Direct CoreWiFi local preparation failed. See diagnostics.")
                    }
                    prepared = local
                    nativeBefore = APSWReadCoreWiFiStatus(interface)
                }
                baseline = probe.prepare()
                events.start(client: self.wifiClient)
                if forceBSSID, let reason = AssociationAuthentication.forcedAvailability(interface: interface, security: security) {
                    throw AssociationPreflightError("Forced BSSID unavailable: \(reason) No fallback was attempted.")
                }
                // The gate is called by the bridge immediately before invocation,
                // or by the existing public/forced path. No preflight failure
                // is counted as a submitted association.
                var apiStart = ProcessInfo.processInfo.systemUptime
                let submitGate: () -> Bool = {
                    guard !attempt.isCancelled,
                          ProcessInfo.processInfo.systemUptime - scanCompleted <= self.scanLifetime,
                          interface.ssid() == originalSSID, interface.bssid() == originalBSSID,
                          interface.security() == security,
                          network.bssid == target, network.ssid == originalSSID,
                          network.supportsSecurity(security),
                          !nativeEAPOL || (nativeSSID != nil && interface.ssidData() == nativeSSID && network.ssidData == nativeSSID),
                          attempt.beginOnce() else { return false }
                    invoked = true
                    DispatchQueue.main.async {
                        guard self.associationAttempt === attempt, !attempt.isCancelled else { return }
                        self.associationStatus = nativeEAPOL ? "One native EAPOL association in progress…"
                            : (direct ? "One direct CoreWiFi association in progress…"
                            : (forceBSSID ? "One forced BSSID association in progress…" : "One public API association in progress…"))
                    }
                    probe.start()
                    apiStart = ProcessInfo.processInfo.systemUptime
                    return true
                }
                if nativeEAPOL {
                    guard let nativeSSID = nativeSSID else {
                        throw AssociationPreflightError("Native EAPOL SSID reference missing.")
                    }
                    errorText = APSWSubmitNativeEAPOLAssociation(interface, network, nativeSSID, submitGate)
                    if !invoked {
                        throw AssociationPreflightError(errorText ?? "Native EAPOL request not submitted.")
                    }
                } else if direct {
                    guard let prepared = prepared else {
                        throw AssociationPreflightError("Direct CoreWiFi preparation missing.")
                    }
                    errorText = APSWSubmitCoreWiFiAssociation(prepared, submitGate)
                    if !invoked {
                        throw AssociationPreflightError(errorText ?? "Direct CoreWiFi request not submitted.")
                    }
                } else {
                    guard let authentication = authentication else {
                        throw AssociationPreflightError("Saved credentials unavailable.")
                    }
                    guard submitGate() else {
                        throw AssociationPreflightError("Connection changed, scan expired or monitoring disabled before submission. Scan again.")
                    }
                    do {
                        try authentication.associate(interface: interface, target: network, forceBSSID: forceBSSID)
                    } catch let failure as AssociationPreflightError {
                        errorText = failure.message
                    } catch {
                        let ns = error as NSError
                        errorText = "CoreWLAN error \(ns.domain) (\(ns.code))"
                    }
                }
                apiDuration = ProcessInfo.processInfo.systemUptime - apiStart
                if errorText == nil && !attempt.isCancelled {
                    let deadline = ProcessInfo.processInfo.systemUptime + 5
                    var consecutive = 0
                    while !attempt.isCancelled && ProcessInfo.processInfo.systemUptime < deadline {
                        actual = interface.bssid()
                        let observation = "\(actual ?? "not associated") / Ch \(interface.wlanChannel()?.channelNumber ?? 0)"
                        if observation != lastObservation {
                            observations.append(String(format: "+%.0f ms: %@", (ProcessInfo.processInfo.systemUptime - apiStart) * 1000, observation))
                            lastObservation = observation
                        }
                        if interface.ssid() == originalSSID && actual == target && interface.security() == security {
                            consecutive += 1
                            if consecutive == 2 {
                                verified = true
                                targetDuration = ProcessInfo.processInfo.systemUptime - apiStart
                                break
                            }
                        } else { consecutive = 0 }
                        Thread.sleep(forTimeInterval: 0.25)
                    }
                }
            } catch let failure as AssociationPreflightError {
                errorText = "Not submitted: \(failure.message)"
            } catch {
                errorText = "Not submitted: authentication preflight failed."
            }
            // Stop probing even if the request was cancelled or failed.
            let measurement = invoked ? probe.finish() : GatewayProbe.Result(postReachable: nil, summary: "outage not measured; no association submitted")
            let eventReport = events.finish(client: self.wifiClient)
            if (direct || nativeEAPOL) && invoked { nativeAfter = APSWReadCoreWiFiStatus(interface) }
            let cancelled = attempt.isCancelled
            if !cancelled && invoked {
                actual = interface.bssid()
                verified = verified && actual == target && interface.ssid() == originalSSID
            }
            let elapsed = ProcessInfo.processInfo.systemUptime - start
            let apiText = apiDuration.map { String(format: "%.0f ms", $0 * 1000) } ?? "not submitted"
            let targetText = targetDuration.map { String(format: "%.0f ms", $0 * 1000) } ?? "not verified"
            let success = invoked && verified && !cancelled && errorText == nil && measurement.postReachable != false
            let report = [
                "Time: \(ISO8601DateFormatter().string(from: Date()))",
                "OS: \(ProcessInfo.processInfo.operatingSystemVersionString)",
                "Mode: \(nativeEAPOL ? "Native EAPOL (SSID reference; forceBSSID=true, remember=false)" : (direct ? "Direct CoreWiFi (forceBSSID=true, findAndJoinNetwork=false, remember=false)" : (forceBSSID ? "Forced BSSID (private API; forceBSSID=true, remember=false)" : "Public association API")))",
                "From: \(originalBSSID) · Requested: \(target) (Ch \(requestedChannel), \(requestedRSSI) dBm at scan)",
                "Observed: \(actual ?? "not verified")",
                "Authentication: \(authenticationReport)",
                "Association API: \(apiText) · Target verification: \(targetText)",
                "Direct preparation: \(directReport)",
                "Native EAPOL local preparation (not the live submission): \(eapolReport.replacingOccurrences(of: "No association submitted;", with: "This preflight submitted no association;"))",
                "Native status BEFORE (cached; may be stale): \(nativeBefore)",
                "Native status AFTER (cached; compare timestamps): \(nativeAfter)",
                "Observation: \(String(format: "%.0f ms", elapsed * 1000))",
                "Gateway: \(baseline); \(measurement.summary)",
                "Post-call BSSID samples: \(observations.isEmpty ? "none" : observations.joined(separator: "; "))",
                "WiFi events: \(eventReport)",
                "Outcome: \(success ? (measurement.postReachable == true ? "Target and gateway verified" : "Target verified; gateway not measured") : (cancelled ? "Cancelled / monitoring disabled" : (errorText ?? "Target or gateway not verified")))"
            ].joined(separator: "\n")
            NSLog("%@", report)
            DispatchQueue.main.async {
                guard self.associationAttempt === attempt else { return }
                self.associationAttempt = nil
                self.isRoaming = false
                self.lastAssociationReport = report
                if success && self.monitoringEnabled && !attempt.isCancelled {
                    self.checkWiFi()
                    self.roamHistory.insert(RoamEvent(date: Date(), fromBSSID: originalBSSID,
                        toBSSID: target, signalBefore: originalRSSI, signalAfter: self.signalStrength), at: 0)
                    self.roamHistory = Array(self.roamHistory.prefix(20))
                    self.associationStatus = measurement.postReachable == true
                        ? "Target and gateway verified. Scan again for another attempt."
                        : "Target BSSID verified; gateway measurement unavailable. Check connectivity before another attempt."
                } else if invoked {
                    // Fail closed: no further scans or associations in this process.
                    self.associationLockedOut = true
                    self.setMonitoringEnabled(false)
                    self.associationStatus = "Association failed or was interrupted. Monitoring stopped. Rejoin using macOS; quit if needed."
                } else {
                    self.associationStatus = errorText ?? "No association submitted. Scan again if needed."
                    self.checkWiFi()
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
                isCurrent: ap.bssid == currentBSSID,
                securityLabel: ap.bssid == currentBSSID ? currentSecurityLabel : ap.securityLabel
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
