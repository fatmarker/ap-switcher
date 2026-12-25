import SwiftUI

final class PopoverLayout: ObservableObject {
    @Published var maxHeight: Double = 600
}

struct MenuBarView: View {
    @ObservedObject var monitor: WiFiMonitor
    @ObservedObject var layout: PopoverLayout
    @StateObject var locationManager = LocationManager()
    @State private var showSettings = false
    @State private var showDiagnostics = false
    @State private var confirmLiveAutoJoin = false
    @AppStorage("showAccessPoints") private var showAccessPoints = true
    @AppStorage("popoverHeight") private var popoverHeight: Double = 600
    @State private var dragStartHeight: Double?
    @State private var contentHeight: Double = 600

    // Footer and resize grip are outside the scrolling content.
    private let footerHeight: Double = 40
    private let gripHeight: Double = 12

    private var fittedHeight: Double {
        min(layout.maxHeight, max(120, min(popoverHeight, contentHeight + footerHeight + gripHeight)))
    }
    
    var body: some View {
        VStack(spacing: 0) {
        ScrollView(.vertical) {
            VStack(alignment: .leading, spacing: 10) {
            // Header
            HStack {
                Text("AP Switcher")
                    .font(.headline)
                Spacer()
                Toggle("Enabled", isOn: Binding(
                    get: { monitor.monitoringEnabled },
                    set: { monitor.setMonitoringEnabled($0) }
                ))
                    .labelsHidden()
                    .toggleStyle(GreenSwitchStyle())
            }
            
            Divider()

            let enabled = monitor.monitoringEnabled

            let dimOpacity: Double = enabled ? 1 : 0.15

            VStack(alignment: .leading, spacing: 10) {
                // Current connection
                VStack(alignment: .leading, spacing: 6) {
                if monitor.isRoaming {
                    HStack(spacing: 6) {
                        ProgressView()
                            .controlSize(.small)
                        Text("Manual connection in progress…")
                            .fontWeight(.semibold)
                        Spacer()
                    }
                    .foregroundColor(Color(red: 0.36, green: 0.22, blue: 0.78))
                }
                
                HStack {
                    Text("Network:")
                        .foregroundColor(.secondary)
                    Spacer()
                    Text(monitor.ssid)
                        .fontWeight(.medium)
                }
                
                HStack {
                    Text("Security:")
                        .foregroundColor(.secondary)
                    Spacer()
                    Text(monitor.currentSecurityLabel)
                        .font(.caption)
                }
                HStack {
                    Text("Signal:")
                        .foregroundColor(.secondary)
                    Spacer()
                    Text("\(monitor.signalStrength) dBm")
                        .fontWeight(.medium)
                        .foregroundColor(signalColor)
                    Text("(\(monitor.signalQuality))")
                        .foregroundColor(.secondary)
                        .font(.caption)
                }

                HStack {
                    Text("Differential:")
                        .foregroundColor(.secondary)
                    Spacer()
                    if let delta = monitor.bestVsNextBestDelta {
                        Text("\(delta > 0 ? "+" : "")\(delta) dB")
                            .fontWeight(.medium)
                            .monospacedDigit()
                            .foregroundColor(differentialColor(delta))
                    } else {
                        Text("--")
                            .fontWeight(.medium)
                            .monospacedDigit()
                    }
                }
                
                HStack {
                    Text("Channel:")
                        .foregroundColor(.secondary)
                    Spacer()
                    Text("\(monitor.channel) (\(monitor.channelBand))")
                        .font(.caption)
                    Spacer().frame(width: 8)
                    Text("SNR:")
                        .foregroundColor(.secondary)
                    Text("\(monitor.snr) dB")
                        .font(.caption)
                }
                }
                .font(.system(size: 12))
            
            // Signal History Graph
            if !monitor.signalHistory.isEmpty {
                Divider()
                SignalHistoryGraph(samples: monitor.signalHistory)
                    .frame(height: 80)
            }
            
            // Access Points
            Divider()
            
            if !monitor.locationAuthorized {
                // No location access -- prompt
                VStack(spacing: 8) {
                    HStack {
                        Image(systemName: "antenna.radiowaves.left.and.right")
                            .font(.caption)
                        Text("Access Points")
                            .font(.caption)
                            .fontWeight(.medium)
                        Spacer()
                        Text("0 networks")
                            .font(.caption2)
                            .foregroundColor(.secondary)
                    }
                    
                    Button(action: { locationManager.requestPermission() }) {
                        HStack {
                            Image(systemName: "location.circle")
                            Text("Grant Location to see access points")
                            Spacer()
                            Image(systemName: "arrow.right.circle")
                        }
                        .font(.caption)
                        .padding(8)
                        .background(Color.blue.opacity(0.15))
                        .cornerRadius(6)
                    }
                    .buttonStyle(.plain)
                }
            } else {
                DisclosureGroup(isExpanded: $showAccessPoints) {
                    APGraphView(monitor: monitor)
                        .padding(.top, 6)
                } label: {
                    HStack {
                        Image(systemName: "antenna.radiowaves.left.and.right")
                            .font(.caption)
                        Text("Access Points")
                            .font(.caption)
                            .fontWeight(.medium)
                        Spacer()
                        Text("\(monitor.sameNetworkAPs.count) on this network")
                            .font(.caption2)
                            .foregroundColor(.secondary)
                    }
                }
            }
            
            // Recent activity
            if !monitor.roamHistory.isEmpty {
                Divider()
                
                Text("Recent Activity")
                    .font(.caption)
                    .foregroundColor(.secondary)
                
                ForEach(monitor.roamHistory.prefix(3)) { event in
                    HStack {
                        Image(systemName: "arrow.triangle.swap")
                            .font(.caption2)
                            .foregroundColor(.green)
                        Text("Roamed: \(monitor.acronymForBSSID(event.fromBSSID))→\(monitor.acronymForBSSID(event.toBSSID))  \(event.signalBefore)→\(event.signalAfter) dBm")
                            .font(.caption2)
                        Spacer()
                        Text(event.date, style: .time)
                            .font(.caption2)
                            .foregroundColor(.secondary)
                    }
                }
            }
            }
            .disabled(!enabled)
            .opacity(dimOpacity)
            .saturation(enabled ? 1 : 0)
            .grayscale(enabled ? 0 : 1)

            Divider()
            
            DisclosureGroup(isExpanded: $showSettings) {
                SettingsSection(monitor: monitor)
            } label: {
                HStack {
                    Image(systemName: "gearshape")
                    Text("Settings")
                }
                .font(.caption)
            }

            Divider()

            VStack(spacing: 8) {
                Text(monitor.preferenceStatus)
                    .font(.caption)
                    .foregroundColor(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)

                Text(monitor.scanStatus)
                    .font(.caption2)
                    .foregroundColor(.secondary)
                Toggle("CoreWiFi dry run", isOn: Binding(
                    get: { monitor.coreWiFiDryRunEnabled },
                    set: { monitor.setCoreWiFiDryRunEnabled($0) }
                ))
                .toggleStyle(.switch)
                .controlSize(.small)
                .disabled(!enabled || monitor.isRoaming || monitor.scanInFlight || monitor.associationLockedOut || monitor.passiveRecordingActive)
                if monitor.coreWiFiDryRunEnabled {
                    Text("Scan, then Inspect an AP within 60 seconds. Checks local CoreWiFi parameters using dummy credentials. No connection request or Keychain access.")
                        .font(.caption2)
                        .foregroundColor(.secondary)
                } else {
                Toggle("Native EAPOL (experimental)", isOn: Binding(
                    get: { monitor.nativeEAPOLEnabled },
                    set: { monitor.setNativeEAPOLEnabled($0) }
                ))
                .toggleStyle(.switch)
                .controlSize(.small)
                .disabled(!enabled || monitor.isRoaming || monitor.scanInFlight || monitor.associationLockedOut || monitor.passiveRecordingActive)
                if monitor.nativeEAPOLEnabled {
                    Text("Enterprise only. Uses native SSID authentication reference, without explicit credentials. One request; no fallback. Do not approve unexpected certificate prompts.")
                        .font(.caption2)
                        .foregroundColor(.secondary)
                } else {
                Toggle("Direct CoreWiFi (experimental)", isOn: Binding(
                    get: { monitor.directCoreWiFiEnabled },
                    set: { monitor.setDirectCoreWiFiEnabled($0) }
                ))
                .toggleStyle(.switch)
                .controlSize(.small)
                .disabled(!enabled || monitor.isRoaming || monitor.scanInFlight || monitor.associationLockedOut || monitor.passiveRecordingActive)
                if monitor.directCoreWiFiEnabled {
                    Text("One direct CoreWiFi request. Uses the existing matching enterprise profile; no fallback. May interrupt WiFi.")
                        .font(.caption2)
                        .foregroundColor(.secondary)
                } else {
                Toggle("Force BSSID (experimental)", isOn: Binding(
                    get: { monitor.forceBSSIDEnabled },
                    set: { monitor.setForceBSSIDEnabled($0) }
                ))
                .toggleStyle(.switch)
                .controlSize(.small)
                .disabled(!enabled || monitor.isRoaming || monitor.scanInFlight || monitor.associationLockedOut || monitor.passiveRecordingActive)
                if monitor.forceBSSIDEnabled {
                    Text(monitor.forcedAvailabilityStatus)
                        .font(.caption2)
                        .foregroundColor(.secondary)
                    Text("Uses an undocumented macOS method, with no public-API fallback. Switching may interrupt WiFi. Resets on restart.")
                        .font(.caption2)
                        .foregroundColor(.secondary)
                }
                }
                }
                Text(monitor.nativeEAPOLEnabled
                     ? "Scan, then Native Connect within 60 seconds. Switching can interrupt WiFi."
                     : "Scan, then Connect within 60 seconds. Secured networks require saved WiFi credentials; macOS may ask for Keychain access. Switching can interrupt WiFi.")
                    .font(.caption2)
                    .foregroundColor(.secondary)
                }
                HStack(spacing: 8) {
                    ActionButton(title: "Scan APs", icon: "antenna.radiowaves.left.and.right", action: {
                        showAccessPoints = true
                        monitor.scanForAPs()
                    })
                        .disabled(!enabled || monitor.scanInFlight || monitor.isRoaming || monitor.associationLockedOut || !monitor.isConnected || !monitor.hasLocationAccess || monitor.passiveRecordingActive)
                }
            }
            .opacity(enabled ? 1 : 0.25)
            .saturation(enabled ? 1 : 0)
            .grayscale(enabled ? 0 : 1)

            Divider()
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Text("AutoJoin dry run")
                        .font(.caption)
                        .fontWeight(.medium)
                    Spacer()
                    Button("Inspect AutoJoin") { monitor.inspectAutoJoin() }
                        .controlSize(.small)
                        .disabled(!monitor.canInspectAutoJoin)
                }
                Text("Local best/manual parameter inspection. Enable CoreWiFi dry run first. No scan or connection request.")
                    .font(.caption2)
                    .foregroundColor(.secondary)
                if confirmLiveAutoJoin && monitor.canRunLiveAutoJoin {
                    Text("This experimental request may interrupt WiFi or select another network. No specific AP is targeted. Run once?")
                        .font(.caption2)
                        .foregroundColor(.secondary)
                    HStack {
                        Button("Cancel") { confirmLiveAutoJoin = false }
                        Spacer()
                        Button("Run once") {
                            confirmLiveAutoJoin = false
                            monitor.runLiveAutoJoin()
                        }
                        .controlSize(.small)
                    }
                } else {
                    Button("Run live AutoJoin…") { confirmLiveAutoJoin = true }
                        .controlSize(.small)
                        .disabled(!monitor.canRunLiveAutoJoin)
                    Text(monitor.autoJoinLiveAttempted
                         ? "Live test used this launch. Restart to repeat."
                         : "Experimental · WPA2 Enterprise only · one request per launch. CoreWiFi dry run must remain enabled for all other association controls.")
                        .font(.caption2)
                        .foregroundColor(.secondary)
                }
            }
            .onChange(of: monitor.canRunLiveAutoJoin) { _, available in
                if !available { confirmLiveAutoJoin = false }
            }

            Divider()
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Text("Passive roaming recorder")
                        .font(.caption)
                        .fontWeight(.medium)
                    Spacer()
                    Button(monitor.passiveRecordingActive ? "Stop recording" : "Start recording") {
                        if monitor.passiveRecordingActive { monitor.stopPassiveRecording() }
                        else { monitor.startPassiveRecording() }
                    }
                    .controlSize(.small)
                    .disabled(!monitor.passiveRecordingActive && !monitor.canStartPassiveRecording)
                }
                Text(monitor.passiveRecordingStatus)
                    .font(.caption2)
                    .foregroundColor(.secondary)
            }

            Text(monitor.associationStatus)
                .font(.caption)
                .foregroundColor(monitor.associationLockedOut ? .red : .secondary)
                .frame(maxWidth: .infinity, alignment: .leading)
            if !monitor.lastAssociationReport.isEmpty {
                DisclosureGroup("Last diagnostics", isExpanded: $showDiagnostics) {
                    Text(monitor.lastAssociationReport)
                        .font(.system(size: 10, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .font(.caption)
            }
        }
            .padding()
            .background(
                GeometryReader { geo in
                    Color.clear.preference(key: ContentHeightKey.self, value: geo.size.height)
                }
            )
        }
        .scrollIndicators(.automatic)
        .onPreferenceChange(ContentHeightKey.self) { height in
            if height > 0 && height.isFinite { contentHeight = height }
        }

            Divider()
            HStack(spacing: 8) {
                Button(action: {
                    let bundlePath = Bundle.main.bundleURL.path
                    let pid = String(ProcessInfo.processInfo.processIdentifier)
                    let script = """
                        while kill -0 "$1" 2>/dev/null; do sleep 0.2; done
                        open "$2"
                        """
                    let task = Process()
                    task.executableURL = URL(fileURLWithPath: "/bin/sh")
                    task.arguments = ["-c", script, "--", pid, bundlePath]
                    try? task.run()
                    NSApplication.shared.terminate(nil)
                }) {
                    HStack(spacing: 4) {
                        Image(systemName: "arrow.counterclockwise")
                        Text("Restart")
                    }
                    .font(.system(size: 10))
                    .foregroundColor(.secondary)
                }
                .buttonStyle(.plain)

                Spacer(minLength: 4)
                if !monitor.lastAssociationReport.isEmpty {
                    Button {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(monitor.lastAssociationReport, forType: .string)
                    } label: {
                        Label("Copy diagnostics", systemImage: "doc.on.doc")
                            .font(.caption)
                    }
                    .controlSize(.small)
                    .help("Copy the full report without expanding it")
                }
                Spacer(minLength: 4)

                Button(action: { NSApplication.shared.terminate(nil) }) {
                    HStack(spacing: 4) {
                        Image(systemName: "xmark.circle")
                        Text("Quit")
                    }
                    .font(.system(size: 10))
                    .foregroundColor(.secondary)
                }
                .buttonStyle(.plain)
            }
            .padding(.horizontal, 12)
            .frame(height: footerHeight - 1)

        ResizeHandle()
            .frame(height: gripHeight)
            .gesture(
                DragGesture()
                    .onChanged { value in
                        if dragStartHeight == nil { dragStartHeight = fittedHeight }
                        let newHeight = (dragStartHeight ?? fittedHeight) + value.translation.height
                        popoverHeight = min(max(newHeight, min(300, layout.maxHeight)), layout.maxHeight)
                    }
                    .onEnded { _ in dragStartHeight = nil }
            )
        }
        .frame(width: 320, height: fittedHeight)
    }

    var statusColor: Color {
        if !monitor.isConnected { return .gray }
        if monitor.signalStrength < -80 { return .red }
        if monitor.signalStrength < -70 { return .yellow }
        return .green
    }
    
    var signalColor: Color {
        switch monitor.signalStrength {
        case -50...0: return .green
        case -60...(-51): return .green
        case -70...(-61): return .yellow
        case -80...(-71): return .orange
        default: return .red
        }
    }
    
    func differentialColor(_ delta: Int) -> Color {
        switch delta {
        case 15...: return .green
        case 8...14: return .yellow
        case 1...7: return .orange
        default: return .red
        }
    }
}

// MARK: - Signal History Graph

struct SignalHistoryGraph: View {
    let samples: [WiFiMonitor.SignalSample]
    
    let minDBm: Double = -90
    let maxDBm: Double = -20
    
    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text("Signal History")
                .font(.caption2)
                .foregroundColor(.secondary)
            
            GeometryReader { geo in
                let w = geo.size.width
                let h = geo.size.height
                
                ZStack(alignment: .topLeading) {
                    ForEach([-30, -50, -70, -90], id: \.self) { level in
                        let y = yPosition(for: level, height: h)
                        Path { path in
                            path.move(to: CGPoint(x: 0, y: y))
                            path.addLine(to: CGPoint(x: w, y: y))
                        }
                        .stroke(Color.gray.opacity(0.15), lineWidth: 0.5)
                        
                        Text("\(level)")
                            .font(.system(size: 7))
                            .foregroundColor(.gray.opacity(0.5))
                            .position(x: 12, y: y - 6)
                    }
                    
                    let barWidth = max(2, (w / CGFloat(60)) - 1)
                    let displaySamples = Array(samples.suffix(60))
                    
                    ForEach(Array(displaySamples.enumerated()), id: \.element.id) { index, sample in
                        let x = w - CGFloat(displaySamples.count - index) * (barWidth + 1)
                        
                        if sample.rssi >= 0 {
                            RoundedRectangle(cornerRadius: 1)
                                .fill(Color.gray.opacity(0.3))
                                .frame(width: barWidth, height: 1)
                                .position(x: x + barWidth / 2, y: h - 0.5)
                        } else {
                            let barH = (Double(sample.rssi) - minDBm) / (maxDBm - minDBm) * Double(h)
                            let clampedH = max(1, min(barH, Double(h)))
                            RoundedRectangle(cornerRadius: 1)
                                .fill(barColor(for: sample.rssi))
                                .frame(width: barWidth, height: CGFloat(clampedH))
                                .position(x: x + barWidth / 2, y: h - CGFloat(clampedH) / 2)
                        }
                    }
                }
            }
            
            HStack {
                Text("5m ago")
                    .font(.system(size: 7))
                    .foregroundColor(.secondary)
                Spacer()
                Text("now")
                    .font(.system(size: 7))
                    .foregroundColor(.secondary)
            }
        }
    }
    
    func yPosition(for dBm: Int, height: CGFloat) -> CGFloat {
        let normalized = (Double(dBm) - minDBm) / (maxDBm - minDBm)
        return height * (1 - CGFloat(normalized))
    }
    
    func barColor(for rssi: Int) -> Color {
        switch rssi {
        case -50...0: return .green
        case -60...(-51): return .green.opacity(0.8)
        case -70...(-61): return .yellow
        case -80...(-71): return .orange
        default: return .red
        }
    }
}

// MARK: - AP Graph View (same-network only, with dBm labels on bars)

struct APGraphView: View {
    @ObservedObject var monitor: WiFiMonitor
    
    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            let aps = monitor.sameNetworkAPs
            
            if !aps.isEmpty {
                ForEach(aps) { ap in
                    APBarRow(ap: ap, monitor: monitor)
                }
            } else {
                HStack {
                    Spacer()
                    VStack(spacing: 4) {
                        Image(systemName: "antenna.radiowaves.left.and.right.slash")
                            .foregroundColor(.secondary)
                        Text(monitor.scanStatus)
                            .font(.caption)
                            .foregroundColor(.secondary)
                    }
                    Spacer()
                }
                .padding(.vertical, 4)
            }
        }
    }
}

struct APBarRow: View {
    let ap: WiFiMonitor.AccessPoint
    @ObservedObject var monitor: WiFiMonitor
    
    var friendlyName: String? {
        monitor.nameForAP(ap)
    }
    
    var displayRSSI: Int {
        ap.isCurrent ? monitor.signalStrength : ap.rssi
    }
    
    var barFraction: Double {
        min(max((Double(displayRSSI) + 90) / 70.0, 0.03), 1.0)
    }
    
    private func promptForName() {
        let currentName = friendlyName ?? ""
        let bssid = ap.bssid
        let channel = ap.channel
        let band = ap.band
        
        monitor.pauseTimers()
        
        DispatchQueue.main.async {
            let alert = NSAlert()
            alert.messageText = "Name Access Point"
            alert.informativeText = "Ch \(channel) \(band) — \(bssid)"
            alert.alertStyle = .informational
            alert.addButton(withTitle: "Save")
            alert.addButton(withTitle: "Cancel")
            
            let field = NSTextField(frame: NSRect(x: 0, y: 0, width: 250, height: 24))
            field.stringValue = currentName
            field.placeholderString = "e.g. Office, Kitchen, Upstairs…"
            alert.accessoryView = field
            alert.window.initialFirstResponder = field
            
            NSApp.activate(ignoringOtherApps: true)
            let response = alert.runModal()
            if response == .alertFirstButtonReturn {
                let name = field.stringValue
                monitor.setName(name, forBSSID: bssid)
            }
            
            monitor.resumeTimers()
        }
    }
    
    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            // Label row
            HStack(spacing: 4) {
                if ap.isCurrent {
                    Image(systemName: "bolt.circle.fill")
                        .font(.system(size: 11))
                        .foregroundColor(.green)
                } else {
                    Image(systemName: "circle")
                        .font(.system(size: 11))
                        .foregroundColor(.secondary.opacity(0.3))
                }
                
                VStack(alignment: .leading, spacing: 0) {
                    HStack(spacing: 4) {
                        if let name = friendlyName {
                            Text(name)
                                .font(.system(size: 10, weight: ap.isCurrent ? .bold : .semibold))
                                .foregroundColor(ap.isCurrent ? .primary : .primary.opacity(0.8))
                        }
                        
                        Text("Ch \(ap.channel)")
                            .font(.system(size: friendlyName != nil ? 9 : 10, weight: friendlyName != nil ? .regular : (ap.isCurrent ? .bold : .regular)))
                            .foregroundColor(friendlyName != nil ? .secondary.opacity(0.6) : (ap.isCurrent ? .primary : .secondary))
                        
                        Text(ap.band)
                            .font(.system(size: 9))
                            .foregroundColor(.secondary.opacity(0.7))
                        
                        if ap.isCurrent {
                            Text("connected")
                                .font(.system(size: 8, weight: .semibold))
                                .foregroundColor(.green)
                                .padding(.horizontal, 4)
                                .padding(.vertical, 1)
                                .background(Color.green.opacity(0.15))
                                .cornerRadius(3)
                        }
                    }
                    
                    HStack(spacing: 6) {
                        Button(action: { promptForName() }) {
                            Text(friendlyName != nil ? "rename" : "name this AP")
                                .font(.system(size: 8))
                                .foregroundColor(.blue)
                        }
                        .buttonStyle(.plain)
                        Text(ap.securityLabel)
                            .font(.system(size: 8))
                            .foregroundColor(.secondary)
                            .lineLimit(1)
                    }
                }
                
                Spacer()
                
                if !ap.isCurrent {
                    Button(monitor.coreWiFiDryRunEnabled ? "Inspect" : (monitor.nativeEAPOLEnabled ? "Native Connect" : (monitor.directCoreWiFiEnabled ? "Direct Connect" : (monitor.forceBSSIDEnabled ? "Force Connect" : "Connect")))) { monitor.manualConnect(ap) }
                        .controlSize(.small)
                        .disabled(!monitor.canManuallyConnect(ap))
                        .help(monitor.coreWiFiDryRunEnabled ? "Inspect local CoreWiFi parameters without submitting an association." : (monitor.nativeEAPOLEnabled ? "One native EAPOL request using the SSID reference; no explicit credentials." : (monitor.directCoreWiFiEnabled ? "One direct CoreWiFi request using the existing network profile." : (monitor.forceBSSIDEnabled ? "One exact-BSSID request using the runtime-checked private API." : "One public association request with saved WiFi credentials."))))
                }

                Button {
                    monitor.setPreferred(!monitor.preferredBSSIDs.contains(ap.bssid), forBSSID: ap.bssid)
                } label: {
                    Image(systemName: monitor.preferredBSSIDs.contains(ap.bssid) ? "star.fill" : "star")
                        .foregroundColor(monitor.preferredBSSIDs.contains(ap.bssid) ? .yellow : .secondary)
                        .font(.system(size: 14))
                }
                .buttonStyle(.plain)
                .disabled(ap.bssid.isEmpty || ap.bssid == "Unknown")
                .help(monitor.preferredBSSIDs.contains(ap.bssid) ? "Remove preferred AP" : "Prefer this access point")
                .accessibilityLabel(monitor.preferredBSSIDs.contains(ap.bssid) ? "Remove preferred AP" : "Prefer this access point")
            }
            
            // Signal bar with dBm label overlaid
            GeometryReader { geo in
                ZStack(alignment: .leading) {
                    RoundedRectangle(cornerRadius: 3)
                        .fill(Color.gray.opacity(0.12))
                    
                    RoundedRectangle(cornerRadius: 3)
                        .fill(barColor)
                        .frame(width: geo.size.width * barFraction)
                    
                    let barW = geo.size.width * barFraction
                    let label = "\(displayRSSI) dBm"
                    
                    if barW > 60 {
                        Text(label)
                            .font(.system(size: 9, weight: .semibold, design: .monospaced))
                            .foregroundColor(.white)
                            .shadow(color: .black.opacity(0.3), radius: 1, x: 0, y: 0)
                            .position(x: barW - 26, y: geo.size.height / 2)
                    } else {
                        Text(label)
                            .font(.system(size: 9, weight: .medium, design: .monospaced))
                            .foregroundColor(.secondary)
                            .position(x: barW + 28, y: geo.size.height / 2)
                    }
                }
            }
            .frame(height: 16)
        }
        .padding(.vertical, 1)
    }
    
    var barColor: Color {
        let rssi = displayRSSI
        if ap.isCurrent {
            switch rssi {
            case -50...0: return .green
            case -60...(-51): return .green.opacity(0.8)
            case -70...(-61): return .yellow
            case -80...(-71): return .orange
            default: return .red
            }
        }
        switch rssi {
        case -50...0: return .blue
        case -60...(-51): return .blue.opacity(0.8)
        case -70...(-61): return .blue.opacity(0.6)
        case -80...(-71): return .blue.opacity(0.4)
        default: return .blue.opacity(0.3)
        }
    }
}

// MARK: - Settings Section

struct SettingsSection: View {
    @ObservedObject var monitor: WiFiMonitor
    @StateObject private var loginItem = LoginItemManager()
    @State private var pollIntervalValue: Double = 5
    
    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Toggle(isOn: Binding(
                get: { loginItem.isEnabled },
                set: { _ in loginItem.toggle() }
            )) {
                Text("Run at startup")
                    .font(.caption)
            }
            .toggleStyle(.switch)
            .controlSize(.small)
            
            Divider()

            Toggle(isOn: Binding(
                get: { monitor.preferredModeEnabled },
                set: { monitor.setPreferredModeEnabled($0) }
            )) {
                Text("Show preferred AP status")
                    .font(.caption)
            }
            .toggleStyle(.switch)
            .controlSize(.small)

            VStack(alignment: .leading, spacing: 4) {
                HStack {
                    Text("Minimum preferred signal:")
                        .font(.caption)
                    Spacer()
                    Text("\(monitor.preferredMinimumRSSI) dBm")
                        .font(.caption)
                        .monospacedDigit()
                        .foregroundColor(.secondary)
                }
                Slider(value: Binding(
                    get: { Double(monitor.preferredMinimumRSSI) },
                    set: { monitor.setPreferredMinimumRSSI(Int($0)) }
                ), in: -90 ... -40, step: 1)
                .controlSize(.small)
                Text("Preference preview only. Stars and signal limits are saved, but only the explicit Connect button can initiate association.")
                    .font(.caption2)
                    .foregroundColor(.secondary)

                Text("Saved preferred APs (\(monitor.preferredBSSIDs.count))")
                    .font(.caption)
                ForEach(monitor.preferredBSSIDs.sorted(), id: \.self) { id in
                    HStack {
                        Text(monitor.apNames[id] ?? id)
                            .font(.caption2)
                        Spacer()
                        Button {
                            monitor.setPreferred(false, forBSSID: id)
                        } label: {
                            Image(systemName: "star.fill")
                                .foregroundColor(.yellow)
                        }
                        .buttonStyle(.plain)
                        .help("Remove preferred AP")
                    }
                }
            }

            Divider()
            
            VStack(alignment: .leading, spacing: 4) {
                HStack {
                    Text("Poll interval:")
                        .font(.caption)
                    Spacer()
                    Text("\(Int(pollIntervalValue))s")
                        .font(.caption)
                        .monospacedDigit()
                        .foregroundColor(.secondary)
                }
                
                Slider(value: $pollIntervalValue, in: 1...10, step: 1)
                    .controlSize(.small)
                    .onChange(of: pollIntervalValue) { _, newValue in
                        monitor.applyPollInterval(newValue)
                    }
                
                Text("How often to read signal/noise (lower = more responsive)")
                    .font(.caption2)
                    .foregroundColor(.secondary)
            }
            
            HStack(spacing: 8) {
                SignalDot(color: .green, label: ">-60")
                SignalDot(color: .yellow, label: "-60–70")
                SignalDot(color: .orange, label: "-70–80")
                SignalDot(color: .red, label: "<-80")
            }
            .font(.caption2)
            
            Divider()
            
            Text("Build: \(monitor.appBuildInfo)")
                .font(.caption2)
                .foregroundColor(.secondary)
                .textSelection(.enabled)
        }
        .padding(.top, 6)
        .onAppear {
            pollIntervalValue = Double(max(1, monitor.pollInterval))
        }
    }
}

struct ActionButton: View {
    let title: String
    let icon: String
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            VStack(spacing: 3) {
                Image(systemName: icon)
                    .font(.system(size: 14))
                Text(title)
                    .font(.system(size: 9, weight: .medium))
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 8)
            .background(Color.primary.opacity(0.06))
            .cornerRadius(8)
        }
        .buttonStyle(.plain)
    }
}

struct GreenSwitchStyle: ToggleStyle {
    func makeBody(configuration: Configuration) -> some View {
        let isOn = configuration.isOn
        HStack(spacing: 0) {
            RoundedRectangle(cornerRadius: 8)
                .fill(isOn ? Color.green : Color.gray.opacity(0.3))
                .frame(width: 32, height: 18)
                .overlay(alignment: isOn ? .trailing : .leading) {
                    Circle()
                        .fill(.white)
                        .shadow(color: .black.opacity(0.15), radius: 1, x: 0, y: 1)
                        .frame(width: 14, height: 14)
                        .padding(2)
                }
                .animation(.easeInOut(duration: 0.15), value: isOn)
        }
        .onTapGesture { configuration.isOn.toggle() }
    }
}

struct ResizeHandle: View {
    var body: some View {
        VStack(spacing: 0) {
            Divider()
            RoundedRectangle(cornerRadius: 1.5)
                .fill(Color.secondary.opacity(0.4))
                .frame(width: 36, height: 3)
                .padding(.vertical, 4)
        }
        .frame(maxWidth: .infinity)
        .contentShape(Rectangle())
        .onHover { hovering in
            if hovering {
                NSCursor.resizeUpDown.push()
            } else {
                NSCursor.pop()
            }
        }
    }
}

private struct ContentHeightKey: PreferenceKey {
    static var defaultValue: Double = 0
    static func reduce(value: inout Double, nextValue: () -> Double) {
        value = max(value, nextValue())
    }
}

struct SignalDot: View {
    let color: Color
    let label: String
    
    var body: some View {
        HStack(spacing: 2) {
            Circle()
                .fill(color)
                .frame(width: 6, height: 6)
            Text(label)
                .foregroundColor(.secondary)
        }
    }
}
