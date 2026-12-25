import Foundation
import CoreWLAN

/// Best-effort notification timeline, scoped to one explicit attempt.
/// Callbacks record event type/time only, never issue a concurrent WiFi query.
final class AssociationEventTrace: NSObject, CWEventDelegate {
    private let interfaceName: String
    private let lock = NSLock()
    private let origin = ProcessInfo.processInfo.systemUptime
    private var registered: [CWEventType] = []
    private var notes: [String] = []
    private var timeline: [String] = []
    private var active = false

    init(interfaceName: String) {
        self.interfaceName = interfaceName
        super.init()
    }

    func start(client: CWWiFiClient) {
        guard client.delegate == nil else {
            notes.append("existing WiFi delegate; event trace unavailable")
            return
        }
        lock.lock()
        active = true
        lock.unlock()
        client.delegate = self
        let subscriptions: [(CWEventType, String)] = [(.bssidDidChange, "BSSID"), (.linkDidChange, "link")]
        for (type, label) in subscriptions {
            do {
                try client.startMonitoringEvent(with: type)
                registered.append(type)
                notes.append("\(label) subscribed")
            } catch {
                let ns = error as NSError
                notes.append("\(label) unavailable (\(ns.domain) \(ns.code))")
            }
        }
    }

    func bssidDidChangeForWiFiInterface(withName name: String) {
        record("BSSID changed", interface: name)
    }

    func linkDidChangeForWiFiInterface(withName name: String) {
        record("link changed", interface: name)
    }

    private func record(_ event: String, interface: String) {
        guard interface == interfaceName else { return }
        lock.lock()
        defer { lock.unlock() }
        guard active, timeline.count < 64 else { return }
        timeline.append(String(format: "+%.0f ms: %@", (ProcessInfo.processInfo.systemUptime - origin) * 1000, event))
    }

    func finish(client: CWWiFiClient) -> String {
        lock.lock()
        active = false
        let captured = timeline
        lock.unlock()
        for type in registered {
            do { try client.stopMonitoringEvent(with: type) }
            catch { notes.append("event unsubscribe failed") }
        }
        if client.delegate === self { client.delegate = nil }
        registered.removeAll()
        return (notes + (captured.isEmpty ? ["no events captured"] : captured)).joined(separator: "; ")
    }
}
