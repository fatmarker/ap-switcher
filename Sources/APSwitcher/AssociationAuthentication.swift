import Foundation
import CoreWLAN
import Security
import ForcedAssociationBridge

/// Deliberately excludes legacy/unknown security types and avoids security downgrades.
enum AssociationSecurity {
    enum Kind: Equatable { case open, personal, enterprise, unsupported }

    static func kind(for security: CWSecurity) -> Kind {
        switch security {
        case .none: return .open
        case .wpa2Personal, .wpa3Personal, .wpa3Transition: return .personal
        case .wpa2Enterprise, .wpa3Enterprise: return .enterprise
        default: return .unsupported
        }
    }

    static func label(for security: CWSecurity) -> String {
        switch security {
        case .none: return "Open"
        case .WEP: return "WEP"
        case .wpaPersonal: return "WPA Personal"
        case .wpaPersonalMixed: return "WPA/WPA2 Personal"
        case .wpa2Personal: return "WPA2 Personal"
        case .personal: return "Personal"
        case .dynamicWEP: return "Dynamic WEP"
        case .wpaEnterprise: return "WPA Enterprise"
        case .wpaEnterpriseMixed: return "WPA/WPA2 Enterprise"
        case .wpa2Enterprise: return "WPA2 Enterprise"
        case .enterprise: return "Enterprise"
        case .wpa3Personal: return "WPA3 Personal"
        case .wpa3Enterprise: return "WPA3 Enterprise"
        case .wpa3Transition: return "WPA2/WPA3 Personal"
        default: return "Unknown/unsupported (\(security.rawValue))"
        }
    }

    static func advertisedLabel(for network: CWNetwork) -> String {
        let types: [CWSecurity] = [
            .wpa3Enterprise, .wpa2Enterprise, .wpaEnterpriseMixed, .wpaEnterprise,
            .wpa3Transition, .wpa3Personal, .wpa2Personal, .wpaPersonalMixed, .wpaPersonal,
            .dynamicWEP, .WEP, .none
        ]
        let advertised = types.filter { network.supportsSecurity($0) }
        return advertised.isEmpty ? "Unknown/unsupported" : advertised.map { label(for: $0) }.joined(separator: " / ")
    }

    static func permits(current: CWSecurity, targetSupportsCurrent: Bool) -> Bool {
        kind(for: current) != .unsupported && targetSupportsCurrent
    }
}

struct AssociationPreflightError: Error {
    let message: String
    init(_ message: String) { self.message = message }
}

/// Ephemeral credential material. Never persisted, published or used for diagnostics.
enum AssociationAuthentication {
    case open
    case personal(password: String, source: String)
    case enterprise(username: String, password: String, source: String)

    var reportLabel: String {
        switch self {
        case .open: return "open network; no credentials"
        case .personal(_, let source): return "personal API; saved password available (\(source) Keychain)"
        case .enterprise(_, _, let source): return "802.1X enterprise API; saved username/password available (\(source) Keychain)"
        }
    }

    static func prepare(currentSecurity: CWSecurity, target: CWNetwork,
                        cancelled: () -> Bool) throws -> AssociationAuthentication {
        guard AssociationSecurity.permits(current: currentSecurity,
                targetSupportsCurrent: target.supportsSecurity(currentSecurity)) else {
            throw AssociationPreflightError("Target does not advertise the current supported security type. No downgrade or fallback attempted.")
        }
        let kind = AssociationSecurity.kind(for: currentSecurity)
        if kind == .open { return .open }
        guard let ssid = target.ssidData, !ssid.isEmpty else {
            throw AssociationPreflightError("SSID data unavailable for credential lookup.")
        }

        // User domain first. Only try system domain if the item is absent.
        // Cancellation/denial/interaction errors stop immediately.
        let domains: [(CWKeychainDomain, String)] = [(.user, "user"), (.system, "system")]
        for (domain, name) in domains {
            guard !cancelled() else { throw AssociationPreflightError("Credential check cancelled.") }
            var username: NSString?
            var password: NSString?
            let status: OSStatus
            if kind == .enterprise {
                status = CWKeychainFindWiFiEAPUsernameAndPassword(domain, ssid, &username, &password)
            } else {
                status = CWKeychainFindWiFiPassword(domain, ssid, &password)
            }
            guard !cancelled() else { throw AssociationPreflightError("Credential check cancelled.") }
            if status == errSecItemNotFound { continue }
            guard status == errSecSuccess else {
                throw AssociationPreflightError("Saved WiFi credential lookup failed (\(name) Keychain, OSStatus \(status)). WiFi was not changed.")
            }
            guard let password = password as String?, !password.isEmpty else {
                throw AssociationPreflightError("Saved WiFi password unavailable. WiFi was not changed.")
            }
            if kind == .enterprise {
                guard let username = username as String?, !username.isEmpty else {
                    throw AssociationPreflightError("Saved 802.1X username unavailable. WiFi was not changed.")
                }
                return .enterprise(username: username, password: password, source: name)
            }
            return .personal(password: password, source: name)
        }
        throw AssociationPreflightError("No accessible saved WiFi credentials found. Profile-managed or certificate-only networks may not expose username/password. WiFi was not changed.")
    }

    static func forcedAvailability(interface: CWInterface, security: CWSecurity) -> String? {
        let kind = AssociationSecurity.kind(for: security)
        guard kind != .unsupported else { return "Current security type is unsupported." }
        return APSWForcedAssociationAvailability(interface, kind == .enterprise)
    }

    func prepareDirectCoreWiFi(interface: CWInterface, target: CWNetwork,
                                interfaceName: String, bssid: String) throws -> APSWCoreWiFiPreparation {
        guard let ssid = target.ssidData, !ssid.isEmpty else {
            throw AssociationPreflightError("SSID data unavailable for direct CoreWiFi.")
        }
        switch self {
        case .open:
            return APSWPrepareCoreWiFiAssociation(interface, target, interfaceName, bssid, ssid, false, false, nil, nil)
        case .personal(let password, _):
            return APSWPrepareCoreWiFiAssociation(interface, target, interfaceName, bssid, ssid, false, true, nil, password)
        case .enterprise(let username, let password, _):
            return APSWPrepareCoreWiFiAssociation(interface, target, interfaceName, bssid, ssid, true, false, username, password)
        }
    }

    func associate(interface: CWInterface, target: CWNetwork, forceBSSID: Bool) throws {
        if forceBSSID {
            let failure: String?
            switch self {
            case .open:
                failure = APSWForceAssociate(interface, target, nil, nil, false)
            case .personal(let password, _):
                failure = APSWForceAssociate(interface, target, nil, password, false)
            case .enterprise(let username, let password, _):
                failure = APSWForceAssociate(interface, target, username, password, true)
            }
            if let failure = failure { throw AssociationPreflightError(failure) }
            return
        }
        switch self {
        case .open:
            try interface.associate(to: target, password: nil)
        case .personal(let password, _):
            try interface.associate(to: target, password: password)
        case .enterprise(let username, let password, _):
            try interface.associate(toEnterpriseNetwork: target, identity: nil,
                                    username: username, password: password)
        }
    }
}
