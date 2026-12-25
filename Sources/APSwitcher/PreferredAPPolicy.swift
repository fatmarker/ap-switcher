/// Pure selection policy; never selects an unmarked access point.
enum PreferredAPPolicy {
    struct Candidate {
        let bssid: String
        let rssi: Int
    }

    static func target(candidates: [Candidate], preferred: Set<String>,
                       currentBSSID: String, currentRSSI: Int, minimumRSSI: Int) -> String? {
        guard !currentBSSID.isEmpty else { return nil }
        let currentQualifies = preferred.contains(currentBSSID) && currentRSSI >= minimumRSSI
        let eligible = candidates.filter {
            !$0.bssid.isEmpty && $0.bssid != "Unknown" && $0.bssid != currentBSSID &&
            preferred.contains($0.bssid) && $0.rssi >= minimumRSSI
        }.sorted {
            if $0.rssi != $1.rssi { return $0.rssi > $1.rssi }
            return $0.bssid < $1.bssid
        }
        guard let strongest = eligible.first else { return nil }
        // Keep the existing preferred connection on a tie.
        if currentQualifies && strongest.rssi <= currentRSSI { return nil }
        return strongest.bssid
    }
}
