# AP Switcher — connectivity safety build

This temporary diagnostic build preserves AP names, starred BSSIDs, and signal thresholds, but never attempts an association, changes Wi-Fi power, or reads Wi-Fi passwords. macOS remains in control of network selection. Star changes only update saved preferences.

Monitoring reads the connected AP. Nearby AP discovery is performed only when the user explicitly selects Scan APs while connected. Scanning is not guaranteed to be disruption-free. No scheduled or weak-signal scans occur. A scan already executing in CoreWLAN cannot be cancelled by disabling monitoring; its result is discarded.

This is a containment measure following a connectivity regression, not a completed preferred-AP switching implementation. Build and install on macOS with `./scripts/build-and-install.sh release` after quitting the previous build. Use `swift test` to test the retained pure selection policy.

MIT — see [LICENSE](LICENSE).
