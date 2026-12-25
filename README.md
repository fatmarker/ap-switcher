# AP Switcher

A macOS menu bar utility that monitors WiFi signal strength and lets you manually mark preferred access points (BSSIDs). It does not automatically chase unmarked access points.

## Preferred AP mode

Star any number of access points on your current network. When monitoring and preferred mode are enabled, the app selects the strongest starred AP at or above the configurable minimum signal (default -70 dBm). A preferred AP can be chosen even if the current unmarked AP is stronger. Preferences and names are saved across launches. Unstar an AP in its row or in Settings, including when it is out of range.

If no preferred AP qualifies, or preferred mode is disabled, the app does not force any association; macOS manages roaming normally. It does not disconnect just because the signal falls below the floor. Preferences are not a system-level BSSID lock. Association attempts may briefly interrupt connectivity; a cooldown of 30 seconds after a verified transition or 60 seconds after an unverified attempt limits retries.

## Screenshots

<p align="center">
  <img src="image1.jpg" width="300" alt="Main view showing signal monitoring and access point list" />
  <br/><br/>
  <img src="image2.jpg" width="300" alt="Settings panel with roaming thresholds and scan configuration" />
</p>

## Features

- **Real-time signal monitoring** — RSSI, noise floor, SNR, channel, and band displayed at a glance
- **Signal history graph** — 5-minute rolling view of signal strength
- **Preferred AP mode** — manually select multiple APs; the strongest eligible preferred AP wins
- **Access point discovery** — scans and lists all APs on the current network with signal bars
- **Custom AP naming** — assign friendly names (e.g. "Kitchen", "Office") to each BSSID
- **Differential indicator** — shows how much stronger the current AP is vs. the next best
- **Weak signal scanning** — triggers an immediate AP scan when signal drops below a threshold
- **Menu bar indicator** — color-coded signal icon with AP name or dBm in the menu bar
- **Roaming history** — log of recent AP switches with before/after signal levels
- **Launch at login** — optional startup item
- **Manual controls** — star or unstar APs, force scan, WiFi restart

## Requirements

- macOS 14.0 (Sonoma) or later
- Swift 5.9+
- Location permission (required by macOS to read WiFi network info)

## Build & Install

Clone the repo and run the build script:

```bash
git clone https://github.com/infinityanalytics/ap-switcher.git
cd ap-switcher
./scripts/build-and-install.sh release
```

This will:

1. Build with Swift Package Manager
2. Generate the app icon
3. Create a signed `.app` bundle
4. Install to `/Applications/AP Switcher.app`

Admin permission is required for the install step. If running from a non-interactive shell, run it from Terminal so `sudo` can prompt for a password.

For development builds:

```bash
./scripts/build-and-install.sh debug
```

After installing, quit and relaunch the app if it was already running.

## Permissions

On first launch, AP Switcher will request:

- **Location** — required by macOS to access WiFi network names and BSSID info. Without this, access point scanning is unavailable.

The app runs entirely on-device. No data is sent anywhere.

## How It Works

AP Switcher polls the current WiFi interface at a configurable interval (default 5s) and scans periodically (default 30s). Only a fresh scan can trigger a preferred association, and only on the current SSID. Other APs are left to macOS. A verified BSSID transition does not guarantee uninterrupted IP connectivity.

Settings and preferred BSSIDs persist in UserDefaults. The selection policy is independently unit-testable with `swift test` on macOS.

## Project Structure

```
ap-switcher/
├── Package.swift
├── APSwitcher.entitlements
├── scripts/
│   ├── build-and-install.sh
│   └── generate-icon.swift
└── Sources/APSwitcher/
    ├── main.swift              # Entry point
    ├── APSwitcherApp.swift     # App delegate, menu bar, popover
    ├── WiFiMonitor.swift       # Core WiFi monitoring and roaming logic
    ├── MenuBarView.swift       # SwiftUI interface
    ├── LocationManager.swift   # Location permission handling
    ├── LoginItemManager.swift  # Launch-at-login support
    └── SingleInstanceLock.swift
```

## License

MIT — see [LICENSE](LICENSE).
