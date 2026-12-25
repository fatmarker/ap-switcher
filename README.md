# AP Switcher — authentication-aware manual association

Experimental build: names, starred BSSIDs, thresholds, read-only monitoring, and explicitly requested scans. Stars never initiate a connection. There are no scheduled scans, automatic association attempts, retries, power cycles or forced disconnections.

## Authentication-aware connection

1. Connect normally with macOS, then select Scan APs. Each AP displays advertised security. Click Connect on another BSSID of the current SSID within 60 seconds.
2. Before any Wi-Fi mutation, check that the target advertises the current security type. WPA2/WPA3 Enterprise uses the 802.1X-specific CoreWLAN association API, with username and password from the existing Wi-Fi Keychain. WPA2/WPA3 Personal uses its saved passphrase; an open network requires none. Unsupported or mismatched types abort.
3. Credential lookup is limited to the requested SSID. It checks the user Keychain first and checks the system domain only if no item was found. macOS may ask for authorization. Denial, missing/empty credentials, expired scan or changed connection abort before association; no nil-password fallback on protected networks. No separate credential storage, logging, explicit Keychain writes or certificate trust overrides. Certificate-only and profile-managed credentials that are not exposed through these APIs are not supported in this experiment.
4. Submit at most one association request. No polling or scans during the attempt. Verify the target BSSID twice within a five-second window after CoreWLAN returns. Optional local IPv4 gateway sampling remains available when the gateway responds before the switch. Gateway sampling does not establish Internet or TCP continuity.
5. The diagnostic report includes security, chosen authentication API, lookup outcome (domain/status only), association duration, target verification, and sampled gateway result. It never includes credentials or raw authentication error descriptions. A submitted attempt that fails, is cancelled or cannot be verified stops monitoring and locks out scans/association for this process. Rejoin using macOS, and quit if necessary.

Disabling monitoring prevents unsubmitted work but cannot cancel a synchronous CoreWLAN call already submitted. There is no automatic preference enforcement, and successful enterprise authentication does not guarantee seamless roaming. Build on macOS with `./scripts/build-and-install.sh release` after quitting the previous version. Use `swift test` to test security routing and the retained selection policy.

MIT — see [LICENSE](LICENSE).
