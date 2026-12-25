# AP Switcher — controlled manual association

This experimental build retains the connectivity safety baseline: names, starred BSSIDs, thresholds, read-only monitoring, and explicitly requested scans. Stars never initiate a connection. There are no scheduled scans, automatic association attempts, password reads, power cycles or forced disconnections.

## Test one manual association

1. Connect to WiFi normally with macOS.
2. Select Scan APs. Within 60 seconds select Connect beside another BSSID of the current SSID.
3. AP Switcher consumes that scan and submits at most one CoreWLAN association with a nil password. The API may not reuse saved credentials; no credential fallback is attempted.
4. Polling and scans pause during the attempt. The app verifies the requested BSSID twice within a five-second observation window after the call returns. If the local IPv4 default gateway responds before the switch, optional interface-bound ICMP probes measure sampled interruptions and post-switch reachability. This is not an Internet or TCP continuity test.
5. The latest report is displayed under Last connection diagnostics, can be copied, and is written to the system log. A submitted attempt that fails, is cancelled or cannot be verified stops monitoring and locks out further scans and association for this process. Rejoin using macOS, and quit if necessary.

The master switch cancels unsubmitted work but cannot cancel a synchronous CoreWLAN call that has already started. A warning appears after 10 seconds; the app never retries or starts a parallel operation. A new explicit scan is required before each successful subsequent attempt. There is no automatic preference enforcement yet.

Build on macOS with `./scripts/build-and-install.sh release` after quitting the previous version. Use `swift test` to test the retained selection policy.

MIT — see [LICENSE](LICENSE).
