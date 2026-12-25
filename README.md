# AP Switcher — experimental forced BSSID association

Experimental build: names, starred BSSIDs, thresholds, read-only monitoring, and explicitly requested scans. Stars never initiate a connection. There are no scheduled scans, automatic association attempts, retries, power cycles or forced disconnections.

## Authentication-aware connection

1. Connect normally with macOS, then select Scan APs. Each AP displays advertised security. Click Connect on another BSSID of the current SSID within 60 seconds.
2. Before any Wi-Fi mutation, check that the target advertises the current security type. WPA2/WPA3 Enterprise uses the 802.1X-specific CoreWLAN association API, with username and password from the existing Wi-Fi Keychain. WPA2/WPA3 Personal uses its saved passphrase; an open network requires none. Unsupported or mismatched types abort.
3. Credential lookup is limited to the requested SSID. It checks the user Keychain first and checks the system domain only if no item was found. macOS may ask for authorization. Denial, missing/empty credentials, expired scan or changed connection abort before association; no nil-password fallback on protected networks. No separate credential storage, logging, explicit Keychain writes or certificate trust overrides. Certificate-only and profile-managed credentials that are not exposed through these APIs are not supported in this experiment.
4. Submit at most one association request. No polling or scans during the attempt. Verify the target BSSID twice within a five-second window after CoreWLAN returns. Optional local IPv4 gateway sampling remains available when the gateway responds before the switch. Gateway sampling does not establish Internet or TCP continuity.
5. The diagnostic report includes security, chosen authentication API, lookup outcome (domain/status only), association duration, target verification, and sampled gateway result. It never includes credentials or raw authentication error descriptions. A submitted attempt that fails, is cancelled or cannot be verified stops monitoring and locks out scans/association for this process. Rejoin using macOS, and quit if necessary.

Disabling monitoring prevents unsubmitted work but cannot cancel a synchronous CoreWLAN call already submitted. There is no automatic preference enforcement, and successful enterprise authentication does not guarantee seamless roaming. Build on macOS with `./scripts/build-and-install.sh release` after quitting the previous version. Use `swift test` to test security routing and the retained selection policy.

MIT — see [LICENSE](LICENSE).

## Experimental Force BSSID mode

Enable the session-only Force BSSID toggle, perform an explicit scan, and click Force Connect. The public association mode remains the default. The private CoreWLAN selectors are resolved at runtime and their complete Objective-C ABI signature is checked before any credential lookup and again before invocation. The bridge passes forceBSSID=true and remember=false, with no automatic fallback or retry. This is a request to CoreWLAN, not a guarantee of enforcement or of zero changes to macOS-managed profiles. No private entitlement, SIP changes, Auto-Join changes, or privileged helper is used. If a method is absent or incompatible, the app aborts without submitting an association. If the OS refuses or ignores it, existing failure containment applies.

The app keeps its macOS 14+ deployment target and does not gate on OS major version. The selectors were observed on macOS 15.8.5; macOS 26 and 27 require separate runtime testing. An available selector does not establish authorization, behavior, or future compatibility. An unsupported runtime can still use passive monitoring and manual scans; the standard public association remains an explicit separate choice.

Diagnostics include OS version, selected mode, target channel/RSSI, observed BSSID/channel changes after the call, and best-effort public BSSID/link event notification times (relative to creation of the attempt trace, not to the association call). Notification registration may fail because Apple documents an event entitlement requirement; no signing or entitlement changes are made in this experiment. Polling remains the verification fallback. Notifications are not evidence of successful association on their own.

The bridge tests exercise missing and incompatible selectors, exact argument forwarding for enterprise/personal/open networks, missing credentials, NSError handling, false results, and Objective-C exceptions using inert test-only fixtures. Run `swift test` before installing. The fixtures are not a dependency of the application executable.

## CoreWiFi investigation (read-only)

The macOS 15.8.5 forced enterprise test returned successfully but reauthenticated on the original BSSID, not the target. This does not establish whether the target was ignored, rejected, or visited briefly before returning. To inspect the next layer without submitting another request, run:

```bash
bash scripts/inspect-corewifi.sh > ~/Desktop/corewifi-runtime.txt 2>&1
```

This builds a temporary standalone Objective-C tool, attempts to load the system CoreWiFi and CoreWLAN frameworks via dyld, and reports class names, properties, and method encodings. It does not instantiate Wi-Fi interfaces, invoke Wi-Fi selectors, access credentials, initiate a scan, send XPC requests, or alter Wi-Fi configuration. Framework loading itself is OS-controlled. No sudo, permissions changes, or app reinstall is required. The report is runtime metadata only; it cannot establish entitlement requirements or call semantics. Compare outputs on macOS 15, 26, and 27 when available; the script has no version-specific selector calls. CoreWiFi is not linked into the app. No production association code is changed in this investigation.

## Stage 1 — CoreWiFi dry-run preflight

The app starts in **CoreWiFi dry run** mode on every launch. Enable monitoring, explicitly scan, and click **Inspect** beside a non-current AP within 60 seconds. No association is submitted by this mode. It reuses the selected CWNetwork and existing CWInterface, inspects runtime-checked getters, verifies the underlying interface name and scan-result SSID/BSSID, and checks the ABI of the prospective associateWithParameters:error: selector without calling it. It constructs local CWFAssocParameters and reads back the three flags and copied target identity. It exercises credential setters with dummy values, not Keychain credentials. It does not retrieve a known profile, change profile or Auto-Join settings, run gateway probes, or submit a Wi-Fi association. The final connection identity check is a snapshot, not proof of continuous connectivity. A failed dry run does not lock out monitoring. Each run consumes the cached scan; scan again before inspecting another AP.

Copy the report from **Last diagnostics**. A pass establishes local object and argument compatibility only, not request authorization, field semantics at airportd, AP acceptance, or successful roaming. The previous public/forced live experiments remain available only if you explicitly turn off dry-run mode; avoid them during stage 1. Stage 2 adds direct CoreWiFi live association as a separate opt-in mode. The metadata tool now includes CWFScanResult and additional accessor names for follow-up if needed. No OS version is hard-coded; actual behavior on macOS 26/27 remains untested.

## Stage 2 — Direct CoreWiFi association (experimental)

Dry-run mode remains the startup default. To run one live direct experiment, turn dry run off, enable Direct CoreWiFi (experimental), scan explicitly and click Direct Connect. The existing public/forced modes are separate choices; there is no fallback. Local preparation repeats the dummy preflight before accessing saved credentials, builds the same flags and exact scan result using the authorized saved credentials, and checks runtime signatures. For enterprise, it additionally requires the current known profile and the target's matching known profile to have the same identifier and SSID and be EAP profiles. It supplies the existing profile unchanged and verifies the copy. If any profile check fails, no association is submitted. This is intentionally more conservative than the dummy preflight, which uses no profile. No certificate trust configuration is changed; actual behavior of the private API remains unverified. Do not approve unexpected certificate prompts.

The single-use preparation is submitted through the existing CWFInterface only after a final gate checks the original live link, scan age, security and cancellation token. No auto-join modifications, retries, or disassociation. Existing gateway sampling and event traces remain; cached native join/roam status snapshots before and after the request include only selected timing and BSSID fields, not profile contents or credentials. Cached statuses may be stale; compare timestamps and BSSID and do not infer success from a status alone. Existing verification and post-submission failure lockout apply. The test suite adds an inert-object failure test; it cannot prove actual CoreWiFi authorization or successful association. No change to deployment target or OS-version assumptions; macOS 26/27 still need real testing.

## Profile investigation and compact popover

The first Stage 2 live test stopped at existing enterprise profile identity before submitting any association. The dry-run Inspect action now independently checks current and target-matching profile presence, identifier usability, SSID match, EAP classification and whether identifiers agree. It does not expose identifier values or EAP settings, access Keychain credentials or attach profiles to the dummy request. A local parameter PASS does not imply profile readiness; check the separate Enterprise profile compatibility result. Live submission still requires the same matching existing enterprise profile. No trust checks were relaxed and no new association strategy was added.

Access Points is collapsible and its state is saved; Scan APs expands it. Copy diagnostics is available in the fixed footer even when the report is collapsed. The scroll area is height-limited to the saved preferred height and the available display height at popover opening. The resize grip remains available regardless of Settings expansion.
