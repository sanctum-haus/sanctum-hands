# Sanctum Hands (`haus.sanctum.hands`) Enforcement Specification

> [!IMPORTANT]
> Sanctum Hands is Door 2 of Sanctum's Two-Door macOS TCC architecture. It is a separate, root-owned, Developer-ID-signed macOS `.app` bundle holding ONLY macOS Accessibility (`AXUIElement`) and ZERO Full Disk Access. It never touches `Sanctum Bridge` (`haus.sanctum.bridge`) or personal private databases.

## 1. Security Boundary and Process Model

| # | Property | Required Value |
|---|---|---|
| 1 | Bundle path | `/Library/Application Support/Sanctum/Hands/Sanctum Hands.app` (`root:wheel`, mode `755`/`644`, zero ACLs, zero symlinks) |
| 2 | Bundle identifier | `haus.sanctum.hands` |
| 3 | Execution domain | Aqua user LaunchAgent (`gui/<uid>/haus.sanctum.hands`) executing the root-owned binary |
| 4 | TCC grants | Accessibility / macOS 27 `Device Control and Data Access` (`kTCCServiceAccessibility`) ONLY; zero Full Disk Access, zero Calendars, zero Contacts, zero Mail |
| 5 | IPC transport | Unix domain socket `~/.sanctum/run/hands/sanctum-hands.sock` resolved from `getpwuid(getuid())` (no socket/token/audit env overrides; parent dir verified via `lstat` as owned non-symlink dir `0700`; socket bound under `umask(0o177)` at `0600`; max 8 concurrent connections; 5s socket read/write timeouts; 65536-byte body limit; ZERO TCP port; never alters shared `~/.sanctum/run`) |

## 2. Strict 7-Step Fail-Closed Enforcement Order

Every mutating or inspection request (`POST /hands/tree`, `POST /hands/act`) passes all 7 gates in this exact order before touching `AXUIElement`:

1. **Peer and Token Auth:** Verify Unix socket `LOCAL_PEERCRED` UID matches logged-in Aqua UID, record `LOCAL_PEERPID`, and verify constant-time Bearer token read via `open(O_RDONLY | O_NOFOLLOW)` + `fstat` from `~/.sanctum/secrets/sanctum-hands.token` (regular file, owner `getuid()`, zero group/other bits, max 4096 bytes). Reject non-object JSON bodies (`400 invalid_json`), invalid `Content-Length` (`400`/`413`), truncated bodies (`400`), out-of-range `pid` (`1...Int32.max`, `400 invalid_pid`), and invalid `ref` (`^@ax[0-9]{1,4}$`, `400 invalid_ref` before logging).
2. **Hardcoded Denylist (Always First):** Unconditionally reject denylisted bundles (`com.apple.systempreferences`, `com.apple.SystemSettings`, `com.1password.*`, `com.agilebits.onepassword*`, `com.apple.keychainaccess`, `com.apple.SecurityAgent`, `com.apple.Passwords`, `com.apple.ScriptEditor2`, `com.apple.shortcuts`, `com.apple.Automator`, `com.apple.finder`, `com.apple.Terminal`, `com.googlecode.iterm2`, `com.mitchellh.ghostty`, `dev.warp.Warp-Stable`, `com.apple.Spotlight`, `com.apple.appkit.xpc.openAndSavePanelService`, `com.apple.loginwindow`, `com.apple.AuthKitUI`).
3. **Signed-Identity Allowlist:** Target `(bundle_id, team_id)` must match an entry in the compiled signed allowlist (`Sources/SanctumHandsCore/AppList.swift`: Apple's own apps are verified via `anchor apple`, all others via `anchor apple generic` + their team). `com.apple.Safari` requires an explicit exact HTTPS `--host` (max 80 chars, no `xn--` labels), strict `AXWebArea`-only confinement (Safari chrome, toolbar, tabs, and address bar are never emitted or clickable), Apple-platform-signed `com.apple.WebKit.WebContent` verification (`anchor apple`), live `AXURL` re-verification on top-level and nested iframe `AXWebArea` nodes before every read and click with immediate full-lease revocation on any `web_origin_mismatch`, a 30-action budget, and a config-flag kill switch (`~/.sanctum/config/hands-disable-safari`, home from `getpwuid(getuid())`). Matching the same fail-closed pattern, `net.whatsapp.WhatsApp` requires an explicit exact `--chat` target name (max 60 chars, no wildcards, double/typographic quotes, or control/format/separator/private-use/surrogate/unassigned scalars except ZWJ between emoji and `U+FE0F`), right-detail-pane-only AX confinement (`x >= detailMinX`, nil element positions refused, fails closed if pane boundary cannot be determined), live right-pane header-only verification (first 90pt, only the element that WhatsApp itself names as the title: `NavigationBar_HeaderViewButton` or `NavigationBar_TitleLabel`; no such element means refuse; window title only on exact match) before every read and action with immediate full-lease revocation on `chat_target_mismatch`, a 20-action budget, and a config-flag kill switch (`~/.sanctum/config/hands-disable-whatsapp`).
4. **Biometric Lease Liveness:** An active lease must exist, belong to the authenticated caller, satisfy `now_mono_ns < expires_mono_ns`, and have `revoked == false`. Default TTL is 60 seconds; hard ceiling is 180 seconds. Leases are minted ONLY after Touch ID (`LAContext` with `deviceOwnerAuthenticationWithBiometrics` and `biometryCurrentSet`, invalidated on timeout) stating `Allow Sanctum Hands for <TTL> seconds in <AppName>[, only on <host>][, only in the chat "<chat>"]` using a fixed bundle-to-name table (never `localizedName`). Only one `/hands/arm` request may wait for Touch ID at a time (`409 arm_in_progress`).
5. **Continuous Target Code-Signing Re-Verification:** Re-query `SecCodeCopyGuestWithAttributes(kSecGuestAttributePid)` and process start time (`proc_pidinfo(PROC_PIDTBSDINFO)` before and after signature verification) for `lease.target_pid` and confirm live `bundle_id`, `team_id`, `cdhash`, and `instance` still match `lease` byte-for-byte. Re-verify after Touch ID in `/hands/arm` and after `snapshotTree` in `/hands/tree`. `/hands/tree` and `/hands/act` serialize on an operation lock while `/hands/disarm` never waits; `/hands/act` re-checks the active lease and reserves `actionCount` under the state lock directly before acting; `/hands/tree` re-checks that the lease is still active and unrevoked after snapshot; lease revocation targets only its own `lease_id`; `/hands/arm` always clears stored AX references even for the same PID. Confirm `AXUIElementGetPid(element) == lease.target_pid` (or, for `com.apple.Safari` only, verified `anchor apple` `com.apple.WebKit.WebContent` inside the focused `AXWebArea`). Cross-process `NSOpenPanel` and `SecurityAgent` sheets remain unconditionally blocked.
6. **Secure Element Guard:** Reject any element with role/subrole `AXSecureTextField`, password/OTP DOM class, `AXAutocompleteValue` (`current-password`, `new-password`, `one-time-code`), secret-hint `AXDOMIdentifier` or label on text-input roles (`AXTextField`, `AXTextArea`, `AXComboBox`), password-reveal controls (`secure_field_blocked`), cross-origin iframe, or sheet owned by an unverified PID. Never read `AXValue` of a secure `AXTitleUIElement`.
7. **Fail-Closed Append-Only Audit:** Write `{ts, lease_id, lease_state, caller_pid, target_bundle, target_pid, target_cdhash, ax_role, web_host, chat_target, helper_pid, action, decision, policy_sha256}` (never typed text, a chat mismatch adds the shape of the title bar without its text, never full URLs — fallback is redacted origin `scheme://host`, `file://`, or `unknown`) to `~/.openclaw/logs/sanctum-hands-access.jsonl` (`O_APPEND`, `0600`) BEFORE executing the AX call. If the write fails, refuse with `500 audit_log_unavailable`. HTTP 403 responses omit `observed_host` and `observed_chat` (retained in the audit log).

## 3. Lease Lifecycle and Touch ID Failure

- **Idle state:** Startup state is `LOCKED` (`403 lease_required`).
- **Touch ID failed or cancelled:** No lease is created or extended; refusal is logged with `decision: "deny_biometric"`.
- **Single active lease:** Arming a new lease automatically revokes any previous lease.
- **Explicit disarm:** `POST /hands/disarm` or `sanctum hands disarm` immediately revokes the lease and logs `decision: "disarm"`.
- **Mid-lease expiration or target relaunch:** Next call immediately fails closed with `403 lease_expired` or `403 target_identity_drift` and revokes the lease.

## 4. Independent Kill Switch

Does not depend on `Sanctum Hands` being responsive:

```bash
launchctl bootout "gui/$(id -u)/haus.sanctum.hands" 2>/dev/null || true
tccutil reset Accessibility haus.sanctum.hands
rm -f "$HOME/.sanctum/run/hands/sanctum-hands.sock" "$HOME/.sanctum/run/sanctum-hands.sock"
```

## 5. Formal Verification

Every gate in Section 2 is modeled and machine-checked with zero `sorry` across 13 theorems in `constitution/HandsLaw.lean` (Lean 4.36.0).

## 6. Known limits

While a lease is open, each program of the same account that can read the token can use this lease, because the token is the same for all programs; the lease protects the app, the place and the time, not the caller.
