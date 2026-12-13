# Security and privacy policy

## Reporting a vulnerability

Please **do not open a public issue** for security problems.

Use GitHub's private reporting: **Security → Report a vulnerability** on this repository
(<https://github.com/musaautosmart-beep/apk-analyzer/security/advisories/new>).

Include the affected version, your OS, steps to reproduce and the impact. Do **not** include real
credentials or APKs you are not allowed to share; a minimal crafted file is ideal.

This is a volunteer project. We aim to acknowledge reports within 7 days and to fix confirmed
issues in a timely release. We will credit reporters who want to be credited.

## Supported versions

Only the latest release receives security fixes.

## Security design

APK files are untrusted input, and some will be malicious. The scanner is built accordingly:

| Threat | Mitigation |
|---|---|
| Code execution from an APK | Nothing from the APK is executed or loaded. DEX, native libraries, XML and resources are parsed as data by bounds-checked parsers. No `jadx`, `apktool` or shell commands are used by the scanner, desktop app or local web app. |
| ZIP bombs / resource exhaustion | Entries are read in memory with per-entry (80 MB) and total (1.5 GB) budgets, a compression-ratio guard, an entry-count cap, and one scan at a time. |
| Path traversal (zip-slip) | Nothing is extracted to disk. The upload filename is reduced to its base name. |
| Malformed files crashing the app | Every entry is analyzed in isolation; parser errors are recorded as notes, and the suite fuzzes the binary-XML parser and corrupted APKs. |
| Cross-site scripting via strings in the APK | The UI inserts report text only with `textContent`; exported HTML reports contain no scripts; strict Content-Security-Policy (`script-src 'self'`, no inline scripts, no `eval`). |
| Other websites talking to the local server | Server binds to `127.0.0.1` only; requests with a foreign `Host` header are rejected (DNS rebinding); state-changing requests need a custom `X-APKScan` header that browsers will not send cross-origin without a CORS preflight, which is never granted. Static files are served from a fixed allow-list. |
| Leaking secrets through reports | Detected secret values are masked in the UI, JSON and HTML reports. |
| Supply chain | The engine and local web app use only the Python standard library. Desktop builds pin their few dependencies, are produced by GitHub Actions on GitHub-hosted runners, and ship with SHA-256 checksums and Sigstore build-provenance attestations. |

## Privacy

- No network connections are made by the scanner. The UI loads no fonts, scripts or images from
  the internet.
- No analytics, telemetry, crash reporting, accounts, licence checks or auto-updates.
- Files are stored only in a private temporary file during the scan and deleted immediately after.
- Reports are kept in memory until the window is closed, unless you export them.
- The desktop app stores only your light/dark theme preference in its local web view storage.

## Code signing

Release binaries are currently **not code-signed**. Windows SmartScreen and macOS Gatekeeper will
warn on first launch. Verify downloads with `SHA256SUMS.txt` and
`gh attestation verify <file> --repo musaautosmart-beep/apk-analyzer`.
Never disable SmartScreen or Gatekeeper to run this or any app. See [docs/CODE_SIGNING.md](docs/CODE_SIGNING.md).
