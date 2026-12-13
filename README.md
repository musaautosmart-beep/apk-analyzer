<div align="center">

# APK Security Scanner

**Find leaked secrets and insecure settings in Android apps before attackers do.**

Free · Open source (MIT) · 100% offline · No account · No telemetry

[**Download**](#download) · [Install guide](docs/INSTALL.md) · [Features](#features) · [Privacy](#privacy-and-security) · [CLI](#command-line) · [Contributing](CONTRIBUTING.md)

<img src="docs/screenshots/report-dark.png" alt="APK Security Scanner report showing a score of 0/100 with critical findings such as an AWS access key" width="860">

</div>

---

## Overview

Anything you ship inside an APK can be extracted by anyone who downloads your app: API keys,
cloud credentials, backend URLs, debug flags. APK Security Scanner opens your app the way an
attacker would and tells you, in plain language, what is exposed and how to fix it.

- **Select an APK, get a report.** No configuration, no developer tools, no sign-up.
- **Runs entirely on your computer.** Your APK never leaves your device.
- **Explains every finding** with severity, masked evidence and a concrete fix.
- Works for native (Java/Kotlin), **Flutter**, **React Native**, Cordova/Capacitor, Xamarin/.NET MAUI and Unity apps.

## Screenshots

| Select an app | Live progress |
|---|---|
| <img src="docs/screenshots/home-dark.png" alt="Home screen with drag-and-drop area and privacy notice" width="420"> | <img src="docs/screenshots/progress-dark.png" alt="Scan progress with stages" width="420"> |
| **Report (light mode)** | **Findings with fixes** |
| <img src="docs/screenshots/report-light.png" alt="Report in light mode" width="420"> | <img src="docs/screenshots/findings-dark.png" alt="Expanded findings with evidence and remediation" width="420"> |

## Features

| Area | What it checks |
|---|---|
| **Leaked secrets** | AWS, Stripe, OpenAI, Anthropic, Google/Gemini, SendGrid, Slack, Discord, Telegram, Twilio, Mailgun, GitHub, Mapbox, Azure, Braintree, Google OAuth client secrets, GCP service accounts, private keys, database URLs with passwords, JWTs (Supabase `service_role` vs public `anon` key), `.env` files, hardcoded passwords |
| **Where it looks** | Compiled code (DEX string tables), native libraries (incl. Flutter `libapp.so`), `resources.arsc` (`strings.xml`), binary XML, bundled assets and JS bundles, nested APKs in XAPK/APKS |
| **Configuration** | Debuggable / testOnly builds, backups, cleartext HTTP, outdated `targetSdkVersion`, exported activities/services/receivers/providers, unverified App Links, custom URL schemes, high-risk permissions |
| **Network** | Network security config (global/domain cleartext, trusted user CAs), plain `http://` endpoints, private IP addresses |
| **Build & signing** | Debug signing certificate, unsigned APKs, v1-only signatures (Janus), Flutter debug builds, missing R8 obfuscation, bundled keystores, `.git` folders, source maps, databases |
| **Backend hints** | Firebase Realtime Database and Supabase projects, with guidance on checking their access rules |
| **Reports** | Score out of 100 and A–F grade · critical / high / medium / low / info · search and filters · HTML and JSON export · light and dark mode |

Secrets are **always masked** (`AKIA************WX2Y`), so reports are safe to share with your team.

## Download

Get the latest version from the [**Releases page**](https://github.com/musaautosmart-beep/apk-analyzer/releases/latest).

| Your computer | Download | Notes |
|---|---|---|
| **Windows 10 / 11** (64-bit) | [Installer](https://github.com/musaautosmart-beep/apk-analyzer/releases/download/v1.0.0/APK-Security-Scanner-1.0.0-windows-x64-setup.exe) | Recommended. No admin rights needed. |
| | [Portable .exe](https://github.com/musaautosmart-beep/apk-analyzer/releases/download/v1.0.0/APK-Security-Scanner-1.0.0-windows-x64-portable.exe) | No installation: just run it. |
| **Mac with Apple Silicon** (M1–M4) | [DMG](https://github.com/musaautosmart-beep/apk-analyzer/releases/download/v1.0.0/APK-Security-Scanner-1.0.0-macos-arm64.dmg) · [ZIP](https://github.com/musaautosmart-beep/apk-analyzer/releases/download/v1.0.0/APK-Security-Scanner-1.0.0-macos-arm64.zip) | macOS 11 or newer. |
| **Mac with Intel** processor | [DMG](https://github.com/musaautosmart-beep/apk-analyzer/releases/download/v1.0.0/APK-Security-Scanner-1.0.0-macos-x64.dmg) · [ZIP](https://github.com/musaautosmart-beep/apk-analyzer/releases/download/v1.0.0/APK-Security-Scanner-1.0.0-macos-x64.zip) | macOS 11 or newer. |
| **Any OS with Python** | [Local web app](https://github.com/musaautosmart-beep/apk-analyzer/releases/download/v1.0.0/APK-Security-Scanner-1.0.0-local-web.zip) | Runs in your browser; needs Python 3.9+. |

Not sure which Mac you have? **Apple menu → About This Mac**: "Chip: Apple M…" means Apple Silicon, "Processor: Intel" means Intel.

> [!IMPORTANT]
> **The apps are not code-signed yet.** Code-signing certificates cost money and this is a free project
> (see [code signing](docs/CODE_SIGNING.md)). The first time you open the app, Windows SmartScreen or macOS
> Gatekeeper will ask you to confirm. The steps below show how to do that **for this app only**;
> never turn these protections off. Every download is listed in `SHA256SUMS.txt` and carries a
> GitHub [build provenance](#verify-your-download) attestation, so you can check that it was built from this source code.

## Installation

### Windows

**Installer (recommended)**
1. Download `APK-Security-Scanner-1.0.0-windows-x64-setup.exe`.
2. Double-click it. If you see **"Windows protected your PC"**, click **More info** → **Run anyway**.
3. Follow the installer (it installs for your user account only; no administrator password).
4. Open **APK Security Scanner** from the Start menu.

**Portable (no installation)**: download `…-windows-x64-portable.exe`, put it anywhere (even a USB stick) and double-click it.
The first start takes a few seconds while it unpacks.

To uninstall: **Settings → Apps → Installed apps → APK Security Scanner → Uninstall**.

> The app uses Microsoft Edge WebView2, which is built into Windows 11 and up-to-date Windows 10.
> If it is missing, the scanner opens in your default browser instead and works the same way.

### macOS

1. Download the **DMG** for your Mac (Apple Silicon or Intel).
2. Open it and drag **APK Security Scanner** into **Applications**.
3. Open the app from Applications. macOS will say it *"cannot verify"* the developer. Click **Done**
   (not "Move to Trash").
4. Open **System Settings → Privacy & Security**, scroll down to **Security**, and click
   **Open Anyway** next to "APK Security Scanner". Confirm with **Open Anyway** and your password.
5. From now on it opens normally.

To uninstall: drag the app from Applications to the Trash.

A simple step-by-step guide for non-technical users is in [docs/INSTALL.md](docs/INSTALL.md).

### Local web app (browser)

For people who prefer their own browser, or use Linux. It runs a small server on **127.0.0.1 only**
(it is never reachable from the network) and opens it in your browser.

1. Install [Python 3.9 or newer](https://www.python.org/downloads/) (on Windows tick **"Add python.exe to PATH"**).
   No other packages are needed.
2. Download and unzip `APK-Security-Scanner-1.0.0-local-web.zip`.
3. Double-click **`Start-Windows.bat`** (Windows) or **`Start-macOS.command`** (macOS).
   On Linux run `python3 -m webapp.server` in the unzipped folder.
4. Your browser opens the scanner automatically.

**To stop it**, click **Stop server** in the app, press **Ctrl+C** in the launcher window, or close that window.

Options: `python -m webapp.server --port 9000 --no-browser`.

## Command line

```bash
python -m apkscan app.apk                       # readable report in the terminal
python -m apkscan app.apk --json report.json    # full JSON report
python -m apkscan app.apk --fail-on high        # exit code 2 if any high/critical finding (CI gate)
```

No installation required beyond Python 3.9+. Example CI step:

```yaml
- run: python -m apkscan app/build/outputs/apk/release/app-release.apk --fail-on high --json apkscan.json
```

## Developer setup

```bash
git clone https://github.com/musaautosmart-beep/apk-analyzer.git
cd apk-analyzer
python -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\activate

pip install -r requirements-dev.txt      # pytest only; the app itself has no dependencies
python -m pytest -q                      # run the tests
python -m webapp.server                  # run the local web app
python -m apkscan tests/fixtures/vulnerable.apk

pip install -r requirements-desktop.txt  # pywebview + PyInstaller
python desktop/main.py                   # run the desktop app from source
python desktop/build.py                  # build installers for the current OS → dist/release/
```

| Path | Contents |
|---|---|
| `apkscan/` | Scanner engine: binary XML, DEX and string parsers, detection rules, scoring (stdlib only) |
| `webapp/` | Local web server (`server.py`, stdlib only) and the UI (`static/`) |
| `desktop/` | Native window wrapper (pywebview) and PyInstaller build script |
| `packaging/` | Windows installer (Inno Setup) and local-web zip packaging |
| `tests/` | pytest suite; `fixtures/*.apk` are real APKs built with the Android SDK by `make_fixtures.py` (fake secrets) |
| `analyze.py`, `childs/` | Advanced: original Flutter reconstruction pipeline (optional; uses jadx/apktool if installed) |

Releases are built by [GitHub Actions](.github/workflows/build.yml) on free standard runners:
tests run on Linux, Windows and macOS, then Windows x64, macOS arm64 and macOS x64 apps are built,
smoke-tested and attached to a draft release with checksums and provenance when a `v*` tag is pushed.

## Privacy and security

**Privacy policy (short version): we collect nothing.**

- **APK files never leave your device.** The desktop app and local web app talk only to a server
  running on your own computer at `127.0.0.1`. The scanner makes **no internet connections**.
- **No accounts, no API keys, no analytics, no telemetry, no crash reporting, no auto-updates.**
- Uploaded files are written to a private temporary file and **deleted as soon as the scan ends**.
  Reports exist only in the app window until *you* export them.
- **Nothing inside the APK is ever executed.** Files are parsed as data, straight from the ZIP in memory,
  with limits against ZIP bombs and malformed input.
- **Detected secrets are masked** in the app and in every exported report.
- The local server binds to `127.0.0.1` only, rejects requests with a foreign `Host` header (DNS-rebinding
  protection), requires a custom header on every request that changes state (blocks other websites from
  driving it), and serves a strict Content-Security-Policy.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

### Verify your download

```bash
# Checksum (compare with SHA256SUMS.txt from the release)
shasum -a 256 APK-Security-Scanner-1.0.0-macos-arm64.dmg        # macOS / Linux
certutil -hashfile APK-Security-Scanner-1.0.0-windows-x64-setup.exe SHA256   # Windows

# Provenance: proves the file was built by this repository's GitHub Actions workflow
gh attestation verify APK-Security-Scanner-1.0.0-macos-arm64.dmg --repo musaautosmart-beep/apk-analyzer
```

## Known limitations

- **Static analysis only.** The app is never run, so secrets fetched at runtime, decrypted on the fly
  or heavily obfuscated (e.g. split strings, encrypted assets) are not detected.
- **Pattern-based detection.** A match is an indicator, not proof that a key is valid or active, and a
  clean report is **not** a guarantee that the app is secure. It does not replace a professional audit.
- **Some checks are hints.** Risky API names (e.g. `addJavascriptInterface`) often come from third-party
  libraries; verify them in your own code.
- **No online checks.** By design it never contacts Firebase, Supabase or any API to test whether a key
  works or a database is open. The report tells you what to check yourself.
- **Android App Bundles (.aab)**: the manifest is protobuf-encoded, so manifest checks are skipped.
  Scan a built APK for full results.
- Files larger than 80 MB inside an APK, or archives expanding beyond 1.5 GB, are only partially scanned.
- **Unsigned binaries** trigger SmartScreen/Gatekeeper warnings (see above).
- Windows on ARM and Linux desktop builds are not provided (use the local web app).

## Contributing

Contributions are welcome: new detection rules, false-positive fixes, translations, documentation.
Please read [CONTRIBUTING.md](CONTRIBUTING.md). False positives and missed secrets are especially valuable
bug reports. **Never include real secrets or third-party APKs in issues.**

## Responsible use

Only scan apps you own or are authorized to assess. Do not use this tool to extract or misuse
credentials from other people's apps.

## License

[MIT](LICENSE) © 2026 musaautosmart-beep and contributors.
Bundled third-party components are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
