# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/) and the project uses
[Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-13

First public release.

### Added
- Offline scanner engine for APK, AAB, XAPK and APKS files (pure Python, no dependencies).
- 30+ secret detectors: AWS, Stripe, OpenAI, Anthropic, Google/Gemini, SendGrid, Slack, Discord,
  Telegram, Twilio, Mailgun, GitHub, Mapbox, Azure, Braintree, Google OAuth, GCP service accounts,
  private keys, database URLs, JWTs (Supabase `service_role` vs `anon`), `.env` files and hardcoded passwords.
- Inspection of DEX string tables, native libraries (including Flutter `libapp.so`), `resources.arsc`,
  binary XML and bundled assets (Flutter, React Native, Cordova/Capacitor).
- Manifest audit: debuggable, testOnly, backups, cleartext traffic, outdated targetSdk, exported
  components, App Links, dangerous permissions.
- Network security config audit, debug-certificate and Janus (v1-only) signing checks,
  Flutter debug build and R8 obfuscation checks.
- Security score (0–100), A–F grade, severity filters, search, category filter and remediation advice.
- HTML and JSON report export; secrets are always masked.
- Desktop apps for Windows x64 (installer + portable), macOS Apple Silicon and macOS Intel (DMG + ZIP).
- Local web app with `Start-Windows.bat` / `Start-macOS.command` launchers (localhost only, Python 3.9+).
- Command-line interface with `--json` and `--fail-on` for CI pipelines.
