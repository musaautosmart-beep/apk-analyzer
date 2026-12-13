# Contributing

Thanks for helping make Android apps safer! Bug reports, new detection rules, false-positive fixes,
documentation and UI improvements are all welcome.

## Ground rules

- **Never post real secrets or third-party APKs** in issues, pull requests or test fixtures.
  Use fake values and APKs you built yourself.
- Keep the project **offline-first**: no network calls, analytics, telemetry or remote resources.
- Keep the engine (`apkscan/`) and local server (`webapp/server.py`) **standard-library only**.
- Never execute anything from a scanned APK.
- Be kind. We follow the [Contributor Covenant](https://www.contributor-covenant.org/version/2/1/code_of_conduct/).

## Development setup

```bash
git clone https://github.com/musaautosmart-beep/apk-analyzer.git
cd apk-analyzer
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
python -m pytest -q
python -m webapp.server        # try the UI at http://127.0.0.1:8765
```

Desktop app: `pip install -r requirements-desktop.txt`, then `python desktop/main.py`.

## Adding or changing a detection rule

Secret rules live in [`apkscan/rules.py`](apkscan/rules.py) (`SECRET_RULES`). A good rule:

1. Matches a **distinctive format** (fixed prefix, length, character set), not just a variable name.
2. Has an honest **severity**: what is the typical impact if the value is real?
3. Has a clear **description** and an actionable **recommendation**.
4. Uses a `validator` to drop placeholders and low-entropy values when the pattern is broad.
5. Uses `text_only=True` if it would be noisy on compiled code (DEX/native strings).

Then add a test in `tests/test_scanner.py`. To include the value in the fixture APKs, edit
`tests/fixtures/make_fixtures.py` (build fake keys by **string concatenation**, so the source never
contains a complete key pattern) and run it; it needs the Android SDK build-tools.

## Reporting false positives / missed secrets

Open an issue with the **False positive / missed detection** template. Include the rule ID, a
masked or fake example of the value, and where it appeared (e.g. `classes.dex`, `assets/…`).

## Pull requests

- One focused change per PR, with tests.
- `python -m pytest -q` must pass.
- For UI changes, attach before/after screenshots in light and dark mode.
- Update `CHANGELOG.md` under an "Unreleased" heading.

By contributing you agree that your contribution is licensed under the [MIT License](LICENSE).
