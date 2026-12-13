# Release checklist

Use this for every release. v1.0.0 is the first public release.

## 1. Before you commit

- [ ] Ownership: you wrote (or have the right to publish) all code in this repo, including
      `analyze.py` and `childs/`, and nothing came from an employer or client project.
- [ ] `LICENSE` holder name is correct (currently `musaautosmart-beep`). Change it to your real
      name if you prefer.
- [ ] Third-party licenses reviewed ([THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md)).
- [ ] No secrets, private APKs, `output/` or `.venv/` in the commit (`git status`, `git diff --stat`).
      `tests/fixtures/*.apk` contain **fake** keys only.
- [ ] `apkscan/__init__.py` → `__version__` is the new version.
- [ ] `CHANGELOG.md` has a section `## [x.y.z] - YYYY-MM-DD`.
- [ ] README download links point to the new version's file names.

## 2. Test locally

- [ ] `python -m pytest -q` passes.
- [ ] `python -m webapp.server` → scan `tests/fixtures/vulnerable.apk` → export HTML and JSON → **Stop server** works.
- [ ] `./Start-macOS.command` opens the browser (and `Start-Windows.bat` on a Windows PC if you have one).
- [ ] `python desktop/build.py` → open the built app → scan → export works.
- [ ] Light and dark mode both look right.

## 3. Repository settings (one time, before making it public)

- [ ] Enable **two-factor authentication** on your GitHub account.
- [ ] Settings → Security → enable **Private vulnerability reporting**, **Dependabot alerts**, **Secret scanning**.
- [ ] Settings → Actions → General → Workflow permissions: **Read repository contents** (the workflow requests write access only for the release job).
- [ ] Settings → Branches: protect `main` (require the `test` checks to pass).
- [ ] Optional: rename the repository (e.g. `apk-security-scanner`), then update the links in
      README, INSTALL, SECURITY, `packaging/`, `desktop/build.py` and the LinkedIn post.
- [ ] Add a description, website link and topics (`android`, `security`, `apk`, `secret-scanning`, `flutter`, `privacy`, `offline`).

## 4. Build the release

- [ ] Commit and push to `main`; wait for the workflow to pass (tests on Linux/Windows/macOS,
      desktop builds and smoke tests on all three targets).
- [ ] Download the workflow artifacts and try the Windows installer, Windows portable,
      macOS arm64 and macOS x64 builds on real machines if available.
- [ ] Make the repository **public** (build provenance attestations are only created for public repos).
- [ ] Tag and push:

  ```bash
  git tag -a v1.0.0 -m "APK Security Scanner 1.0.0"
  git push origin v1.0.0
  ```

- [ ] The workflow creates a **draft** release with 7 downloads + `SHA256SUMS.txt`:
  - `…-windows-x64-setup.exe`, `…-windows-x64-portable.exe`
  - `…-macos-arm64.dmg`, `…-macos-arm64.zip`, `…-macos-x64.dmg`, `…-macos-x64.zip`
  - `…-local-web.zip`
- [ ] Check provenance: `gh attestation verify <file> --repo musaautosmart-beep/apk-analyzer`.
- [ ] Review the notes, then click **Publish release**.

## 5. After publishing

- [ ] Every README download link works.
- [ ] Install from the public release on a clean machine following [INSTALL.md](INSTALL.md) word for word.
- [ ] Post the announcement on LinkedIn.
- [ ] Apply for free Windows code signing at SignPath Foundation (see [CODE_SIGNING.md](CODE_SIGNING.md)).
- [ ] Watch issues for false positives during the first week.
