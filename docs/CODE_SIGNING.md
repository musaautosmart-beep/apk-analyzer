# Code signing: current status and options

Release binaries for v1.0.0 are **unsigned** (macOS builds carry only an ad-hoc signature, which
Apple Silicon requires in order to launch at all). Users see a SmartScreen or Gatekeeper prompt on
first launch; the README and [INSTALL.md](INSTALL.md) explain how to approve **this app only**.
We never recommend disabling SmartScreen or Gatekeeper.

Until binaries are signed, integrity is provided by:

- `SHA256SUMS.txt` attached to every release
- GitHub build-provenance attestations (Sigstore), verifiable with
  `gh attestation verify <file> --repo musaautosmart-beep/apk-analyzer`

## Options reviewed (December 2026)

| Option | Platform | Cost | Eligibility / notes |
|---|---|---|---|
| **SignPath Foundation** ([signpath.org](https://signpath.org/)) | Windows | **Free** for OSS | OSI-licensed project with no proprietary components; builds fully automated from the public repository (this project's GitHub Actions workflow qualifies); MFA for all maintainers; signing roles defined; required attribution ("Free code signing provided by SignPath.io, certificate by SignPath Foundation"). The certificate is issued to SignPath Foundation, which is shown as publisher. Applications are reviewed manually and typically expect a public repo with an existing release. **Recommended next step after v1.0.0 is public.** |
| Certum Open Source Code Signing | Windows | Paid (low annual fee + card reader / cloud) | Certificate in the maintainer's name. Not free. |
| Azure Artifact Signing (formerly Trusted Signing) | Windows | Paid monthly subscription | Requires identity validation. Not free. |
| Apple Developer Program (Developer ID + notarization) | macOS | Paid annual membership | The only way to remove the Gatekeeper prompt. Fee waivers exist only for certain nonprofits, educational institutions and government entities, not for individual OSS maintainers. |

Free code signing does not remove SmartScreen warnings immediately: SmartScreen also uses download
reputation, which builds up over time even for signed files.

## When signing becomes available

- **Windows (SignPath):** add a signing step after `python desktop/build.py` that submits the
  portable `.exe`, the files inside the installer folder and the setup `.exe` to SignPath, using its
  GitHub Action and the project's SignPath API token stored as a repository secret.
- **macOS (Developer ID):** set the `MACOS_SIGN_IDENTITY` environment variable for
  `desktop/build.py` (it then signs with the hardened runtime and a timestamp), then notarize and
  staple the DMG:

  ```bash
  xcrun notarytool submit APK-Security-Scanner-<v>-macos-arm64.dmg --keychain-profile <profile> --wait
  xcrun stapler staple APK-Security-Scanner-<v>-macos-arm64.dmg
  ```
