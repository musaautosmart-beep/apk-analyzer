"""
Package the local web app (no installer, needs Python 3.9+):

    python packaging/make_local_web_zip.py

Creates dist/release/APK-Security-Scanner-<version>-local-web.zip with the
scanner engine, the local server + UI and the two launchers. The macOS launcher
keeps its executable permission inside the zip.
"""

import sys
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from apkscan import __version__  # noqa: E402

INCLUDE = [
    "apkscan",
    "webapp",
    "Start-Windows.bat",
    "Start-macOS.command",
    "LICENSE",
    "THIRD_PARTY_NOTICES.md",
]

README = f"""APK Security Scanner {__version__}: local web app
==================================================

Runs in your web browser, but only on this computer (http://127.0.0.1).
Your APK files never leave your device. No account, no internet connection.

Requirement: Python 3.9 or newer (free from https://www.python.org/downloads/).
Nothing else needs to be installed.

Start
  Windows: double-click Start-Windows.bat
  macOS:   double-click Start-macOS.command
           (first time: if macOS blocks it, open System Settings >
            Privacy & Security and click "Open Anyway")

Your browser opens automatically. If it does not, open the address shown
in the launcher window.

Stop
  Click "Stop server" in the app, press Ctrl+C in the launcher window,
  or simply close the launcher window.

Prefer no setup at all? Download the desktop app (installer, portable .exe,
or .dmg) from https://github.com/musaautosmart-beep/apk-analyzer/releases

Full guide: https://github.com/musaautosmart-beep/apk-analyzer/blob/main/docs/INSTALL.md
"""


def add(zf, path, arc):
    info = zipfile.ZipInfo.from_file(path, arc)
    info.compress_type = zipfile.ZIP_DEFLATED
    executable = path.suffix in (".command", ".sh")
    info.external_attr = ((0o100755 if executable else 0o100644) << 16)
    zf.writestr(info, path.read_bytes())


def main():
    out_dir = ROOT / "dist" / "release"
    out_dir.mkdir(parents=True, exist_ok=True)
    top = f"APK-Security-Scanner-{__version__}-local-web"
    target = out_dir / f"{top}.zip"
    with zipfile.ZipFile(target, "w") as zf:
        for item in INCLUDE:
            src = ROOT / item
            files = [src] if src.is_file() else sorted(p for p in src.rglob("*") if p.is_file())
            for f in files:
                if "__pycache__" in f.parts or f.suffix in (".pyc", ".pyo"):
                    continue
                add(zf, f, f"{top}/{f.relative_to(ROOT).as_posix()}")
        info = zipfile.ZipInfo(f"{top}/README.txt", date_time=time.localtime()[:6])
        info.external_attr = 0o100644 << 16
        info.compress_type = zipfile.ZIP_DEFLATED
        zf.writestr(info, README.replace("\n", "\r\n"))
    print(target)


if __name__ == "__main__":
    main()
