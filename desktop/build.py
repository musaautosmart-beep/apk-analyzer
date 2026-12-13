"""
Build the desktop app with PyInstaller (bundles Python + all dependencies).

    pip install -r requirements-desktop.txt
    python desktop/build.py

Outputs in dist/release/:
    macOS    APK-Security-Scanner-<v>-macos-<arm64|x64>.dmg / .zip
    Windows  APK-Security-Scanner-<v>-windows-x64-portable.exe
             APK-Security-Scanner-<v>-windows-x64-setup.exe   (if Inno Setup's ISCC is installed)
    Linux    APK-Security-Scanner-<v>-linux-x64               (unofficial)

PyInstaller cannot cross-compile: each OS/architecture is built on its own
machine. The GitHub Actions workflow (.github/workflows/build.yml) does this.

Environment:
    MACOS_SIGN_IDENTITY  codesign identity (default "-" = ad-hoc, i.e. unsigned)
"""

import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "desktop" / "assets"
DIST = ROOT / "dist"
RELEASE = DIST / "release"
NAME = "APK Security Scanner"
FILE_BASE = "APK-Security-Scanner"
BUNDLE_ID = "io.github.musaautosmart-beep.apkscanner"
sys.path.insert(0, str(ROOT))


def make_icon():
    """Draw the app icon (keeps binary assets out of the repo)."""
    from PIL import Image, ImageDraw

    ASSETS.mkdir(parents=True, exist_ok=True)
    size = 1024
    s = size / 32
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((40, 40, size - 40, size - 40), radius=230, fill=(11, 18, 32, 255))
    shield = [(16, 5), (8, 8.5), (8, 14.5), (8.4, 18), (10, 21.4), (12.8, 24.2), (16, 25.5),
              (19.2, 24.2), (22, 21.4), (23.6, 18), (24, 14.5), (24, 8.5)]
    d.polygon([(x * s, y * s) for x, y in shield], fill=(34, 211, 238, 255))
    tick = [(12.5 * s, 15.5 * s), (15.1 * s, 18.1 * s), (19.7 * s, 13.3 * s)]
    d.line(tick, fill=(11, 18, 32, 255), width=int(2.2 * s), joint="curve")
    for x, y in (tick[0], tick[-1]):
        r = 1.1 * s
        d.ellipse((x - r, y - r, x + r, y + r), fill=(11, 18, 32, 255))
    png = ASSETS / "icon.png"
    img.save(png)
    img.save(ASSETS / "icon.ico", sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
    return png


def windows_version_file(version):
    """VERSIONINFO resource so Explorer shows product name, version and license."""
    parts = (version.split(".") + ["0", "0", "0"])[:4]
    nums = ", ".join(str(int("".join(c for c in p if c.isdigit()) or 0)) for p in parts)
    text = f"""VSVersionInfo(
  ffi=FixedFileInfo(filevers=({nums}), prodvers=({nums}), mask=0x3f, flags=0x0, OS=0x40004,
                    fileType=0x1, subtype=0x0, date=(0, 0)),
  kids=[
    StringFileInfo([StringTable('040904B0', [
      StringStruct('CompanyName', 'APK Security Scanner contributors'),
      StringStruct('FileDescription', '{NAME}'),
      StringStruct('FileVersion', '{version}'),
      StringStruct('InternalName', 'apk-security-scanner'),
      StringStruct('LegalCopyright', 'MIT License'),
      StringStruct('OriginalFilename', '{NAME}.exe'),
      StringStruct('ProductName', '{NAME}'),
      StringStruct('ProductVersion', '{version}')])]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)
"""
    path = Path(tempfile.gettempdir()) / "apkscan_version_info.txt"
    path.write_text(text, encoding="utf-8")
    return path


def pyinstaller(extra, workname):
    system = platform.system()
    sep = ";" if system == "Windows" else ":"
    args = [
        sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--windowed",
        "--name", NAME,
        "--add-data", f"{ROOT / 'webapp' / 'static'}{sep}webapp/static",
        "--paths", str(ROOT),
        "--hidden-import", "webapp.server",
        "--workpath", str(ROOT / "build" / workname),
        "--specpath", str(ROOT / "build" / workname),
        "--distpath", str(DIST / workname),
    ]
    for mod in ("tkinter", "matplotlib", "numpy", "playwright", "pytest", "PIL", "IPython"):
        args += ["--exclude-module", mod]
    args += extra + [str(ROOT / "desktop" / "main.py")]
    print("+", " ".join(args), flush=True)
    subprocess.run(args, check=True, cwd=ROOT)
    return DIST / workname


def build_macos(version):
    arch = platform.machine()                     # arm64 or x86_64
    label = "arm64" if arch == "arm64" else "x64"
    out = pyinstaller(["--icon", str(ASSETS / "icon.png"), "--osx-bundle-identifier", BUNDLE_ID], f"macos-{label}")
    app = out / f"{NAME}.app"

    import plistlib
    plist = app / "Contents" / "Info.plist"
    with open(plist, "rb") as f:
        info = plistlib.load(f)
    info.update({
        "CFBundleShortVersionString": version, "CFBundleVersion": version,
        "NSHighResolutionCapable": True, "LSMinimumSystemVersion": "11.0",
        "LSApplicationCategoryType": "public.app-category.developer-tools",
        "NSHumanReadableCopyright": "MIT License",
    })
    with open(plist, "wb") as f:
        plistlib.dump(info, f)

    # "-" = ad-hoc signature: required to launch on Apple Silicon, but it is NOT
    # a Developer ID signature, so Gatekeeper still asks the user to approve it.
    identity = os.environ.get("MACOS_SIGN_IDENTITY", "-")
    sign = ["codesign", "--force", "--deep", "--sign", identity]
    if identity != "-":
        sign += ["--options", "runtime", "--timestamp"]
    subprocess.run(sign + [str(app)], check=True)

    RELEASE.mkdir(parents=True, exist_ok=True)
    base = RELEASE / f"{FILE_BASE}-{version}-macos-{label}"
    Path(f"{base}.zip").unlink(missing_ok=True)
    subprocess.run(["ditto", "-c", "-k", "--sequesterRsrc", "--keepParent", str(app), f"{base}.zip"], check=True)

    # DMG with an Applications shortcut for drag-and-drop installation.
    stage = Path(tempfile.mkdtemp(prefix="apkscan_dmg_"))
    try:
        subprocess.run(["ditto", str(app), str(stage / app.name)], check=True)
        (stage / "Applications").symlink_to("/Applications")
        Path(f"{base}.dmg").unlink(missing_ok=True)
        subprocess.run(["hdiutil", "create", "-volname", f"{NAME} {version}", "-srcfolder", str(stage),
                        "-ov", "-format", "UDZO", "-fs", "HFS+", f"{base}.dmg"], check=True)
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    return [Path(f"{base}.dmg"), Path(f"{base}.zip")]


def build_windows(version):
    icon = ["--icon", str(ASSETS / "icon.ico"), "--version-file", str(windows_version_file(version))]
    RELEASE.mkdir(parents=True, exist_ok=True)
    outputs = []

    # Portable: one self-contained .exe, nothing to install.
    portable_dir = pyinstaller(icon + ["--onefile"], "windows-portable")
    portable = RELEASE / f"{FILE_BASE}-{version}-windows-x64-portable.exe"
    shutil.copy2(portable_dir / f"{NAME}.exe", portable)
    outputs.append(portable)

    # Installer: folder build (starts faster) wrapped by Inno Setup.
    folder = pyinstaller(icon, "windows-installer") / NAME
    iscc = shutil.which("iscc") or next(
        (p for p in (Path(os.environ.get("ProgramFiles(x86)", "")) / "Inno Setup 6" / "ISCC.exe",
                     Path(os.environ.get("ProgramFiles", "")) / "Inno Setup 6" / "ISCC.exe",
                     Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "Inno Setup 6" / "ISCC.exe")
         if p.is_file()), None)
    if iscc:
        subprocess.run([str(iscc), f"/DAppVersion={version}", f"/DSourceDir={folder}",
                        f"/DOutputDir={RELEASE}", f"/DIconFile={ASSETS / 'icon.ico'}",
                        f"/DLicenseFile={ROOT / 'LICENSE'}",
                        str(ROOT / "packaging" / "windows" / "installer.iss")], check=True)
        outputs.append(RELEASE / f"{FILE_BASE}-{version}-windows-x64-setup.exe")
    else:
        print("! Inno Setup (ISCC) not found: skipping the installer, portable .exe built.")
    return outputs


def build_linux(version):
    out = pyinstaller(["--onefile"], "linux")
    RELEASE.mkdir(parents=True, exist_ok=True)
    target = RELEASE / f"{FILE_BASE}-{version}-linux-x64"
    shutil.copy2(out / NAME, target)
    return [target]


def main():
    from apkscan import __version__ as version

    make_icon()
    system = platform.system()
    if system == "Darwin":
        outputs = build_macos(version)
    elif system == "Windows":
        outputs = build_windows(version)
    else:
        outputs = build_linux(version)
    print("\nBuilt:")
    for p in outputs:
        print(f"  {p}  ({p.stat().st_size / 1048576:.1f} MB)")


if __name__ == "__main__":
    main()
