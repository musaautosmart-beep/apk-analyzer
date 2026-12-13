"""
Build test APKs with the real Android toolchain (aapt2 + javac + d8 + apksigner).

    python tests/fixtures/make_fixtures.py

Produces:
    tests/fixtures/vulnerable.apk   - deliberately insecure app with fake secrets
    tests/fixtures/clean.apk        - hardened app with no secrets

Fake secrets are assembled by concatenation so this source file itself never
contains a complete key pattern (keeps GitHub secret scanning quiet).
They are NOT real credentials.

Requires ANDROID_HOME (or ~/Library/Android/sdk) with build-tools + a platform.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SDK = Path(os.environ.get("ANDROID_HOME") or Path.home() / "Library/Android/sdk")


def tool(name):
    bt = sorted((SDK / "build-tools").iterdir())[-1]
    return str(bt / name)


def platform_jar():
    for p in sorted((SDK / "platforms").iterdir(), reverse=True):
        if (p / "android.jar").exists() and "-" in p.name and p.name.split("-")[1].isdigit():
            return str(p / "android.jar")
    raise SystemExit("no android.jar found")


def run(*cmd):
    subprocess.run([str(c) for c in cmd], check=True)


def debug_keystore(work):
    ks = Path.home() / ".android/debug.keystore"
    if ks.exists():
        return ks, "android", "androiddebugkey"
    ks = work / "debug.keystore"
    run("keytool", "-genkeypair", "-keystore", ks, "-storepass", "android", "-keypass", "android",
        "-alias", "androiddebugkey", "-keyalg", "RSA", "-validity", "10000",
        "-dname", "CN=Android Debug,O=Android,C=US")
    return ks, "android", "androiddebugkey"


# --- fake secrets (assembled at runtime) -----------------------------------
AWS = "AK" + "IA" + "Q3EGRZ7TQ5UVWX2Y"
STRIPE = "sk_" + "live_" + "51Hq8ZtKx9mNb2Vc7LpQwErTy"
GOOGLE = "AI" + "za" + "SyD3x9Kq2mVn8bL4pRt7wYz1cF6gH0jE5uA"
SB_SERVICE = (
    "ey" + "JhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "ey" + "Jpc3MiOiJzdXBhYmFzZSIsInJlZiI6InF3ZXJ0eXVpb3Bhc2RmZ2hqa2x6Iiwicm9sZSI6InNlcnZpY2Vfcm9sZSIsImlhdCI6MTcwMDAwMDAwMCwiZXhwIjoyMDAwMDAwMDAwfQ."
    "Zk3pQ9vL2mX8nB4cR7tY1wE6sA0dF5gH3jK9lP2oI8u"
)
SG = "SG." + "Kx7bQ2mVn9pLr4tYw8zC1d" + "." + "Fh3jK6lP0oI9uY5tR2eW7qA4sD8fG1hJ3kL6zX9cV2b"


MANIFEST_VULN = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.leaky" android:versionCode="7" android:versionName="1.2.3">
  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="27"/>
  <uses-permission android:name="android.permission.INTERNET"/>
  <uses-permission android:name="android.permission.READ_SMS"/>
  <uses-permission android:name="android.permission.CAMERA"/>
  <application android:label="Leaky" android:debuggable="true" android:allowBackup="true"
      android:usesCleartextTraffic="true" android:networkSecurityConfig="@xml/network_security_config">
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/>
      </intent-filter>
    </activity>
    <activity android:name=".ResetPasswordActivity">
      <intent-filter>
        <action android:name="android.intent.action.VIEW"/>
        <category android:name="android.intent.category.DEFAULT"/>
        <category android:name="android.intent.category.BROWSABLE"/>
        <data android:scheme="https" android:host="leaky.example.com"/>
      </intent-filter>
    </activity>
    <service android:name=".SyncService" android:exported="true"/>
    <provider android:name=".UserProvider" android:authorities="com.example.leaky.users"
        android:exported="true"/>
  </application>
</manifest>
"""

MANIFEST_CLEAN = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.safe" android:versionCode="1" android:versionName="1.0">
  <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="34"/>
  <uses-permission android:name="android.permission.INTERNET"/>
  <application android:label="Safe" android:allowBackup="false" android:usesCleartextTraffic="false">
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/>
      </intent-filter>
    </activity>
    <service android:name=".SyncService" android:exported="false"/>
  </application>
</manifest>
"""

NSC_VULN = """<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
  <base-config cleartextTrafficPermitted="true">
    <trust-anchors>
      <certificates src="system"/>
      <certificates src="user"/>
    </trust-anchors>
  </base-config>
  <domain-config cleartextTrafficPermitted="true">
    <domain includeSubdomains="true">api.leaky.example</domain>
  </domain-config>
</network-security-config>
"""


def strings_xml(extra=""):
    return f"""<?xml version="1.0" encoding="utf-8"?>
<resources>
  <string name="app_name">App</string>
  {extra}
</resources>
"""


JAVA_VULN = f"""
package com.example.leaky;
public class Config {{
    public static final String AWS_KEY = "{AWS}";
    public static final String STRIPE = "{STRIPE}";
    public static final String SUPABASE = "{SB_SERVICE}";
    public static final String API = "http://api.leaky-backend.net/v1/login";
    public static final String DEV = "http://192.168.1.44:8080";
    public static final String CIPHER = "AES/ECB/PKCS5Padding";
}}
"""

JAVA_CLEAN = """
package com.example.safe;
public class Config {
    public static final String API = "https://api.safe-backend.net/v1";
}
"""


def build(name, manifest, java, strings_extra="", nsc=None, assets=None, raw_files=None):
    work = Path(tempfile.mkdtemp(prefix="apkfix_"))
    try:
        res = work / "res"
        (res / "values").mkdir(parents=True)
        (res / "values/strings.xml").write_text(strings_xml(strings_extra))
        if nsc:
            (res / "xml").mkdir()
            (res / "xml/network_security_config.xml").write_text(nsc)
        (work / "AndroidManifest.xml").write_text(manifest)

        compiled = work / "compiled.zip"
        run(tool("aapt2"), "compile", "--dir", res, "-o", compiled)
        unsigned = work / "unsigned.apk"
        cmd = [tool("aapt2"), "link", "-I", platform_jar(), "--manifest", work / "AndroidManifest.xml",
               "-o", unsigned, compiled]
        if assets:
            adir = work / "assets"
            for rel, content in assets.items():
                p = adir / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content)
            cmd += ["-A", adir]
        run(*cmd)

        pkg = manifest.split('package="')[1].split('"')[0]
        src = work / "src" / pkg.replace(".", "/")
        src.mkdir(parents=True)
        (src / "Config.java").write_text(java)
        classes = work / "classes"
        run("javac", "--release", "8", "-d", classes, src / "Config.java")
        dexdir = work / "dex"
        dexdir.mkdir()
        run(tool("d8"), "--output", dexdir, *classes.rglob("*.class"))
        with zipfile.ZipFile(unsigned, "a") as z:
            z.write(dexdir / "classes.dex", "classes.dex")
            # aapt2 drops hidden files such as .env, so add raw entries directly.
            for arcname, content in (raw_files or {}).items():
                z.writestr(arcname, content)

        aligned = work / "aligned.apk"
        run(tool("zipalign"), "-f", "4", unsigned, aligned)
        ks, pw, alias = debug_keystore(work)
        out = HERE / f"{name}.apk"
        run(tool("apksigner"), "sign", "--ks", ks, "--ks-pass", f"pass:{pw}", "--ks-key-alias", alias,
            "--min-sdk-version", "21", "--out", out, aligned)
        sig = out.with_suffix(".apk.idsig")
        if sig.exists():
            sig.unlink()
        print("built", out)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main():
    if not (SDK / "build-tools").exists():
        sys.exit(f"Android SDK not found at {SDK}")
    build(
        "vulnerable", MANIFEST_VULN, JAVA_VULN,
        strings_extra=(f'<string name="google_api_key">{GOOGLE}</string>\n'
                       '<string name="firebase_database_url">https://leaky-app-default-rtdb.firebaseio.com</string>'),
        nsc=NSC_VULN,
        assets={
            "config.json": '{"db_password": "Pr0d-Passw0rd!x", "env": "prod"}\n',
        },
        raw_files={
            "assets/flutter_assets/.env":
                f"API_URL=https://api.leaky.example\nSENDGRID_API_KEY={SG}\nADMIN_PASSWORD=Hunter2Xq9Lm\n",
        },
    )
    build("clean", MANIFEST_CLEAN, JAVA_CLEAN)


if __name__ == "__main__":
    main()
