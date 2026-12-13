"""
APK security scanner.

    from apkscan import scan_apk
    report = scan_apk("app.apk")

The scanner never extracts files to disk and never executes anything
from the APK. Every entry is read from the ZIP in memory, with size
limits to defend against zip bombs (important for the public web app).
"""

import hashlib
import io
import re
import struct
import time
import zipfile
from dataclasses import dataclass, field, asdict
from pathlib import Path

from . import __version__
from .axml import AXMLError, axml_strings, arsc_strings, is_axml, parse_axml
from .binstrings import dex_strings, printable_strings
from .rules import (
    CODE_HINTS, CRITICAL, DANGEROUS_PERMISSIONS, FIREBASE_DB_RE, HIGH,
    HIGH_RISK_PERMISSIONS, HTTP_ALLOWLIST, HTTP_URL_RE, INFO, LOW, MEDIUM,
    PRIVATE_IP_RE, SECRET_RULES, SENSITIVE_FILES, SEVERITY_ORDER, SUPABASE_RE,
    mask_secret,
)

# ---------------------------------------------------------------- limits
MAX_ENTRIES = 60_000
MAX_ENTRY_BYTES = 80 * 1024 * 1024          # skip single entries larger than this
MAX_TOTAL_BYTES = 1_500 * 1024 * 1024       # stop reading after this much data
MAX_RATIO = 250                             # compression ratio considered a bomb
MAX_NESTED_APKS = 12
MIN_SCAN_STRING = 20                        # shortest string worth regex-scanning in binaries

SEVERITY_PENALTY = {CRITICAL: 35, HIGH: 15, MEDIUM: 6, LOW: 2, INFO: 0}


class ScanError(Exception):
    pass


@dataclass
class Finding:
    id: str
    severity: str
    category: str
    title: str
    description: str
    recommendation: str = ""
    evidence: list = field(default_factory=list)   # [{"location":..., "value":...}]

    def add_evidence(self, location, value="", limit=15):
        item = {"location": location, "value": value}
        if item not in self.evidence and len(self.evidence) < limit:
            self.evidence.append(item)


class _Findings:
    """Collects findings, merging repeats of the same issue."""

    def __init__(self):
        self.items = {}

    def add(self, key, **kwargs):
        if key not in self.items:
            self.items[key] = Finding(**kwargs)
        return self.items[key]

    def sorted(self):
        return sorted(
            self.items.values(),
            key=lambda f: (SEVERITY_ORDER.index(f.severity), f.category, f.title),
        )


# ======================================================================
# public API
# ======================================================================

class _Progress:
    """Calls progress(message, fraction) with fraction in 0..1, throttled."""

    def __init__(self, callback):
        self.callback = callback
        self.message = ""
        self.fraction = 0.0
        self.reported = -1.0
        self.lo, self.hi = 0.0, 1.0

    def __call__(self, message=None, fraction=None):
        changed = bool(message) and message != self.message
        if message:
            self.message = message
        if fraction is not None:
            self.fraction = max(self.fraction, min(1.0, fraction))
        if self.callback and (changed or self.fraction - self.reported >= 0.01):
            self.reported = self.fraction
            self.callback(self.message, round(self.fraction, 3))

    def span(self, lo, hi):
        self.lo, self.hi = lo, hi
        self(None, lo)

    def within(self, fraction):
        self(None, self.lo + (self.hi - self.lo) * fraction)


def scan_apk(path, progress=None):
    """
    Scan an APK / XAPK / APKS / AAB file and return a JSON-serialisable
    report dict. `progress(message, fraction)` is called with status updates
    (fraction goes from 0.0 to 1.0).
    """
    path = Path(path)
    started = time.time()
    say = _Progress(progress)

    if not path.is_file():
        raise ScanError(f"File not found: {path}")
    if not zipfile.is_zipfile(path):
        raise ScanError("This file is not a valid APK (APK files are ZIP archives).")

    say("Hashing file", 0.0)
    digest = _hashes(path)

    ctx = _Context()
    with open(path, "rb") as fh:
        say("Reading archive", 0.04)
        try:
            zf = zipfile.ZipFile(fh)
        except zipfile.BadZipFile as e:
            raise ScanError(f"Corrupted archive: {e}") from e

        names = set(zf.namelist())
        if "AndroidManifest.xml" in names:
            ctx.container = "apk"
            say.span(0.05, 0.95)
            _scan_package(zf, "", ctx, say)
            say("Checking signature", 0.96)
            _check_signing(fh, zf, ctx)
        elif "base/manifest/AndroidManifest.xml" in names:
            ctx.container = "aab"
            ctx.notes.append(
                "Android App Bundle (.aab): the manifest is protobuf-encoded, "
                "so manifest checks are skipped. Upload a built APK for a full scan."
            )
            say.span(0.05, 0.95)
            _scan_package(zf, "", ctx, say)
        else:
            nested = [n for n in zf.namelist() if n.lower().endswith(".apk")]
            if not nested:
                raise ScanError(
                    "No AndroidManifest.xml or nested APKs found. Is this an Android app?"
                )
            ctx.container = "bundle"
            # base.apk first so app metadata comes from it.
            nested.sort(key=lambda n: (0 if "base" in n.lower() else 1, n))
            nested = nested[:MAX_NESTED_APKS]
            for index, name in enumerate(nested):
                say.span(0.05 + 0.85 * index / len(nested), 0.05 + 0.85 * (index + 1) / len(nested))
                info = zf.getinfo(name)
                if not ctx.allow(info):
                    continue
                say(f"Opening {name}")
                data = zf.read(info)
                try:
                    inner = zipfile.ZipFile(io.BytesIO(data))
                except zipfile.BadZipFile:
                    continue
                _scan_package(inner, name + "!/", ctx, say)
                _check_signing(io.BytesIO(data), inner, ctx, prefix=name)
            # Also scan loose files in the bundle (icons, manifest.json...).
            say.span(0.9, 0.95)
            _scan_entries(zf, "", ctx, say, skip_apks=True)

    say("Checking code patterns", 0.97)
    _post_checks(ctx)
    report = _build_report(path, digest, ctx, time.time() - started)
    say("Done", 1.0)
    return report


# ======================================================================
# internals
# ======================================================================

class _Context:
    def __init__(self):
        self.findings = _Findings()
        self.container = "apk"
        self.app = {}
        self.manifest_parsed = False
        self.frameworks = set()
        self.permissions = []
        self.stats = {"files": 0, "dex_files": 0, "native_libs": 0,
                      "strings_scanned": 0, "skipped_large": 0}
        self.bytes_read = 0
        self.notes = []
        self.http_urls = {}
        self.private_ips = {}
        self.seen_secrets = set()
        self.dex_text = []
        self.cleartext_allowed = None
        self.has_nsc_file = False
        self.signing = {}

    def allow(self, info):
        if info.file_size > MAX_ENTRY_BYTES:
            self.stats["skipped_large"] += 1
            self.notes.append(f"Skipped {info.filename}: larger than {MAX_ENTRY_BYTES // 1048576} MB.")
            return False
        if info.compress_size and info.file_size / max(1, info.compress_size) > MAX_RATIO \
                and info.file_size > 10 * 1024 * 1024:
            self.notes.append(f"Skipped {info.filename}: suspicious compression ratio.")
            return False
        if self.bytes_read + info.file_size > MAX_TOTAL_BYTES:
            if "size budget" not in " ".join(self.notes):
                self.notes.append("Scan size budget reached; some files were not scanned.")
            return False
        self.bytes_read += info.file_size
        return True


def _hashes(path):
    sha256 = hashlib.sha256()
    sha1 = hashlib.sha1()
    md5 = hashlib.md5()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            sha256.update(chunk)
            sha1.update(chunk)
            md5.update(chunk)
    return {"sha256": sha256.hexdigest(), "sha1": sha1.hexdigest(), "md5": md5.hexdigest()}


def _safe_read(zf, info, ctx):
    if not ctx.allow(info):
        return None
    try:
        with zf.open(info) as f:
            return f.read(MAX_ENTRY_BYTES + 1)[:MAX_ENTRY_BYTES]
    except Exception:
        return None


# ------------------------------------------------------------- package

def _scan_package(zf, prefix, ctx, say):
    names = set(zf.namelist())
    if not ctx.manifest_parsed and "AndroidManifest.xml" in names:
        say("Analyzing AndroidManifest.xml")
        data = _safe_read(zf, zf.getinfo("AndroidManifest.xml"), ctx)
        if data:
            try:
                _analyze_manifest(parse_axml(data), ctx, prefix + "AndroidManifest.xml")
                ctx.manifest_parsed = True
            except (AXMLError, struct.error, IndexError) as e:
                ctx.notes.append(f"Could not parse AndroidManifest.xml: {e}")
    _detect_frameworks(names, ctx)
    _scan_entries(zf, prefix, ctx, say)


def _detect_frameworks(names, ctx):
    lower = [n.lower() for n in names]

    def any_has(s):
        return any(s in n for n in lower)

    if any_has("libflutter.so") or any_has("flutter_assets/"):
        ctx.frameworks.add("Flutter")
    if any_has("libreactnativejni.so") or any_has("index.android.bundle") or any_has("libhermes.so"):
        ctx.frameworks.add("React Native")
    if any_has("libmonodroid.so") or any_has("assemblies/") or any_has("libxamarin"):
        ctx.frameworks.add("Xamarin / .NET MAUI")
    if any_has("libunity.so"):
        ctx.frameworks.add("Unity")
    if any_has("assets/www/") or any_has("capacitor.config.json") or any_has("assets/public/cordova"):
        ctx.frameworks.add("Cordova / Ionic / Capacitor")
    if any_has("libil2cpp.so"):
        ctx.frameworks.add("Unity (IL2CPP)")
    if any_has("kotlin/") or any_has(".kotlin_module") or any_has("kotlin-tooling"):
        ctx.frameworks.add("Kotlin")


def _scan_entries(zf, prefix, ctx, say, skip_apks=False):
    infos = zf.infolist()
    if len(infos) > MAX_ENTRIES:
        ctx.notes.append(f"Archive has {len(infos)} entries; only the first {MAX_ENTRIES} were scanned.")
        infos = infos[:MAX_ENTRIES]

    total = sum(i.file_size for i in infos) or 1
    done = 0
    for info in infos:
        done += info.file_size
        if info.is_dir():
            continue
        try:
            _scan_entry(zf, info, prefix, ctx, say, skip_apks)
            say.within(done / total)
        except Exception as e:  # one corrupt entry must not abort the scan
            ctx.notes.append(f"Could not analyze {prefix}{info.filename}: {type(e).__name__}")


def _scan_entry(zf, info, prefix, ctx, say, skip_apks):
    name = info.filename
    low = name.lower()
    loc = prefix + name
    if skip_apks and low.endswith(".apk"):
        return
    ctx.stats["files"] += 1

    _check_sensitive_path(low, loc, info.file_size, ctx)

    if low == "assets/flutter_assets/kernel_blob.bin":
        ctx.findings.add(
            "flutter_debug", id="flutter_debug_build", severity=HIGH, category="Build",
            title="Flutter debug build",
            description="kernel_blob.bin is present, meaning this is a Flutter DEBUG build. "
                        "Debug builds contain your Dart code in an easily decompiled form, "
                        "run slower and enable debugging features.",
            recommendation="Publish only release builds: flutter build apk --release (or appbundle).",
        ).add_evidence(loc)

    if low.endswith(".dex"):
        data = _safe_read(zf, info, ctx)
        if data:
            say(f"Scanning {name}")
            ctx.stats["dex_files"] += 1
            strings = dex_strings(data)
            ctx.dex_text.append("\n".join(s for s in strings if 4 < len(s) < 300))
            _scan_strings(strings, loc, ctx, binary=True)
        return

    if low == "resources.arsc":
        data = _safe_read(zf, info, ctx)
        if data:
            say("Scanning resources")
            try:
                _scan_strings(arsc_strings(data), loc, ctx, binary=False, resource=True)
            except (AXMLError, struct.error, IndexError):
                _scan_strings(printable_strings(data), loc, ctx, binary=True)
        return

    if low.endswith(".so"):
        ctx.stats["native_libs"] += 1
        data = _safe_read(zf, info, ctx)
        if data:
            say(f"Scanning {name}")
            _scan_strings(printable_strings(data), loc, ctx, binary=True)
        return

    if low.endswith(".apk"):
        return  # nested apks handled by caller

    if info.file_size > 25 * 1024 * 1024 or _is_media(low):
        return

    data = _safe_read(zf, info, ctx)
    if not data:
        return

    if low.endswith(".xml") and is_axml(data):
        if low.startswith("res/") or "/res/" in low:
            _check_network_security_config(data, loc, ctx)
        try:
            _scan_strings(axml_strings(data), loc, ctx, binary=False, resource=True)
        except (AXMLError, struct.error, IndexError):
            pass
        return

    if _looks_like_text(data):
        text = data.decode("utf-8", errors="replace")
        _scan_text(text, loc, ctx, text_file=True)
    elif info.file_size < 8 * 1024 * 1024:
        _scan_strings(printable_strings(data), loc, ctx, binary=True)


_MEDIA_EXT = (".png", ".jpg", ".jpeg", ".webp", ".gif", ".mp3", ".mp4", ".ogg",
              ".wav", ".ttf", ".otf", ".woff", ".woff2", ".m4a", ".aac", ".9.png",
              ".avif", ".heic", ".flac", ".mkv", ".webm")


def _is_media(low):
    return low.endswith(_MEDIA_EXT)


def _looks_like_text(data):
    sample = data[:8192]
    if not sample or b"\x00" in sample:
        return False
    try:
        sample.decode("utf-8")
        return True
    except UnicodeDecodeError as e:
        # a multi-byte character cut at the sample boundary is fine
        if e.start >= len(sample) - 4:
            return True
    printable = sum(32 <= b <= 126 or b in (9, 10, 13) for b in sample)
    return printable / len(sample) > 0.85


# ------------------------------------------------------------- secrets

def _scan_strings(strings, loc, ctx, binary, resource=False):
    ctx.stats["strings_scanned"] += len(strings)
    if binary:
        candidates = [s for s in strings if len(s) >= MIN_SCAN_STRING and not (s[0] == "L" and s[-1] == ";")]
    else:
        candidates = [s for s in strings if len(s) >= 8]
    if candidates:
        _scan_text("\n".join(candidates), loc, ctx, text_file=False)


def _scan_text(text, loc, ctx, text_file):
    for rule in SECRET_RULES:
        if rule.text_only and not text_file:
            continue
        for m in rule.regex.finditer(text):
            value = m.group(rule.group) if rule.group else m.group(0)
            severity = rule.severity
            note = ""
            if rule.validator:
                verdict = rule.validator(value)
                if verdict is None:
                    continue
                if isinstance(verdict, tuple):
                    severity, note = verdict
            # A Google key already reported as a Gemini key: skip the generic one.
            key = (rule.id, value)
            if rule.id == "google_api_key" and ("google_ai_key_context", value) in ctx.seen_secrets:
                continue
            ctx.seen_secrets.add(key)

            fid = f"secret:{rule.id}:{severity}"
            f = ctx.findings.add(
                fid, id=rule.id, severity=severity, category="Secrets",
                title=rule.title,
                description=rule.description + (" " + note if note else ""),
                recommendation=rule.recommendation,
            )
            f.add_evidence(loc, mask_secret(value))

    for m in FIREBASE_DB_RE.finditer(text):
        ctx.findings.add(
            "firebase_db", id="firebase_database", severity=INFO, category="Backend",
            title="Firebase Realtime Database URL",
            description="The app talks to a Firebase Realtime Database. If its security "
                        "rules allow public read/write, anyone can dump or modify your data.",
            recommendation="Open Firebase Console > Realtime Database > Rules and make sure "
                           "reads/writes require authentication (never \".read\": true).",
        ).add_evidence(loc, m.group(0))

    for m in SUPABASE_RE.finditer(text):
        ctx.findings.add(
            "supabase", id="supabase_project", severity=INFO, category="Backend",
            title="Supabase project URL",
            description="The app uses Supabase. Its anon key is public by design, so your "
                        "data is protected only by Row Level Security policies.",
            recommendation="Enable RLS on every table and test policies as an anonymous user.",
        ).add_evidence(loc, m.group(0))

    for m in HTTP_URL_RE.finditer(text):
        url = m.group(0).rstrip(".,;)")
        if any(a in url for a in HTTP_ALLOWLIST) or len(ctx.http_urls) > 500:
            continue
        ctx.http_urls.setdefault(url, loc)

    for m in PRIVATE_IP_RE.finditer(text):
        ip = m.group(0)
        if len(ctx.private_ips) < 100:
            ctx.private_ips.setdefault(ip, loc)


def _check_sensitive_path(low, loc, size, ctx):
    for regex, severity, title, desc in SENSITIVE_FILES:
        if regex.search(low):
            # Bundled SQLite DBs and .pem certs are common and often benign.
            ctx.findings.add(
                f"file:{title}", id="sensitive_file", severity=severity, category="Sensitive files",
                title=title, description=desc,
                recommendation="Remove the file from the build (check assets/, res/raw/ and "
                               "packaging rules) unless it is intentionally public.",
            ).add_evidence(loc, f"{size:,} bytes")
            return


# ------------------------------------------------------------- manifest

def _bool(v):
    if isinstance(v, bool):
        return v
    if isinstance(v, str):
        if v.lower() in ("true", "1"):
            return True
        if v.lower() in ("false", "0"):
            return False
    if isinstance(v, int):
        return v != 0
    return None


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _analyze_manifest(root, ctx, loc):
    F = ctx.findings
    pkg = root.get("package", "") or ""
    app = {"package": pkg,
           "version_name": str(root.get("versionName", "") or ""),
           "version_code": root.get("versionCode")}

    sdk = next(iter(root.find_all("uses-sdk")), None)
    min_sdk = _int(sdk.get("minSdkVersion")) if sdk else None
    target_sdk = _int(sdk.get("targetSdkVersion")) if sdk else None
    if target_sdk is None:
        target_sdk = min_sdk
    app["min_sdk"] = min_sdk
    app["target_sdk"] = target_sdk

    application = next(iter(root.find_all("application")), None)
    if application is not None:
        label = application.get("label")
        if isinstance(label, str) and not label.startswith("@"):
            app["label"] = label
    ctx.app = app

    # ---- permissions
    perms = []
    for tag in ("uses-permission", "uses-permission-sdk-23"):
        for el in root.find_all(tag):
            name = el.get("name")
            if isinstance(name, str) and name:
                perms.append(name)
    ctx.permissions = sorted(set(perms))

    risky = []
    sensitive = []
    for p in ctx.permissions:
        short = p.rsplit(".", 1)[-1]
        if not p.startswith("android.permission."):
            continue
        if short in HIGH_RISK_PERMISSIONS:
            risky.append((p, DANGEROUS_PERMISSIONS.get(short, "")))
        elif short in DANGEROUS_PERMISSIONS:
            sensitive.append((p, DANGEROUS_PERMISSIONS[short]))
    if risky:
        f = F.add("perm:risky", id="high_risk_permissions", severity=MEDIUM, category="Permissions",
                  title="High-risk permissions requested",
                  description="These permissions get extra scrutiny from Google Play and users. "
                              "Each one increases the impact if your app is compromised.",
                  recommendation="Remove any permission the app does not strictly need, and "
                                 "fill in Play Console declarations for the rest.")
        for p, why in risky:
            f.add_evidence(p, why, limit=50)
    if sensitive:
        f = F.add("perm:sensitive", id="dangerous_permissions", severity=INFO, category="Permissions",
                  title="Sensitive (runtime) permissions requested",
                  description="The app can access personal data covered by these permissions.",
                  recommendation="Request each permission only when the feature is used and "
                                 "explain why to the user.")
        for p, why in sensitive:
            f.add_evidence(p, why, limit=50)

    if application is None:
        return

    # ---- application flags
    if _bool(application.get("debuggable")) is True:
        F.add("debuggable", id="debuggable", severity=HIGH, category="Configuration",
              title="App is debuggable",
              description="android:debuggable=\"true\" lets anyone with USB access attach a "
                          "debugger, read the app's private data (run-as) and alter its behavior.",
              recommendation="Build the release variant; never set debuggable=true in release.",
              evidence=[{"location": loc, "value": 'android:debuggable="true"'}])

    if _bool(application.get("testOnly")) is True:
        F.add("testonly", id="test_only", severity=MEDIUM, category="Configuration",
              title="App is marked testOnly",
              description="android:testOnly=\"true\" indicates a development build.",
              recommendation="Publish a release build generated by Gradle (not from the IDE run button).",
              evidence=[{"location": loc, "value": 'android:testOnly="true"'}])

    backup = _bool(application.get("allowBackup"))
    has_rules = application.get("fullBackupContent") or application.get("dataExtractionRules")
    if backup is not False and not has_rules:
        F.add("backup", id="allow_backup", severity=LOW, category="Data storage",
              title="App data can be backed up",
              description=("android:allowBackup is " + ("set to true" if backup else "not set (defaults to true)") +
                           " without backup rules. App data, including tokens stored in "
                           "SharedPreferences or databases, may be copied into device/cloud "
                           "backups and restored elsewhere."),
              recommendation="Set android:allowBackup=\"false\", or add dataExtractionRules / "
                             "fullBackupContent that exclude tokens and sensitive files.",
              evidence=[{"location": loc, "value": 'android:allowBackup="true"' if backup else "android:allowBackup not set"}])

    cleartext = _bool(application.get("usesCleartextTraffic"))
    nsc = application.get("networkSecurityConfig")
    if cleartext is True:
        ctx.cleartext_allowed = True
        F.add("cleartext", id="cleartext_traffic", severity=MEDIUM, category="Network",
              title="Cleartext (HTTP) traffic allowed",
              description="android:usesCleartextTraffic=\"true\" allows unencrypted HTTP. "
                          "Anyone on the same Wi-Fi can read or modify that traffic.",
              recommendation="Use HTTPS everywhere and remove usesCleartextTraffic, or limit "
                             "cleartext to specific debug domains with a network security config.",
              evidence=[{"location": loc, "value": 'android:usesCleartextTraffic="true"'}])
    elif cleartext is None and not nsc and target_sdk is not None and target_sdk < 28:
        ctx.cleartext_allowed = True
        F.add("cleartext_default", id="cleartext_default", severity=LOW, category="Network",
              title="Cleartext traffic allowed by default",
              description=f"targetSdkVersion {target_sdk} (< 28) allows HTTP traffic by default.",
              recommendation="Raise targetSdkVersion and use HTTPS.",
              evidence=[{"location": loc, "value": f"targetSdkVersion={target_sdk}"}])
    elif cleartext is False:
        ctx.cleartext_allowed = False

    if target_sdk is not None and target_sdk < 30:
        F.add("target_sdk", id="old_target_sdk", severity=MEDIUM if target_sdk < 26 else LOW,
              category="Configuration",
              title=f"Outdated targetSdkVersion ({target_sdk})",
              description="Old target SDKs opt out of modern Android security protections "
                          "(scoped storage, package visibility, safer defaults). Google Play "
                          "also rejects updates with outdated targets.",
              recommendation="Target the latest Android API level required by Google Play.",
              evidence=[{"location": loc, "value": f"targetSdkVersion={target_sdk}"}])

    # ---- components
    exposed = {"activity": [], "service": [], "receiver": [], "provider": []}
    deep_links = []
    for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
        for el in application.find_all(tag):
            name = _full_name(el.get("name") or el.get("targetActivity") or "?", pkg)
            filters = el.find_all("intent-filter")
            exported = _bool(el.get("exported"))
            if exported is None:
                if tag == "provider":
                    exported = target_sdk is not None and target_sdk < 17
                else:
                    exported = bool(filters)
            if tag in ("activity", "activity-alias"):
                deep_links.extend(_deep_links(filters, name))
            if not exported:
                continue
            if tag == "provider":
                guarded = el.get("permission") or (el.get("readPermission") and el.get("writePermission"))
            else:
                guarded = el.get("permission")
            if guarded:
                continue
            if tag in ("activity", "activity-alias") and _is_launcher(filters):
                continue
            exposed["activity" if tag == "activity-alias" else tag].append(name)

    meta = {
        "provider": (HIGH, "Exported content providers without permission",
                     "Other apps on the device can query or modify data exposed by these providers."),
        "service": (MEDIUM, "Exported services without permission",
                    "Any app on the device can start or bind to these services."),
        "receiver": (LOW, "Exported broadcast receivers without permission",
                     "Any app can send broadcasts to these receivers. Validate all incoming "
                     "intent data."),
        "activity": (LOW, "Exported activities without permission",
                     "Any app can launch these screens directly, possibly bypassing login "
                     "flows or passing malicious intent extras."),
    }
    for kind, names in exposed.items():
        if not names:
            continue
        sev, title, desc = meta[kind]
        f = F.add(f"exported:{kind}", id=f"exported_{kind}", severity=sev, category="Components",
                  title=title, description=desc,
                  recommendation="Set android:exported=\"false\" unless the component must be "
                                 "reachable by other apps; otherwise protect it with a "
                                 "signature-level permission and validate every input.")
        for n in names:
            f.add_evidence(n, kind, limit=40)

    unverified = [d for d in deep_links if d["scheme"] in ("http", "https") and not d["verified"]]
    custom = [d for d in deep_links if d["scheme"] not in ("http", "https")]
    if unverified:
        f = F.add("deeplink_unverified", id="unverified_app_links", severity=LOW, category="Components",
                  title="Web links without autoVerify",
                  description="These http(s) deep links are not verified App Links, so another "
                              "app can register the same links and intercept them (e.g. "
                              "password-reset or OAuth redirects).",
                  recommendation="Add android:autoVerify=\"true\" and publish assetlinks.json "
                                 "on your domain.")
        for d in unverified:
            f.add_evidence(d["activity"], f'{d["scheme"]}://{d["host"]}', limit=30)
    if custom:
        f = F.add("deeplink_custom", id="custom_schemes", severity=INFO, category="Components",
                  title="Custom URL schemes",
                  description="Custom schemes can be claimed by any app. Never pass secrets "
                              "(OAuth codes, tokens) through them without PKCE.",
                  recommendation="Prefer verified https App Links for auth redirects.")
        for d in custom:
            f.add_evidence(d["activity"], f'{d["scheme"]}://{d["host"]}', limit=30)


def _full_name(name, pkg):
    name = str(name)
    if name.startswith("."):
        return pkg + name
    if "." not in name and pkg:
        return pkg + "." + name
    return name


def _is_launcher(filters):
    for flt in filters:
        actions = {a.get("name") for a in flt.find_all("action")}
        cats = {c.get("name") for c in flt.find_all("category")}
        if "android.intent.action.MAIN" in actions and (
                "android.intent.category.LAUNCHER" in cats or "android.intent.category.LEANBACK_LAUNCHER" in cats):
            return True
    return False


def _deep_links(filters, activity):
    out = []
    for flt in filters:
        cats = {c.get("name") for c in flt.find_all("category")}
        if "android.intent.category.BROWSABLE" not in cats:
            continue
        verified = _bool(flt.get("autoVerify")) is True
        schemes = [d.get("scheme") for d in flt.find_all("data") if d.get("scheme")]
        hosts = [d.get("host") for d in flt.find_all("data") if d.get("host")] or ["*"]
        for s in schemes:
            for h in hosts:
                out.append({"activity": activity, "scheme": str(s), "host": str(h), "verified": verified})
    return out


def _check_network_security_config(data, loc, ctx):
    try:
        root = parse_axml(data)
    except (AXMLError, struct.error, IndexError):
        return
    if root.tag != "network-security-config":
        return
    ctx.has_nsc_file = True
    F = ctx.findings

    for base in root.find_all("base-config"):
        if _bool(base.get("cleartextTrafficPermitted")) is True:
            ctx.cleartext_allowed = True
            F.add("nsc_cleartext", id="nsc_cleartext", severity=MEDIUM, category="Network",
                  title="Network security config allows cleartext globally",
                  description="base-config cleartextTrafficPermitted=\"true\" allows HTTP to any host.",
                  recommendation="Set cleartextTrafficPermitted=\"false\" in base-config.",
                  ).add_evidence(loc)
        if _trusts_user_cas(base):
            F.add("nsc_user_ca", id="nsc_user_certs", severity=MEDIUM, category="Network",
                  title="App trusts user-installed certificates",
                  description="The network security config trusts user-added CAs in release "
                              "builds, so anyone who installs a proxy certificate can intercept "
                              "and read all HTTPS traffic.",
                  recommendation="Trust user CAs only inside <debug-overrides>.",
                  ).add_evidence(loc, "base-config")

    for dom in root.iter("domain-config"):
        domains = ", ".join(d.text.strip() for d in dom.find_all("domain") if d.text.strip()) or "?"
        if _bool(dom.get("cleartextTrafficPermitted")) is True:
            F.add("nsc_domain_cleartext", id="nsc_domain_cleartext", severity=LOW, category="Network",
                  title="Cleartext allowed for specific domains",
                  description="HTTP is permitted for these domains; traffic to them is unencrypted.",
                  recommendation="Serve these domains over HTTPS.",
                  ).add_evidence(loc, domains)
        if _trusts_user_cas(dom):
            F.add("nsc_user_ca", id="nsc_user_certs", severity=MEDIUM, category="Network",
                  title="App trusts user-installed certificates",
                  description="The network security config trusts user-added CAs in release "
                              "builds, so anyone who installs a proxy certificate can intercept "
                              "and read HTTPS traffic.",
                  recommendation="Trust user CAs only inside <debug-overrides>.",
                  ).add_evidence(loc, domains)
        if dom.find_all("pin-set"):
            ctx.notes.append("Certificate pinning is configured (good).")


def _trusts_user_cas(el):
    for anchors in el.find_all("trust-anchors"):
        for cert in anchors.find_all("certificates"):
            if str(cert.get("src", "")).lower() == "user":
                return True
    return False


# ------------------------------------------------------------- signing

def _check_signing(fh, zf, ctx, prefix=""):
    names = zf.namelist()
    v1_files = [n for n in names if re.match(r"META-INF/[^/]+\.(RSA|DSA|EC)$", n, re.I)]
    block = _read_signing_block(fh)
    schemes = []
    if v1_files:
        schemes.append("v1")
    if block is not None:
        ids = _signing_block_ids(block)
        if 0x7109871A in ids:
            schemes.append("v2")
        if 0xF05368C0 in ids:
            schemes.append("v3")
        if 0x1B93AD61 in ids:
            schemes.append("v3.1")
    if not ctx.signing:
        ctx.signing = {"schemes": schemes}

    cert_blobs = [block or b""]
    for n in v1_files[:3]:
        try:
            cert_blobs.append(zf.read(n))
        except Exception:
            pass
    debug = any(b"Android Debug" in b for b in cert_blobs)
    if debug:
        ctx.signing["debug_certificate"] = True
        ctx.findings.add("debug_cert", id="debug_certificate", severity=HIGH, category="Build",
                         title="Signed with a debug certificate",
                         description="The APK is signed with the Android debug key (CN=Android Debug). "
                                     "This key is shared and public, so it provides no protection "
                                     "against tampered copies.",
                         recommendation="Sign release builds with your own private release key "
                                        "(or Play App Signing).",
                         ).add_evidence(prefix or "signature", "CN=Android Debug")

    if not schemes and ctx.container == "apk":
        ctx.findings.add("unsigned", id="unsigned", severity=MEDIUM, category="Build",
                         title="APK is not signed",
                         description="No v1, v2 or v3 signature found. Android will refuse to install it.",
                         recommendation="Sign the APK with your release key.")
    min_sdk = ctx.app.get("min_sdk")
    if schemes == ["v1"] and (min_sdk is None or min_sdk < 24):
        ctx.findings.add("janus", id="janus", severity=MEDIUM, category="Build",
                         title="Only v1 (JAR) signature: Janus vulnerability",
                         description="Signed only with the legacy v1 scheme while supporting "
                                     "Android < 7.0. Such APKs are vulnerable to Janus "
                                     "(CVE-2017-13156), which lets attackers inject code without "
                                     "breaking the signature.",
                         recommendation="Enable v2/v3 signing (default in modern Android Gradle Plugin).")


def _read_signing_block(fh):
    try:
        fh.seek(0, 2)
        size = fh.tell()
        tail_len = min(size, 65536 + 22)
        fh.seek(size - tail_len)
        tail = fh.read(tail_len)
        eocd = tail.rfind(b"PK\x05\x06")
        if eocd < 0:
            return None
        cd_offset = struct.unpack_from("<I", tail, eocd + 16)[0]
        if cd_offset < 32:
            return None
        fh.seek(cd_offset - 24)
        footer = fh.read(24)
        if footer[8:] != b"APK Sig Block 42":
            return None
        block_size = struct.unpack_from("<Q", footer, 0)[0]
        if block_size > 64 * 1024 * 1024 or block_size + 8 > cd_offset:
            return None
        fh.seek(cd_offset - block_size - 8)
        return fh.read(block_size + 8)
    except (OSError, struct.error):
        return None


def _signing_block_ids(block):
    ids = set()
    pos = 8
    end = len(block) - 24
    while pos + 12 <= end:
        length = struct.unpack_from("<Q", block, pos)[0]
        if length < 4 or pos + 8 + length > end + 24:
            break
        ids.add(struct.unpack_from("<I", block, pos + 8)[0])
        pos += 8 + length
    return ids


# ------------------------------------------------------------- post checks

def _post_checks(ctx):
    F = ctx.findings
    dex = "\n".join(ctx.dex_text)

    for needle, severity, title, desc in CODE_HINTS:
        if needle in dex:
            F.add(f"hint:{title}", id="code_hint", severity=severity, category="Code",
                  title=title,
                  description=desc + " (This may come from a third-party library; verify it in your code.)",
                  recommendation="Review where this API is used and make sure it is configured safely.",
                  ).add_evidence("classes*.dex", needle)

    if ctx.http_urls:
        sev = LOW if ctx.cleartext_allowed else INFO
        f = F.add("http_urls", id="http_urls", severity=sev, category="Network",
                  title="Plain HTTP URLs in the app",
                  description="These URLs use unencrypted HTTP." +
                              (" Cleartext traffic is allowed, so requests to them can be "
                               "intercepted." if ctx.cleartext_allowed else
                               " Android blocks cleartext by default, so they may fail or be unused."),
                  recommendation="Switch every endpoint to HTTPS.")
        for url, loc in list(ctx.http_urls.items())[:30]:
            f.add_evidence(loc, url, limit=30)

    if ctx.private_ips:
        f = F.add("private_ips", id="private_ips", severity=INFO, category="Network",
                  title="Internal / private IP addresses",
                  description="Private network addresses are embedded, which can reveal internal "
                              "infrastructure or leftover development endpoints.",
                  recommendation="Remove development endpoints from release builds.")
        for ip, loc in list(ctx.private_ips.items())[:20]:
            f.add_evidence(loc, ip, limit=20)

    # Obfuscation check: are the app's own classes readable?
    pkg = ctx.app.get("package")
    if pkg and dex and "Flutter" not in ctx.frameworks and "React Native" not in ctx.frameworks:
        prefix = "L" + pkg.replace(".", "/") + "/"
        classes = set(re.findall(re.escape(prefix) + r"[A-Za-z0-9_$/]+;", dex))
        if len(classes) >= 15:
            short = sum(1 for c in classes if len(c[:-1].rsplit("/", 1)[-1].split("$")[0]) <= 2)
            if short / len(classes) < 0.25:
                F.add("obfuscation", id="no_obfuscation", severity=LOW, category="Code",
                      title="App code is not obfuscated",
                      description=f"{len(classes)} classes in {pkg} keep their original names, "
                                  "making the app much easier to reverse-engineer.",
                      recommendation="Enable R8 (minifyEnabled true) for release builds.",
                      ).add_evidence("classes*.dex", f"{len(classes)} readable classes")


# ------------------------------------------------------------- report

def _build_report(path, digest, ctx, elapsed):
    findings = ctx.findings.sorted()
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] += 1

    score = 100
    for f in findings:
        score -= SEVERITY_PENALTY[f.severity]
    if counts[CRITICAL]:
        score = min(score, 40)
    score = max(0, score)
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"

    if counts[CRITICAL]:
        verdict = "Critical issues found: secrets or keys are exposed. Fix these before releasing."
    elif counts[HIGH]:
        verdict = "High-risk issues found. Fix them before your next release."
    elif counts[MEDIUM]:
        verdict = "No critical leaks found, but some settings should be hardened."
    else:
        verdict = "No significant issues found by this automated scan."

    return {
        "tool": {"name": "APK Security Scanner", "version": __version__},
        "file": {"name": path.name, "size": path.stat().st_size, **digest, "type": ctx.container},
        "app": {**ctx.app, "frameworks": sorted(ctx.frameworks), "signing": ctx.signing},
        "permissions": ctx.permissions,
        "score": score,
        "grade": grade,
        "verdict": verdict,
        "counts": counts,
        "findings": [asdict(f) for f in findings],
        "stats": {**ctx.stats, "seconds": round(elapsed, 2)},
        "notes": ctx.notes,
        "disclaimer": "Automated static analysis. Matches are indicators, not proof that a "
                      "credential is valid; a clean result does not guarantee the app is secure.",
    }
