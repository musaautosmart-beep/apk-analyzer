import random
import zipfile
from pathlib import Path

import pytest

from apkscan import ScanError, scan_apk
from apkscan.axml import AXMLError, parse_axml
from apkscan.rules import is_placeholder, jwt_validator, mask_secret

FIX = Path(__file__).parent / "fixtures"
VULN = FIX / "vulnerable.apk"
CLEAN = FIX / "clean.apk"


def ids(report):
    return {f["id"] for f in report["findings"]}


@pytest.fixture(scope="module")
def vuln():
    return scan_apk(VULN)


def test_vulnerable_app_metadata(vuln):
    assert vuln["app"]["package"] == "com.example.leaky"
    assert vuln["app"]["version_name"] == "1.2.3"
    assert vuln["app"]["target_sdk"] == 27
    assert vuln["grade"] == "F"


@pytest.mark.parametrize("finding", [
    "aws_access_key", "stripe_secret", "sendgrid", "jwt", "env_line", "generic_password",
    "google_api_key", "debuggable", "allow_backup", "cleartext_traffic", "nsc_cleartext",
    "nsc_user_certs", "nsc_domain_cleartext", "exported_provider", "exported_service",
    "exported_activity", "unverified_app_links", "debug_certificate", "high_risk_permissions",
    "firebase_database", "http_urls", "private_ips", "old_target_sdk", "sensitive_file",
])
def test_vulnerable_findings(vuln, finding):
    assert finding in ids(vuln)


def test_supabase_service_role_is_critical(vuln):
    jwt = next(f for f in vuln["findings"] if f["id"] == "jwt")
    assert jwt["severity"] == "critical"
    assert "service_role" in jwt["description"]


def test_launcher_activity_not_flagged(vuln):
    acts = next(f for f in vuln["findings"] if f["id"] == "exported_activity")
    names = [e["location"] for e in acts["evidence"]]
    assert "com.example.leaky.MainActivity" not in names
    assert "com.example.leaky.ResetPasswordActivity" in names


def test_secrets_are_masked(vuln):
    for f in vuln["findings"]:
        if f["category"] != "Secrets":
            continue
        for ev in f["evidence"]:
            assert "*" in ev["value"], ev


def test_clean_app():
    r = scan_apk(CLEAN)
    severe = [f for f in r["findings"] if f["severity"] in ("critical", "high")
              and f["id"] != "debug_certificate"]
    assert not severe
    assert not any(f["category"] == "Secrets" for f in r["findings"])
    assert r["app"]["target_sdk"] == 34


def test_not_a_zip(tmp_path):
    p = tmp_path / "x.apk"
    p.write_bytes(b"hello")
    with pytest.raises(ScanError):
        scan_apk(p)


def test_zip_without_manifest(tmp_path):
    p = tmp_path / "x.apk"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("readme.txt", "hi")
    with pytest.raises(ScanError):
        scan_apk(p)


def test_xapk_bundle(tmp_path):
    p = tmp_path / "bundle.xapk"
    with zipfile.ZipFile(p, "w") as z:
        z.write(VULN, "com.example.leaky.apk")
        z.writestr("manifest.json", '{"package_name": "com.example.leaky"}')
    r = scan_apk(p)
    assert r["file"]["type"] == "bundle"
    assert "aws_access_key" in ids(r)
    assert r["app"]["package"] == "com.example.leaky"


def test_zip_bomb_entry_is_skipped(tmp_path):
    p = tmp_path / "bomb.apk"
    with zipfile.ZipFile(VULN) as src, zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) as z:
        for item in src.infolist():
            z.writestr(item, src.read(item))
        z.writestr("classes9.dex", b"0" * (60 * 1024 * 1024))
    r = scan_apk(p)
    assert any("compression ratio" in n for n in r["notes"])


def test_corrupted_manifest_does_not_crash(tmp_path):
    data = zipfile.ZipFile(VULN).read("AndroidManifest.xml")
    rnd = random.Random(1234)
    for _ in range(300):
        buf = bytearray(data)
        for _ in range(rnd.randint(1, 20)):
            buf[rnd.randrange(len(buf))] = rnd.randrange(256)
        try:
            parse_axml(bytes(buf))
        except (AXMLError, IndexError, ValueError):
            pass


def test_corrupted_apk_entries_do_not_crash(tmp_path):
    rnd = random.Random(99)
    src = zipfile.ZipFile(VULN)
    for i in range(20):
        p = tmp_path / f"c{i}.apk"
        with zipfile.ZipFile(p, "w") as z:
            for item in src.infolist():
                data = bytearray(src.read(item))
                if data and rnd.random() < 0.6:
                    for _ in range(rnd.randint(1, 30)):
                        data[rnd.randrange(len(data))] = rnd.randrange(256)
                z.writestr(item.filename, bytes(data))
        scan_apk(p)  # must not raise


def test_mask_secret():
    assert mask_secret("AKIAQ3EGRZ7TQ5UVWX2Y") == "AKIA************WX2Y"
    assert "*" in mask_secret("short")


def test_placeholders():
    assert is_placeholder("YOUR_API_KEY_HERE")
    assert is_placeholder("xxxxxxxxxxxxxxxx")
    assert not is_placeholder("Pr0d-Passw0rd!x")


def test_jwt_anon_is_info():
    import base64, json
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    token = enc({"alg": "HS256"}) + "." + enc({"role": "anon", "iss": "supabase"}) + ".sig"
    sev, _ = jwt_validator(token)
    assert sev == "info"
