"""Tests for the local (offline, localhost-only) web server."""

import json
import time
import urllib.error
import urllib.request
from urllib.parse import quote
from pathlib import Path

import pytest

from webapp.server import serve_in_thread

FIX = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="module")
def server():
    srv = serve_in_thread(port=0, mode="local")
    yield srv
    srv.shutdown()
    srv.server_close()


def request(server, path, data=None, headers=None, method=None, host=None):
    req = urllib.request.Request(server.url.rstrip("/") + path, data=data, method=method,
                                 headers=headers or {})
    if host:
        req.add_header("Host", host)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def scan(server, path, name=None):
    status, _, body = request(server, f"/api/scan?name={quote(name or path.name)}", data=path.read_bytes(),
                              headers={"X-APKScan": "1", "Content-Type": "application/octet-stream"})
    assert status == 202, body
    job = json.loads(body)["job"]
    for _ in range(200):
        _, _, body = request(server, f"/api/jobs/{job}")
        result = json.loads(body)
        if result["state"] in ("done", "error"):
            return result
        time.sleep(0.05)
    raise AssertionError("scan did not finish")


def test_binds_to_localhost_only(server):
    assert server.server_address[0] == "127.0.0.1"


def test_index_and_security_headers(server):
    status, headers, body = request(server, "/")
    assert status == 200
    assert b"APK Security Scanner" in body
    assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
    assert headers["X-Content-Type-Options"] == "nosniff"
    for asset in ("/static/app.js", "/static/app.css", "/static/theme.js"):
        assert request(server, asset)[0] == 200


def test_no_path_traversal(server):
    assert request(server, "/static/../server.py")[0] == 404
    assert request(server, "/static/%2e%2e/server.py")[0] == 404


def test_rejects_foreign_host_header(server):
    """DNS-rebinding defence."""
    assert request(server, "/api/config", host="evil.example:80")[0] == 403


def test_post_requires_custom_header(server):
    """Cross-site form posts cannot add custom headers."""
    status, _, _ = request(server, "/api/scan?name=a.apk", data=b"x")
    assert status == 403


def test_scan_vulnerable(server):
    result = scan(server, FIX / "vulnerable.apk", name="my app.apk")
    assert result["state"] == "done"
    assert result["progress"] == 1.0
    report = result["report"]
    assert report["grade"] == "F"
    assert report["file"]["name"] == "my app.apk"


def test_filename_is_sanitized(server):
    result = scan(server, FIX / "clean.apk", name="../../etc/x.apk")
    assert result["report"]["file"]["name"] == "x.apk"


def test_wrong_extension(server):
    status, _, _ = request(server, "/api/scan?name=evil.exe", data=b"MZ", headers={"X-APKScan": "1"})
    assert status == 400


def test_not_a_zip_reports_error(server, tmp_path):
    p = tmp_path / "fake.apk"
    p.write_bytes(b"not a zip")
    result = scan(server, p)
    assert result["state"] == "error"
    assert "ZIP" in result["error"]


def test_temp_files_are_deleted(server, tmp_path, monkeypatch):
    import tempfile
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    scan(server, FIX / "clean.apk")
    assert not list(tmp_path.glob("apkscan_*"))


def test_shutdown_only_in_local_mode():
    srv = serve_in_thread(port=0, mode="desktop")
    try:
        status, _, _ = request(srv, "/api/shutdown", data=b"", headers={"X-APKScan": "1"})
        assert status == 403
    finally:
        srv.shutdown()
        srv.server_close()

    srv = serve_in_thread(port=0, mode="local")
    status, _, _ = request(srv, "/api/shutdown", data=b"", headers={"X-APKScan": "1"})
    assert status == 200
    srv.thread.join(timeout=5)
    assert not srv.thread.is_alive()
    srv.server_close()
