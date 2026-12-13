"""
Local web server for the APK Security Scanner.

Standard library only: needs nothing but Python 3.9+, works fully offline,
and listens on 127.0.0.1 only. Used by the Start-* launchers and by the
desktop app.

    python -m webapp.server            # start and open the browser
    python -m webapp.server --no-browser --port 8765

API (all JSON):
    GET  /api/config                 version, limits, mode
    POST /api/scan?name=<file>       raw APK bytes in the body -> {"job": id}
    GET  /api/jobs/<id>              {"state", "message", "progress", "report"|"error"}
    POST /api/shutdown               stop the server (local mode only)

Safety:
    * binds to 127.0.0.1 only; requests whose Host header is not our own
      localhost address are rejected (defends against DNS rebinding)
    * POST requests must carry the "X-APKScan: 1" header, which browsers will
      not send cross-site without a CORS preflight we never approve
      (defends against other websites driving the local server)
    * uploads go to a private temp file and are deleted after the scan
    * no external network access, no telemetry
"""

import argparse
import json
import os
import secrets
import sys
import tempfile
import threading
import time
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

if __package__ in (None, ""):  # allow `python webapp/server.py`
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from apkscan import ScanError, __version__, scan_apk  # noqa: E402

HOST = "127.0.0.1"
DEFAULT_PORT = 8765
MAX_UPLOAD = 4096 * 1024 * 1024
ALLOWED_EXT = (".apk", ".xapk", ".apks", ".aab", ".apkm")
MAX_JOBS_KEPT = 8


def _static_dir():
    # PyInstaller unpacks data files under sys._MEIPASS.
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
    return base / "webapp" / "static"


STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/static/app.css": ("app.css", "text/css; charset=utf-8"),
    "/static/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/static/theme.js": ("theme.js", "text/javascript; charset=utf-8"),
}

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Content-Security-Policy": (
        "default-src 'none'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    ),
}


class Job:
    def __init__(self, name):
        self.id = secrets.token_urlsafe(12)
        self.name = name
        self.state = "queued"
        self.message = "Waiting"
        self.progress = 0.0
        self.report = None
        self.error = None
        self.created = time.time()

    def as_dict(self):
        out = {"state": self.state, "message": self.message, "progress": self.progress}
        if self.state == "done":
            out["report"] = self.report
        if self.state == "error":
            out["error"] = self.error
        return out


class ScannerServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, port, mode="local"):
        super().__init__((HOST, port), Handler)
        self.mode = mode
        self.jobs = {}
        self.jobs_lock = threading.Lock()
        self.scan_lock = threading.Lock()   # one scan at a time keeps memory predictable
        self.allowed_hosts = {f"127.0.0.1:{self.port}", f"localhost:{self.port}"}

    @property
    def port(self):
        return self.server_address[1]

    @property
    def url(self):
        return f"http://127.0.0.1:{self.port}/"

    def add_job(self, job):
        with self.jobs_lock:
            self.jobs[job.id] = job
            if len(self.jobs) > MAX_JOBS_KEPT:
                for old in sorted(self.jobs.values(), key=lambda j: j.created)[:-MAX_JOBS_KEPT]:
                    if old.state in ("done", "error"):
                        del self.jobs[old.id]

    def run_scan(self, job, tmp_path):
        def progress(message, fraction):
            job.message = message
            job.progress = fraction
        try:
            with self.scan_lock:
                job.state = "running"
                job.message = "Starting"
                report = scan_apk(tmp_path, progress=progress)
            report["file"]["name"] = job.name
            job.report = report
            job.progress = 1.0
            job.state = "done"
        except ScanError as e:
            job.error = str(e)
            job.state = "error"
        except Exception as e:  # never crash the server on a hostile file
            job.error = f"Unexpected error while scanning this file ({type(e).__name__})."
            job.state = "error"
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


class Handler(BaseHTTPRequestHandler):
    server_version = "APKScan"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    # The desktop build has no console (sys.stderr is None): never log.
    def log_message(self, format, *args):
        pass

    # ------------------------------------------------------------ helpers
    def _send(self, status, body=b"", content_type="application/json", extra=None):
        self.send_response(status)
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status, obj):
        self._send(status, json.dumps(obj).encode("utf-8"))

    def _error(self, status, detail):
        self._json(status, {"detail": detail})

    def _host_ok(self):
        return self.headers.get("Host", "") in self.server.allowed_hosts

    # ------------------------------------------------------------ GET
    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        if not self._host_ok():
            return self._error(HTTPStatus.FORBIDDEN, "Invalid host.")
        path = urlparse(self.path).path

        if path in STATIC_FILES:
            name, ctype = STATIC_FILES[path]
            try:
                body = (_static_dir() / name).read_bytes()
            except OSError:
                return self._error(HTTPStatus.NOT_FOUND, "Missing file.")
            return self._send(HTTPStatus.OK, body, ctype)

        if path == "/api/health":
            return self._json(HTTPStatus.OK, {"status": "ok", "version": __version__})

        if path == "/api/config":
            return self._json(HTTPStatus.OK, {
                "version": __version__,
                "max_upload_mb": MAX_UPLOAD // (1024 * 1024),
                "extensions": list(ALLOWED_EXT),
                "mode": self.server.mode,
                "can_shutdown": self.server.mode == "local",
            })

        if path.startswith("/api/jobs/"):
            job = self.server.jobs.get(path.rsplit("/", 1)[-1])
            if not job:
                return self._error(HTTPStatus.NOT_FOUND, "Unknown scan.")
            return self._json(HTTPStatus.OK, job.as_dict())

        self._error(HTTPStatus.NOT_FOUND, "Not found.")

    # ------------------------------------------------------------ POST
    def do_POST(self):
        if not self._host_ok():
            return self._error(HTTPStatus.FORBIDDEN, "Invalid host.")
        if self.headers.get("X-APKScan") != "1":
            return self._error(HTTPStatus.FORBIDDEN, "Missing request header.")
        url = urlparse(self.path)

        if url.path == "/api/shutdown":
            if self.server.mode != "local":
                return self._error(HTTPStatus.FORBIDDEN, "Not available.")
            self._json(HTTPStatus.OK, {"status": "stopping"})
            threading.Thread(target=self.server.shutdown, daemon=True).start()
            return

        if url.path == "/api/scan":
            return self._scan(url)

        self._error(HTTPStatus.NOT_FOUND, "Not found.")

    def _scan(self, url):
        name = Path(parse_qs(url.query).get("name", ["upload.apk"])[0].replace("\\", "/")).name or "upload.apk"
        ext = os.path.splitext(name)[1].lower()
        if ext not in ALLOWED_EXT:
            self.close_connection = True
            return self._error(HTTPStatus.BAD_REQUEST,
                               "Please choose an Android app file (.apk, .aab, .xapk or .apks).")
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self.close_connection = True
            return self._error(HTTPStatus.LENGTH_REQUIRED, "Missing file size.")
        if length <= 0:
            return self._error(HTTPStatus.BAD_REQUEST, "The file is empty.")
        if length > MAX_UPLOAD:
            self.close_connection = True
            return self._error(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "The file is too large.")

        fd, tmp_path = tempfile.mkstemp(prefix="apkscan_", suffix=ext)
        try:
            with os.fdopen(fd, "wb") as out:
                remaining = length
                while remaining:
                    chunk = self.rfile.read(min(1024 * 1024, remaining))
                    if not chunk:
                        raise ConnectionError("upload interrupted")
                    out.write(chunk)
                    remaining -= len(chunk)
        except Exception:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            self.close_connection = True
            return self._error(HTTPStatus.BAD_REQUEST, "The upload was interrupted.")

        job = Job(name)
        self.server.add_job(job)
        threading.Thread(target=self.server.run_scan, args=(job, tmp_path), daemon=True).start()
        self._json(HTTPStatus.ACCEPTED, {"job": job.id})


# ---------------------------------------------------------------- startup

def create_server(port=DEFAULT_PORT, mode="local"):
    """Bind to the given port, or to a free one if it is taken (port=0 = any)."""
    try:
        return ScannerServer(port, mode)
    except OSError:
        return ScannerServer(0, mode)


def serve_in_thread(port=0, mode="desktop"):
    server = create_server(port, mode)
    server.thread = threading.Thread(target=server.serve_forever, daemon=True)
    server.thread.start()
    return server


def main(argv=None):
    ap = argparse.ArgumentParser(description="APK Security Scanner: local web app (offline, localhost only).")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--no-browser", action="store_true", help="do not open the browser automatically")
    args = ap.parse_args(argv)

    server = create_server(args.port, "local")
    line = "=" * 64
    print(line)
    print(f"  APK Security Scanner {__version__}  (local web app)")
    print(line)
    print(f"  Open:   {server.url}")
    print("  Privacy: runs only on this computer; APK files never leave it.")
    print("  Stop:   press Ctrl+C here, close this window,")
    print("          or click 'Stop server' in the app.")
    print(line, flush=True)

    if not args.no_browser:
        threading.Timer(0.6, lambda: webbrowser.open(server.url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    print("Server stopped. You can close this window.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
