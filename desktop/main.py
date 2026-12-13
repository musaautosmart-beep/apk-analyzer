"""
Desktop app (Windows / macOS / Linux).

Runs the scanner's local server on a private 127.0.0.1 port and shows the UI
in a native window. Everything stays on this computer: no network access,
no account, no telemetry.

    python desktop/main.py
"""

import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from apkscan import __version__  # noqa: E402
from webapp.server import serve_in_thread  # noqa: E402

APP_NAME = "APK Security Scanner"


class Api:
    """Functions the page can call as window.pywebview.api.*"""

    def __init__(self):
        self.window = None

    def save_file(self, filename, content):
        import webview
        file_dialog = getattr(webview, "FileDialog", None)
        dialog = file_dialog.SAVE if file_dialog else webview.SAVE_DIALOG
        safe_name = Path(str(filename)).name or "report.txt"
        result = self.window.create_file_dialog(dialog, save_filename=safe_name)
        if not result:
            return False
        path = result if isinstance(result, str) else result[0]
        Path(path).write_text(str(content), encoding="utf-8")
        return True


def run_in_browser(server):
    """Fallback when no native web view is available (e.g. WebView2 missing)."""
    import webbrowser
    server.mode = "local"            # enables the "Stop server" button
    webbrowser.open(server.url)
    try:
        while server.thread.is_alive():      # ends after "Stop server" (/api/shutdown)
            server.thread.join(timeout=1)
    except KeyboardInterrupt:
        pass


def self_test(apk_path):
    """
    Headless smoke test of the frozen app (used by CI, no window needed):
    start the bundled server, scan an APK through it, check the result.
    Exit code 0 = OK. Usage: "APK Security Scanner" --self-test file.apk
    """
    import json
    import urllib.request
    from urllib.parse import quote

    server = serve_in_thread(port=0, mode="desktop")
    try:
        index = urllib.request.urlopen(server.url, timeout=10).read()
        assert b"APK Security Scanner" in index, "UI not bundled"
        data = Path(apk_path).read_bytes()
        req = urllib.request.Request(server.url + "api/scan?name=" + quote(Path(apk_path).name), data=data,
                                     headers={"X-APKScan": "1", "Content-Type": "application/octet-stream"})
        job = json.loads(urllib.request.urlopen(req, timeout=30).read())["job"]
        for _ in range(600):
            result = json.loads(urllib.request.urlopen(server.url + "api/jobs/" + job, timeout=10).read())
            if result["state"] in ("done", "error"):
                break
            time.sleep(0.1)
        assert result["state"] == "done", result.get("error")
        assert result["report"]["findings"], "no findings"
        return 0
    except Exception:
        return 1
    finally:
        server.shutdown()


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--self-test":
        sys.exit(self_test(sys.argv[2]))

    server = serve_in_thread(port=0, mode="desktop")
    try:
        import webview
        api = Api()
        window = webview.create_window(
            f"{APP_NAME} {__version__}", server.url, js_api=api,
            width=1180, height=860, min_size=(760, 600), background_color="#0b1220",
        )
        api.window = window
        webview.start(private_mode=False)  # keeps only the theme preference
    except Exception:
        run_in_browser(server)
    finally:
        server.shutdown()


if __name__ == "__main__":
    main()
