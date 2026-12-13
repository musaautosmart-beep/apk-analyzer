"""
Command line:

    python -m apkscan app.apk
    python -m apkscan app.apk --json report.json
    python -m apkscan app.apk --fail-on high      # for CI pipelines
"""

import argparse
import json
import sys

from . import ScanError, __version__, scan_apk
from .rules import SEVERITY_ORDER

COLORS = {"critical": "\033[1;97;41m", "high": "\033[1;31m", "medium": "\033[33m",
          "low": "\033[36m", "info": "\033[90m"}
RESET = "\033[0m"


def _printer():
    last = [None]

    def show(message, fraction):
        if message != last[0]:
            last[0] = message
            print(f"  {fraction:>4.0%}  {message}", file=sys.stderr)
    return show


def main(argv=None):
    ap = argparse.ArgumentParser(prog="apkscan", description="Scan an Android app for leaked secrets and insecure settings.")
    ap.add_argument("apk", help="APK, XAPK, APKS or AAB file")
    ap.add_argument("--json", metavar="FILE", help="write the full report as JSON")
    ap.add_argument("--fail-on", choices=SEVERITY_ORDER, help="exit with code 2 if any finding at or above this severity")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("--version", action="version", version=__version__)
    args = ap.parse_args(argv)

    color = sys.stdout.isatty() and not args.no_color

    def c(sev, text):
        return f"{COLORS[sev]}{text}{RESET}" if color else text

    try:
        report = scan_apk(args.apk, progress=_printer())
    except ScanError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1

    app = report["app"]
    print()
    print(f"{report['file']['name']}  ({app.get('package', '?')} {app.get('version_name', '')})")
    print(f"Frameworks: {', '.join(app['frameworks']) or 'native Android'}   "
          f"targetSdk: {app.get('target_sdk')}   signing: {', '.join(app['signing'].get('schemes', [])) or '-'}")
    print(f"Score: {report['score']}/100  Grade {report['grade']}  —  {report['verdict']}")
    print("Counts: " + "  ".join(f"{s}={report['counts'][s]}" for s in SEVERITY_ORDER))
    print()

    for f in report["findings"]:
        print(c(f["severity"], f"[{f['severity'].upper()}]") + f" {f['title']}  ({f['category']})")
        print(f"    {f['description']}")
        for ev in f["evidence"][:6]:
            val = f"  →  {ev['value']}" if ev["value"] else ""
            print(f"      • {ev['location']}{val}")
        if len(f["evidence"]) > 6:
            print(f"      • … {len(f['evidence']) - 6} more")
        if f["recommendation"]:
            print(f"    Fix: {f['recommendation']}")
        print()

    for n in report["notes"]:
        print(f"note: {n}")
    print(f"Scanned {report['stats']['files']} files, {report['stats']['strings_scanned']:,} strings "
          f"in {report['stats']['seconds']}s")

    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)
        print(f"JSON report: {args.json}")

    if args.fail_on:
        threshold = SEVERITY_ORDER.index(args.fail_on)
        if any(SEVERITY_ORDER.index(f["severity"]) <= threshold for f in report["findings"]):
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
