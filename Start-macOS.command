#!/bin/bash
# ------------------------------------------------------------------
#  APK Security Scanner: local web app launcher for macOS
#
#  Double-click this file. It starts the scanner on this Mac only
#  (http://127.0.0.1) and opens it in your browser.
#  Needs Python 3.9 or newer; nothing else, no internet connection.
#
#  To stop: click "Stop server" in the app, press Ctrl+C here,
#  or close this Terminal window.
# ------------------------------------------------------------------

cd "$(dirname "$0")" || exit 1

python_ok() {
  "$1" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' >/dev/null 2>&1
}

PY=""
for candidate in \
    /Library/Frameworks/Python.framework/Versions/Current/bin/python3 \
    /opt/homebrew/bin/python3 \
    /usr/local/bin/python3 \
    "$(command -v python3 2>/dev/null)"; do
  [ -n "$candidate" ] && [ -x "$candidate" ] || continue
  # /usr/bin/python3 is only a stub until Apple's Command Line Tools are installed;
  # calling it would pop up an installer dialog, so skip it in that case.
  if [ "$candidate" = "/usr/bin/python3" ] && ! xcode-select -p >/dev/null 2>&1; then
    continue
  fi
  if python_ok "$candidate"; then PY="$candidate"; break; fi
done

if [ -z "$PY" ]; then
  echo ""
  echo "  Python 3.9 or newer is required to run the local web app."
  echo ""
  echo "  1. Download Python from https://www.python.org/downloads/macos/"
  echo "  2. Open the downloaded .pkg and follow the installer."
  echo "  3. Double-click Start-macOS.command again."
  echo ""
  echo "  Prefer no setup at all? Download the desktop app (.dmg) from the"
  echo "  project's GitHub Releases page instead: it includes everything."
  echo ""
  answer=$(osascript -e 'button returned of (display dialog "APK Security Scanner needs Python 3.9 or newer to run the local web app.\n\nInstall it from python.org, then double-click Start-macOS.command again.\n\n(Or use the desktop app, which needs no installation.)" buttons {"Close", "Open python.org"} default button "Open python.org" with icon caution with title "Python required")' 2>/dev/null)
  if [ "$answer" = "Open python.org" ]; then
    open "https://www.python.org/downloads/macos/"
  fi
  read -r -p "Press Enter to close this window..." _
  exit 1
fi

echo "Using $("$PY" --version 2>&1) at $PY"
"$PY" -m webapp.server "$@"
status=$?
echo ""
read -r -p "Press Enter to close this window..." _
exit $status
