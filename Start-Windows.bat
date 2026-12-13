@echo off
rem ------------------------------------------------------------------
rem  APK Security Scanner: local web app launcher for Windows
rem
rem  Double-click this file. It starts the scanner on this PC only
rem  (http://127.0.0.1) and opens it in your browser.
rem  Needs Python 3.9 or newer; nothing else, no internet connection.
rem
rem  To stop: click "Stop server" in the app, press Ctrl+C here,
rem  or close this window.
rem ------------------------------------------------------------------
setlocal
title APK Security Scanner - local web app
cd /d "%~dp0"

set "PY="
where py >nul 2>nul
if not errorlevel 1 (
    py -3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)" >nul 2>nul
    if not errorlevel 1 set "PY=py -3"
)
if defined PY goto run

rem "python" may be the Microsoft Store placeholder, which fails this check.
where python >nul 2>nul
if not errorlevel 1 (
    python -c "import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)" >nul 2>nul
    if not errorlevel 1 set "PY=python"
)
if defined PY goto run

echo.
echo   Python 3.9 or newer is required to run the local web app.
echo.
echo   1. Download Python from https://www.python.org/downloads/windows/
echo   2. Run the installer and tick "Add python.exe to PATH".
echo   3. Double-click Start-Windows.bat again.
echo.
echo   Prefer no setup at all? Download the desktop app from the project's
echo   GitHub Releases page instead: it includes everything.
echo.
choice /c YN /m "Open the Python download page now"
if errorlevel 2 goto end
start "" "https://www.python.org/downloads/windows/"
goto end

:run
for /f "delims=" %%v in ('%PY% --version 2^>^&1') do echo Using %%v
%PY% -m webapp.server %*

:end
echo.
pause
endlocal
