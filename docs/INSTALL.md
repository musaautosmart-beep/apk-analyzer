# How to install and use APK Security Scanner

This guide is for everyone, no technical knowledge needed. It takes about 3 minutes.

**What the app does:** you give it an Android app file (an **APK**), and it tells you whether
the app contains passwords, secret keys or unsafe settings that hackers could find.

**Is it safe?** Yes. The app works completely **offline**. Your APK file stays on your computer;
nothing is uploaded anywhere. There is no account and no sign-up.

---

## Step 1: Download the right file

Go to the **[Releases page](https://github.com/musaautosmart-beep/apk-analyzer/releases/latest)**
and scroll down to **Assets**. Click the file that matches your computer:

| I have… | Download this file |
|---|---|
| A **Windows** PC | `APK-Security-Scanner-…-windows-x64-setup.exe` |
| A **Windows** PC and I don't want to install anything | `APK-Security-Scanner-…-windows-x64-portable.exe` |
| A **Mac** with an **Apple** chip (M1, M2, M3, M4…) | `APK-Security-Scanner-…-macos-arm64.dmg` |
| A **Mac** with an **Intel** chip | `APK-Security-Scanner-…-macos-x64.dmg` |

**Which Mac do I have?** Click the **Apple menu** (top-left corner) → **About This Mac**.
If it says **Chip: Apple M…**, choose *arm64*. If it says **Processor: Intel**, choose *x64*.

---

## Step 2 (Windows): Install and open

1. Open your **Downloads** folder and double-click the file you downloaded.
2. A blue window may appear: **"Windows protected your PC"**.
   This appears because the app is new and not yet signed with a paid certificate.
   - Click **More info**.
   - Check that the app name is `APK-Security-Scanner-…`.
   - Click **Run anyway**.
3. **Installer:** click **Next** a few times, then **Install**, then **Finish**.
   No administrator password is needed.
   **Portable:** there is nothing to install; the app opens directly (the first start takes a few seconds).
4. Next time, open it from the **Start menu** → **APK Security Scanner**.

---

## Step 2 (Mac): Install and open

1. Open your **Downloads** folder and double-click the `.dmg` file.
2. A window opens. **Drag the APK Security Scanner icon onto the Applications folder.**
3. Open **Applications** and double-click **APK Security Scanner**.
4. The first time, macOS shows a message that it **cannot verify** the app.
   This appears because the app is new and not yet signed with a paid Apple certificate.
   - Click **Done** (do **not** click "Move to Trash").
   - Open the **Apple menu** → **System Settings** → **Privacy & Security**.
   - Scroll down to the **Security** section. You will see
     *"APK Security Scanner was blocked…"*. Click **Open Anyway**.
   - Click **Open Anyway** again and enter your Mac password.
5. The app opens. From now on it opens normally with a double-click.

> We never ask you to turn off Windows SmartScreen or macOS Gatekeeper. The steps above allow
> **only this app**, one time.

---

## Step 3: Scan an app

1. **Drag your APK file** into the window, or click **browse** and choose it.
   Files ending in `.apk`, `.aab`, `.xapk` or `.apks` work.
2. Wait a few seconds while the progress bar fills.
3. Read your report:
   - **Score out of 100**: higher is safer. **Grade A** is great, **F** means urgent problems.
   - **Critical** and **High** findings should be fixed before you publish the app.
   - Click any finding to see **where** it was found and **how to fix it**.
4. Click **Export HTML** to save a report you can open in any browser or send to your developer.
   Secret values are partly hidden (e.g. `AKIA****WX2Y`), so the report is safe to share.

Click **← Scan another app** to check another file.

---

## Removing the app

- **Windows:** Settings → Apps → Installed apps → **APK Security Scanner** → Uninstall.
  (Portable version: just delete the `.exe` file.)
- **Mac:** drag **APK Security Scanner** from Applications to the Trash.

---

## Problems?

| Problem | Solution |
|---|---|
| Windows: the app opens in my web browser instead of its own window | That's normal on PCs without Microsoft Edge WebView2. Everything works the same and still stays on your computer. Close the browser tab when done. |
| Mac: there is no "Open Anyway" button | Try opening the app once more, then look again in Privacy & Security. The button appears for about an hour after the last attempt. |
| Mac: "the app is damaged" | Download the file again (the download was probably incomplete). Make sure you chose the right version (arm64 vs x64). |
| "Please choose an Android app file" | The file must end in `.apk`, `.aab`, `.xapk` or `.apks`. |
| Something else | Open an issue on [GitHub](https://github.com/musaautosmart-beep/apk-analyzer/issues). **Do not attach your APK or any real secrets.** |

---

## Optional: run it in your web browser (for technical users)

If you already have [Python](https://www.python.org/downloads/) 3.9 or newer installed, download
`APK-Security-Scanner-…-local-web.zip`, unzip it and double-click **Start-Windows.bat** (Windows)
or **Start-macOS.command** (Mac). The scanner opens in your browser but still runs only on your
computer. To stop it, click **Stop server** or close the black launcher window.
