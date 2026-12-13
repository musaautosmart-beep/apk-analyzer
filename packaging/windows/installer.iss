; Inno Setup script for the APK Security Scanner Windows installer.
; Built by desktop/build.py (see the GitHub Actions workflow), which passes:
;   /DAppVersion=1.0.0 /DSourceDir=<PyInstaller folder> /DOutputDir=<dir>
;   /DIconFile=<icon.ico> /DLicenseFile=<LICENSE>
;
; Per-user install by default (no administrator rights needed). No services,
; no background tasks, no auto-updater, no telemetry.

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif

#define AppName "APK Security Scanner"
#define AppExe "APK Security Scanner.exe"
#define AppURL "https://github.com/musaautosmart-beep/apk-analyzer"

[Setup]
AppId={{27B8B3E8-4A04-4CE9-B8B7-972D9FEC9C70}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher=APK Security Scanner contributors
AppPublisherURL={#AppURL}
AppSupportURL={#AppURL}/issues
AppUpdatesURL={#AppURL}/releases
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
LicenseFile={#LicenseFile}
SetupIconFile={#IconFile}
UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName={#AppName}
OutputDir={#OutputDir}
OutputBaseFilename=APK-Security-Scanner-{#AppVersion}-windows-x64-setup
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
VersionInfoVersion={#AppVersion}
VersionInfoProductName={#AppName}
VersionInfoDescription={#AppName} Setup

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#AppExe}"; Description: "{cm:LaunchProgram,{#AppName}}"; Flags: nowait postinstall skipifsilent
