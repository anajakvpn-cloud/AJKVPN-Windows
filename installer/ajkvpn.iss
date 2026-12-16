; Inno Setup script. Expects the deployed app folder in ..\dist\AJKVPN<Sfx> (scripts\build-windows.ps1 calls ISCC with:
;   /DMyAppVersion=1.3.5 /DSfx=-win10   (or -win8, or empty for a plain build)
#ifndef MyAppVersion
  #define MyAppVersion "1.3.5"
#endif
#ifndef Sfx
  #define Sfx ""
#endif
#define MyAppName "AJKVPN"
#define MyAppExe "AJKVPN.exe"

[Setup]
AppId={{6C1D3B7E-4A58-4F0C-9B1E-0A1B2C3D4E5F}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher=ANAJAK VPN
AppPublisherURL=https://ajkvpn.de5.net
VersionInfoVersion={#MyAppVersion}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
; the "Select Additional Tasks" page (desktop shortcut ...) is always shown, also when updating
UsePreviousTasks=no
OutputDir=..\dist
OutputBaseFilename=AJKVPN-Setup-{#MyAppVersion}{#Sfx}
SetupIconFile=..\app\resources\ajkvpn.ico
UninstallDisplayIcon={app}\{#MyAppExe}
UninstallDisplayName={#MyAppName}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
CloseApplications=yes
RestartApplications=no
#if Sfx == "-win10"
MinVersion=10.0
#else
MinVersion=6.1sp1
#endif

[Languages]
Name: "en"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut"; GroupDescription: "Shortcuts:"
Name: "startmenu"; Description: "Create a &Start menu shortcut"; GroupDescription: "Shortcuts:"
Name: "autostart"; Description: "Start AJKVPN with &Windows (minimized to tray)"; GroupDescription: "Options:"; Flags: unchecked

[Files]
Source: "..\dist\AJKVPN{#Sfx}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExe}"; Tasks: startmenu
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"; Tasks: startmenu
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExe}"; Tasks: desktopicon

[Registry]
; ajk:// links open in AJKVPN
Root: HKCU; Subkey: "Software\Classes\ajk"; ValueType: string; ValueData: "URL:AJK Protocol"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\ajk"; ValueType: string; ValueName: "URL Protocol"; ValueData: ""
Root: HKCU; Subkey: "Software\Classes\ajk\DefaultIcon"; ValueType: string; ValueData: "{app}\{#MyAppExe},0"
Root: HKCU; Subkey: "Software\Classes\ajk\shell\open\command"; ValueType: string; ValueData: """{app}\{#MyAppExe}"" ""%1"""
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "AJKVPN"; ValueData: """{app}\{#MyAppExe}"" --minimized"; Tasks: autostart; Flags: uninsdeletevalue

[Run]
; Visual C++ runtime (Windows 7 / 8 / 8.1, or any PC without it): installed only when missing
Filename: "{app}\vc_redist.x64.exe"; Parameters: "/install /passive /norestart"; StatusMsg: "Installing Microsoft Visual C++ runtime..."; Check: NeedVcRedist; Flags: waituntilterminated shellexec
Filename: "{app}\{#MyAppExe}"; Description: "Launch AJKVPN"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{cmd}"; Parameters: "/C taskkill /F /IM AJKVPN.exe & taskkill /F /IM tun2socks.exe & taskkill /F /IM hev-socks5-tunnel.exe"; Flags: runhidden; RunOnceId: "StopApp"
Filename: "{cmd}"; Parameters: "/C reg delete ""HKCU\Software\Microsoft\Windows\CurrentVersion\Run"" /v AJKVPN /f"; Flags: runhidden; RunOnceId: "RemoveRunKey"

[Code]
function NeedVcRedist: Boolean;
var v: Cardinal;
begin
  Result := FileExists(ExpandConstant('{app}\vc_redist.x64.exe'));
  if Result and RegQueryDWordValue(HKLM64, 'SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64', 'Installed', v) then
    Result := v <> 1;
end;

// an open AJKVPN (or its TUN helper) locks the files: stop them before copying the new version
function PrepareToInstall(var NeedsRestart: Boolean): String;
var rc: Integer;
begin
  Exec(ExpandConstant('{cmd}'), '/C taskkill /F /IM AJKVPN.exe & taskkill /F /IM tun2socks.exe & taskkill /F /IM hev-socks5-tunnel.exe', '', SW_HIDE, ewWaitUntilTerminated, rc);
  Result := '';
end;
