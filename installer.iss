; Inno Setup – baut IP-Monitor-Setup.exe (Startmenü, Desktop, Autostart, Deinstallation)
#ifndef MyVersion
  #define MyVersion "2.0"
#endif

[Setup]
AppId={{B7C1A3E2-5D4F-4C0B-9A57-1F6E2D8C4A10}
AppName=IP Monitor
AppVersion={#MyVersion}
AppPublisher=Butchies
DefaultDirName={autopf}\IP-Monitor
DefaultGroupName=IP Monitor
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
OutputDir=dist
OutputBaseFilename=IP-Monitor-Setup
SetupIconFile=icon.ico
UninstallDisplayIcon={app}\IP-Monitor.exe
Compression=lzma2
SolidCompression=yes
DisableProgramGroupPage=yes
CloseApplications=force
RestartApplications=no

[Languages]
Name: "german"; MessagesFile: "compiler:Languages\German.isl"

[Tasks]
Name: "desktopicon"; Description: "Verknüpfung auf dem Desktop erstellen"; Flags: unchecked
Name: "autostart"; Description: "IP Monitor mit Windows starten (Überwachung läuft im Hintergrund)"; Flags: unchecked
Name: "vdd"; Description: "Virtuellen Bildschirm installieren (für einen PC ohne Monitor, richtige Auflösung). Lädt den Treiber 'Virtual Display Driver' per winget. Eine Automatik nimmt den echten Monitor, sobald einer da ist. Braucht Internet und eine Admin-Bestätigung"; GroupDescription: "Optional:"; Flags: unchecked

[Files]
Source: "tools\monitor-auto.ps1"; DestDir: "{app}"; Flags: ignoreversion; Tasks: vdd
Source: "tools\vdd-setup.ps1"; DestDir: "{app}"; Flags: ignoreversion; Tasks: vdd
Source: "dist\IP-Monitor.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\IP Monitor"; Filename: "{app}\IP-Monitor.exe"
Name: "{autoprograms}\IP Monitor Mini"; Filename: "{app}\IP-Monitor.exe"; Parameters: "--mini"
Name: "{autoprograms}\IP Monitor deinstallieren"; Filename: "{uninstallexe}"
Name: "{autodesktop}\IP Monitor"; Filename: "{app}\IP-Monitor.exe"; Tasks: desktopicon
Name: "{userstartup}\IP Monitor"; Filename: "{app}\IP-Monitor.exe"; Parameters: "--tray"; Tasks: autostart

[Run]
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -Command ""Start-Process -FilePath powershell -ArgumentList '-NoProfile -ExecutionPolicy Bypass -File ''{app}\vdd-setup.ps1'' -Ordner ''{app}''' -Verb RunAs -Wait"""; StatusMsg: "Virtueller Bildschirm und Automatik werden eingerichtet (Admin-Bestätigung beachten) ..."; Tasks: vdd; Check: WingetVorhanden; Flags: runhidden waituntilterminated
Filename: "{app}\IP-Monitor.exe"; Description: "IP Monitor jetzt starten"; Flags: nowait postinstall skipifsilent

[Code]
function WingetVorhanden(): Boolean;
begin
  Result := FileExists(ExpandConstant('{localappdata}\Microsoft\WindowsApps\winget.exe')) or FileExists(ExpandConstant('{sys}\winget.exe'));
end;

procedure BeendeProgramm();
var R: Integer;
begin
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM IP-Monitor.exe', '', SW_HIDE, ewWaitUntilTerminated, R);
  Sleep(800);
end;

function InitializeSetup(): Boolean;
begin
  BeendeProgramm();
  Result := True;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssInstall then BeendeProgramm();
  if (CurStep = ssPostInstall) and WizardIsTaskSelected('vdd') and (not WingetVorhanden()) then
    MsgBox('Der virtuelle Bildschirm konnte nicht installiert werden: "winget" fehlt auf diesem PC (App-Installer aus dem Microsoft Store). Du kannst den Treiber später selbst installieren: winget install --id=VirtualDrivers.Virtual-Display-Driver -e', mbInformation, MB_OK);
end;

function InitializeUninstall(): Boolean;
begin
  BeendeProgramm();
  Result := True;
end;
