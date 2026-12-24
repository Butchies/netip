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

[Types]
Name: "full"; Description: "Alles installieren (IP Monitor und PC Steuerung)"
Name: "compact"; Description: "Nur IP Monitor"
Name: "custom"; Description: "Auswahl selbst treffen"; Flags: iscustom

[Components]
Name: "ipmonitor"; Description: "IP Monitor (Geräte im Netz überwachen)"; Types: full custom compact; Flags: fixed
Name: "pcsteuerung"; Description: "PC Steuerung (Temperaturen, Lüfter, Fernbefehle, Warnungen) – eigenes Programm mit Fenster und Symbol bei der Uhr"; Types: full custom

[Tasks]
Name: "desktopicon"; Description: "Verknüpfungen auf dem Desktop erstellen (IP Monitor und PC Steuerung)"; Flags: unchecked
Name: "autostart"; Description: "IP Monitor mit Windows starten (Überwachung läuft im Hintergrund)"; Flags: unchecked
Name: "vdd"; Description: "Virtuellen Bildschirm installieren (für einen PC ohne Monitor, richtige Auflösung). Lädt den Treiber 'Virtual Display Driver' per winget. Eine Automatik nimmt den echten Monitor, sobald einer da ist. Braucht Internet und eine Admin-Bestätigung"; GroupDescription: "Optional:"; Flags: unchecked
Name: "vdd2"; Description: "Virtueller Bildschirm: 2 Monitore (nur mit dem Haken oben)"; GroupDescription: "Anzahl virtueller Bildschirme:"; Flags: exclusive
Name: "vdd1"; Description: "Virtueller Bildschirm: 1 Monitor (nur mit dem Haken oben)"; GroupDescription: "Anzahl virtueller Bildschirme:"; Flags: exclusive unchecked

[Files]
Source: "tools\monitor-auto.ps1"; DestDir: "{app}"; Flags: ignoreversion; Tasks: vdd
Source: "tools\vdd-monitore.ps1"; DestDir: "{app}"; Flags: ignoreversion; Tasks: vdd
Source: "tools\setup-admin.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "dist\PC-Steuerung.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: pcsteuerung
Source: "dist\IP-Monitor.exe"; DestDir: "{app}"; Flags: ignoreversion; Components: ipmonitor

[Icons]
Name: "{autoprograms}\IP Monitor"; Filename: "{app}\IP-Monitor.exe"
Name: "{autoprograms}\IP Monitor Mini"; Filename: "{app}\IP-Monitor.exe"; Parameters: "--mini"
Name: "{autoprograms}\PC Steuerung"; Filename: "{app}\PC-Steuerung.exe"; Components: pcsteuerung
Name: "{autoprograms}\PC Steuerung Zugangscode"; Filename: "{app}\PC-Steuerung.exe"; Parameters: "--code"; Components: pcsteuerung
Name: "{autoprograms}\PC Steuerung Einstellungen (Programme, Datei)"; Filename: "{app}\PC-Steuerung.exe"; Parameters: "--config"; Components: pcsteuerung
Name: "{autoprograms}\IP Monitor deinstallieren"; Filename: "{uninstallexe}"
Name: "{autodesktop}\IP Monitor"; Filename: "{app}\IP-Monitor.exe"; Tasks: desktopicon
Name: "{autodesktop}\PC Steuerung"; Filename: "{app}\PC-Steuerung.exe"; Tasks: desktopicon; Components: pcsteuerung
Name: "{userstartup}\IP Monitor"; Filename: "{app}\IP-Monitor.exe"; Parameters: "--tray"; Tasks: autostart

[Run]
Filename: "{app}\PC-Steuerung.exe"; Description: "Eigenes Programmfenster der PC Steuerung jetzt öffnen"; Flags: nowait postinstall skipifsilent; Components: pcsteuerung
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

procedure AdminSchritt();
var R, V, P, M: Integer;
begin
  V := 0; P := 0; M := 2;
  if WizardIsTaskSelected('vdd1') then M := 1;
  if WizardIsTaskSelected('vdd') and WingetVorhanden() then V := 1;
  if WizardIsComponentSelected('pcsteuerung') then P := 1;
  if (V = 0) and (P = 0) then Exit;
  if V = 1 then begin
    // winget laesst sich nur als normaler Benutzer ausfuehren (nicht als Administrator); der Treiber fragt selbst nach Windows-Bestaetigung
    WizardForm.StatusLabel.Caption := 'Virtueller Bildschirm wird installiert (bitte Windows-Abfrage bestätigen) ...';
    ExecAsOriginalUser(ExpandConstant('{cmd}'), '/C winget install --id=VirtualDrivers.Virtual-Display-Driver -e --silent --accept-package-agreements --accept-source-agreements > "%TEMP%\ipmonitor-vdd.log" 2>&1', '', SW_HIDE, ewWaitUntilTerminated, R);
  end;
  WizardForm.StatusLabel.Caption := 'Einrichtung mit Administrator-Rechten (bitte Windows-Abfrage bestätigen) ...';
  ShellExec('runas', ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
    '-NoProfile -ExecutionPolicy Bypass -File "' + ExpandConstant('{app}\setup-admin.ps1') + '" -Ordner "' + ExpandConstant('{app}') + '" -Vdd ' + IntToStr(V) + ' -Monitore ' + IntToStr(M) + ' -Pcs ' + IntToStr(P) + ' -Benutzer "' + GetUserNameString() + '"',
    '', SW_HIDE, ewWaitUntilTerminated, R);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssInstall then BeendeProgramm();
  if CurStep = ssPostInstall then AdminSchritt();
  if (CurStep = ssPostInstall) and WizardIsTaskSelected('vdd') and (not WingetVorhanden()) then
    MsgBox('Der virtuelle Bildschirm konnte nicht installiert werden: "winget" fehlt auf diesem PC (App-Installer aus dem Microsoft Store). Du kannst den Treiber später selbst installieren: winget install --id=VirtualDrivers.Virtual-Display-Driver -e', mbInformation, MB_OK);
end;

function InitializeUninstall(): Boolean;
begin
  BeendeProgramm();
  Result := True;
end;
