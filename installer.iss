; Inno Setup – baut IP-Monitor-Setup.exe (Startmenü, Desktop, Autostart, Deinstallation)
#ifndef MyVersion
  #define MyVersion "1.0"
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

[Files]
Source: "dist\IP-Monitor.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\IP Monitor"; Filename: "{app}\IP-Monitor.exe"
Name: "{autoprograms}\IP Monitor Mini"; Filename: "{app}\IP-Monitor.exe"; Parameters: "--mini"
Name: "{autoprograms}\IP Monitor deinstallieren"; Filename: "{uninstallexe}"
Name: "{autodesktop}\IP Monitor"; Filename: "{app}\IP-Monitor.exe"; Tasks: desktopicon
Name: "{userstartup}\IP Monitor"; Filename: "{app}\IP-Monitor.exe"; Parameters: "--no-browser"; Tasks: autostart

[Run]
Filename: "{app}\IP-Monitor.exe"; Description: "IP Monitor jetzt starten"; Flags: nowait postinstall skipifsilent

[Code]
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
end;

function InitializeUninstall(): Boolean;
begin
  BeendeProgramm();
  Result := True;
end;
