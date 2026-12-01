; CyberGuard SME - Windows installer
; Wraps the portable PyInstaller build -> dist\CyberGuardSME\CyberGuardSME.exe
; Output: dist\CyberGuardSME-Setup.exe

[Setup]
AppId={{8F3D4B2A-9C1E-4A7D-B6E5-2D9F0C8A1E47}
AppName=CyberGuard SME
AppVersion=1.0.0
AppPublisher=CyberGuard SME
DefaultDirName={autopf}\CyberGuardSME
DefaultGroupName=CyberGuard SME
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=dist
OutputBaseFilename=CyberGuardSME-Setup
SetupIconFile=assets\cyberguard.ico
UninstallDisplayIcon={app}\CyberGuardSME.exe
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes

[Tasks]
Name: desktopicon; Description: "Create a &desktop icon"; GroupDescription: "Additional icons:"
Name: startupicon; Description: "Launch CyberGuard SME automatically when Windows starts"; GroupDescription: "Additional startup options:"; Flags: unchecked

[Files]
Source: "dist\CyberGuardSME\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\CyberGuard SME"; Filename: "{app}\CyberGuardSME.exe"
Name: "{autodesktop}\CyberGuard SME"; Filename: "{app}\CyberGuardSME.exe"; Tasks: desktopicon
Name: "{userstartup}\CyberGuard SME"; Filename: "{app}\CyberGuardSME.exe"; Tasks: startupicon

[Run]
Filename: "{app}\CyberGuardSME.exe"; Flags: nowait postinstall skipifsilent

[Code]
var
  WatchedDirPage: TInputDirWizardPage;
  ConfigPath: string;

procedure InitializeWizard;
begin
  WatchedDirPage := CreateInputDirPage(wpSelectDir,
    'Watched Folder', 'Choose the folder CyberGuard SME will protect.',
    'CyberGuard SME will protect the following folder.'#13#10#13#10 +
    'To continue, click Next. If you would like to select a different folder, click Browse.',
    False, '');
  WatchedDirPage.Add('');
  WatchedDirPage.Values[0] := ExpandConstant('{localappdata}\CyberGuardSME\watched');
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Chosen: string;
begin
  if CurStep = ssPostInstall then
  begin
    ForceDirectories(ExpandConstant('{localappdata}\CyberGuardSME'));
    Chosen := WatchedDirPage.Values[0];
    if (Chosen = '') then
      Chosen := ExpandConstant('{localappdata}\CyberGuardSME\watched');
    ForceDirectories(Chosen);
    StringChangeEx(Chosen, '\', '\\', True);
    StringChangeEx(Chosen, '"', '\"', True);
    ConfigPath := ExpandConstant('{localappdata}\CyberGuardSME\install_config.json');
    SaveStringToFile(ConfigPath, '{"watched_folders": ["' + Chosen + '"]}', False);
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Answer: Integer;
begin
  if CurUninstallStep = usPostUninstall then
  begin
    if UninstallSilent then
      Exit;
    Answer := MsgBox(
      'Delete CyberGuard SME local data (logs, backups, database) as well?',
      mbConfirmation, MB_YESNO);
    if Answer = IDYES then
      DelTree(ExpandConstant('{localappdata}\CyberGuardSME'), True, True, True);
  end;
end;
