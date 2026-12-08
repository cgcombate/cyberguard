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
; Machine-wide protocol registration (HKLM) and Program Files installation
; require elevation.  Standard Users still run the installed binaries without
; UAC: Program Files grants read/execute and CyberGuardFocus.exe is asInvoker.
PrivilegesRequired=admin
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

[Dirs]
; The default watched folder is pre-filled by the wizard; create it so the
; monitor/canary can bind even if the user accepts the default (configured
; folders chosen via Browse already exist).
Name: "{localappdata}\CyberGuardSME\watched"

[Icons]
Name: "{autoprograms}\CyberGuard SME"; Filename: "{app}\CyberGuardSME.exe"
Name: "{autodesktop}\CyberGuard SME"; Filename: "{app}\CyberGuardSME.exe"; Tasks: desktopicon
Name: "{userstartup}\CyberGuard SME"; Filename: "{app}\CyberGuardSME.exe"; Tasks: startupicon

[Registry]
; Machine-wide URL handlers -> the non-elevated focus helper in {app}.  Never
; the elevated launcher, and never a PyInstaller _internal\ path.
Root: HKLM; Subkey: "Software\Classes\cyberguardsme"; ValueType: string; ValueName: ""; ValueData: "URL:CyberGuard SME Protocol"; Flags: uninsdeletekey
Root: HKLM; Subkey: "Software\Classes\cyberguardsme"; ValueType: string; ValueName: "URL Protocol"; ValueData: ""
Root: HKLM; Subkey: "Software\Classes\cyberguardsme\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: """{app}\CyberGuardSME.exe"",0"
Root: HKLM; Subkey: "Software\Classes\cyberguardsme\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\CyberGuardFocus.exe"" ""%1"""
Root: HKLM; Subkey: "Software\Classes\cyberguard"; ValueType: string; ValueName: ""; ValueData: "URL:CyberGuard SME Protocol"; Flags: uninsdeletekey
Root: HKLM; Subkey: "Software\Classes\cyberguard"; ValueType: string; ValueName: "URL Protocol"; ValueData: ""
Root: HKLM; Subkey: "Software\Classes\cyberguard\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: """{app}\CyberGuardSME.exe"",0"
Root: HKLM; Subkey: "Software\Classes\cyberguard\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\CyberGuardFocus.exe"" ""%1"""
; HKCU wins over HKLM in the shell lookup.  Delete stale per-user handlers from
; older builds (including broken _internal\ and --focus commands) so the
; machine-wide helper above is authoritative for the installing account.
Root: HKCU; Subkey: "Software\Classes\cyberguardsme"; Flags: deletekey
Root: HKCU; Subkey: "Software\Classes\cyberguard"; Flags: deletekey

[Run]
Filename: "{app}\CyberGuardSME.exe"; Flags: nowait postinstall skipifsilent

[UninstallRun]
; Stop the launcher and every supervised API/worker child before binaries are
; removed.  /T kills the whole process tree; /F guarantees a stuck child exits.
Filename: "{sys}\taskkill.exe"; Parameters: "/IM CyberGuardSME.exe /T /F"; Flags: runhidden; RunOnceId: "StopCyberGuard"

[Code]
var
  WatchedFoldersPage: TWizardPage;
  WatchedFoldersList: TNewListBox;
  AddFolderButton: TNewButton;
  RemoveFolderButton: TNewButton;
  VaultPage: TInputDirWizardPage;

function NormalizePathForCompare(const PathStr: string): string;
begin
  Result := Lowercase(ExpandConstant(PathStr));
  StringChangeEx(Result, '/', '\', True);
  while (Length(Result) > 3) and (Result[Length(Result)] = '\') do
    Delete(Result, Length(Result), 1);
end;

function IsDriveRoot(const PathStr: string): Boolean;
var
  Norm: string;
begin
  Norm := NormalizePathForCompare(PathStr);
  Result := (Length(Norm) = 2) and (Norm[2] = ':');
  if (Length(Norm) = 3) and (Norm[2] = ':') and (Norm[3] = '\') then
    Result := True;
end;

function PathWithin(const Child, Parent: string): Boolean;
var
  C, P: string;
begin
  C := NormalizePathForCompare(Child);
  P := NormalizePathForCompare(Parent);
  if (Length(P) = 3) and (P[2] = ':') and (P[3] = '\') then
    Result := (Length(C) >= 3) and (Copy(C, 1, 3) = P)
  else
    Result := (C = P) or (Pos(P + '\', C) = 1);
end;

function IsBlockedSystemPath(const PathStr: string): Boolean;
var
  WindowsDir, PF, PF86: string;
begin
  WindowsDir := ExpandConstant('{win}');
  PF := ExpandConstant('{commonpf}');
  PF86 := ExpandConstant('{commonpf32}');
  Result := PathWithin(PathStr, WindowsDir) or PathWithin(PathStr, PF) or PathWithin(PathStr, PF86);
end;

function IsBlockedDataDir(const PathStr: string): Boolean;
begin
  Result := PathWithin(PathStr, ExpandConstant('{localappdata}\CyberGuardSME'));
end;

function IsDefaultWatchedFolder(const PathStr: string): Boolean;
begin
  // The wizard pre-fills this safe fallback, which lives under the app's data
  // directory.  Allow exactly that folder while still rejecting the data
  // directory itself (and the vault inside it).
  Result := NormalizePathForCompare(PathStr) =
    NormalizePathForCompare(ExpandConstant('{localappdata}\CyberGuardSME\watched'));
end;

function ValidateWatchedFolder(const PathStr: string; ExistingIndex: Integer): string;
var
  I: Integer;
  Other: string;
begin
  Result := '';
  if Trim(PathStr) = '' then
  begin
    Result := 'Please choose a folder to protect.';
    Exit;
  end;
  if IsDriveRoot(PathStr) then
  begin
    Result := 'Refusing to watch the filesystem drive root "' + PathStr + '". Choose a business folder instead.';
    Exit;
  end;
  if IsBlockedSystemPath(PathStr) then
  begin
    Result := 'Refusing to watch a Windows/Program Files location ("' + PathStr + '"). Choose a business folder instead.';
    Exit;
  end;
  if IsBlockedDataDir(PathStr) and not IsDefaultWatchedFolder(PathStr) then
  begin
    Result := 'Refusing to watch "' + PathStr + '" because it is inside CyberGuard''s private data directory. Choose a business folder instead.';
    Exit;
  end;
  for I := 0 to WatchedFoldersList.Items.Count - 1 do
  begin
    if I = ExistingIndex then
      Continue;
    Other := WatchedFoldersList.Items[I];
    if NormalizePathForCompare(Other) = NormalizePathForCompare(PathStr) then
    begin
      Result := 'That folder is already in the protected list.';
      Exit;
    end;
    if PathWithin(PathStr, Other) then
    begin
      Result := '"' + PathStr + '" is inside the already-watched folder "' + Other + '". Watched folders cannot be nested.';
      Exit;
    end;
    if PathWithin(Other, PathStr) then
    begin
      Result := '"' + PathStr + '" would contain the already-watched folder "' + Other + '". Watched folders cannot be nested.';
      Exit;
    end;
  end;
end;

function ValidateVaultPath(const PathStr: string): string;
var
  I: Integer;
  Watched: string;
begin
  Result := '';
  if Trim(PathStr) = '' then
  begin
    Result := 'Please choose a snapshot vault folder.';
    Exit;
  end;
  if IsDriveRoot(PathStr) then
  begin
    Result := 'Refusing to use the filesystem drive root "' + PathStr + '" as the backup vault. Choose a dedicated folder instead.';
    Exit;
  end;
  if IsBlockedSystemPath(PathStr) then
  begin
    Result := 'Refusing to use a Windows/Program Files location ("' + PathStr + '") as the backup vault.';
    Exit;
  end;
  if PathWithin(PathStr, ExpandConstant('{localappdata}\CyberGuardSME')) and (NormalizePathForCompare(PathStr) = NormalizePathForCompare(ExpandConstant('{localappdata}\CyberGuardSME'))) then
  begin
    Result := 'Refusing to use CyberGuard''s private data directory directly as the vault. Choose a subfolder.';
    Exit;
  end;
  for I := 0 to WatchedFoldersList.Items.Count - 1 do
  begin
    Watched := WatchedFoldersList.Items[I];
    if NormalizePathForCompare(Watched) = NormalizePathForCompare(PathStr) then
    begin
      Result := 'The backup vault cannot be the watched folder "' + Watched + '". Choose a separate location.';
      Exit;
    end;
    if PathWithin(PathStr, Watched) then
    begin
      Result := 'The backup vault "' + PathStr + '" is inside the watched folder "' + Watched + '". Choose a separate location.';
      Exit;
    end;
    if PathWithin(Watched, PathStr) then
    begin
      Result := 'The backup vault "' + PathStr + '" contains the watched folder "' + Watched + '". Choose a separate location.';
      Exit;
    end;
  end;
end;

procedure AddWatchedFolderClick(Sender: TObject);
var
  Folder, Err: string;
begin
  Folder := '';
  if BrowseForFolder('Choose a folder CyberGuard SME will protect', Folder, False) then
  begin
    Err := ValidateWatchedFolder(Folder, -1);
    if Err <> '' then
    begin
      MsgBox(Err, mbError, MB_OK);
      Exit;
    end;
    WatchedFoldersList.Items.Add(Folder);
  end;
end;

procedure RemoveWatchedFolderClick(Sender: TObject);
begin
  if (WatchedFoldersList.ItemIndex >= 0) and (WatchedFoldersList.Items.Count > 1) then
    WatchedFoldersList.Items.Delete(WatchedFoldersList.ItemIndex)
  else if WatchedFoldersList.Items.Count <= 1 then
    MsgBox('At least one valid watched folder is required.', mbError, MB_OK);
end;

procedure InitializeWizard;
var
  DefaultFolder, DefaultVault: string;
  InfoLabel: TNewStaticText;
begin
  DefaultFolder := ExpandConstant('{localappdata}\CyberGuardSME\watched');
  DefaultVault := ExpandConstant('{localappdata}\CyberGuardSME\backups');

  WatchedFoldersPage := CreateCustomPage(wpSelectDir,
    'Watched Folders', 'Choose the folders CyberGuard SME will protect.');
  InfoLabel := TNewStaticText.Create(WatchedFoldersPage);
  InfoLabel.Parent := WatchedFoldersPage.Surface;
  InfoLabel.Caption := 'CyberGuard SME will protect the following folders. Click Add Folder... to add more.'#13#10 +
    'At least one valid folder is required before continuing.';
  InfoLabel.WordWrap := True;
  InfoLabel.Left := 0;
  InfoLabel.Top := 0;
  InfoLabel.Width := WatchedFoldersPage.SurfaceWidth;

  WatchedFoldersList := TNewListBox.Create(WatchedFoldersPage);
  WatchedFoldersList.Parent := WatchedFoldersPage.Surface;
  WatchedFoldersList.Left := 0;
  WatchedFoldersList.Top := InfoLabel.Top + InfoLabel.Height + 12;
  WatchedFoldersList.Width := WatchedFoldersPage.SurfaceWidth - 110;
  WatchedFoldersList.Height := 180;
  WatchedFoldersList.Items.Add(DefaultFolder);

  AddFolderButton := TNewButton.Create(WatchedFoldersPage);
  AddFolderButton.Parent := WatchedFoldersPage.Surface;
  AddFolderButton.Caption := 'Add Folder...';
  AddFolderButton.Left := WatchedFoldersList.Left + WatchedFoldersList.Width + 8;
  AddFolderButton.Top := WatchedFoldersList.Top;
  AddFolderButton.Width := 100;
  AddFolderButton.OnClick := @AddWatchedFolderClick;

  RemoveFolderButton := TNewButton.Create(WatchedFoldersPage);
  RemoveFolderButton.Parent := WatchedFoldersPage.Surface;
  RemoveFolderButton.Caption := 'Remove';
  RemoveFolderButton.Left := AddFolderButton.Left;
  RemoveFolderButton.Top := AddFolderButton.Top + AddFolderButton.Height + 8;
  RemoveFolderButton.Width := 100;
  RemoveFolderButton.OnClick := @RemoveWatchedFolderClick;

  VaultPage := CreateInputDirPage(WatchedFoldersPage.ID,
    'Backup Snapshot Vault', 'Choose where CyberGuard SME stores backup snapshots.',
    'CyberGuard SME will store recovery snapshots in the following folder.'#13#10#13#10 +
    'To continue, click Next. If you would like to select a different folder, click Browse.',
    False, '');
  VaultPage.Add('');
  VaultPage.Values[0] := DefaultVault;
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  I: Integer;
  Err: string;
  VaultPath: string;
begin
  Result := True;
  if CurPageID = WatchedFoldersPage.ID then
  begin
    if WatchedFoldersList.Items.Count < 1 then
    begin
      MsgBox('At least one valid watched folder is required before continuing.', mbError, MB_OK);
      Result := False;
      Exit;
    end;
    for I := 0 to WatchedFoldersList.Items.Count - 1 do
    begin
      Err := ValidateWatchedFolder(WatchedFoldersList.Items[I], I);
      if Err <> '' then
      begin
        MsgBox(Err, mbError, MB_OK);
        Result := False;
        Exit;
      end;
    end;
  end;
  if CurPageID = VaultPage.ID then
  begin
    VaultPath := VaultPage.Values[0];
    Err := ValidateVaultPath(VaultPath);
    if Err <> '' then
    begin
      MsgBox(Err, mbError, MB_OK);
      Result := False;
      Exit;
    end;
  end;
end;

function JsonEscape(const S: string): string;
begin
  Result := S;
  StringChangeEx(Result, '\', '\\', True);
  StringChangeEx(Result, '"', '\"', True);
end;

function MergeInstallConfig(const Existing: string; Folders: TNewListBox; const Vault: string): string;
var
  I, P, KeyStart, KeyEnd, ColonPos, ValStart, ValEnd, Depth: Integer;
  C: Char;
  Key, OutStr, RawVal: string;
  First: Boolean;
begin
  OutStr := '{' + #13#10 + '  "watched_folders": [';
  for I := 0 to Folders.Items.Count - 1 do
  begin
    OutStr := OutStr + '"' + JsonEscape(Folders.Items[I]) + '"';
    if I < Folders.Items.Count - 1 then
      OutStr := OutStr + ', ';
  end;
  OutStr := OutStr + '],' + #13#10 + '  "backup_vault_dir": "' + JsonEscape(Vault) + '"';
  First := False;

  // Preserve unknown top-level keys from existing config.
  if Trim(Existing) <> '' then
  begin
    P := Pos('{', Existing);
    if P > 0 then
    begin
      P := P + 1;
      while P <= Length(Existing) do
      begin
        while (P <= Length(Existing)) and ((Existing[P] = ' ') or (Existing[P] = #13) or (Existing[P] = #10) or (Existing[P] = #9) or (Existing[P] = ',')) do
          P := P + 1;
        if (P > Length(Existing)) or (Existing[P] = '}') then Break;
        if Existing[P] <> '"' then begin P := P + 1; Continue; end;
        KeyStart := P + 1;
        KeyEnd := KeyStart;
        while (KeyEnd <= Length(Existing)) and (Existing[KeyEnd] <> '"') do KeyEnd := KeyEnd + 1;
        Key := Copy(Existing, KeyStart, KeyEnd - KeyStart);
        ColonPos := KeyEnd + 1;
        while (ColonPos <= Length(Existing)) and (Existing[ColonPos] <> ':') do ColonPos := ColonPos + 1;
        ValStart := ColonPos + 1;
        while (ValStart <= Length(Existing)) and ((Existing[ValStart] = ' ') or (Existing[ValStart] = #13) or (Existing[ValStart] = #10) or (Existing[ValStart] = #9)) do
          ValStart := ValStart + 1;
        ValEnd := ValStart;
        Depth := 0;
        while ValEnd <= Length(Existing) do
        begin
          C := Existing[ValEnd];
          if C = '"' then
          begin
            ValEnd := ValEnd + 1;
            while (ValEnd <= Length(Existing)) and (Existing[ValEnd] <> '"') do
            begin
              if Existing[ValEnd] = '\' then ValEnd := ValEnd + 1;
              ValEnd := ValEnd + 1;
            end;
          end
          else if (C = '{') or (C = '[') then
            Depth := Depth + 1
          else if (C = '}') or (C = ']') then
          begin
            if Depth = 0 then Break;
            Depth := Depth - 1;
          end
          else if (C = ',') and (Depth = 0) then
            Break;
          ValEnd := ValEnd + 1;
        end;
        RawVal := Trim(Copy(Existing, ValStart, ValEnd - ValStart));
        if (Lowercase(Key) <> 'watched_folders') and (Lowercase(Key) <> 'watched_folder') and (Lowercase(Key) <> 'backup_vault_dir') and (RawVal <> '') then
          OutStr := OutStr + ',' + #13#10 + '  "' + JsonEscape(Key) + '": ' + RawVal;
        P := ValEnd;
        if (P <= Length(Existing)) and (Existing[P] = ',') then P := P + 1;
      end;
    end;
  end;

  OutStr := OutStr + #13#10 + '}';
  Result := OutStr;
end;

function LoadExistingConfig: string;
var
  S: AnsiString;
begin
  S := '';
  if LoadStringFromFile(ExpandConstant('{localappdata}\CyberGuardSME\install_config.json'), S) then
    Result := String(S)
  else
    Result := '';
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
    SaveStringToFile(ExpandConstant('{localappdata}\CyberGuardSME\install_config.json'),
      MergeInstallConfig(LoadExistingConfig(), WatchedFoldersList, VaultPage.Values[0]), False);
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
