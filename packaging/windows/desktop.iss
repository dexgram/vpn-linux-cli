; Build from the verified portable CLI bundle plus the matching Iced binary.
#define Product "DexGram VPN"
#define Bundle "..\..\dexgram-vpn-windows-x86_64"
#define Gui "..\..\target\release\dexgram-vpn-gui.exe"
#define Icon "..\..\target\desktop-icons\DexGram.ico"

[Setup]
AppId=com.dexgram.VPN
AppName={#Product}
AppVersion={#Version}
AppPublisher=DexGram
DefaultDirName={autopf}\{#Product}
DisableDirPage=yes
UsePreviousAppDir=no
DisableProgramGroupPage=yes
PrivilegesRequired=admin
SetupArchitecture=x64
ArchitecturesAllowed=x64os
OutputDir=..\..\target\installers
OutputBaseFilename=dexgram-vpn-{#Version}-windows-x86_64-setup
SetupIconFile={#Icon}
UninstallDisplayIcon={app}\DexGram.ico
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
RestartApplications=no
#ifdef SignDesktop
SignTool=dexgram
SignedUninstaller=yes
#endif

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "french"; MessagesFile: "compiler:Languages\French.isl"
Name: "spanish"; MessagesFile: "compiler:Languages\Spanish.isl"
Name: "german"; MessagesFile: "compiler:Languages\German.isl"

[Files]
Source: "{#Bundle}\dexgram-vpn.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Bundle}\trusttunnel_client.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Bundle}\wintun.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Bundle}\dexgram-bundle.json"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Bundle}\LICENSE.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Bundle}\TrustTunnel-LICENSE.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Bundle}\Wintun-LICENSE.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Bundle}\NOTICE.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Bundle}\native-cli.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\docs\native-desktop.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Gui}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Icon}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\crates\dexgram-gui\assets\*-LICENSE"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#Product}"; Filename: "{app}\dexgram-vpn-gui.exe"; IconFilename: "{app}\DexGram.ico"

[Code]
var
  Upgrading: Boolean;
  RestartPending: Boolean;
  Failed: Boolean;
  Rollback: Boolean;

function ReadAttributes(Path: String): Integer;
  external 'GetFileAttributesW@kernel32.dll stdcall';

function InstalledPath: Boolean;
begin
  Result := (CompareText(ExpandConstant('{app}'), ExpandConstant('{autopf}\{#Product}')) = 0)
    and ((ReadAttributes(ExpandConstant('{autopf}')) and $400) = 0)
    and ((ReadAttributes(ExpandConstant('{app}')) and $400) = 0)
    and ((ReadAttributes(ExpandConstant('{app}\dexgram-vpn.exe')) and $400) = 0)
    and FileExists(ExpandConstant('{app}\unins000.dat'));
end;

function Cli(Params: String): Boolean;
var
  Code: Integer;
begin
  Result := Exec(ExpandConstant('{app}\dexgram-vpn.exe'), Params,
    ExpandConstant('{app}'), SW_HIDE, ewWaitUntilTerminated, Code) and (Code = 0);
end;

function OriginalOwner: Boolean;
var
  Code: Integer;
begin
  Result := ExecAsOriginalUser(ExpandConstant('{app}\dexgram-vpn.exe'),
    'service verify-owner', ExpandConstant('{app}'), SW_HIDE,
    ewWaitUntilTerminated, Code) and (Code = 0);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  if CompareText(ExpandConstant('{app}'), ExpandConstant('{autopf}\{#Product}')) <> 0 then
  begin
    Result := 'DexGram VPN requires its standard Program Files directory.';
    Exit;
  end;
  Upgrading := DirExists(ExpandConstant('{app}'));
  if not Upgrading and RegKeyExists(HKLM, 'SYSTEM\CurrentControlSet\Services\DexGramVPN') then
  begin
    Result := 'An existing service needs repair or removal before installation.';
    Exit;
  end;
  if Upgrading then
  begin
    if not InstalledPath then
      Result := 'An existing directory or portable service must be removed separately.'
    else if not Cli('service verify-owner') or not OriginalOwner then
      Result := 'Update as the Windows account that installed DexGram VPN.'
    else if not Cli('service stop') then
      Result := 'Cannot stop the service. Check the network and retry.'
    else
      RestartPending := True;
  end;
end;

procedure DeinitializeSetup;
var
  Code: Integer;
begin
  if RestartPending and InstalledPath and (not Cli('service verify-owner') or not Cli('service start')) then
    SuppressibleMsgBox('The service could not restart. Check the installation and run service start as administrator.', mbError, MB_OK, IDOK);
  if Rollback then
  begin
    if not InstalledPath or not Exec(ExpandConstant('{app}\unins000.exe'),
        '/VERYSILENT /NORESTART /SUPPRESSMSGBOXES', ExpandConstant('{autopf}'),
        SW_HIDE, ewWaitUntilTerminated, Code) or (Code <> 0)
        or FileExists(ExpandConstant('{app}\dexgram-vpn.exe')) then
      SuppressibleMsgBox('Setup rollback failed. Retry removal from Windows Installed apps.', mbError, MB_OK, IDOK);
  end;
end;

function GetCustomSetupExitCode: Integer;
begin
  if Failed then Result := 9 else Result := 0;
end;

procedure SetupError(Description: String);
begin
  Log(Description);
  SuppressibleMsgBox(Description, mbError, MB_OK, IDOK);
end;

procedure CurStepChanged(Step: TSetupStep);
begin
  if Step = ssPostInstall then
  begin
    { Inno has committed the files by this point. Report failures to
      unattended callers and explicitly undo an incomplete first setup. }
    Failed := True;
    if Upgrading then
    begin
      if not Cli('service verify-owner') or not Cli('service start') then
      begin
        SetupError('Cannot restart the VPN service. Check the installation.');
        Exit;
      end;
      RestartPending := False;
    end
    else
    begin
      if not SaveStringToFile(ExpandConstant('{app}\setup-pending'), '', False) then
      begin
        SetupError('Cannot record the pending service registration.');
        Exit;
      end;
      Rollback := True;
      if not Cli('service register') then
      begin
        SetupError('Cannot register the verified VPN service.');
        Exit;
      end;
      Rollback := False;
      if not OriginalOwner then
      begin
        if not Cli('service unregister') then
        begin
          SetupError('Account mismatch. Cannot remove the new service. Run service unregister as the installing administrator.');
          Exit;
        end;
        Rollback := True;
        SetupError('Use the same Windows account for setup and administrator approval.');
        Exit;
      end;
      if not DeleteFile(ExpandConstant('{app}\setup-pending')) then
      begin
        SetupError('Registration succeeded but the setup marker could not be removed.');
        Exit;
      end;
    end;
    Failed := False;
  end;
end;

procedure CurUninstallStepChanged(Step: TUninstallStep);
begin
  if Step = usUninstall then
  begin
    if not InstalledPath or not Cli('service purge') then
    begin
      SuppressibleMsgBox('Removal failed. Quit the desktop and retry as the installing user. Check the credential store and the service.', mbError, MB_OK, IDOK);
      Abort;
    end;
  end;
end;
