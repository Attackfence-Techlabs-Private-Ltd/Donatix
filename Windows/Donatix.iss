; Builds Donatix.exe. Compile with: ISCC.exe Donatix.iss

[Setup]
AppName=Donatix
AppVersion=1.1
AppPublisher=AttackFence
; dga_evaluate.exe has C:\Donatix compiled in, so the install location is fixed
DefaultDirName=C:\Donatix
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=.
OutputBaseFilename=Donatix
Compression=lzma2
SolidCompression=yes

[Files]
Source: "install.bat"; DestDir: "{app}\Windows"; Flags: ignoreversion
Source: "DonatixPanel.pyw"; DestDir: "{app}\Windows"; Flags: ignoreversion
Source: "dga_evaluate.exe"; DestDir: "{app}\Windows"; Flags: ignoreversion
; The MSYS2 runtime libraries dga_evaluate.exe was built against, it does not start without them
Source: "*.dll"; DestDir: "{app}\Windows"; Flags: ignoreversion
Source: "scripts\services\*"; DestDir: "{app}\Windows\scripts\services"; Flags: ignoreversion
Source: "scripts\src\*.py"; DestDir: "{app}\Windows\scripts\src"; Flags: ignoreversion
; Threat-intel address and licence key; not in git, so the built Donatix.exe must not be published
Source: "scripts\src\ti_config.json"; DestDir: "{app}\Windows\scripts\src"; Flags: ignoreversion
Source: "scripts\src\brand\*"; DestDir: "{app}\Windows\scripts\src\brand"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Run]
; Installs the missing prerequisites (Python, Wireshark, aiohttp, matplotlib) and creates the scheduled tasks
Filename: "{app}\Windows\install.bat"; Parameters: "/setup"; StatusMsg: "Checking prerequisites and creating scheduled tasks..."
; Opens the console as soon as everything is installed and starts the capture, instead of at the next 5 minute trigger.
; Started with pythonw.exe itself, not the .pyw file: that needs Python registered as its app, which it may not be.
; Runs with Setup's administrator rights, so the console does not ask for them again.
Filename: "{code:PythonW}"; Parameters: """{app}\Windows\DonatixPanel.pyw"" --start"; StatusMsg: "Opening the Donatix console..."; Flags: nowait; Check: HavePython

[UninstallRun]
Filename: "schtasks"; Parameters: "/delete /tn DNSDataAnalytics /f"; Flags: runhidden; RunOnceId: "DNSDataAnalytics"
Filename: "schtasks"; Parameters: "/delete /tn TiAnalytics /f"; Flags: runhidden; RunOnceId: "TiAnalytics"
Filename: "schtasks"; Parameters: "/delete /tn findBeaconingHosts /f"; Flags: runhidden; RunOnceId: "findBeaconingHosts"
Filename: "schtasks"; Parameters: "/delete /tn DGAEvaluation /f"; Flags: runhidden; RunOnceId: "DGAEvaluation"
Filename: "schtasks"; Parameters: "/delete /tn findDnsTunnelingHosts /f"; Flags: runhidden; RunOnceId: "findDnsTunnelingHosts"
Filename: "schtasks"; Parameters: "/delete /tn TsharkQuery /f"; Flags: runhidden; RunOnceId: "TsharkQuery"

[UninstallDelete]
Type: filesandordirs; Name: "{app}\Windows\scripts\src\__pycache__"
Type: files; Name: "{app}\Windows\pythonw.txt"
Type: files; Name: "{autoprograms}\Donatix.lnk"
Type: files; Name: "{autodesktop}\Donatix.lnk"

[Code]
const
  InstallDir = 'C:\Donatix';

function GetFileAttributes(lpFileName: String): Integer;
  external 'GetFileAttributesW@kernel32.dll stdcall';

// Installing over a source checkout would overwrite it, and uninstalling would delete it.
// A link is checked for separately: Setup does not follow links made by non-administrators.
function InitializeSetup(): Boolean;
var
  Attributes: Integer;
begin
  Attributes := GetFileAttributes(InstallDir);
  Result := not (DirExists(InstallDir + '\.git') or
                 ((Attributes <> -1) and ((Attributes and FILE_ATTRIBUTE_REPARSE_POINT) <> 0)));
  if not Result then
    SuppressibleMsgBox(InstallDir + ' is a source checkout, or a link to one.' + #13#10 +
           'Run Windows\install.bat from the checkout instead, or remove the ' + InstallDir + ' link first.',
           mbError, MB_OK, IDOK);
end;

// pythonw.exe of the Python install.bat set up, which it writes to pythonw.txt; '' when it did not finish
function PythonW(Param: String): String;
var
  Path: AnsiString;
begin
  Result := '';
  if LoadStringFromFile(ExpandConstant('{app}\Windows\pythonw.txt'), Path) then
    Result := Trim(String(Path));
  if not FileExists(Result) then
    Result := '';
end;

function HavePython(): Boolean;
begin
  Result := PythonW('') <> '';
end;

// [Icons] would be made before install.bat runs, when the pythonw.exe to point them at is not known yet
procedure CurStepChanged(CurStep: TSetupStep);
var
  Panel: String;
begin
  if (CurStep = ssPostInstall) and HavePython() then
  begin
    Panel := ExpandConstant('{app}\Windows');
    CreateShellLink(ExpandConstant('{autoprograms}\Donatix.lnk'), 'Donatix DNS threat console', PythonW(''),
                    '"' + Panel + '\DonatixPanel.pyw"', Panel, '', 0, SW_SHOWNORMAL);
    CreateShellLink(ExpandConstant('{autodesktop}\Donatix.lnk'), 'Donatix DNS threat console', PythonW(''),
                    '"' + Panel + '\DonatixPanel.pyw"', Panel, '', 0, SW_SHOWNORMAL);
  end;
end;
