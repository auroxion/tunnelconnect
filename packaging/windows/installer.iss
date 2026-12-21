; Inno Setup script for TunnelConnect Windows installer
; Compile with: iscc /DMyAppVersion=<version> packaging/windows/installer.iss

#define MyAppName "TunnelConnect"
#define MyAppPublisher "TunnelConnect"
#define MyAppExeName "TunnelConnect.exe"

[Setup]
AppId={{A1B2C3D4-E5F6-7890-ABCD-EF1234567890}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={pf}\{#MyAppName}
DefaultGroupName={#MyAppName}
AllowNoIcons=yes
LicenseFile=..\..\LICENSE
OutputDir=..\..
OutputBaseFilename={#MyAppName}-{#MyAppVersion}-windows-x64-setup
Compression=lzma
SolidCompression=yes
WizardStyle=modern
; Tell the shell the file types changed, so a freshly installed app shows up in
; "Open with" straight away instead of after the next sign-in.
ChangesAssociations=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
; The PyInstaller portable output folder
Source: "..\..\dist\TunnelConnect\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
; The licence the app is under, installed beside it, and the notice that names
; the two bundled cores and their own licences.
Source: "..\..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\NOTICE"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{uninstallexe}"
Name: "{commondesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

[Registry]
; Config files are offered to this app, not taken from anyone. A double-click on
; a type this app owns starts it with the file as its only argument; for every
; other type it only appears in "Open with", so an app the person already uses
; for .hc or .tls keeps it. Nothing here sets a default value on an extension:
; that would make TunnelConnect the handler for every account on the machine,
; which is exactly what the Linux side refuses to do as well.
Root: HKA; Subkey: "Software\Classes\TunnelConnect.Config"; ValueType: string; ValueName: ""; ValueData: "TunnelConnect configuration"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\TunnelConnect.Config"; ValueType: string; ValueName: "FriendlyTypeName"; ValueData: "TunnelConnect configuration"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\TunnelConnect.Config\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: "{app}\{#MyAppExeName},0"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\TunnelConnect.Config\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"" ""%1"""; Flags: uninsdeletekey

; The extensions the codec reads from a real client export, offered in "Open
; with" only. The default handler for each of them is left to whoever owns it.
Root: HKA; Subkey: "Software\Classes\.tls\OpenWithProgids"; ValueType: none; ValueName: "TunnelConnect.Config"; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\.ehi\OpenWithProgids"; ValueType: none; ValueName: "TunnelConnect.Config"; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\.hc\OpenWithProgids"; ValueType: none; ValueName: "TunnelConnect.Config"; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\.npvt\OpenWithProgids"; ValueType: none; ValueName: "TunnelConnect.Config"; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\.npvs\OpenWithProgids"; ValueType: none; ValueName: "TunnelConnect.Config"; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\.npv4\OpenWithProgids"; ValueType: none; ValueName: "TunnelConnect.Config"; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\.hat\OpenWithProgids"; ValueType: none; ValueName: "TunnelConnect.Config"; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\.ha\OpenWithProgids"; ValueType: none; ValueName: "TunnelConnect.Config"; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\.slip\OpenWithProgids"; ValueType: none; ValueName: "TunnelConnect.Config"; Flags: uninsdeletevalue

; The app itself, so it is listed under "Open with" for those types before it
; has ever been chosen for one.
Root: HKA; Subkey: "Software\Classes\Applications\{#MyAppExeName}"; ValueType: string; ValueName: "FriendlyAppName"; ValueData: "{#MyAppName}"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\Applications\{#MyAppExeName}\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"" ""%1"""; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\Applications\{#MyAppExeName}\SupportedTypes"; ValueType: string; ValueName: ".tls"; ValueData: ""; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\Applications\{#MyAppExeName}\SupportedTypes"; ValueType: string; ValueName: ".ehi"; ValueData: ""; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\Applications\{#MyAppExeName}\SupportedTypes"; ValueType: string; ValueName: ".hc"; ValueData: ""; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\Applications\{#MyAppExeName}\SupportedTypes"; ValueType: string; ValueName: ".npvt"; ValueData: ""; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\Applications\{#MyAppExeName}\SupportedTypes"; ValueType: string; ValueName: ".npvs"; ValueData: ""; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\Applications\{#MyAppExeName}\SupportedTypes"; ValueType: string; ValueName: ".npv4"; ValueData: ""; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\Applications\{#MyAppExeName}\SupportedTypes"; ValueType: string; ValueName: ".hat"; ValueData: ""; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\Applications\{#MyAppExeName}\SupportedTypes"; ValueType: string; ValueName: ".ha"; ValueData: ""; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\Applications\{#MyAppExeName}\SupportedTypes"; ValueType: string; ValueName: ".slip"; ValueData: ""; Flags: uninsdeletekey

[Code]
function InitializeSetup(): Boolean;
begin
  Result := True;
end;
