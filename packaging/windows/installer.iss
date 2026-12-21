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
; Which config types this app claims, and how far. The codec opens some formats
; in every shape we have evidence for, some only in some shapes, and two not at
; all; the registration follows that split rather than the extension list.
;
; - Opens every shape: the extension's default value names this app, so a
;   double-click imports the file.
; - Opens some shapes, or carried but unproven: offered in "Open with" only, so
;   whoever owns the type keeps it and this app is one choice among several.
; - Never opens: not registered at all, so nothing offers a file this app would
;   only refuse.
;
; Windows 10 and later keep the person's own "Always open with" choice over any
; of this, so a default written here never overrides one somebody made.
Root: HKA; Subkey: "Software\Classes\TunnelConnect.Config"; ValueType: string; ValueName: ""; ValueData: "TunnelConnect configuration"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\TunnelConnect.Config"; ValueType: string; ValueName: "FriendlyTypeName"; ValueData: "TunnelConnect configuration"; Flags: uninsdeletekey
; Every extension this app claims shows this icon in Explorer, defaults and
; "Open with" alike: it is the config-file icon, not the application icon.
Root: HKA; Subkey: "Software\Classes\TunnelConnect.Config\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: "{app}\dev.tunnelconnect.Config.ico,0"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\TunnelConnect.Config\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"" ""%1"""; Flags: uninsdeletekey

; An install made before this change wrote itself as the default for the seven
; extensions below. That was our takeover, not the person's choice, so an upgrade
; undoes it - but only where the value is still exactly ours. Anything else is
; left alone: that is somebody's decision, or another app's.
Root: HKA; Subkey: "Software\Classes\.tls"; ValueType: string; ValueName: ""; ValueData: ""; Flags: deletevalue; Check: TookOverType('.tls')
Root: HKA; Subkey: "Software\Classes\.hc"; ValueType: string; ValueName: ""; ValueData: ""; Flags: deletevalue; Check: TookOverType('.hc')
Root: HKA; Subkey: "Software\Classes\.npvt"; ValueType: string; ValueName: ""; ValueData: ""; Flags: deletevalue; Check: TookOverType('.npvt')
Root: HKA; Subkey: "Software\Classes\.dark"; ValueType: string; ValueName: ""; ValueData: ""; Flags: deletevalue; Check: TookOverType('.dark')
Root: HKA; Subkey: "Software\Classes\.darktunnel"; ValueType: string; ValueName: ""; ValueData: ""; Flags: deletevalue; Check: TookOverType('.darktunnel')
Root: HKA; Subkey: "Software\Classes\.darkcloud"; ValueType: string; ValueName: ""; ValueData: ""; Flags: deletevalue; Check: TookOverType('.darkcloud')
Root: HKA; Subkey: "Software\Classes\.slip"; ValueType: string; ValueName: ""; ValueData: ""; Flags: deletevalue; Check: TookOverType('.slip')

; Offered in "Open with" for every shape we have seen: TLS Tunnel, HTTP Custom,
; NPV Tunnel's .npvt, Dark Tunnel and SlipNet. Offered, not taken: no default
; value is written for any extension, so double-clicking a .tls still opens
; whatever the person had it set to.
Root: HKA; Subkey: "Software\Classes\.tls\OpenWithProgids"; ValueType: none; ValueName: "TunnelConnect.Config"; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\.hc\OpenWithProgids"; ValueType: none; ValueName: "TunnelConnect.Config"; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\.npvt\OpenWithProgids"; ValueType: none; ValueName: "TunnelConnect.Config"; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\.dark\OpenWithProgids"; ValueType: none; ValueName: "TunnelConnect.Config"; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\.darktunnel\OpenWithProgids"; ValueType: none; ValueName: "TunnelConnect.Config"; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\.darkcloud\OpenWithProgids"; ValueType: none; ValueName: "TunnelConnect.Config"; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\.slip\OpenWithProgids"; ValueType: none; ValueName: "TunnelConnect.Config"; Flags: uninsdeletevalue

; Some shapes only, or carried but not proven: NPV Tunnel's .npvs (an
; app-key-locked container cannot be opened), HA Tunnel Plus (only the Xray
; shape reads), HTTP Injector (no real export has opened yet) and NetMod (no
; real file seen yet). Offered in "Open with", never taken.
Root: HKA; Subkey: "Software\Classes\.npvs\OpenWithProgids"; ValueType: none; ValueName: "TunnelConnect.Config"; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\.hat\OpenWithProgids"; ValueType: none; ValueName: "TunnelConnect.Config"; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\.ha\OpenWithProgids"; ValueType: none; ValueName: "TunnelConnect.Config"; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\.ehi\OpenWithProgids"; ValueType: none; ValueName: "TunnelConnect.Config"; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\.nm\OpenWithProgids"; ValueType: none; ValueName: "TunnelConnect.Config"; Flags: uninsdeletevalue

; Not registered anywhere: .npv4 is NPV Tunnel's legacy one-liner, which this
; build recognises and refuses; .ssc has never been decoded by anything; and
; Soar is decoded by the codec but this app refuses to import it at all.

; The app itself, so it is listed under "Open with" for those types before it
; has ever been chosen for one.
Root: HKA; Subkey: "Software\Classes\Applications\{#MyAppExeName}"; ValueType: string; ValueName: "FriendlyAppName"; ValueData: "{#MyAppName}"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\Applications\{#MyAppExeName}\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"" ""%1"""; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\Applications\{#MyAppExeName}\SupportedTypes"; ValueType: string; ValueName: ".tls"; ValueData: ""; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\Applications\{#MyAppExeName}\SupportedTypes"; ValueType: string; ValueName: ".hc"; ValueData: ""; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\Applications\{#MyAppExeName}\SupportedTypes"; ValueType: string; ValueName: ".npvt"; ValueData: ""; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\Applications\{#MyAppExeName}\SupportedTypes"; ValueType: string; ValueName: ".dark"; ValueData: ""; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\Applications\{#MyAppExeName}\SupportedTypes"; ValueType: string; ValueName: ".darktunnel"; ValueData: ""; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\Applications\{#MyAppExeName}\SupportedTypes"; ValueType: string; ValueName: ".darkcloud"; ValueData: ""; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\Applications\{#MyAppExeName}\SupportedTypes"; ValueType: string; ValueName: ".slip"; ValueData: ""; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\Applications\{#MyAppExeName}\SupportedTypes"; ValueType: string; ValueName: ".npvs"; ValueData: ""; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\Applications\{#MyAppExeName}\SupportedTypes"; ValueType: string; ValueName: ".hat"; ValueData: ""; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\Applications\{#MyAppExeName}\SupportedTypes"; ValueType: string; ValueName: ".ha"; ValueData: ""; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\Applications\{#MyAppExeName}\SupportedTypes"; ValueType: string; ValueName: ".ehi"; ValueData: ""; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\Applications\{#MyAppExeName}\SupportedTypes"; ValueType: string; ValueName: ".nm"; ValueData: ""; Flags: uninsdeletekey

[Code]
function InitializeSetup(): Boolean;
begin
  Result := True;
end;

function TookOverType(const Extension: String): Boolean;
var
  Current: String;
begin
  // True only when the default value for this extension is still this app's
  // own progid, which is the value an earlier install wrote over the person's
  // choice. A different value belongs to them or to another app and is kept.
  Result := RegQueryStringValue(HKA, 'Software\Classes\' + Extension, '', Current)
    and (CompareText(Current, 'TunnelConnect.Config') = 0);
end;
