; Inno Setup script: builds SecureFileEncryptor-Setup-<version>.exe from dist\SecureFileEncryptor
; Run after scripts\build.py:  iscc /DAppVersion=2.0.0 packaging\windows\installer.iss
#ifndef AppVersion
  #define AppVersion "2.0.0"
#endif

[Setup]
AppId={{6E7B4D0A-7E52-4C1B-9E27-5F1C2B8A9D31}
AppName=Secure File Encryptor Pro
AppVersion={#AppVersion}
AppPublisher=Dazedcoder
AppPublisherURL=https://github.com/Dazedcoder1/SecureFileEncryptor
DefaultDirName={autopf}\Secure File Encryptor Pro
DefaultGroupName=Secure File Encryptor Pro
UninstallDisplayIcon={app}\SecureFileEncryptor.exe
OutputDir=..\..\dist
OutputBaseFilename=SecureFileEncryptor-Setup-{#AppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesInstallIn64BitMode=x64compatible
ChangesAssociations=yes
PrivilegesRequiredOverridesAllowed=dialog

[Files]
Source: "..\..\dist\SecureFileEncryptor\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion

[Icons]
Name: "{group}\Secure File Encryptor Pro"; Filename: "{app}\SecureFileEncryptor.exe"
Name: "{autodesktop}\Secure File Encryptor Pro"; Filename: "{app}\SecureFileEncryptor.exe"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked
Name: "contextmenu"; Description: "Add ""Encrypt with SFE"" and ""Decrypt with SFE"" to the right-click menu"

[Registry]
Root: HKA; Subkey: "Software\Classes\.sfep"; ValueType: string; ValueData: "SecureFileEncryptor.sfep"; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\SecureFileEncryptor.sfep"; ValueType: string; ValueData: "Encrypted file"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\SecureFileEncryptor.sfep\DefaultIcon"; ValueType: string; ValueData: "{app}\SecureFileEncryptor.exe,0"
Root: HKA; Subkey: "Software\Classes\SecureFileEncryptor.sfep\shell\open\command"; ValueType: string; ValueData: """{app}\SecureFileEncryptor.exe"" gui -- ""%1"""
; Right-click menu (Explorer). Each item opens the app with the file in its list; nothing runs until you press the button.
Root: HKA; Subkey: "Software\Classes\*\shell\SFE.Encrypt"; ValueType: string; ValueData: "Encrypt with SFE"; Tasks: contextmenu; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\*\shell\SFE.Encrypt"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\SecureFileEncryptor.exe,0"; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\*\shell\SFE.Encrypt\command"; ValueType: string; ValueData: """{app}\SecureFileEncryptor.exe"" gui --encrypt -- ""%1"""; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\Directory\shell\SFE.Encrypt"; ValueType: string; ValueData: "Encrypt with SFE"; Tasks: contextmenu; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\Directory\shell\SFE.Encrypt"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\SecureFileEncryptor.exe,0"; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\Directory\shell\SFE.Encrypt\command"; ValueType: string; ValueData: """{app}\SecureFileEncryptor.exe"" gui --encrypt -- ""%1"""; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\SystemFileAssociations\.sfep\shell\SFE.Decrypt"; ValueType: string; ValueData: "Decrypt with SFE"; Tasks: contextmenu; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\SystemFileAssociations\.sfep\shell\SFE.Decrypt"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\SecureFileEncryptor.exe,0"; Tasks: contextmenu
Root: HKA; Subkey: "Software\Classes\SystemFileAssociations\.sfep\shell\SFE.Decrypt\command"; ValueType: string; ValueData: """{app}\SecureFileEncryptor.exe"" gui --decrypt -- ""%1"""; Tasks: contextmenu

[Run]
Filename: "{app}\SecureFileEncryptor.exe"; Description: "Open Secure File Encryptor Pro"; Flags: nowait postinstall skipifsilent
