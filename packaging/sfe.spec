# PyInstaller spec for Secure File Encryptor Pro.
# Build with:  python scripts/build.py   (renders icons first, then runs PyInstaller)
import os
import sys
from pathlib import Path

ROOT = Path(SPECPATH).parent
ICONS = ROOT / "build" / "icons"
sys.path.insert(0, str(ROOT / "src"))
from sfe import APP_NAME, __version__  # noqa: E402

# macOS signing (docs/SIGNING.md): the build workflow sets SFE_MACOS_SIGN_IDENTITY to the
# "Developer ID Application" identity from its temporary keychain. PyInstaller then signs
# every binary and the .app with the hardened runtime and a timestamp. Unset: ad-hoc signed.
sign_identity = os.environ.get("SFE_MACOS_SIGN_IDENTITY") or None
entitlements = str(ROOT / "packaging" / "macos" / "entitlements.plist") if sign_identity else None

icon = None
if sys.platform == "win32" and (ICONS / "icon.ico").exists():
    icon = str(ICONS / "icon.ico")
elif sys.platform == "darwin" and (ICONS / "icon.icns").exists():
    icon = str(ICONS / "icon.icns")

# Qt modules the app never uses; leaving them out keeps the download small.
EXCLUDES = [
    "PySide6.Qt3DAnimation", "PySide6.Qt3DCore", "PySide6.Qt3DExtras", "PySide6.Qt3DInput", "PySide6.Qt3DLogic",
    "PySide6.Qt3DRender", "PySide6.QtBluetooth", "PySide6.QtCharts", "PySide6.QtDataVisualization",
    "PySide6.QtDesigner", "PySide6.QtGraphs", "PySide6.QtHelp", "PySide6.QtLocation", "PySide6.QtMultimedia",
    "PySide6.QtMultimediaWidgets", "PySide6.QtNetworkAuth", "PySide6.QtNfc", "PySide6.QtOpenGL",
    "PySide6.QtPdf", "PySide6.QtPdfWidgets", "PySide6.QtPositioning", "PySide6.QtQml", "PySide6.QtQuick",
    "PySide6.QtQuick3D", "PySide6.QtQuickWidgets", "PySide6.QtRemoteObjects", "PySide6.QtScxml",
    "PySide6.QtSensors", "PySide6.QtSerialPort", "PySide6.QtSpatialAudio", "PySide6.QtSql",
    "PySide6.QtStateMachine", "PySide6.QtTest", "PySide6.QtTextToSpeech", "PySide6.QtWebChannel",
    "PySide6.QtWebEngineCore", "PySide6.QtWebEngineWidgets", "PySide6.QtWebSockets", "tkinter",
]

a = Analysis(
    [str(ROOT / "packaging" / "launch.py")],
    pathex=[str(ROOT / "src")],
    hiddenimports=["PySide6.QtSvg", "cryptography.hazmat.primitives.asymmetric.mlkem"],
    excludes=EXCLUDES,
    noarchive=False,
)
# Drop Qt pieces pulled in only by plugins the app never uses (virtual keyboard
# needs QML/Quick, the PDF image plugin needs QtPdf) and Qt's own translations
# (the app is English only). Saves about 30 MB on Linux.
_DROP = ("qtvirtualkeyboard", "qpdf", "Qt6Quick", "Qt6Qml", "Qt6Pdf", "Qt6VirtualKeyboard")


def _keep(entry):
    name = entry[0].replace("\\", "/")
    if "/translations/" in name and name.endswith(".qm"):
        return False
    base = name.rsplit("/", 1)[-1]
    return not any(token in base for token in _DROP)


a.binaries = [b for b in a.binaries if _keep(b)]
a.datas = [d for d in a.datas if _keep(d)]

pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="SecureFileEncryptor",
    console=False,
    icon=icon,
    upx=False,
    codesign_identity=sign_identity,
    entitlements_file=entitlements,
)
coll = COLLECT(exe, a.binaries, a.datas, name="SecureFileEncryptor", upx=False)

if sys.platform == "darwin":
    app = BUNDLE(
        coll,
        name=f"{APP_NAME}.app",
        icon=icon,
        bundle_identifier="io.github.dazedcoder1.securefileencryptor",
        version=__version__,
        info_plist={
            "CFBundleShortVersionString": __version__,
            "NSHighResolutionCapable": True,
            "LSMinimumSystemVersion": "11.0",
            "CFBundleDocumentTypes": [
                {
                    "CFBundleTypeName": "Encrypted file",
                    "CFBundleTypeRole": "Editor",
                    "LSHandlerRank": "Owner",
                    "LSItemContentTypes": ["io.github.dazedcoder1.sfep"],
                }
            ],
            "UTExportedTypeDeclarations": [
                {
                    "UTTypeIdentifier": "io.github.dazedcoder1.sfep",
                    "UTTypeDescription": "Secure File Encryptor file",
                    "UTTypeConformsTo": ["public.data"],
                    "UTTypeTagSpecification": {"public.filename-extension": ["sfep"]},
                }
            ],
        },
    )
