# PyInstaller spec for macOS Apple Silicon CCGuard.app (windowed app bundle).
# Build with: python tools/build_macos.py  (generates build/CCGuard.icns first)
import os
from pathlib import Path
import re

ROOT = Path(SPECPATH).resolve().parent
SCRIPTS = ROOT / 'scripts'
ASSETS = ROOT / 'assets' / 'monitor'
ICON_FILE = ROOT / 'build' / 'CCGuard.icns'
if not ICON_FILE.is_file():
    raise SystemExit('Run tools/build_macos.py: it generates CCGuard.icns first.')

version_text = (SCRIPTS / 'version.py').read_text(encoding='utf-8')
version_match = re.search(r"^__version__ = '([^']+)'$", version_text, re.M)
APP_VERSION = version_match.group(1) if version_match else '0.0.0'

# macOS bundle uses native PingFang SC + SF Mono; skip Windows-only scripts and .ico files.
asset_files = [
    (str(p), 'ccguard/assets/monitor')
    for p in sorted(ASSETS.iterdir())
    if p.is_file() and p.suffix.lower() not in ('.ps1', '.ico')
]

a = Analysis(
    [str(ROOT / 'packaging' / 'ccguard_app.py')],
    pathex=[str(SCRIPTS)],
    datas=asset_files,
    hiddenimports=[
        'monitor', 'macos_probes', 'monitor_webview', 'monitor_gui', 'monitor_history', 'monitor_guide',
        'tray_alerts', 'tray_mac', 'ip_score', 'app_update', 'version',
        'claude_app', 'claude_code_guide', 'firewall_control',
        'webview.platforms.cocoa', 'AppKit', 'Foundation', 'Quartz', 'WebKit', 'UserNotifications',
    ],
    excludes=['yaml', 'unittest', 'pydoc', 'doctest'],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='CCGuard',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    target_arch='arm64',
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name='CCGuard',
)
app = BUNDLE(
    coll,
    name='CCGuard.app',
    icon=str(ICON_FILE),
    bundle_identifier='io.github.sumitarinku.ccguard',
    version=APP_VERSION,
    info_plist={
        'CFBundleName': 'CCGuard',
        'CFBundleDisplayName': 'CCGuard',
        'CFBundleShortVersionString': APP_VERSION,
        'CFBundleVersion': APP_VERSION,
        'LSMinimumSystemVersion': '13.0',
        'NSHighResolutionCapable': True,
        'LSApplicationCategoryType': 'public.app-category.utilities',
    },
)
