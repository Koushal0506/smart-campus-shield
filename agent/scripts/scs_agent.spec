# -*- mode: python ; coding: utf-8 -*-
# PyInstaller one-folder spec for Smart Campus Shield AI Windows Agent.
# Why one-folder (COLLECT) instead of one-file:
# - Instant startup at user logon (no temp self-extraction overhead).
# - Fewer antivirus false positives than self-extracting single-file packers.
# - Supports per-file SHA-256 verification via build_manifest.json.

from pathlib import Path

block_cipher = None
AGENT_DIR = Path(SPECPATH).parent

a = Analysis(
    [str(AGENT_DIR / "src" / "scs_agent" / "__main__.py")],
    pathex=[str(AGENT_DIR / "src")],
    binaries=[],
    datas=[
        (str(AGENT_DIR / "assets" / "consent_notice.txt"), "assets"),
        (str(AGENT_DIR / "assets" / "app_icon.ico"), "assets"),
        (str(AGENT_DIR / "extension"), "extension"),
    ],
    hiddenimports=[
        "pystray._win32",
        "win32crypt",
        "win32event",
        "win32api",
        "win32gui",
        "win32process",
        "winerror",
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)
pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="SmartCampusShieldAgent",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    icon=str(AGENT_DIR / "assets" / "app_icon.ico"),
    version=str(AGENT_DIR / "assets" / "version_info.txt"),
)

coll = COLLECT(
    exe,
    a.binaries,
    a.zipfiles,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="SmartCampusShieldAgent",
)
