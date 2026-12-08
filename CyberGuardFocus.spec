# -*- mode: python ; coding: utf-8 -*-

block_cipher = None

a = Analysis(
    ['focus_protocol.py'],
    pathex=['.'],
    binaries=[],
    datas=[],
    hiddenimports=['app_paths', 'windows_integration'],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='CyberGuardFocus',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    uac_admin=False,
    icon='assets/cyberguard.ico',
)
