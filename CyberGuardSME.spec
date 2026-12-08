# -*- mode: python ; coding: utf-8 -*-

import os

from PyInstaller.utils.hooks import collect_all

block_cipher = None

webview_datas, webview_binaries, webview_hiddenimports = collect_all("webview")

a = Analysis(
    ['start_system.py'],
    pathex=['.'],
    binaries=[],
    datas=[
        ('UI', 'UI'),
        ('assets', 'assets'),
        ('adapters.json', '.'),
        *webview_datas,
    ],
    hiddenimports=[
        # Internal CyberGuard modules (worker dispatch + launcher entry).
        'app_paths', 'api', 'backup_agent', 'canary', 'command_worker',
        'config', 'file_monitor', 'normal_activity', 'notifier', 'restore',
        'seed_demo_data', 'snapshot_meta', 'state_store',
        'windows_integration', 'start_system',
        # Web framework.
        'flask', 'werkzeug', 'jinja2', 'itsdangerous', 'click',
        # File watching.
        'watchdog', 'watchdog.observers', 'watchdog.observers.winapi',
        'watchdog.events',
        # Native Windows toasts (winrt projections).
        'windows_toasts', 'windows_toasts.toast', 'windows_toasts.toasters',
        'windows_toasts.events', 'windows_toasts.exceptions', 'windows_toasts.toast_audio',
        'windows_toasts.toast_document', 'windows_toasts.wrappers', 'windows_toasts._version',
        'winrt', 'winrt.windows', 'winrt.windows.ui', 'winrt.windows.ui.notifications',
        # Native desktop dashboard window & system tray.
        'webview', *webview_hiddenimports,
        'pystray', 'pystray._win32',
        'PIL', 'PIL.Image', 'PIL.ImageDraw',
    ],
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
    [],
    exclude_binaries=True,
    name='CyberGuardSME',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,  # --noupx
    console=False,  # --windowed
    uac_admin=True,  # Live adapter enforcement needs an elevated process.
    icon='assets/cyberguard.ico',
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,  # --noupx
    name='CyberGuardSME',
)
