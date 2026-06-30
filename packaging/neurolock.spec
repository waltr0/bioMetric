# -*- mode: python ; coding: utf-8 -*-
#
# PyInstaller spec for NeuroLock.
#   build:  pyinstaller packaging/neurolock.spec --noconfirm
#
# Produces a one-folder Windows distribution (recommended over one-file for a
# long-running service: faster start, easier to sign individual binaries).
#
# NOTE: build on the TARGET platform (Windows) with all runtime deps installed.
# torch/onnxruntime pull large native libraries; the hooks below ensure they and
# the crypto / pywin32 backends are collected. Tune `excludes` to trim size.

import sys
from PyInstaller.utils.hooks import collect_submodules, collect_dynamic_libs

block_cipher = None

# 19-module application code lives alongside the entry point.
hidden = []
hidden += collect_submodules("cryptography")
hidden += collect_submodules("sklearn")        # M05 baseline
hidden += collect_submodules("numpy")
# torch (M06 STDAT) is heavy; collect what is needed for inference.
try:
    hidden += collect_submodules("torch")
except Exception:
    pass
for opt in ("onnxruntime", "win32timezone", "win32com", "servicemanager",
            "win32serviceutil", "win32service", "win32event", "firebase_admin",
            "tpm2_pytss"):
    hidden.append(opt)

binaries = []
for pkg in ("torch", "onnxruntime"):
    try:
        binaries += collect_dynamic_libs(pkg)
    except Exception:
        pass

# Bundle the module sources as a package next to the binary so imports resolve.
datas = [
    ("../*.py", "neurolock_modules"),   # all M01-M19 .py files
]

a = Analysis(
    ["run_neurolock.py"],
    pathex=[".."],
    binaries=binaries,
    datas=datas,
    hiddenimports=hidden,
    hookspath=[],
    runtime_hooks=[],
    excludes=["matplotlib", "tkinter", "pytest", "IPython", "notebook"],  # not needed at runtime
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
    name="NeuroLock",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,                 # do not UPX-compress signed binaries
    console=True,              # service has no window; console kept for --console mode
    disable_windowed_traceback=False,
    target_arch=None,
    codesign_identity=None,    # sign post-build (see DEPLOYMENT.md)
    entitlements_file=None,
    icon=None,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.zipfiles,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="NeuroLock",
)
