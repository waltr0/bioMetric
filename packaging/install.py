"""
NeuroLock installer (Windows).

Run elevated (Administrator):

    python install.py --owner-key-out C:\\neurolock-owner-key.pem

Steps:
  1. Create the runtime directory tree under %LOCALAPPDATA%\\NeuroLock.
  2. Write a default config.json if none exists.
  3. First-run provisioning (owner keypair handoff + TPM-sealed vault key +
     initial consent) by invoking the entry point's --first-run path.
  4. Register the NeuroLock Windows service (M12) for automatic start.

This script is structured for a Windows build/deploy host. The service
registration uses pywin32 and the M12 service class; on non-Windows it stops
after the provisioning step with a clear message.
"""

from __future__ import annotations

import argparse
import os
import platform
import subprocess
import sys


def runtime_dir() -> str:
    if platform.system() == "Windows":
        base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
        return os.path.join(base, "NeuroLock")
    return os.path.join(os.path.expanduser("~"), ".neurolock")


def ensure_dirs() -> str:
    root = runtime_dir()
    for sub in ("", "vault", "logs", "models", "spool"):
        os.makedirs(os.path.join(root, sub), exist_ok=True)
    print(f"runtime tree ready at {root}")
    return root


def write_default_config(root: str) -> None:
    cfg_path = os.path.join(root, "config.json")
    if os.path.exists(cfg_path):
        print(f"config exists: {cfg_path}")
        return
    try:
        from config import NeuroLockConfig
        cfg = NeuroLockConfig()
        cfg.paths.state_dir = root
        cfg.derive_paths()
        cfg.save(cfg_path)
        print(f"wrote default config: {cfg_path}")
    except Exception as exc:  # pragma: no cover
        print(f"could not write default config ({exc}); the app will use built-in defaults")


def provision(owner_key_out: str | None) -> int:
    entry = os.path.join(os.path.dirname(__file__), "run_neurolock.py")
    cmd = [sys.executable, entry, "--first-run"]
    if owner_key_out:
        cmd += ["--owner-key-out", owner_key_out]
    print("running first-run provisioning ...")
    return subprocess.call(cmd)


def register_service() -> int:
    if platform.system() != "Windows":
        print("service registration is Windows-only; skipping on this platform.")
        return 0
    try:
        # M12 exposes the pywin32 ServiceFramework class + install helper.
        import service as m12
    except Exception as exc:  # pragma: no cover
        print(f"cannot import the service module: {exc}", file=sys.stderr)
        return 2
    # Prefer an explicit install helper if M12 provides one; else use the
    # standard win32serviceutil command surface.
    if hasattr(m12, "install_service"):
        return int(m12.install_service(start="auto") or 0)
    try:
        import win32serviceutil
        svc_cls = getattr(m12, "NeuroLockService", None)
        if svc_cls is None:
            print("NeuroLockService class not found in M12.", file=sys.stderr)
            return 2
        win32serviceutil.InstallService(
            f"{svc_cls.__module__}.{svc_cls.__name__}",
            getattr(svc_cls, "_svc_name_", "NeuroLock"),
            getattr(svc_cls, "_svc_display_name_", "NeuroLock Continuous Authentication"),
            startType=win32serviceutil.win32service.SERVICE_AUTO_START)
        print("service installed (auto-start). Start now with: net start NeuroLock")
        return 0
    except Exception as exc:  # pragma: no cover
        print(f"service registration failed: {exc}", file=sys.stderr)
        return 2


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Install NeuroLock")
    p.add_argument("--owner-key-out", default=None,
                   help="write the owner private key here for phone pairing")
    p.add_argument("--skip-service", action="store_true",
                   help="provision only; do not register the Windows service")
    args = p.parse_args(argv)

    root = ensure_dirs()
    write_default_config(root)
    rc = provision(args.owner_key_out)
    if rc != 0:
        print("provisioning failed; aborting before service registration.", file=sys.stderr)
        return rc
    if not args.skip_service:
        rc = register_service()
    print("install complete." if rc == 0 else "install finished with warnings.")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
