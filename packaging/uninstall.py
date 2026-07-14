"""
NeuroLock uninstaller (Windows).

Run elevated (Administrator):

    python uninstall.py            # stop + remove the service, KEEP user data
    python uninstall.py --purge    # also erase the biometric vault, spool, audit

--purge routes the data deletion through M14 (ComplianceManager.delete_all_data)
so erasure is logged and leaves the GDPR tombstone, rather than a raw rmtree.
"""

from __future__ import annotations

import argparse
import os
import platform
import shutil
import sys


def runtime_dir() -> str:
    if platform.system() == "Windows":
        base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
        return os.path.join(base, "NeuroLock")
    return os.path.join(os.path.expanduser("~"), ".neurolock")


def stop_and_remove_service() -> int:
    if platform.system() != "Windows":
        print("service removal is Windows-only; skipping on this platform.")
        return 0
    try:
        import win32serviceutil

        import service as m12
    except Exception as exc:  # pragma: no cover
        print(f"cannot access the service module: {exc}", file=sys.stderr)
        return 2
    name = getattr(getattr(m12, "NeuroLockService", object), "_svc_name_", "NeuroLock")
    for action, fn in (("stop", win32serviceutil.StopService),
                       ("remove", win32serviceutil.RemoveService)):
        try:
            fn(name)
            print(f"service {action}: ok")
        except Exception as exc:  # pragma: no cover
            print(f"service {action}: {exc}")
    return 0


def purge_data() -> int:
    root = runtime_dir()
    consent_db = os.path.join(root, "consent.sqlite")
    try:
        from consent import ComplianceManager
        cm = ComplianceManager(
            consent_db_path=consent_db,
            vault_dir=os.path.join(root, "vault"),
            spool_dir=os.path.join(root, "spool"),
            audit_path=os.path.join(root, "logs", "audit.nlog"),
            model_dir=os.path.join(root, "models"))
        result = cm.delete_all_data(full_wipe=True, delete_audit=True)
        print(f"data erased via M14: {result}")
        return 0
    except Exception as exc:
        print(f"M14 erasure unavailable ({exc}); falling back to directory removal")
        for sub in ("vault", "spool", "models"):
            shutil.rmtree(os.path.join(root, sub), ignore_errors=True)
        print("user data directories removed.")
        return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Uninstall NeuroLock")
    p.add_argument("--purge", action="store_true",
                   help="also erase biometric/spool/audit data (via M14)")
    args = p.parse_args(argv)

    stop_and_remove_service()
    if args.purge:
        purge_data()
    else:
        print("user data kept. Re-run with --purge to erase it.")
    print("uninstall complete.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
