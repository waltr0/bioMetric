"""
NeuroLock entry point (the binary PyInstaller freezes).

Modes
-----
  python run_neurolock.py --first-run [--owner-key-out PATH]
        Provision a fresh install: generate the owner keypair (the PRIVATE half
        is written to PATH or printed once for pairing the phone app M16, and is
        NEVER stored on the device), seal the vault key to the TPM, and record
        the initial consent grants. Then exits.

  python run_neurolock.py --console
        Run the full system in the foreground (dev / debugging). Ctrl+C stops.

  python run_neurolock.py            (no args, on Windows)
        Hosted by the M12 Windows service (NeuroLockService) via the SCM.

This wires the M19 NeuroLockApplication, which assembles every subsystem.
"""

from __future__ import annotations

import argparse
import signal
import sys
import time

from integration import DeploymentProfile, NeuroLockApplication

try:
    from consent import ConsentScope
except Exception:  # pragma: no cover
    ConsentScope = None


def _initial_consent_scopes():
    """The minimal grants a first run records. In the shipping product these are
    chosen by the user in the setup UI; anti-theft / webcam stay opt-in."""
    if ConsentScope is None:
        return []
    return [ConsentScope.BIOMETRIC_COLLECTION]  # the rest are explicit opt-ins


def first_run(owner_key_out: str | None) -> int:
    app = NeuroLockApplication.build(
        DeploymentProfile(),  # production backends
        first_run=True,
        grant_consent=_initial_consent_scopes())
    priv = app.first_run_private_key
    if priv is None:
        print("This device is already provisioned (owner key present). Nothing to do.")
        app.stop()
        return 0

    if owner_key_out:
        with open(owner_key_out, "wb") as fh:
            fh.write(priv)
        print(f"Owner PRIVATE key written to: {owner_key_out}")
        print("Import it into the NeuroLock phone app, then DELETE this file.")
    else:
        print("\n=== OWNER PRIVATE KEY (import into the phone app, then discard) ===")
        print(priv.decode("utf-8"))
        print("=== END OWNER PRIVATE KEY ===\n")

    # the private key must not linger in this process beyond handoff
    app.first_run_private_key = None
    print("Vault key sealed to the TPM; initial consent recorded.")
    print("Enrollment will begin (PASSIVE phase) the first time the service runs.")
    app.stop()
    return 0


def run_console() -> int:
    app = NeuroLockApplication.build(DeploymentProfile())
    app.start()
    print("NeuroLock running (console mode). Press Ctrl+C to stop.")

    stop = {"now": False}

    def _sig(_signum, _frame):
        stop["now"] = True
    signal.signal(signal.SIGINT, _sig)
    try:
        signal.signal(signal.SIGTERM, _sig)
    except Exception:
        pass

    try:
        while not stop["now"]:
            time.sleep(0.5)
    finally:
        app.stop()
        print("NeuroLock stopped.")
    return 0


def run_service() -> int:
    """Hand off to the M12 pywin32 service host (Windows only)."""
    try:
        import service as m12  # M12
    except Exception as exc:  # pragma: no cover
        print(f"service host unavailable: {exc}", file=sys.stderr)
        return 2
    # M12 exposes the ServiceFramework shell; delegate to its dispatcher.
    if hasattr(m12, "run_service_dispatch"):
        return int(m12.run_service_dispatch() or 0)
    print("Run via the Windows Service Control Manager after install.py registers it.",
          file=sys.stderr)
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="neurolock", description="NeuroLock continuous authentication")
    p.add_argument("--first-run", action="store_true", help="provision a fresh install and exit")
    p.add_argument("--owner-key-out", metavar="PATH", default=None,
                   help="write the owner private key to PATH (first-run only)")
    p.add_argument("--console", action="store_true", help="run in the foreground (dev)")
    p.add_argument("--service", action="store_true", help="run under the Windows service host")
    args = p.parse_args(argv)

    if args.first_run:
        return first_run(args.owner_key_out)
    if args.console:
        return run_console()
    return run_service()


if __name__ == "__main__":
    raise SystemExit(main())
