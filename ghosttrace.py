"""
NeuroLock - Module M13: GhostTrace Agent (ghosttrace.py)
========================================================

Anti-theft for the owner's OWN device (the "find-my-device" category). When the
owner flags the device stolen, GhostTrace switches from a quiet heartbeat to
covert tracking: frequent Wi-Fi geolocation pings and optional webcam capture,
all encrypted and queued for upload, with a watchdog that restarts tracking if
it is killed.

Ethical guardrails (load-bearing, not optional)
-----------------------------------------------
    * OFF by default; consent-gated by M14. Webcam capture requires explicit opt-in.
    * Owner-initiated: covert mode only activates on the owner's stolen flag (via
      the cloud) or an optional missed-check-in trigger -- never autonomously.
    * Uploads are encrypted to the OWNER, not the device. Hybrid RSA-OAEP + AES-256-GCM
      to the owner's public key: a thief with the laptop cannot decrypt the data the
      device produces; only the owner's private key (held on their phone) can.
    * Hardware indicators are NOT defeated -- the webcam LED still lights. "Covert"
      means no on-screen alert to a thief, not hiding from a person. That boundary
      is what separates anti-theft from stalkerware, and this module respects it.

States
------
    DORMANT  low-frequency heartbeat, no tracking.
    STOLEN   high-frequency geolocation (+ webcam if consented), encrypted + spooled.

Components
----------
    OwnerKeyEncryptor : hybrid public-key encryption of all uploads.
    GeoLocator        : Wi-Fi triangulation via a PLUGGABLE provider. (Mozilla
                        Location Services was retired in 2024; point this at a
                        successor such as BeaconDB or the Google Geolocation API.)
    WebcamCapture     : OpenCV single-frame grab (consent-gated).
    LocalSpoolUploader: encrypted records to disk, drained later by M15 (Firebase).
    watchdog          : restarts the tracking thread if it dies (process-level
                        resilience comes from the M12 Windows service).

Dependencies
------------
    cryptography (required for upload encryption). opencv-python optional (webcam).

Author: NeuroLock project  |  License: project-internal
"""

from __future__ import annotations

import os
import json
import time
import base64
import socket
import platform
import threading
import subprocess
import logging
from enum import Enum
from dataclasses import dataclass, field
from typing import Optional, Callable, List, Dict, Any

try:
    from cryptography.hazmat.primitives.asymmetric import rsa, padding
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    _HAS_CRYPTO = True
except Exception:  # pragma: no cover
    _HAS_CRYPTO = False

try:
    import cv2
    _HAS_CV2 = True
except Exception:  # pragma: no cover
    _HAS_CV2 = False

# --------------------------------------------------------------------------- #
# Sibling modules                                                             #
# --------------------------------------------------------------------------- #
try:
    from config import get_config  # type: ignore
except Exception:  # pragma: no cover
    get_config = None  # type: ignore

try:
    from logger import get_logger, audit  # type: ignore
except Exception:  # pragma: no cover
    def get_logger(name: str = "neurolock.ghosttrace") -> logging.Logger:
        lg = logging.getLogger(name)
        if not lg.handlers:
            h = logging.StreamHandler()
            h.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
            lg.addHandler(h)
            lg.setLevel(logging.INFO)
        return lg

    def audit(event: str, level: int = logging.INFO, **fields: Any) -> None:
        pass

_GT_AAD = b"GHOSTTRACE"


# --------------------------------------------------------------------------- #
# Owner-public-key encryption (device cannot decrypt its own uploads)         #
# --------------------------------------------------------------------------- #
class OwnerKeyEncryptor:
    """Hybrid RSA-OAEP + AES-256-GCM encryption to the owner's public key."""

    def __init__(self, owner_public_key_pem: bytes) -> None:
        if not _HAS_CRYPTO:
            raise RuntimeError("cryptography required for GhostTrace upload encryption")
        self._pub = serialization.load_pem_public_key(owner_public_key_pem)

    def encrypt(self, data: bytes) -> bytes:
        aes_key = os.urandom(32)
        nonce = os.urandom(12)
        ct = AESGCM(aes_key).encrypt(nonce, data, _GT_AAD)
        enc_key = self._pub.encrypt(
            aes_key,
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                         algorithm=hashes.SHA256(), label=None))
        return len(enc_key).to_bytes(2, "big") + enc_key + nonce + ct

    @staticmethod
    def generate_owner_keypair(bits: int = 2048):
        """Setup helper: returns (private_pem, public_pem). The private key goes to
        the owner (phone / account); the device gets only the public key."""
        key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
        priv = key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption())
        pub = key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        return priv, pub

    @staticmethod
    def decrypt(blob: bytes, owner_private_key_pem: bytes) -> bytes:
        """Owner side (on the phone). The device never holds the private key."""
        priv = serialization.load_pem_private_key(owner_private_key_pem, password=None)
        n = int.from_bytes(blob[:2], "big")
        enc_key, rest = blob[2:2 + n], blob[2 + n:]
        nonce, ct = rest[:12], rest[12:]
        aes_key = priv.decrypt(
            enc_key,
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                         algorithm=hashes.SHA256(), label=None))
        return AESGCM(aes_key).decrypt(nonce, ct, _GT_AAD)


# --------------------------------------------------------------------------- #
# Wi-Fi scanning + geolocation                                                #
# --------------------------------------------------------------------------- #
class WifiScanner:
    """Best-effort nearby-AP scan (BSSID + signal). Platform-specific; returns []
    when unavailable so geolocation can fall back to IP-based location."""

    @staticmethod
    def scan() -> List[Dict[str, Any]]:
        sysname = platform.system()
        try:
            if sysname == "Windows":
                return WifiScanner._scan_windows()
            if sysname == "Linux":
                return WifiScanner._scan_linux()
            if sysname == "Darwin":
                return WifiScanner._scan_macos()
        except Exception:
            pass
        return []

    @staticmethod
    def _scan_windows() -> List[Dict[str, Any]]:
        out = subprocess.check_output(["netsh", "wlan", "show", "networks", "mode=bssid"],
                                      text=True, stderr=subprocess.DEVNULL)
        aps, bssid = [], None
        for line in out.splitlines():
            line = line.strip()
            if line.lower().startswith("bssid"):
                bssid = line.split(":", 1)[1].strip()
            elif line.lower().startswith("signal") and bssid:
                pct = int(line.split(":", 1)[1].strip().rstrip("%"))
                dbm = int(pct / 2 - 100)            # rough %->dBm
                aps.append({"bssid": bssid, "signal": dbm})
                bssid = None
        return aps

    @staticmethod
    def _scan_linux() -> List[Dict[str, Any]]:
        out = subprocess.check_output(["nmcli", "-t", "-f", "BSSID,SIGNAL", "dev", "wifi"],
                                      text=True, stderr=subprocess.DEVNULL)
        aps = []
        for line in out.splitlines():
            parts = line.rsplit(":", 1)
            if len(parts) == 2:
                bssid = parts[0].replace("\\:", ":")
                try:
                    pct = int(parts[1])
                    aps.append({"bssid": bssid, "signal": int(pct / 2 - 100)})
                except ValueError:
                    continue
        return aps

    @staticmethod
    def _scan_macos() -> List[Dict[str, Any]]:
        airport = ("/System/Library/PrivateFrameworks/Apple80211.framework/"
                   "Versions/Current/Resources/airport")
        out = subprocess.check_output([airport, "-s"], text=True, stderr=subprocess.DEVNULL)
        aps = []
        for line in out.splitlines()[1:]:
            cols = line.split()
            if len(cols) >= 3 and ":" in cols[1]:
                try:
                    aps.append({"bssid": cols[1], "signal": int(cols[2])})
                except ValueError:
                    continue
        return aps


class GeoLocator:
    """Wi-Fi-triangulation geolocation via a pluggable provider.

    NOTE: Mozilla Location Services was retired in 2024. Configure `provider_url`
    for a successor (BeaconDB, Google Geolocation API, ...) or inject `http_post`.
    """

    def __init__(self, provider_url: Optional[str] = None, api_key: Optional[str] = None,
                 scanner: Optional[Any] = None,
                 http_post: Optional[Callable[[Dict[str, Any]], Optional[Dict[str, Any]]]] = None,
                 logger: Optional[logging.Logger] = None) -> None:
        self._url = provider_url
        self._api_key = api_key
        self._scanner = scanner or WifiScanner
        self._http_post = http_post
        self._log = logger or get_logger("neurolock.ghosttrace")

    def locate(self) -> Optional[Dict[str, Any]]:
        aps = self._scanner.scan()
        payload = {"wifiAccessPoints": [{"macAddress": ap["bssid"],
                                         "signalStrength": ap["signal"]} for ap in aps]}
        resp = self._post(payload)
        if not resp:
            return None
        loc = resp.get("location", {})
        if "lat" not in loc or ("lng" not in loc and "lon" not in loc):
            return None
        return {"lat": loc["lat"], "lon": loc.get("lng", loc.get("lon")),
                "accuracy": resp.get("accuracy"), "aps": len(aps), "ts": time.time()}

    def _post(self, payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if self._http_post is not None:
            return self._http_post(payload)
        if not self._url:
            self._log.warning("no geolocation provider configured (MLS retired 2024)")
            return None
        try:
            import urllib.request
            url = self._url + (f"?key={self._api_key}" if self._api_key else "")
            req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                         headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=8) as r:
                return json.loads(r.read().decode())
        except Exception as exc:
            self._log.warning("geolocation request failed: %s", exc)
            return None


# --------------------------------------------------------------------------- #
# Webcam capture (consent-gated)                                              #
# --------------------------------------------------------------------------- #
class WebcamCapture:
    def __init__(self, camera_index: int = 0) -> None:
        self._index = camera_index

    @property
    def available(self) -> bool:
        return _HAS_CV2

    def capture(self) -> Optional[bytes]:
        """Grab a single JPEG frame. The hardware LED lights as normal."""
        if not _HAS_CV2:
            return None
        cap = None
        try:
            cap = cv2.VideoCapture(self._index)
            ok, frame = cap.read()
            if not ok:
                return None
            enc_ok, buf = cv2.imencode(".jpg", frame)
            return buf.tobytes() if enc_ok else None
        except Exception:
            return None
        finally:
            if cap is not None:
                cap.release()


# --------------------------------------------------------------------------- #
# Uploaders                                                                   #
# --------------------------------------------------------------------------- #
class UploaderBase:
    def upload(self, blob: bytes, meta: Optional[Dict[str, Any]] = None) -> Any:
        raise NotImplementedError


class LocalSpoolUploader(UploaderBase):
    """Writes encrypted records to a spool dir; M15 (Firebase) drains it."""

    def __init__(self, spool_dir: str) -> None:
        self._dir = spool_dir
        os.makedirs(spool_dir, exist_ok=True)

    def upload(self, blob: bytes, meta: Optional[Dict[str, Any]] = None) -> str:
        name = f"{int(time.time()*1000)}_{os.urandom(4).hex()}.gtb"
        path = os.path.join(self._dir, name)
        with open(path, "wb") as fh:
            fh.write(blob)
        return path

    def pending(self) -> List[str]:
        return [os.path.join(self._dir, f) for f in sorted(os.listdir(self._dir))
                if f.endswith(".gtb")]


# --------------------------------------------------------------------------- #
# State                                                                       #
# --------------------------------------------------------------------------- #
class TheftStatus(str, Enum):
    DORMANT = "DORMANT"
    STOLEN = "STOLEN"


# --------------------------------------------------------------------------- #
# Agent                                                                       #
# --------------------------------------------------------------------------- #
class GhostTraceAgent:
    """Consent-gated anti-theft agent with a DORMANT/STOLEN state machine."""

    def __init__(self, config: Optional[Any] = None,
                 encryptor: Optional[OwnerKeyEncryptor] = None,
                 geo_locator: Optional[GeoLocator] = None,
                 webcam: Optional[WebcamCapture] = None,
                 uploader: Optional[UploaderBase] = None,
                 status_provider: Optional[Callable[[], bool]] = None,
                 webcam_consent: bool = False,
                 time_fn: Optional[Callable[[], float]] = None,
                 logger: Optional[logging.Logger] = None) -> None:
        self._log = logger or get_logger("neurolock.ghosttrace")
        if config is None and get_config is not None:
            try:
                config = get_config()
            except Exception:
                config = None
        self._cfg = getattr(config, "ghosttrace", config)
        if self._cfg is None:
            self._cfg = _FallbackGhostConfig()

        self._encryptor = encryptor
        self._geo = geo_locator or GeoLocator(provider_url=getattr(self._cfg, "geolocation_provider", None))
        self._webcam = webcam or WebcamCapture()
        self._uploader = uploader
        self._status_provider = status_provider
        self._webcam_consent = bool(webcam_consent)
        self._now = time_fn or time.monotonic

        self._state = TheftStatus.DORMANT
        self._running = False
        self._tracking_thread: Optional[threading.Thread] = None
        self._tracking_stop: Optional[threading.Event] = None
        self._watchdog_thread: Optional[threading.Thread] = None
        self._watchdog_stop = threading.Event()
        self._last_heartbeat = self._now()
        self._stolen_since: Optional[float] = None

        self.stats = {"pings": 0, "webcam_frames": 0, "uploads": 0,
                      "watchdog_restarts": 0, "geo_failures": 0}

        if self._encryptor is None:
            self._log.warning("no OwnerKeyEncryptor set - uploads would be UNENCRYPTED; "
                              "provision the owner's public key before enabling")

    # -- properties -----------------------------------------------------------
    @property
    def state(self) -> str:
        return self._state.value

    @property
    def is_stolen(self) -> bool:
        return self._state == TheftStatus.STOLEN

    # -- theft flag -----------------------------------------------------------
    def flag_stolen(self, reason: str = "owner") -> None:
        if self._state == TheftStatus.STOLEN:
            return
        self._state = TheftStatus.STOLEN
        self._stolen_since = self._now()
        self._log.warning("GhostTrace ACTIVE - device flagged stolen (%s)", reason)
        audit("ghosttrace_stolen_flag", reason=reason)

    def clear_stolen(self) -> None:
        if self._state == TheftStatus.DORMANT:
            return
        self._state = TheftStatus.DORMANT
        self._stolen_since = None
        self._log.info("GhostTrace stand-down - device recovered")
        audit("ghosttrace_cleared")

    def _poll_status(self) -> None:
        if self._status_provider is None:
            return
        try:
            if self._status_provider() and self._state == TheftStatus.DORMANT:
                self.flag_stolen("remote_flag")
            elif not self._status_provider() and self._state == TheftStatus.STOLEN:
                self.clear_stolen()
        except Exception as exc:
            self._log.warning("status poll failed: %s", exc)

    # -- capture + upload -----------------------------------------------------
    def _capture_and_upload(self) -> Optional[bytes]:
        record: Dict[str, Any] = {
            "type": "track", "ts": time.time(),
            "host": socket.gethostname(), "state": self._state.value,
        }
        loc = None
        try:
            loc = self._geo.locate()
        except Exception:
            loc = None
        if loc is None:
            self.stats["geo_failures"] += 1
        record["location"] = loc

        if self._webcam_consent and getattr(self._cfg, "webcam_capture_on_stolen", True):
            frame = self._webcam.capture()
            if frame:
                record["webcam_jpeg_b64"] = base64.b64encode(frame).decode("ascii")
                self.stats["webcam_frames"] += 1

        payload = json.dumps(record).encode("utf-8")
        blob = self._encryptor.encrypt(payload) if self._encryptor is not None else payload
        self.stats["pings"] += 1
        if self._uploader is not None:
            try:
                self._uploader.upload(blob, meta={"ts": record["ts"]})
                self.stats["uploads"] += 1
            except Exception as exc:
                self._log.warning("upload failed (will be retried by M15): %s", exc)
        return blob

    # -- threads --------------------------------------------------------------
    def start(self) -> None:
        if not getattr(self._cfg, "enabled", False):
            self._log.info("GhostTrace is disabled in config; not starting")
            return
        self._running = True
        self._watchdog_stop.clear()
        self._start_tracking_thread()
        self._watchdog_thread = threading.Thread(target=self._watchdog_loop,
                                                 name="ghosttrace-watchdog", daemon=True)
        self._watchdog_thread.start()
        self._log.info("GhostTrace started (state=%s)", self._state.value)

    def _start_tracking_thread(self) -> None:
        self._tracking_stop = threading.Event()
        self._tracking_thread = threading.Thread(target=self._tracking_loop,
                                                 args=(self._tracking_stop,),
                                                 name="ghosttrace-tracking", daemon=True)
        self._tracking_thread.start()

    def _tracking_loop(self, stop: threading.Event) -> None:
        while not stop.is_set():
            self._last_heartbeat = self._now()
            self._poll_status()
            if self._state == TheftStatus.STOLEN:
                self._capture_and_upload()
                interval = float(self._cfg.stolen_ping_interval_s)
            else:
                interval = float(self._cfg.normal_ping_interval_s)
            stop.wait(interval)

    def _watchdog_loop(self, ) -> None:
        hb = float(getattr(self._cfg, "watchdog_heartbeat_s", 10.0))
        while not self._watchdog_stop.is_set():
            self._watchdog_check()
            self._watchdog_stop.wait(hb)

    def _watchdog_check(self) -> bool:
        """Restart the tracking thread if it has died while the agent is running."""
        if self._running and (self._tracking_thread is None
                              or not self._tracking_thread.is_alive()):
            self._log.warning("watchdog: tracking thread down -> restarting")
            self._start_tracking_thread()
            self.stats["watchdog_restarts"] += 1
            audit("ghosttrace_watchdog_restart")
            return True
        return False

    def _simulate_tracking_crash(self) -> None:
        """Test helper: kill the tracking thread without stopping the agent."""
        if self._tracking_stop is not None:
            self._tracking_stop.set()
        if self._tracking_thread is not None:
            self._tracking_thread.join(timeout=2.0)

    def stop(self) -> None:
        self._running = False
        self._watchdog_stop.set()
        if self._tracking_stop is not None:
            self._tracking_stop.set()
        for t in (self._tracking_thread, self._watchdog_thread):
            if t is not None:
                t.join(timeout=3.0)
        self._log.info("GhostTrace stopped")

    # -- introspection --------------------------------------------------------
    def status(self) -> Dict[str, Any]:
        return {"state": self._state.value, "running": self._running,
                "webcam_consent": self._webcam_consent,
                "stolen_since": self._stolen_since, **self.stats}


# --------------------------------------------------------------------------- #
# Fallback config                                                             #
# --------------------------------------------------------------------------- #
@dataclass
class _FallbackGhostConfig:
    enabled: bool = False
    normal_ping_interval_s: float = 300.0
    stolen_ping_interval_s: float = 17.0
    webcam_capture_on_stolen: bool = True
    geolocation_provider: str = "mozilla"
    watchdog_heartbeat_s: float = 10.0


# --------------------------------------------------------------------------- #
# Self-test                                                                   #
# --------------------------------------------------------------------------- #
def _selftest() -> None:
    import tempfile

    passed = failed = 0

    def check(label: str, cond: bool) -> None:
        nonlocal passed, failed
        print(f"  [{'PASS' if cond else 'FAIL'}] {label}")
        passed += cond
        failed += (not cond)

    print("\n" + "=" * 70)
    print(" NeuroLock M13 - GhostTrace Agent  (self-test)")
    print(f" cryptography={_HAS_CRYPTO}  opencv={_HAS_CV2}")
    print(" (uses mock geolocation + webcam; no real tracking)")
    print("=" * 70 + "\n")

    if not _HAS_CRYPTO:
        print("  cryptography required; skipping")
        return

    # owner keypair: device gets the public key, owner keeps the private key
    priv_pem, pub_pem = OwnerKeyEncryptor.generate_owner_keypair()
    encryptor = OwnerKeyEncryptor(pub_pem)

    # mock geolocation provider (Wi-Fi APs -> fixed coordinates)
    class _MockScanner:
        @staticmethod
        def scan():
            return [{"bssid": "00:11:22:33:44:55", "signal": -60},
                    {"bssid": "66:77:88:99:aa:bb", "signal": -72}]

    def mock_post(payload):
        assert payload["wifiAccessPoints"]
        return {"location": {"lat": 18.5204, "lng": 73.8567}, "accuracy": 35.0}

    geo = GeoLocator(scanner=_MockScanner, http_post=mock_post)
    loc = geo.locate()
    check("geolocation returns coordinates from Wi-Fi APs",
          loc is not None and abs(loc["lat"] - 18.5204) < 1e-6)

    # mock webcam
    class _MockWebcam:
        available = True
        def capture(self):
            return b"\xff\xd8\xff\xe0MOCKJPEGDATA\xff\xd9"

    # config: enabled, fast stolen interval for the loop test
    from dataclasses import replace
    cfg = _FallbackGhostConfig(enabled=True, stolen_ping_interval_s=0.05,
                               normal_ping_interval_s=0.05, watchdog_heartbeat_s=0.05)

    with tempfile.TemporaryDirectory() as tmp:
        uploader = LocalSpoolUploader(os.path.join(tmp, "spool"))
        remote = {"stolen": False}

        agent = GhostTraceAgent(
            config=cfg, encryptor=encryptor, geo_locator=geo, webcam=_MockWebcam(),
            uploader=uploader, status_provider=lambda: remote["stolen"],
            webcam_consent=True)

        check("starts DORMANT", agent.state == "DORMANT")

        # local stolen flag
        agent.flag_stolen("owner_app")
        check("flag_stolen -> STOLEN", agent.is_stolen)

        # one covert capture + upload
        blob = agent._capture_and_upload()
        check("capture produced an encrypted blob", blob is not None and len(blob) > 100)

        # the blob must NOT be plaintext, and must decrypt with the OWNER key only
        check("upload is not plaintext-readable",
              b"lat" not in blob and b"webcam" not in blob and b"MOCKJPEG" not in blob)
        decoded = json.loads(OwnerKeyEncryptor.decrypt(blob, priv_pem).decode())
        check("owner can decrypt the upload",
              decoded["location"]["lat"] == 18.5204 and "webcam_jpeg_b64" in decoded)

        # a thief with a DIFFERENT key cannot decrypt
        _, other_pub = OwnerKeyEncryptor.generate_owner_keypair()
        other_priv, _ = OwnerKeyEncryptor.generate_owner_keypair()
        try:
            OwnerKeyEncryptor.decrypt(blob, other_priv)
            check("wrong key cannot decrypt", False)
        except Exception:
            check("wrong key cannot decrypt", True)

        # webcam consent gating
        agent._webcam_consent = False
        blob2 = agent._capture_and_upload()
        rec2 = json.loads(OwnerKeyEncryptor.decrypt(blob2, priv_pem).decode())
        check("no webcam frame without consent", "webcam_jpeg_b64" not in rec2)
        agent._webcam_consent = True

        # remote flag drives the state machine
        agent.clear_stolen()
        remote["stolen"] = True
        agent._poll_status()
        check("remote stolen flag -> STOLEN", agent.is_stolen)
        remote["stolen"] = False
        agent._poll_status()
        check("remote clear -> DORMANT", not agent.is_stolen)

        # watchdog restarts a killed tracking thread
        agent.flag_stolen("owner_app")
        agent.start()
        time.sleep(0.2)                       # let it ping a few times
        check("tracking loop uploads while stolen", uploader.pending().__len__() > 0)
        alive_before = agent._tracking_thread.is_alive()
        agent._simulate_tracking_crash()
        restarted = agent._watchdog_check()
        check("watchdog restarts a killed tracking thread",
              alive_before and restarted and agent._tracking_thread.is_alive())

        agent.stop()
        check("encrypted records spooled for M15 upload", len(uploader.pending()) > 0)
        check("stats recorded", agent.stats["pings"] > 0 and agent.stats["uploads"] > 0)

    print(f"\n     final stats: {agent.status()}")
    print("\n" + "-" * 70)
    print(f"  {passed} passed, {failed} failed")
    print("-" * 70 + "\n")


if __name__ == "__main__":
    _selftest()
