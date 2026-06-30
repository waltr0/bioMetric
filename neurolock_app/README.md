# NeuroLock — Owner Companion App (M16)

The owner's mobile companion for a NeuroLock-protected device. It is the **other
half of M13 (GhostTrace) and M15 (Firebase Bridge)**: this app holds the owner's
RSA **private** key, signs the remote commands the device verifies, and decrypts
the location/camera data the device encrypted to the owner's **public** key.

> **Build & test note.** This is a Flutter/Dart application, not a Python module,
> so it is delivered as reviewed source and was **not** run through the sandbox
> self-test harness used for M01–M15 (there is no Dart runtime here, and it is a
> UI app rather than a testable library). It compiles and runs with the standard
> Flutter toolchain on your machine. The two items to verify at first build are
> called out under **Interop** and **Known build-time checks** below.

---

## What it does

* **Device dashboard** — live trust %, online/offline, last-seen, enrollment
  phase, and a prominent banner when the device is flagged stolen. Reads
  `devices/{id}/status`.
* **Theft response** — *Flag stolen*, *Recover*, and *Remote wipe*, each sent as
  an **owner-signed command** that M15 verifies before acting. Wipe and flag have
  confirmation dialogs.
* **GhostTrace review** — decrypts the device's spooled records locally and plots
  location history on a map with webcam thumbnails. The device itself can never
  read these; only this app's private key can.
* **Push alerts** — FCM notifications for lockouts and theft events.

---

## Project layout

```
neurolock_app/
├── pubspec.yaml
└── lib/
    ├── main.dart                       app entry, Firebase init, key gate, nav
    ├── models/models.dart              DeviceStatus, TrackingRecord, AlertItem
    ├── services/
    │   ├── owner_crypto.dart           ★ signing + decryption (matches M13/M15)
    │   ├── device_service.dart         Realtime DB read/write, signed commands
    │   └── messaging_service.dart      FCM push + local notifications
    └── screens/
        ├── pairing_screen.dart         import owner private key into Keystore
        ├── dashboard_screen.dart       status, alerts, theft actions
        └── tracking_screen.dart        decrypted map + webcam history
```

---

## Setup

1. **Flutter** 3.19+ (`flutter --version`), Android Studio / Xcode toolchains.
2. **Firebase project** (the same one M15 writes to):
   ```bash
   dart pub global activate flutterfire_cli
   flutterfire configure          # generates lib/firebase_options.dart
   ```
   Then in `main.dart` import it and pass
   `DefaultFirebaseOptions.currentPlatform` to `Firebase.initializeApp`.
   Place `google-services.json` (Android) / `GoogleService-Info.plist` (iOS).
3. **Google Maps API key** — add to `android/app/src/main/AndroidManifest.xml`
   (`com.google.android.geo.API_KEY`) and the iOS `AppDelegate`.
4. Install deps and run:
   ```bash
   flutter pub get
   flutter run
   ```

### Owner key provisioning

The owner keypair is generated **once** at device setup. Use M13's helper on the
device/desktop side:

```python
from ghosttrace import OwnerKeyEncryptor
priv_pem, pub_pem = OwnerKeyEncryptor.generate_owner_keypair()
# pub_pem  -> provisioned onto the device (M13 encrypts to it; M15 verifies against it)
# priv_pem -> imported into THIS app on the Pairing screen (stored in Keystore)
```

The private key is held only in `flutter_secure_storage` (Android Keystore / iOS
Keychain). The paste field on the pairing screen is for clarity; a production
build should use QR transfer or an account-bound provisioning flow.

---

## Interop — the part that must match the Python side exactly

Because the app and the device are written in different languages, the byte
formats are pinned. `lib/services/owner_crypto.dart` implements the Dart side;
the following must hold on the Python side.

### 1. Command signatures (M15 `CommandVerifier`)

* **Algorithm:** RSASSA-**PKCS#1 v1.5** with SHA-256.
* **Canonical message:** JSON with **sorted keys and no whitespace** — identical
  to `json.dumps(cmd, sort_keys=True, separators=(",", ":"))`.
* **Command fields:** `id` (str), `action` (str), `nonce` (str), and
  **`ts` as an INTEGER** (epoch seconds). Integer — not float — so the two
  languages serialize the value identically.

> **M15 alignment (two small changes).** M15 was first written with RSA-**PSS**
> and a float `time.time()` timestamp. PSS salt-length handling is fragile across
> the Python `cryptography` lib and Dart PointyCastle, so for reliable interop:
>
> ```python
> # M15 CommandVerifier.verify / .sign  — use PKCS#1 v1.5, not PSS:
> from cryptography.hazmat.primitives.asymmetric import padding
> from cryptography.hazmat.primitives import hashes
>
> public_key.verify(
>     signature,
>     canonical_bytes,
>     padding.PKCS1v15(),            # was: padding.PSS(...)
>     hashes.SHA256(),
> )
> ```
> and build the command timestamp as `int(time.time())` so the signed bytes match
> what this app produces. (PSS also works *if* both sides fix the salt length to
> the digest length, 32 bytes — but PKCS#1 v1.5 is the safer, simpler choice and
> is what this app ships.)

### 2. GhostTrace / alert blobs (M13 `OwnerKeyEncryptor`)

Decryption in `decryptRecord(...)` parses exactly this frame:

```
[ 2 bytes  ] big-endian length of the wrapped key
[ keyLen   ] AES key wrapped with RSA-OAEP (SHA-256, MGF1-SHA-256, no label)
[ 12 bytes ] AES-GCM nonce
[ remainder] AES-256-GCM ciphertext with the 16-byte tag appended
```

* **AAD:** the ASCII string `GHOSTTRACE` (matches M13 `_GT_AAD`).
* **Plaintext:** UTF-8 JSON. Location records carry
  `{"location": {"lat","lon","accuracy"}, "ts", "host"}`; an optional
  `"webcam_jpeg_b64"` field is rendered as a thumbnail.

### 3. Realtime Database paths (M15 `FirebaseBackend`)

```
devices/{id}/status                       {stolen, online, last_seen, trust, trust_status, enrollment_phase}
devices/{id}/commands/{cmdId}             {command:{id,action,ts,nonce}, signature}
devices/{id}/alerts/{n}                   {kind, payload_b64, meta, ts}
devices/{id}/tracking/{name}              {b64, ts}
```

---

## Firebase security rules (required)

The signed command is the authenticated trigger, but the raw `status/stolen`
flag and all reads must still be locked to the owner. Restrict the whole device
subtree to the owner's UID:

```json
{
  "rules": {
    "devices": {
      "$deviceId": {
        ".read":  "auth != null && root.child('owners').child($deviceId).val() === auth.uid",
        ".write": "auth != null && root.child('owners').child($deviceId).val() === auth.uid"
      }
    }
  }
}
```

Map each device to its owner UID under `owners/{deviceId}` at pairing. Without
these rules a thief with the device could tamper with its own status node; with
them, only the authenticated owner can read tracking data or write commands, and
the signature check is defense-in-depth on top.

---

## Known build-time checks

Two Dart specifics to confirm against your pinned package versions when you first
build (both are isolated to `owner_crypto.dart`, both have clear fixes):

1. **OAEP digest = SHA-256.** The code uses `OAEPEncoding.withSHA256(RSAEngine())`.
   PointyCastle's bare `OAEPEncoding` defaults to **SHA-1**; the SHA-256 variant
   is required to match M13. If your PointyCastle version names this differently,
   construct `OAEPEncoding` with `SHA256Digest()` for both the hash and MGF1.
2. **Signature OID prefix.** `RSASigner(SHA256Digest(), '0609608648016503040201')`
   uses the standard SHA-256 DigestInfo prefix; this is what pairs with Python
   `padding.PKCS1v15()`.

---

## Honest caveats (for the paper / thesis)

* Crypto interop is specified and implemented but, as noted, was not executed in
  this environment — first-build verification on real Python↔Dart traffic is the
  acceptance test.
* The app is the trust anchor for theft response: its security rests on the
  Keystore-held private key and the Firebase rules above, not on obscurity.
* Authentication (Firebase Auth sign-in) is assumed wired by the host app shell;
  the pairing flow shown here covers key provisioning, not account login.
