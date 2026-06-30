// NeuroLock companion — device service (Firebase Realtime Database).
//
// Paths mirror the M15 FirebaseBackend:
//   devices/{id}/status              live device state (status_provider source)
//   devices/{id}/commands/{cmdId}    {command, signature}  (M15 verifies + dispatches)
//   devices/{id}/alerts/{n}          {kind, payload_b64, meta, ts}  (encrypted to owner)
//   devices/{id}/tracking/{name}     {b64, ts}  (GhostTrace blob, encrypted to owner)
//
// SECURITY: Firebase rules MUST restrict writes under devices/{id} to the owner's
// authenticated UID (see README). The signed command is the authenticated trigger;
// the raw status flag is a convenience for display / the device status_provider.

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:firebase_database/firebase_database.dart';

import '../models/models.dart';
import 'owner_crypto.dart';

class DeviceService {
  final OwnerCrypto crypto;
  final String deviceId;
  final FirebaseDatabase _db;

  DeviceService({
    required this.crypto,
    required this.deviceId,
    FirebaseDatabase? database,
  }) : _db = database ?? FirebaseDatabase.instance;

  DatabaseReference get _base => _db.ref('devices/$deviceId');

  // ----------------------------------------------------------------------- //
  // Status                                                                  //
  // ----------------------------------------------------------------------- //
  Stream<DeviceStatus> watchStatus() {
    return _base.child('status').onValue.map(
          (event) => DeviceStatus.fromMap(
            event.snapshot.value as Map<dynamic, dynamic>?,
          ),
        );
  }

  Future<DeviceStatus> getStatus() async {
    final snap = await _base.child('status').get();
    return DeviceStatus.fromMap(snap.value as Map<dynamic, dynamic>?);
  }

  // ----------------------------------------------------------------------- //
  // Commands (signed)                                                       //
  // ----------------------------------------------------------------------- //
  String _nonce([int n = 12]) {
    final r = Random.secure();
    return List.generate(n, (_) => r.nextInt(36).toRadixString(36)).join();
  }

  /// Build, sign, and publish an owner command. M15 verifies the signature
  /// against the owner public key before acting.
  Future<void> sendCommand(String action) async {
    final id = 'cmd-${DateTime.now().millisecondsSinceEpoch}-${_nonce(6)}';
    final command = <String, dynamic>{
      'id': id,
      'action': action,
      'ts': DateTime.now().millisecondsSinceEpoch ~/ 1000, // INTEGER seconds
      'nonce': _nonce(),
    };
    final signature = crypto.signCommand(command);
    await _base.child('commands/$id').set({
      'command': command,
      'signature': signature,
    });
  }

  /// Flag the device stolen: post a signed command AND set the status flag the
  /// device's status_provider polls.
  Future<void> flagStolen() async {
    await sendCommand(CommandActions.flagStolen);
    await _base.child('status/stolen').set(true);
  }

  Future<void> recover() async {
    await sendCommand(CommandActions.recover);
    await _base.child('status/stolen').set(false);
  }

  /// Remote wipe (triggers M14 erasure on the device). Irreversible.
  Future<void> wipe() async {
    await sendCommand(CommandActions.wipe);
  }

  // ----------------------------------------------------------------------- //
  // Tracking records (decrypted locally with the owner private key)         //
  // ----------------------------------------------------------------------- //
  Stream<List<TrackingRecord>> watchTracking() {
    return _base.child('tracking').onValue.map((event) {
      final raw = event.snapshot.value;
      if (raw is! Map) return <TrackingRecord>[];
      final records = <TrackingRecord>[];
      raw.forEach((_, value) {
        if (value is! Map || value['b64'] == null) return;
        try {
          final blob = base64Decode(value['b64'] as String);
          final rec = crypto.decryptRecord(blob);
          Uint8List? webcam;
          final w = rec['webcam_jpeg_b64'];
          if (w is String && w.isNotEmpty) webcam = base64Decode(w);
          records.add(TrackingRecord.fromDecrypted(rec, webcam: webcam));
        } catch (_) {
          // a record we cannot decrypt (wrong key / corrupt) is skipped
        }
      });
      records.sort((a, b) => b.ts.compareTo(a.ts)); // newest first
      return records;
    });
  }

  // ----------------------------------------------------------------------- //
  // Alerts (decrypted locally)                                              //
  // ----------------------------------------------------------------------- //
  Stream<List<AlertItem>> watchAlerts() {
    return _base.child('alerts').onValue.map((event) {
      final raw = event.snapshot.value;
      if (raw is! Map) return <AlertItem>[];
      final alerts = <AlertItem>[];
      raw.forEach((_, value) {
        if (value is! Map) return;
        try {
          final payloadB64 = value['payload_b64'] as String?;
          final payload = payloadB64 != null
              ? crypto.decryptRecordB64(payloadB64)
              : <String, dynamic>{};
          alerts.add(AlertItem(
            kind: (value['kind'] ?? 'alert').toString(),
            ts: (value['ts'] as num?)?.toDouble() ?? 0,
            payload: payload,
          ));
        } catch (_) {}
      });
      alerts.sort((a, b) => b.ts.compareTo(a.ts));
      return alerts;
    });
  }
}
