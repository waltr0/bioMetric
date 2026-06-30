// NeuroLock companion — data models.
// These mirror the Firebase Realtime Database nodes the M15 bridge writes:
//   devices/{id}/status            -> DeviceStatus
//   devices/{id}/alerts/{n}        -> AlertItem (payload encrypted to the owner)
//   devices/{id}/tracking/{name}   -> TrackingRecord (blob encrypted to the owner)

import 'dart:typed_data';

/// Live device state shown on the dashboard.
class DeviceStatus {
  final bool stolen;
  final bool online;
  final int lastSeen; // epoch seconds
  final double trust; // 0..1
  final String trustStatus; // SAFE | WARN | LOCKED
  final String enrollmentPhase; // PASSIVE | LEARNING | ACTIVE

  const DeviceStatus({
    this.stolen = false,
    this.online = false,
    this.lastSeen = 0,
    this.trust = 1.0,
    this.trustStatus = 'SAFE',
    this.enrollmentPhase = 'PASSIVE',
  });

  factory DeviceStatus.fromMap(Map<dynamic, dynamic>? m) {
    m ??= const {};
    return DeviceStatus(
      stolen: (m['stolen'] ?? false) == true,
      online: (m['online'] ?? false) == true,
      lastSeen: (m['last_seen'] ?? 0) is int
          ? m['last_seen'] as int
          : int.tryParse('${m['last_seen']}') ?? 0,
      trust: (m['trust'] ?? 1.0).toDouble(),
      trustStatus: (m['trust_status'] ?? 'SAFE').toString(),
      enrollmentPhase: (m['enrollment_phase'] ?? 'PASSIVE').toString(),
    );
  }

  DateTime get lastSeenTime =>
      DateTime.fromMillisecondsSinceEpoch(lastSeen * 1000);
}

/// A decrypted GhostTrace tracking record (location + optional webcam frame).
class TrackingRecord {
  final double? lat;
  final double? lon;
  final double? accuracy;
  final double ts; // epoch seconds (float ok here; locally produced)
  final String host;
  final Uint8List? webcamJpeg;

  const TrackingRecord({
    this.lat,
    this.lon,
    this.accuracy,
    required this.ts,
    required this.host,
    this.webcamJpeg,
  });

  /// Build from the decrypted JSON record produced by M13.
  factory TrackingRecord.fromDecrypted(Map<String, dynamic> r,
      {Uint8List? webcam}) {
    final loc = r['location'];
    return TrackingRecord(
      lat: loc is Map ? (loc['lat'] as num?)?.toDouble() : null,
      lon: loc is Map ? (loc['lon'] as num?)?.toDouble() : null,
      accuracy: loc is Map ? (loc['accuracy'] as num?)?.toDouble() : null,
      ts: (r['ts'] as num?)?.toDouble() ?? 0,
      host: (r['host'] ?? 'device').toString(),
      webcamJpeg: webcam,
    );
  }

  bool get hasLocation => lat != null && lon != null;

  DateTime get time => DateTime.fromMillisecondsSinceEpoch((ts * 1000).round());
}

/// A decrypted alert (lockout, theft flag, status).
class AlertItem {
  final String kind;
  final double ts;
  final Map<String, dynamic> payload;

  const AlertItem({required this.kind, required this.ts, required this.payload});

  DateTime get time => DateTime.fromMillisecondsSinceEpoch((ts * 1000).round());
}

/// Remote command actions — must match M15 CommandAction values.
class CommandActions {
  static const flagStolen = 'flag_stolen';
  static const recover = 'recover';
  static const wipe = 'wipe';
  static const ping = 'ping';
}
