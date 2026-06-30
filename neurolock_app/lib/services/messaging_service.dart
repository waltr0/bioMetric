// NeuroLock companion — push notifications (Firebase Cloud Messaging).
//
// The device (or a Cloud Function reacting to an M15 alert) sends an FCM message
// to the owner's phone for lockouts and theft events. This service requests
// permission, registers the FCM token (which the device reads to target the
// owner), and surfaces foreground messages as local notifications.

import 'package:firebase_messaging/firebase_messaging.dart';
import 'package:flutter_local_notifications/flutter_local_notifications.dart';

@pragma('vm:entry-point')
Future<void> _backgroundHandler(RemoteMessage message) async {
  // Background isolate: keep this minimal. The system tray shows the notification
  // automatically when a `notification` payload is present.
}

class MessagingService {
  final FirebaseMessaging _fcm = FirebaseMessaging.instance;
  final FlutterLocalNotificationsPlugin _local =
      FlutterLocalNotificationsPlugin();

  static const _channel = AndroidNotificationChannel(
    'neurolock_alerts',
    'NeuroLock Alerts',
    description: 'Lockouts, theft flags, and device status',
    importance: Importance.high,
  );

  /// Initialise messaging. `onToken` receives the FCM token to register with the
  /// owner's device record so the device can target this phone.
  Future<void> init({required void Function(String token) onToken}) async {
    await _fcm.requestPermission(alert: true, badge: true, sound: true);

    const initSettings = InitializationSettings(
      android: AndroidInitializationSettings('@mipmap/ic_launcher'),
      iOS: DarwinInitializationSettings(),
    );
    await _local.initialize(initSettings);
    await _local
        .resolvePlatformSpecificImplementation<
            AndroidFlutterLocalNotificationsPlugin>()
        ?.createNotificationChannel(_channel);

    FirebaseMessaging.onBackgroundMessage(_backgroundHandler);
    FirebaseMessaging.onMessage.listen(_showForeground);

    final token = await _fcm.getToken();
    if (token != null) onToken(token);
    _fcm.onTokenRefresh.listen(onToken);
  }

  void _showForeground(RemoteMessage message) {
    final n = message.notification;
    if (n == null) return;
    _local.show(
      n.hashCode,
      n.title ?? 'NeuroLock',
      n.body ?? '',
      NotificationDetails(
        android: AndroidNotificationDetails(
          _channel.id,
          _channel.name,
          channelDescription: _channel.description,
          importance: Importance.high,
          priority: Priority.high,
        ),
        iOS: const DarwinNotificationDetails(),
      ),
    );
  }
}
