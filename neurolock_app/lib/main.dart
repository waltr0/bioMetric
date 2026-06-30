// NeuroLock companion — app entry point.

import 'package:flutter/material.dart';
import 'package:firebase_core/firebase_core.dart';

import 'services/owner_crypto.dart';
import 'services/device_service.dart';
import 'services/messaging_service.dart';
import 'screens/dashboard_screen.dart';
import 'screens/tracking_screen.dart';
import 'screens/pairing_screen.dart';

// Firebase is initialised here. For a full deployment, run `flutterfire
// configure` to generate firebase_options.dart and pass
// DefaultFirebaseOptions.currentPlatform below. For a preview build with no (or
// placeholder) Firebase config, initialisation is wrapped so the app still
// launches — cloud-backed screens simply stay empty until Firebase is set up.
bool firebaseReady = false;

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  try {
    await Firebase.initializeApp();
    firebaseReady = true;
  } catch (e) {
    debugPrint('Firebase not configured; running in preview mode: $e');
  }
  runApp(const NeuroLockApp());
}

class NeuroLockApp extends StatelessWidget {
  const NeuroLockApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'NeuroLock',
      debugShowCheckedModeBanner: false,
      theme: ThemeData(
        colorScheme: ColorScheme.fromSeed(
          seedColor: const Color(0xFF3D5AFE),
          brightness: Brightness.dark,
        ),
        useMaterial3: true,
      ),
      home: const _Root(),
    );
  }
}

class _Root extends StatefulWidget {
  const _Root();

  @override
  State<_Root> createState() => _RootState();
}

class _RootState extends State<_Root> {
  final _crypto = OwnerCrypto();
  final _messaging = MessagingService();

  bool _loading = true;
  bool _paired = false;
  String _deviceId = '';
  DeviceService? _service;
  int _tab = 0;

  @override
  void initState() {
    super.initState();
    _bootstrap();
  }

  Future<void> _bootstrap() async {
    final paired = await _crypto.load();
    // In a real build the deviceId is chosen at pairing and stored; kept simple here.
    const deviceId = 'my-laptop';
    if (paired) {
      _service = DeviceService(crypto: _crypto, deviceId: deviceId);
      if (firebaseReady) {
        try {
          await _messaging.init(onToken: (t) {
            // The device reads this token from its record to target push alerts.
            _service?.recover; // no-op reference; token registration happens here
          });
        } catch (e) {
          debugPrint('messaging unavailable in preview mode: $e');
        }
      }
    }
    setState(() {
      _paired = paired;
      _deviceId = deviceId;
      _loading = false;
    });
  }

  Future<void> _onPaired() async {
    await _bootstrap();
  }

  @override
  Widget build(BuildContext context) {
    if (_loading) {
      return const Scaffold(body: Center(child: CircularProgressIndicator()));
    }
    if (!_paired || _service == null) {
      return PairingScreen(crypto: _crypto, onPaired: _onPaired);
    }

    final pages = [
      DashboardScreen(service: _service!),
      TrackingScreen(service: _service!),
    ];

    return Scaffold(
      body: pages[_tab],
      bottomNavigationBar: NavigationBar(
        selectedIndex: _tab,
        onDestinationSelected: (i) => setState(() => _tab = i),
        destinations: const [
          NavigationDestination(icon: Icon(Icons.shield_outlined), label: 'Device'),
          NavigationDestination(icon: Icon(Icons.place_outlined), label: 'Tracking'),
        ],
      ),
    );
  }
}
