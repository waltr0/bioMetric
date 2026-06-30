// NeuroLock companion — pairing screen.
//
// At setup the owner keypair is generated once. The PUBLIC key is provisioned
// onto the device (so M13 encrypts to it and M15 verifies against it); the
// PRIVATE key is imported here and stored in Keystore-backed secure storage.
// In production this would be a QR scan or a secure account-bound provisioning
// flow; a paste field is shown here for clarity.

import 'package:flutter/material.dart';

import '../services/owner_crypto.dart';

class PairingScreen extends StatefulWidget {
  final OwnerCrypto crypto;
  final Future<void> Function() onPaired;

  const PairingScreen({super.key, required this.crypto, required this.onPaired});

  @override
  State<PairingScreen> createState() => _PairingScreenState();
}

class _PairingScreenState extends State<PairingScreen> {
  final _controller = TextEditingController();
  bool _busy = false;
  String? _error;

  Future<void> _pair() async {
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await widget.crypto.provision(_controller.text.trim());
      await widget.onPaired();
    } catch (e) {
      setState(() {
        _busy = false;
        _error = 'Invalid private key PEM. Please re-import from your setup backup.';
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Pair your device')),
      body: Padding(
        padding: const EdgeInsets.all(20),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            const Text(
              'Import your owner private key',
              style: TextStyle(fontSize: 20, fontWeight: FontWeight.bold),
            ),
            const SizedBox(height: 8),
            const Text(
              'This key is generated once during setup and stored only on this '
              'phone. It decrypts your device\'s location and camera data and '
              'signs the commands you send. Never share it.',
            ),
            const SizedBox(height: 20),
            Expanded(
              child: TextField(
                controller: _controller,
                maxLines: null,
                expands: true,
                textAlignVertical: TextAlignVertical.top,
                decoration: const InputDecoration(
                  border: OutlineInputBorder(),
                  hintText: '-----BEGIN PRIVATE KEY-----\n...',
                ),
              ),
            ),
            if (_error != null) ...[
              const SizedBox(height: 12),
              Text(_error!, style: const TextStyle(color: Colors.redAccent)),
            ],
            const SizedBox(height: 16),
            FilledButton(
              onPressed: _busy ? null : _pair,
              child: _busy
                  ? const SizedBox(
                      height: 20, width: 20, child: CircularProgressIndicator(strokeWidth: 2))
                  : const Text('Pair'),
            ),
          ],
        ),
      ),
    );
  }
}
