// NeuroLock companion — device dashboard.
// Live status from devices/{id}/status, recent alerts, and theft-response actions.

import 'package:flutter/material.dart';
import 'package:intl/intl.dart';

import '../models/models.dart';
import '../services/device_service.dart';

class DashboardScreen extends StatelessWidget {
  final DeviceService service;
  const DashboardScreen({super.key, required this.service});

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('NeuroLock')),
      body: StreamBuilder<DeviceStatus>(
        stream: service.watchStatus(),
        builder: (context, snap) {
          final status = snap.data ?? const DeviceStatus();
          return ListView(
            padding: const EdgeInsets.all(16),
            children: [
              if (status.stolen) _StolenBanner(service: service),
              _TrustCard(status: status),
              const SizedBox(height: 12),
              _StatusRow(status: status),
              const SizedBox(height: 20),
              _ActionsCard(service: service, status: status),
              const SizedBox(height: 20),
              Text('Recent activity',
                  style: Theme.of(context).textTheme.titleMedium),
              const SizedBox(height: 8),
              _AlertList(service: service),
            ],
          );
        },
      ),
    );
  }
}

class _TrustCard extends StatelessWidget {
  final DeviceStatus status;
  const _TrustCard({required this.status});

  Color _color() {
    switch (status.trustStatus) {
      case 'LOCKED':
        return Colors.redAccent;
      case 'WARN':
        return Colors.orangeAccent;
      default:
        return Colors.greenAccent;
    }
  }

  @override
  Widget build(BuildContext context) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(20),
        child: Column(
          children: [
            Text('Trust', style: Theme.of(context).textTheme.titleMedium),
            const SizedBox(height: 16),
            SizedBox(
              height: 120,
              width: 120,
              child: Stack(
                alignment: Alignment.center,
                children: [
                  SizedBox(
                    height: 120,
                    width: 120,
                    child: CircularProgressIndicator(
                      value: status.trust.clamp(0.0, 1.0),
                      strokeWidth: 10,
                      backgroundColor: Colors.white12,
                      valueColor: AlwaysStoppedAnimation(_color()),
                    ),
                  ),
                  Column(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      Text('${(status.trust * 100).round()}%',
                          style: const TextStyle(
                              fontSize: 26, fontWeight: FontWeight.bold)),
                      Text(status.trustStatus,
                          style: TextStyle(color: _color(), fontSize: 12)),
                    ],
                  ),
                ],
              ),
            ),
            const SizedBox(height: 8),
            Text('Enrollment: ${status.enrollmentPhase}',
                style: Theme.of(context).textTheme.bodySmall),
          ],
        ),
      ),
    );
  }
}

class _StatusRow extends StatelessWidget {
  final DeviceStatus status;
  const _StatusRow({required this.status});

  @override
  Widget build(BuildContext context) {
    final seen = status.lastSeen == 0
        ? 'never'
        : DateFormat.yMMMd().add_jm().format(status.lastSeenTime);
    return Row(
      children: [
        Expanded(
          child: _Pill(
            icon: status.online ? Icons.cloud_done : Icons.cloud_off,
            label: status.online ? 'Online' : 'Offline',
            color: status.online ? Colors.greenAccent : Colors.grey,
          ),
        ),
        const SizedBox(width: 12),
        Expanded(
          child: _Pill(
            icon: Icons.access_time,
            label: 'Seen $seen',
            color: Colors.white70,
          ),
        ),
      ],
    );
  }
}

class _Pill extends StatelessWidget {
  final IconData icon;
  final String label;
  final Color color;
  const _Pill({required this.icon, required this.label, required this.color});

  @override
  Widget build(BuildContext context) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 14),
        child: Row(
          children: [
            Icon(icon, color: color, size: 18),
            const SizedBox(width: 8),
            Flexible(child: Text(label, overflow: TextOverflow.ellipsis)),
          ],
        ),
      ),
    );
  }
}

class _StolenBanner extends StatelessWidget {
  final DeviceService service;
  const _StolenBanner({required this.service});

  @override
  Widget build(BuildContext context) {
    return Container(
      margin: const EdgeInsets.only(bottom: 16),
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: Colors.red.withOpacity(0.15),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: Colors.redAccent),
      ),
      child: Row(
        children: [
          const Icon(Icons.gpp_maybe, color: Colors.redAccent),
          const SizedBox(width: 12),
          const Expanded(
            child: Text('Device flagged STOLEN — tracking is active.',
                style: TextStyle(fontWeight: FontWeight.bold)),
          ),
          TextButton(
            onPressed: () => service.recover(),
            child: const Text('Recover'),
          ),
        ],
      ),
    );
  }
}

class _ActionsCard extends StatelessWidget {
  final DeviceService service;
  final DeviceStatus status;
  const _ActionsCard({required this.service, required this.status});

  Future<bool> _confirm(BuildContext context, String title, String body,
      {bool danger = false}) async {
    return await showDialog<bool>(
          context: context,
          builder: (ctx) => AlertDialog(
            title: Text(title),
            content: Text(body),
            actions: [
              TextButton(
                  onPressed: () => Navigator.pop(ctx, false),
                  child: const Text('Cancel')),
              FilledButton(
                style: danger
                    ? FilledButton.styleFrom(backgroundColor: Colors.redAccent)
                    : null,
                onPressed: () => Navigator.pop(ctx, true),
                child: Text(danger ? 'Erase everything' : 'Confirm'),
              ),
            ],
          ),
        ) ??
        false;
  }

  @override
  Widget build(BuildContext context) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text('Theft response',
                style: Theme.of(context).textTheme.titleMedium),
            const SizedBox(height: 12),
            if (!status.stolen)
              FilledButton.icon(
                icon: const Icon(Icons.travel_explore),
                label: const Text('Flag as stolen'),
                onPressed: () async {
                  if (await _confirm(context, 'Flag device as stolen?',
                      'GhostTrace will begin frequent location pings and, if '
                          'you enabled it, camera capture. You can recover at any time.')) {
                    await service.flagStolen();
                  }
                },
              )
            else
              FilledButton.icon(
                icon: const Icon(Icons.check_circle_outline),
                label: const Text('Mark recovered'),
                onPressed: () => service.recover(),
              ),
            const SizedBox(height: 10),
            OutlinedButton.icon(
              icon: const Icon(Icons.delete_forever, color: Colors.redAccent),
              label: const Text('Remote wipe',
                  style: TextStyle(color: Colors.redAccent)),
              onPressed: () async {
                if (await _confirm(
                    context,
                    'Erase all data on the device?',
                    'This permanently deletes the biometric profile, models, '
                        'tracking spool and audit log. This cannot be undone.',
                    danger: true)) {
                  await service.wipe();
                }
              },
            ),
          ],
        ),
      ),
    );
  }
}

class _AlertList extends StatelessWidget {
  final DeviceService service;
  const _AlertList({required this.service});

  @override
  Widget build(BuildContext context) {
    return StreamBuilder<List<AlertItem>>(
      stream: service.watchAlerts(),
      builder: (context, snap) {
        final alerts = snap.data ?? const [];
        if (alerts.isEmpty) {
          return const Padding(
            padding: EdgeInsets.symmetric(vertical: 12),
            child: Text('No recent alerts.',
                style: TextStyle(color: Colors.white54)),
          );
        }
        return Column(
          children: alerts.take(20).map((a) {
            return ListTile(
              dense: true,
              leading: Icon(_iconFor(a.kind), size: 20),
              title: Text(a.kind.replaceAll('_', ' ')),
              subtitle: Text(DateFormat.yMMMd().add_jm().format(a.time)),
              trailing: a.payload['trust'] != null
                  ? Text('${((a.payload['trust'] as num) * 100).round()}%')
                  : null,
            );
          }).toList(),
        );
      },
    );
  }

  IconData _iconFor(String kind) {
    if (kind.contains('lock')) return Icons.lock;
    if (kind.contains('stolen') || kind.contains('theft')) return Icons.warning_amber;
    return Icons.notifications_none;
  }
}
