// NeuroLock companion — GhostTrace tracking review.
//
// Streams devices/{id}/tracking, decrypts each blob locally with the owner
// private key (M13 encrypted them so the device itself never could), and shows
// the location history on a map plus any captured webcam frames.

import 'package:flutter/material.dart';
import 'package:google_maps_flutter/google_maps_flutter.dart';
import 'package:intl/intl.dart';

import '../models/models.dart';
import '../services/device_service.dart';

class TrackingScreen extends StatefulWidget {
  final DeviceService service;
  const TrackingScreen({super.key, required this.service});

  @override
  State<TrackingScreen> createState() => _TrackingScreenState();
}

class _TrackingScreenState extends State<TrackingScreen> {
  GoogleMapController? _map;

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('GhostTrace')),
      body: StreamBuilder<List<TrackingRecord>>(
        stream: widget.service.watchTracking(),
        builder: (context, snap) {
          final records = snap.data ?? const <TrackingRecord>[];
          if (snap.connectionState == ConnectionState.waiting) {
            return const Center(child: CircularProgressIndicator());
          }
          if (records.isEmpty) {
            return const _Empty();
          }

          final located = records.where((r) => r.hasLocation).toList();
          final markers = <Marker>{
            for (var i = 0; i < located.length; i++)
              Marker(
                markerId: MarkerId('p$i'),
                position: LatLng(located[i].lat!, located[i].lon!),
                infoWindow: InfoWindow(
                  title: i == 0 ? 'Most recent' : DateFormat.jm().format(located[i].time),
                  snippet: DateFormat.yMMMd().add_jm().format(located[i].time),
                ),
                icon: i == 0
                    ? BitmapDescriptor.defaultMarkerWithHue(
                        BitmapDescriptor.hueRed)
                    : BitmapDescriptor.defaultMarkerWithHue(
                        BitmapDescriptor.hueAzure),
              ),
          };

          final initial = located.isNotEmpty
              ? LatLng(located.first.lat!, located.first.lon!)
              : const LatLng(0, 0);

          return Column(
            children: [
              SizedBox(
                height: 280,
                child: located.isEmpty
                    ? const Center(child: Text('No location fixes yet.'))
                    : GoogleMap(
                        initialCameraPosition:
                            CameraPosition(target: initial, zoom: 15),
                        markers: markers,
                        myLocationButtonEnabled: false,
                        onMapCreated: (c) => _map = c,
                      ),
              ),
              Expanded(
                child: ListView.separated(
                  padding: const EdgeInsets.all(12),
                  itemCount: records.length,
                  separatorBuilder: (_, __) => const SizedBox(height: 8),
                  itemBuilder: (context, i) => _RecordCard(
                    record: records[i],
                    onTapLocation: records[i].hasLocation
                        ? () => _map?.animateCamera(
                              CameraUpdate.newLatLngZoom(
                                LatLng(records[i].lat!, records[i].lon!),
                                17,
                              ),
                            )
                        : null,
                  ),
                ),
              ),
            ],
          );
        },
      ),
    );
  }
}

class _RecordCard extends StatelessWidget {
  final TrackingRecord record;
  final VoidCallback? onTapLocation;
  const _RecordCard({required this.record, this.onTapLocation});

  @override
  Widget build(BuildContext context) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            if (record.webcamJpeg != null)
              ClipRRect(
                borderRadius: BorderRadius.circular(8),
                child: Image.memory(
                  record.webcamJpeg!,
                  width: 72,
                  height: 72,
                  fit: BoxFit.cover,
                  errorBuilder: (_, __, ___) => const SizedBox(
                    width: 72, height: 72, child: Icon(Icons.broken_image)),
                ),
              )
            else
              Container(
                width: 72,
                height: 72,
                decoration: BoxDecoration(
                  color: Colors.white10,
                  borderRadius: BorderRadius.circular(8),
                ),
                child: const Icon(Icons.no_photography, color: Colors.white38),
              ),
            const SizedBox(width: 12),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(DateFormat.yMMMd().add_jms().format(record.time),
                      style: const TextStyle(fontWeight: FontWeight.bold)),
                  const SizedBox(height: 4),
                  if (record.hasLocation)
                    Text(
                      '${record.lat!.toStringAsFixed(5)}, '
                      '${record.lon!.toStringAsFixed(5)}'
                      '${record.accuracy != null ? '  ±${record.accuracy!.round()}m' : ''}',
                      style: Theme.of(context).textTheme.bodySmall,
                    )
                  else
                    Text('No location in this record',
                        style: Theme.of(context).textTheme.bodySmall),
                  Text('Host: ${record.host}',
                      style: Theme.of(context).textTheme.bodySmall),
                ],
              ),
            ),
            if (onTapLocation != null)
              IconButton(
                icon: const Icon(Icons.center_focus_strong),
                onPressed: onTapLocation,
                tooltip: 'Show on map',
              ),
          ],
        ),
      ),
    );
  }
}

class _Empty extends StatelessWidget {
  const _Empty();

  @override
  Widget build(BuildContext context) {
    return Center(
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          const Icon(Icons.location_off, size: 48, color: Colors.white38),
          const SizedBox(height: 12),
          const Text('No tracking data'),
          const SizedBox(height: 4),
          Text(
            'Records appear here only after the device is flagged stolen.',
            style: Theme.of(context).textTheme.bodySmall,
            textAlign: TextAlign.center,
          ),
        ],
      ),
    );
  }
}
