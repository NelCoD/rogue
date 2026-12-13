import gzip
import io
import json
from pathlib import Path
import socket
import struct
import sys
import tarfile
import tempfile
import threading
import time
from contextlib import contextmanager
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import diagnostics
from history import History, analyze
import sensor
import pktmon
from traffic_detection.endpoints import assess

LOCAL = '192.0.2.7'
REMOTE = '198.51.100.10'
OTHER = '203.0.113.24'


def packet(remote=REMOTE, incoming=False, udp=False, payload=b'', flags=2, seq=1, ack=2):
    a, b = (remote, LOCAL) if incoming else (LOCAL, remote)
    ports = (4433, 31234) if incoming else (31234, 4433)
    if udp:
        header = struct.pack('!HHHH', *ports, len(payload) + 8, 0)
    else:
        header = struct.pack('!HHIIBBHHH', *ports, seq, ack, 0x50, flags, 1000, 0, 0)
    return struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(header) + len(payload), 0, 0, 64,
                       17 if udp else 6, 0, socket.inet_aton(a), socket.inet_aton(b)) + header + payload


class SensorTest(unittest.TestCase):
    def test_exact_metadata_and_no_payload_or_tuple(self):
        w = sensor.Window(LOCAL, start=10)
        w.ingest(packet(), 10)
        w.ingest(packet(incoming=True, flags=18), 21_000_010)
        w.ingest(packet(flags=16, payload=b'private.example'), 22_000_010)
        w.ingest(packet(incoming=True, flags=4), 23_000_010)
        data = w.snapshot(24_000_010)
        self.assertEqual((data['sent'], data['received'], data['rtt_ms'], data['resets']), (95, 80, 21, 1))
        self.assertEqual(data['peers'][0]['packets'][2]['tcp_payload_bytes'], 15)
        for hidden in ('private.example', LOCAL, REMOTE, '4433', '31234'):
            self.assertNotIn(hidden, json.dumps(data['peers']))
        self.assertEqual(data['peers'][0]['quality'], 'unverified')

    def test_distinct_peers_and_reused_tuple(self):
        w = sensor.Window(LOCAL, start=1)
        w.ingest(packet(), 2)
        w.ingest(packet(), 3)
        w.ingest(packet(seq=2), 4)
        w.ingest(packet(OTHER), 5)
        w.ingest(packet(udp=True), 6)
        data = w.snapshot(8)
        self.assertEqual((data['flows'], len(analyze(data))), (4, 2))
        self.assertIsNone(data['rtt_ms'])
        w = sensor.Window(LOCAL, OTHER)
        w.ingest(packet(), 0)
        self.assertEqual(w.packets, 0)

    def test_bounded_metadata_and_bad_packets(self):
        w = sensor.Window(LOCAL, start=1)
        for i in range(500):
            w.ingest(packet(udp=True), 2+i)
        data = w.snapshot(505)
        self.assertEqual(data['samples'], sensor.SAMPLES)
        self.assertEqual(data['sent'], 28*500)
        w.ingest(packet()[:-2], 510)
        w.ingest(packet()[:6] + b'\x20\x00' + packet()[8:], 520)
        self.assertEqual(w.invalid, 2)
        self.assertEqual(analyze(w.snapshot(530))[0][1]['reason'], 'partial_or_sliced_observation')
        with patch.object(sensor, 'MAX_FLOWS', 1):
            w.ingest(packet(OTHER), 560)
        self.assertEqual(w.untracked, 1)

    def test_udp_linked_pair_not_promoted_to_high(self):
        w = sensor.Window(LOCAL, start=0)
        req = b'\x01\0\0\0abcd' + b'A'*140
        reply = b'\x02\0\0\0xxxxabcd' + b'B'*80
        for n in range(4):
            w.ingest(packet(udp=True, payload=req), 2*n)
            w.ingest(packet(udp=True, incoming=True, payload=reply), 2*n+1)
        data = w.snapshot(10)
        self.assertNotIn('abcd', json.dumps(data))
        result = analyze(data)[0][1]
        self.assertEqual((result['verdict'], result['reason']), ('review', 'host_sample'))
        self.assertEqual(result['evidence'][0]['protocols'], ['wireguard'])

    def test_stop_closes_and_flushes(self):
        stop, events = threading.Event(), []
        @contextmanager
        def fake_stream(address, consume):
            self.assertEqual(address, LOCAL)
            consume(packet(), 0, time.monotonic_ns())
            stop.set()
            yield []
            events.append(('closed', None))
        with patch.object(pktmon, 'stream', fake_stream):
            sensor.collect(LOCAL, '', stop, lambda *pair: events.append(pair))
        self.assertEqual([x[0] for x in events], ['ready', 'closed', 'final'])
        self.assertEqual(events[-1][1]['packets'], 1)
        self.assertEqual(events[-1][1]['boundary'], 'stopped')

    def test_bad_windows_quality_prevents_verdict(self):
        w = sensor.Window(LOCAL, start=0)
        w.ingest(packet(), 10)
        w.missed = 1
        self.assertEqual(analyze(w.snapshot(30))[0][1]['reason'], 'partial_or_sliced_observation')

    def test_frame_types_and_offload(self):
        data = packet()
        self.assertEqual(pktmon.ip_frame(data, 3), data)
        self.assertEqual(pktmon.ip_frame(bytes(12)+b'\x08\x00'+data, 1), data)
        self.assertEqual(pktmon.ip_frame(bytes(12)+b'\x81\0\0\1\x08\0'+data, 1), data)
        self.assertIsNone(pktmon.ip_frame(bytes(12)+b'\x86\xdd'+data, 1))
        self.assertIsNone(pktmon.ip_frame(b'bad', 2))
        w = sensor.Window(LOCAL, start=0)
        w.ingest(data[:2]+b'\0\0'+data[4:]+bytes(2048), 3, nic=True)
        self.assertEqual((w.bytes[0], w.offloaded), (2088, 1))

    def test_truncated_traffic_keeps_ip_length_without_guessing_udp_evidence(self):
        w = sensor.Window(LOCAL, start=0)
        w.ingest(packet(payload=bytes(1300), flags=16)[:242], 1, nic=True)
        w.ingest(packet(udp=True, payload=bytes(1000))[:242], 2, nic=True)
        report = w.snapshot(3)
        peer, = report['peers']
        self.assertEqual((report['sent'], report['invalid']), (1340 + 1028, 0))
        self.assertEqual(peer['packets'][0]['tcp_payload_bytes'], 1300)
        self.assertEqual(peer['flows'][1]['udp_handshakes']['status'], 'unavailable')

    def test_lso_recovery_wraparound_and_immutable_preview(self):
        w = sensor.Window(LOCAL, start=0)
        part = packet(flags=16, seq=0xffffff00, payload=bytes(200))
        w.ingest(part[:2]+b'\0\0'+part[4:], 1, nic=True)
        preview = w.snapshot(2)
        w.ingest(packet(flags=16, seq=0x1000), 3, nic=True)
        data = w.snapshot(4)
        self.assertEqual(data['estimated'], 1)
        self.assertEqual(data['sent'], 0x1100 + 80)
        self.assertEqual(data['series'][0][0], data['sent'])
        self.assertEqual(preview['peers'][0]['packets'][0]['ip_bytes'], 240)
        self.assertEqual(data['peers'][0]['packets'][0]['tcp_payload_bytes'], 0x1100)

    def test_source_mapping_rejects_mismatches(self):
        guid = bytes(range(16))
        head = struct.pack('<IIQ', 1, 0, 1016)
        row = struct.pack('<I', 1) + bytes(60) + struct.pack('<II', 1, 0) + guid
        self.assertEqual(pktmon.choose_source(head+row, 1000, 'test', guid, b''), 1016)
        with self.assertRaises(ValueError):
            pktmon.choose_source(head+row, 1000, 'test', bytes(16), b'')

    def test_archive_parity(self):
        with gzip.open(Path(__file__).with_name('validation.json.gz')) as stream:
            cases = json.load(stream)
        self.assertEqual(len(cases), 23)
        for name, role, cap, expected in cases:
            with self.subTest(case=name, role=role):
                actual = assess(cap)
                self.assertEqual({k: actual[k] for k in expected}, expected)
                if name == 'rpc' and role == 'observation':
                    self.assertEqual(assess(cap, rules='v1')['verdict'], 'high_tunnel_evidence')
                    self.assertEqual(actual['verdict'], 'review')


class HistoryTest(unittest.TestCase):
    def test_persistence_labels_retention_and_comparison(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)/'history.db'
            db = History(path)
            w = sensor.Window(LOCAL, start=1)
            w.ingest(packet(), 10)
            data = w.snapshot(1_000_000_001)
            rows = analyze(data)
            db.add(dict(data, utc=time.time() - 31*86400), 'old', rows)
            key = db.add(data, '1.1.2', rows)
            db.add(data, 'Контроль', rows)
            db.close()
            db = History(path)
            try:
                self.assertEqual(len(db.list(30)), 2)
                self.assertEqual(len(db.compare(7)), 2)
                self.assertEqual(analyze(db.replay(key)), rows)
                self.assertNotIn('label', db.replay(key))
                with patch('history.BUDGET', 1):
                    db.prune()
                self.assertFalse(db.list(30))
                db.clear()
            finally:
                db.close()

    def test_logs_time_join_only_and_no_extraction(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            sid = 'f'*32
            record = dict(component='client', event='connected', session_id=sid,
                          ts='2026-01-01T00:00:00.000Z', secret='not retained')
            with zipfile.ZipFile(folder/'c.zip', 'w') as archive:
                archive.writestr('client.jsonl', json.dumps(record))
                archive.writestr('../unrelated.txt', 'irrelevant')
            entry = tarfile.TarInfo('gateway.1.jsonl')
            raw = json.dumps(dict(record, component='gateway', event='session_stats',
                                  ts='2026-01-01T00:00:05.000Z',
                                  stats={'interval_ms': 5000, 'main': {'retrans': 3}})).encode()
            entry.size = len(raw)
            with tarfile.open(folder/'g.tar.gz', 'w:gz') as archive:
                archive.addfile(entry, io.BytesIO(raw))
            rows = diagnostics.load([folder/'c.zip', folder/'g.tar.gz'])
            self.assertEqual(len(rows), 2)
            self.assertNotIn('not retained', str(rows))
            self.assertEqual(diagnostics.match(rows, dict(utc=rows[0][0], seconds=1))[1], {sid})
            self.assertEqual(diagnostics.match(rows, dict(utc=rows[-1][0]+1, seconds=5))[0], [])
            self.assertEqual(len(list(folder.iterdir())), 2)
