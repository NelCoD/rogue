import ctypes
import json
from pathlib import Path
import random
import sqlite3
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pktmon
import report
import sensor
from history import History, analyze, eligible
from tcp_progress import MAX_RANGES, Sequence, one_way, summarize
from test_observer import LOCAL, REMOTE, OTHER, packet

MS = 1_000_000


def start(w, base=0):
    w.ingest(packet(seq=70000123), base)
    w.ingest(packet(incoming=True, flags=18, seq=80000321, ack=70000124), base + MS)
    w.ingest(packet(flags=16, seq=70000124, ack=80000322), base + 2*MS)


def sample(w, now=100*MS):
    return summarize(w.snapshot(now))[1][1]


class TcpTest(unittest.TestCase):
    def test_duplicates_gaps_wrap_and_ack_versus_byte_set(self):
        for seed in range(10):
            rng = random.Random(seed)
            s = Sequence()
            seen = set()
            sent = ack = 0
            base = (1 << 32) - 128
            for t in range(100):
                if t and rng.random() < .25:
                    a = rng.randrange(330)
                    ack = max(a, ack)
                    s.acknowledge((base+a) & 0xffffffff, t)
                else:
                    pos, size = rng.randrange(250), rng.randrange(1, 80)
                    s.add((base+pos) & 0xffffffff, size, t)
                    seen.update(range(pos, pos+size))
                    sent += size
                self.assertEqual((s.unique, s.overlap), (len(seen), sent-len(seen)))
                self.assertEqual(s.confirmed, sum(i < ack for i in seen))
                self.assertEqual(s.waiting is None, s.confirmed == len(seen))

    def test_range_budget_abstains(self):
        s = Sequence()
        for i in range(1000):
            s.add(2*i, 1, i)
        self.assertIsNone(s.report(2000))
        self.assertLessEqual(len(s.ranges), MAX_RANGES)

    def test_ack_is_not_an_application_response(self):
        w = sensor.Window(LOCAL, start=0)
        start(w)
        out = packet(flags=16, seq=70000124, ack=80000322, payload=b'private.example')
        w.ingest(out, 3*MS)
        w.ingest(out, 10*MS)
        ack = bytearray(packet(incoming=True, flags=16, seq=80000322, ack=70000139))
        ack[34:36] = bytes(2)
        w.ingest(bytes(ack), 25*MS)
        before = w.snapshot(30*MS)
        row = summarize(before)[1][1]
        self.assertTrue(one_way(row))
        self.assertEqual(row['zero'], [0, 1])
        self.assertEqual(row['progress'][0], dict(unique=15, overlap=15, confirmed=15,
                                                  active_seconds=1, resumed=0,
                                                  wait_ms=0, longest_ms=22))
        w.ingest(packet(incoming=True, flags=17, seq=80000322, ack=70000139), 31*MS)
        w.ingest(packet(flags=16, seq=70000139, payload=b'more'), 32*MS)
        w.ingest(packet(flags=4), 35*MS)
        after = sample(w)
        self.assertEqual(row['fin_ms'], [None, None])
        self.assertEqual(row['payload'], [30, 0])
        self.assertEqual(after['payload'], [34, 0])
        self.assertEqual(after['after_fin'], [1, 0])
        self.assertEqual(after['progress'][0]['wait_ms'], 3)
        self.assertEqual(before['series'][0], [before['sent'], before['received']])
        for value in ('private.example', '70000124', '80000322', '70000139', REMOTE, LOCAL):
            self.assertNotIn(value, json.dumps(before))

    def test_after_sample_limit_and_across_minute(self):
        w = sensor.Window(LOCAL, start=0, adapter='physical', purpose='gateway')
        start(w)
        for i in range(120):
            w.ingest(packet(flags=16, seq=70000124+i, payload=b'a'), (10+i)*MS)
        a = w.snapshot(60_000*MS)
        self.assertEqual(a['samples'], 96)
        old = summarize(a)[1][1]
        self.assertEqual(old['payload'], [120, 0])
        self.assertTrue(old['limited'])
        self.assertTrue(one_way(old))
        w = w.rotate(60_000*MS)
        w.ingest(packet(incoming=True, seq=80000322, flags=16, ack=70000244, payload=b'b'), 60_100*MS)
        w.ingest(packet(incoming=True, seq=80000323, flags=17, ack=70000244), 60_200*MS)
        b = w.snapshot(60_300*MS)
        self.assertEqual([a[k] for k in ('run','adapter','purpose')], [b[k] for k in ('run','adapter','purpose')])
        new = summarize(b)[1][1]
        self.assertTrue(new['continued'])
        self.assertFalse(one_way(new))
        self.assertEqual(new['payload'], [120, 1])
        self.assertEqual(new['progress'][0]['confirmed'], 120)
        self.assertEqual(new['progress'][0]['resumed'], 1)
        self.assertEqual(new['progress'][0]['wait_ms'], 0)
        self.assertIn('возобновление  1 / 1', '\n'.join(report.window_summary(b, analyze(b), summarize(b))))
        self.assertEqual(new['fin_ms'], [None, 60200])
        self.assertEqual(b['sent'], 0)
        self.assertEqual(summarize(a)[1][1], old)

    def test_idle_time_and_duplicate_do_not_inflate_active_rate_or_ack_wait(self):
        w = sensor.Window(LOCAL, start=0)
        start(w)
        segment = packet(flags=16, seq=70000124, payload=b'abc')
        w.ingest(segment, 10*MS)
        w.ingest(packet(incoming=True, flags=16, ack=70000127), 25*MS)
        w.ingest(segment, 2010*MS)
        w.ingest(packet(flags=16, seq=70000127, payload=b'def'), 9010*MS)
        w.ingest(packet(incoming=True, flags=16, ack=70000130), 9020*MS)
        row = sample(w, 20000*MS)
        self.assertEqual(row['progress'][0], dict(unique=6, overlap=3, confirmed=6,
                                                  active_seconds=2, resumed=0, wait_ms=0, longest_ms=15))
        self.assertIn('2 активных', '\n'.join(report.flow_lines(1, row)))

    def test_only_header_available_during_offload(self):
        w = sensor.Window(LOCAL, start=0)
        p = packet(flags=16, seq=10)
        w.ingest(p[:2]+bytes(2)+p[4:], MS, nic=True)
        w.ingest(packet(flags=16, seq=110), 12*MS, nic=True)
        row = sample(w)
        self.assertEqual(row['first_ms'], [0, None])
        self.assertEqual(row['last_ms'], [0, None])
        self.assertIn('оценка ACK недоступна', '\n'.join(report.flow_lines(1, row)))

    def test_syn_retries_and_tuple_reuse(self):
        w = sensor.Window(LOCAL, start=0)
        w.ingest(packet(), 0)
        w.ingest(packet(), MS)
        w.ingest(packet(incoming=True, flags=18, ack=999), 2*MS)
        self.assertFalse(sample(w)['paired'])
        w.ingest(packet(incoming=True, flags=18), 4*MS)
        w.ingest(packet(), 5*MS)
        self.assertEqual(w.rtt, [3])
        self.assertEqual(w.nflows, 1)
        w = w.rotate(60_000*MS)
        w.ingest(packet(seq=100), 60_001*MS)
        self.assertFalse(sample(w, 60_002*MS)['continued'])
        w.ingest(packet(incoming=True, flags=4), 60_003*MS)
        self.assertFalse(w.rotate(120_000*MS).previous)

    def test_idle_minute_or_missing_packets_break_continuity(self):
        for lost in (False, True):
            w = sensor.Window(LOCAL, start=0)
            start(w)
            if lost:
                w.missed = 1
            else:
                w = w.rotate(60_000*MS)
            w = w.rotate(120_000*MS)
            w.ingest(packet(flags=16, seq=70000124, payload=b'a'), 120_010*MS)
            row = sample(w, 120_020*MS)
            self.assertFalse(row['continued'])
            self.assertFalse(row['paired'])
            self.assertFalse(one_way(row))

    def test_new_fields_do_not_change_scoring(self):
        w = sensor.Window(LOCAL, REMOTE, start=0, adapter='physical', purpose='gateway')
        start(w)
        w.ingest(packet(flags=16, seq=70000124, payload=b'sample'), 3*MS)
        d = w.snapshot(5_000*MS)
        self.assertTrue(one_way(summarize(d)[1][1]))
        before = [analyze(d, v) for v in ('v1', 'v2')]
        del d['peers'][0]['flows'][0]['tcp_progress']
        d.update(adapter='virtual', purpose='applications', filtered=False)
        self.assertEqual(before, [analyze(d, v) for v in ('v1', 'v2')])

    def test_cap_ignores_no_late_flags(self):
        w = sensor.Window(LOCAL, start=0)
        start(w)
        for i in range(100):
            w.ingest(packet(flags=16), 3*MS+i)
        w.ingest(packet(flags=17), 4*MS)
        w.ingest(packet(incoming=True, flags=4), 5*MS)
        row = sample(w)
        self.assertEqual(row['fin_ms'], [4, None])
        self.assertEqual(row['rst_ms'], [None, 5])
        self.assertEqual(row['after_fin'], [0, 1])
        self.assertEqual(w.snapshot(6*MS)['reset_directions'], [0, 1])

    def test_offload_disables_unreliable_sequence_estimate(self):
        w = sensor.Window(LOCAL, start=0)
        p = packet(flags=16, seq=10, payload=bytes(180))
        w.ingest(p[:2]+bytes(2)+p[4:], 1, nic=True)
        w.ingest(packet(flags=16, seq=1210), 2, nic=True)
        row = sample(w)
        self.assertTrue(row['approximate'])
        self.assertEqual(row['payload'], [1200, 0])
        self.assertIsNone(row['progress'][0])

    def test_legacy_replay_flags_only(self):
        w = sensor.Window(LOCAL, start=0)
        for n in range(4):
            w.ingest(packet(seq=100+n), n*MS)
            w.ingest(packet(incoming=True, flags=18, ack=101+n), n*MS+1)
            w.ingest(packet(flags=16, seq=101+n, payload=b'example'), n*MS+2)
            w.ingest(packet(incoming=True, flags=16, ack=108+n), n*MS+3)
            if n < 3:
                w.ingest(packet(incoming=True, flags=17), n*MS+4)
        d = w.snapshot(10*MS)
        for f in d['peers'][0]['flows']:
            del f['tcp_progress']
        del d['sensor_version'], d['reset_directions']
        nodes = summarize(d)
        self.assertEqual(report.priority(nodes[1]), 4)
        self.assertIsNone(nodes[1][1]['progress'])
        text = '\n'.join(report.window_summary(d, analyze(d), nodes))
        self.assertIn('без входящих данных 4', text)
        self.assertIn('с FIN 3', text)
        self.assertIn('без FIN/RST 1', text)


class QualityTest(unittest.TestCase):
    def test_betty_gateway_filters_service_and_rejects_ambiguous_routes(self):
        def link(remote, pid=42, port=4444, status='ESTABLISHED'):
            return SimpleNamespace(pid=pid, status=status, laddr=SimpleNamespace(ip=LOCAL),
                                   raddr=SimpleNamespace(ip=remote, port=port))
        connections = [link(REMOTE), link(REMOTE), link(OTHER, pid=999), link(OTHER, port=443),
                       link(OTHER, status='CLOSE_WAIT')]
        module = SimpleNamespace(win_service_get=lambda name: SimpleNamespace(pid=lambda: 42),
                                 net_connections=lambda kind: connections, Error=OSError)
        with patch.dict(sys.modules, {'psutil': module}):
            devices = [('Tunnel', OTHER), ('Ethernet', LOCAL)]
            roles = ['virtual', 'physical']
            self.assertEqual(sensor.betty_gateway(4444, devices, roles), (1, REMOTE))
            for dev, types in [(devices, ['virtual', 'virtual']), (devices + [devices[1]], roles + ['physical'])]:
                with self.assertRaises(ValueError):
                    sensor.betty_gateway(4444, dev, types)
            connections.append(link(OTHER))
            with self.assertRaises(ValueError):
                sensor.betty_gateway(4444, devices, roles)
            connections.clear()
            with self.assertRaises(ValueError):
                sensor.betty_gateway(4444, devices, roles)

    def test_changed_adapter_does_not_start_capture(self):
        with patch.object(pktmon, 'interface_identity', return_value=('other', b'', b'')), \
                patch.object(pktmon, 'stream') as stream:
            with self.assertRaises(ValueError):
                sensor.collect(LOCAL, '', None, None, adapter_name='selected')
            stream.assert_not_called()

    def test_local_and_global_loss(self):
        w = sensor.Window(LOCAL, start=0)
        w.ingest(packet(), 0)
        w.ingest(packet(OTHER), 1)
        frag = packet()
        w.ingest(frag[:6]+b'\x20\0'+frag[8:], 2)
        bad = packet(udp=True)
        w.ingest(bad[:24]+bytes(2)+bad[26:], 3)
        d = w.snapshot(10)
        self.assertEqual(d['errors'], {'tcp_fragment': 1, 'udp_length': 1})
        self.assertEqual(eligible(d), 1)
        self.assertEqual([p['quality'] for p in d['peers']], ['incomplete', 'unverified'])
        self.assertEqual(len(w.rotate(15).previous), 1)
        self.assertEqual(eligible(w.snapshot(15, failed=True)), 0)
        w.ingest(b'\x45', 20)
        self.assertEqual(eligible(w.snapshot(30)), 0)
        self.assertFalse(w.rotate(30).previous)

    def test_type_and_length_breakdown(self):
        w = sensor.Window(LOCAL, start=0)
        p = packet()
        for b in (p[:30], p[:32]+b'\x30'+p[33:], p[:2]+b'\0\x18'+p[4:], b'\x44'+p[1:]):
            w.ingest(b, 5)
        self.assertEqual(w.errors, {'ipv4_length':1, 'tcp_header':1, 'short_tcp':1, 'ipv4_header':1})
        self.assertEqual(w.invalid, sum(w.errors.values()))

    def test_address_limit_only_affects_localizable_peers(self):
        w = sensor.Window(LOCAL, start=0)
        start(w)
        with patch.object(sensor, 'MAX_FLOWS', 1):
            w.ingest(packet(OTHER), 3*MS)
            self.assertEqual(eligible(w.snapshot(4*MS)), 1)
            w.ingest(packet(udp=True), 5*MS)
            self.assertEqual(eligible(w.snapshot(6*MS)), 0)

    def test_interface_api_unknown_and_hardware(self):
        class Api:
            def ConvertInterfaceAliasToLuid(self, name, ptr):
                return 0
            def GetIfEntry2(self, ptr):
                r = ctypes.cast(ptr, ctypes.POINTER(pktmon.InterfaceRow)).contents
                r.kind, r.flags = self.kind, self.flags
                return self.error
        api = Api()
        with patch.object(ctypes, 'WinDLL', return_value=api, create=True):
            for api.kind, api.flags, api.error, role in [(6,1,0,'physical'), (6,0,0,'virtual'),
                                                         (53,1,0,'virtual'), (71,1,1,'unknown')]:
                self.assertEqual(pktmon.adapter_kind('arbitrary'), role)
        self.assertEqual(ctypes.sizeof(pktmon.InterfaceRow), 1352)

    def test_legacy_migration_retention_and_comparison(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'copy.db'
            db = History(path)
            w = sensor.Window(LOCAL, start=0, adapter='physical', purpose='gateway')
            start(w)
            w.ingest(packet(OTHER), 10*MS)
            new = w.snapshot(100*MS)
            old = w.snapshot(100*MS, failed=True)
            for key in ('sensor_version','purpose','adapter','run','errors','reset_directions'):
                del old[key]
            with db.db:
                db.db.execute('DROP TRIGGER drop_coverage')
                db.db.execute('DROP TABLE coverage')
                blob = zlib.compress(json.dumps(old).encode())
                db.db.execute('INSERT INTO windows VALUES(NULL,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                              (old['utc'],1,'test',0,1,2,2,0,None,2,0,'legacy',len(blob),blob))
            db.close()
            db = History(path)
            try:
                legacy = db.list(7)[0]
                self.assertEqual((legacy['adapter'],legacy['eligible'],legacy['excluded']), ('unknown',0,2))
                self.assertEqual(db.replay(legacy['id']), old)
                for d in (new, dict(new, adapter='virtual'), dict(new, purpose='general'), new):
                    db.add(d, 'test', analyze(d))
                self.assertEqual(len(db.compare(7)), 4)
                self.assertEqual(sum(r['eligible'] for r in db.compare(7)), 8)
                self.assertEqual(sum(r['excluded'] for r in db.compare(7)), 2)
                db.clear()
                self.assertEqual(db.db.execute('SELECT count(*) FROM coverage').fetchone()[0], 0)
            finally:
                db.close()
