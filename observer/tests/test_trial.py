"""Codex runner checks. No external traffic or changes to Windows configuration."""
import asyncio
from contextlib import closing
import io
import json
from pathlib import Path
import socket
import sys
import tempfile
import time
import unittest
from unittest.mock import patch, Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import trial
import trial_network as network
from trial_network import other_client
import trial_workload as work
import trial_capture
from trial_report import compare, summarize, under_load
from trial_store import RETENTION, Trials, HEADER, write_report
from trial_audit import calibrated
from trial_markdown import publish
from sensor import Window
from test_observer import LOCAL, REMOTE, packet


def run_data():
    return dict(id='test', utc=time.time(), version=1, profile='short', duration=120, seconds=120,
                label='QA', vpn='betty', planned=18, state='complete', stop_reason=None,
                events=[], samples=[], windows=[], capture='counters_requested')


class TargetTest(unittest.TestCase):
    def setUp(self):
        patches = (
            patch('sensor.adapters', return_value=[('Ethernet', '192.0.2.1'), ('betty', '192.0.2.2')]),
            patch('pktmon.adapter_kind', side_effect=lambda n: 'physical' if n == 'Ethernet' else 'virtual'),
            patch.object(network, 'index_of', side_effect=lambda n: 1 if n == 'Ethernet' else 2),
            patch.object(network, 'resolver', return_value='1.1.1.1'),
            patch.object(network, 'route', return_value=2),
            patch.object(network, 'owners', return_value={1}),
            patch.object(network, 'other_client', return_value=None),
            patch.object(network, 'connections', return_value=[('192.0.2.1','198.51.100.1',443,2345)]),
        )
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def test_gateway_owner_route_change_and_ambiguity(self):
        t = network.discover()
        self.assertEqual(t.vpn, 'betty')
        self.assertEqual(t.verify(), {2345})
        self.assertNotIn(t.peer, repr(t))
        with patch.object(network, 'route', return_value=1), patch('socket.socket') as sock:
            with self.assertRaisesRegex(network.RouteError, 'outside_tunnel'):
                t.bind('1.1.1.1', socket.SOCK_STREAM)
            sock.assert_not_called()
            with self.assertRaisesRegex(network.RouteError, 'tunnel_changed'):
                t.verify()
        with patch.object(network, 'connections', return_value=[]):
            with self.assertRaisesRegex(network.RouteError, 'gateway_disconnected'):
                t.verify()
        with patch.object(network, 'connections',
                          return_value=[(t.local, t.peer, 443, 1), (t.local, t.peer, 8443, 2)]):
            with self.assertRaisesRegex(network.RouteError, 'no_unique_gateway'):
                network.discover()

    def test_bind_both_protocols_to_interface_and_address(self):
        t = network.discover()
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            with patch('socket.socket') as create:
                sock = t.bind('8.8.8.8', kind)
                create.assert_called_once_with(socket.AF_INET, kind)
                sock.setsockopt.assert_called_once_with(socket.IPPROTO_IP, 31, b'\0\0\0\x02')
                sock.bind.assert_called_once_with((t.source, 0))

    def test_other_no_peer_no_capture(self):
        t = network.discover('other')
        self.assertIsNone(t.peer)
        c = trial_capture.Capture()
        c.start(t, 120)
        self.assertEqual(c.reason, 'unknown_gateway')
        with patch.object(network, 'route', side_effect=lambda ip: 1 if ip == '198.51.100.1' else 2):
            t = network.discover('other', 'betty', '198.51.100.1')
            self.assertEqual(t.outer, 'Ethernet')
            self.assertIsNone(t.port)

    def test_virtual_switch_alone_does_not_authorize_automatic_test(self):
        with patch('sensor.adapters', return_value=[('Ethernet','192.0.2.1'),
                                                    ('vEthernet','192.0.2.2')]):
            with self.assertRaisesRegex(network.RouteError, 'vpn_unverified'):
                network.discover()

    def test_auto_other_tcp_requires_unambiguous_name_and_route(self):
        from types import SimpleNamespace
        p = SimpleNamespace(pid=98, info={'name': 'openvpn.exe'})
        row = SimpleNamespace(pid=p.pid, status='ESTABLISHED', laddr=SimpleNamespace(ip='192.0.2.1'),
                              raddr=SimpleNamespace(ip='8.8.8.8',port=443))
        module = SimpleNamespace(process_iter=lambda fields: [p], net_connections=lambda **kw: [row])
        with patch.dict('sys.modules', psutil=module):
            physical = {'192.0.2.1': 'Ethernet'}
            self.assertIsNone(other_client(physical))
            with patch.object(network, 'route', return_value=1):
                self.assertEqual(other_client(physical), 'openvpn.exe')
                p.info['name'] = 'ordinary-browser.exe'
                self.assertIsNone(other_client(physical))


class WorkloadTest(unittest.TestCase):
    def test_profiles_and_caps(self):
        for profile, seconds in [('short', 120), ('extended', 600), ('max', 1800)]:
            jobs = work.plan(profile)
            self.assertEqual(work.DURATIONS[profile], seconds)
            self.assertEqual(jobs, sorted(jobs, key=lambda x:x.at))
            self.assertTrue(all(0 <= j.at < seconds and j.at+j.timeout <= seconds for j in jobs))
            self.assertTrue({'dns', 'http1', 'h2', 'h3'} <= {j.protocol for j in jobs})
            self.assertTrue(all(j.host in (*work.SITES, work.SPEED) for j in jobs))
            self.assertTrue(all(j.host == work.SPEED and j.protocol == 'http1' for j in jobs if j.upload))
            self.assertLess(sum((j.upload+j.download)*j.count for j in jobs), 64*1024**2)
            for cycle in range(seconds//120):
                names = {j.name for j in jobs if int(j.at//120) == cycle}
                self.assertTrue({'bulk', 'stream', 'dns', 'quic', 'small', 'loaded', 'recover'} <= names)

    def test_exception_text_never_enters_history(self):
        async def fail(*args):
            raise OSError('secret.example address=192.0.2.1')
        with patch.object(work, 'resolve', fail):
            e = asyncio.run(work.probe(None, work.plan('short')[0], work.now(), work.now()+1))
        self.assertEqual(e['error'], 'OSError')
        self.assertNotIn('secret', json.dumps(e))

    def test_probe_rejects_mismatched_download(self):
        async def resolve(*args):
            return '192.0.2.1'
        async def fake(target, ip, job, event):
            event.update(status=200, received=4095)
        with patch.object(work, 'resolve', resolve), patch.object(work, 'https', fake):
            e = asyncio.run(work.probe(None, work.Job(0,'small','http1',download=4096),
                                       work.now(), work.now()+1))
        self.assertEqual(e['error'], 'length_mismatch')

    def test_http2_boundaries_exclude_idle_and_account_for_streams(self):
        from h2.config import H2Configuration
        from h2.connection import H2Connection
        from h2.events import RequestReceived

        class InMemoryServer:
            def __init__(self):
                self.conn = H2Connection(config=H2Configuration(client_side=False))
                self.conn.initiate_connection()

            def write(self, data):
                for e in self.conn.receive_data(data):
                    if isinstance(e, RequestReceived):
                        self.conn.send_headers(e.stream_id, [(b':status', b'200')])
                        self.conn.send_data(e.stream_id, b'reply', end_stream=True)

            async def read(self, size):
                return self.conn.data_to_send(size)

            async def drain(self):
                pass

        for spacing, count in ((0, 4), (.005, 2)):
            server = InMemoryServer()
            event = dict(_start=work.now(), sent=0, received=0, completed=0)
            job = work.Job(0,'parallel_loaded','h2',download=5,count=count,spacing=spacing)
            asyncio.run(work.http2(job, event, server, server))
            self.assertEqual(event['completed'], count)
            self.assertEqual(len(event['responses_ms']), count)
            self.assertEqual(len(event['h2_batches']), count if spacing else 1)
            self.assertEqual(event['h2_batches'][0]['request_at'], event['request_at'])
            self.assertEqual(event['h2_batches'][-1]['end_at'], event['end_at'])
            last = 0
            for batch in event['h2_batches']:
                self.assertGreaterEqual(batch['request_at'], last)
                self.assertLessEqual(batch['request_at'], batch['headers_at'])
                self.assertLessEqual(batch['headers_at'], batch['end_at'])
                last = batch['end_at']

    def test_three_probes_must_overlap_body(self):
        events = [dict(site=0, protocol='http1', name=name, stage='done', planned=t, at=t,
                       received=4096 if name != 'bulk' else 1<<20, ttfb_ms=ttfb, ms=1000)
                  for name, t, ttfb in [('small', 14, 90), ('loaded',68.2,400),
                                        ('bulk',68,100), ('recover',108,110)]]
        self.assertEqual(under_load(events)['task_delta_ms']['median'], 300)
        self.assertIsNone(under_load(events)['delta_ms'])
        events[1].update(request_at=68.5, headers_at=68.9)
        events[2].update(headers_at=68.4, end_at=68.8)
        self.assertEqual(under_load(events)['delta_ms']['median'], 300)
        extra = dict(events[0], name='parallel_loaded', at=68.3, planned=68.3)
        self.assertEqual(under_load([*events, extra])['grouped']['task_parallel']['median'], 300)
        self.assertIsNone(under_load([*events, extra])['grouped']['with_parallel'])
        active = dict(extra, h2_batches=[dict(request_at=68.59, end_at=68.99)])
        self.assertEqual(under_load([*events, active])['grouped']['with_parallel']['median'], 300)
        self.assertEqual(under_load([*events, active])['cycles'][0]['parallel_ms'], 210)
        idle = dict(extra, h2_batches=[dict(request_at=68.3, end_at=68.49),
                                      dict(request_at=68.8, end_at=69)])
        self.assertIsNone(under_load([*events, idle])['grouped']['with_parallel'])
        self.assertEqual(under_load([*events, idle])['cycles'][0]['parallel_ms'], 0)
        self.assertIsNone(under_load([*events, dict(extra, at=69)])['grouped']['with_parallel'])
        self.assertIsNone(under_load([*events, dict(extra, stage='dns')])['grouped']['base'])
        events[2]['end_at'] = 68.45
        self.assertIsNone(under_load(events)['delta_ms'])
        self.assertEqual(under_load(events[:-1])['cycles'], [])
        incomplete = under_load([dict(events[0], stage='dns'), *events[1:-1]], scheduled=2)
        self.assertEqual(incomplete['considered'], 2)
        self.assertEqual(incomplete['excluded'][0]['stages'], {'small':'dns', 'recover':'missing'})
        self.assertEqual(len(incomplete['excluded'][1]['stages']), 4)

    def test_legacy_observations_are_not_ground_truth(self):
        self.assertEqual(calibrated(), {'observation':8, 'observation_review':3, 'direct_https':15,
                                        'direct_https_review':2})

    def test_goodput_excludes_setup_and_separates_sizes(self):
        from trial_report import goodput
        e = dict(name='bulk', stage='done', at=0, request_at=1, end_at=2, received=1000000)
        result = goodput([e, dict(e, received=2000000), dict(e, stage='body', received=0),
                          dict(e, end_at=1), dict(e, name='upload', sent=500000)])
        self.assertEqual([x['mbps']['median'] for x in result], [8, 16, 4])
        self.assertTrue(all(x['mbps']['n'] == 1 for x in result))


class StorageTest(unittest.TestCase):
    def test_report_ownership_and_failed_replacement(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'report.md'
            for foreign in (b'\xff\xfe', HEADER.encode() + b' my notes\n'):
                path.write_bytes(foreign)
                with self.assertRaises(ValueError):
                    write_report(path, HEADER, HEADER + '\nnew')
                self.assertEqual(path.read_bytes(), foreign)
            old = (HEADER + '\r\nold').encode()
            path.write_bytes(old)
            with patch('trial_store.os.replace', side_effect=PermissionError), self.assertRaises(PermissionError):
                write_report(path, HEADER, HEADER + '\nnew')
            self.assertEqual(path.read_bytes(), old)
            self.assertEqual(list(path.parent.iterdir()), [path])
            write_report(path, HEADER, HEADER + '\nnew')
            self.assertEqual(path.read_text(encoding='utf-8'), HEADER + '\nnew')

    def test_locked_expired_report_cannot_rollback_new_trial(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'trial.db'
            old = run_data()
            new = dict(old, id='new', utc=old['utc']+RETENTION+10)
            with closing(Trials(path)) as db:
                db.put(old, summarize(old))
                report = publish(db)
                with patch('trial_store.time.time', return_value=new['utc']), \
                        patch.object(Path, 'unlink', side_effect=PermissionError):
                    db.put(new, summarize(new))
                self.assertTrue(report.exists())
                with patch('trial_store.os.replace', side_effect=PermissionError), self.assertRaises(PermissionError):
                    publish(db)
            with closing(Trials(path)) as reopened:
                self.assertEqual([x['id'] for x in reopened.list()], ['new'])
                self.assertFalse(report.exists())

    def test_republished_report_survives_expiry_retry(self):
        with tempfile.TemporaryDirectory() as tmp, closing(Trials(Path(tmp)/'trial.db')) as db:
            old = run_data()
            db.put(old, summarize(old))
            report = publish(db)
            new = dict(old, id='new', utc=old['utc']+RETENTION+10)
            with patch('trial_store.time.time', return_value=new['utc']), \
                    patch('trial_store.generated_report', side_effect=PermissionError):
                db.put(new, summarize(new))
            publish(db)
            db.prune()
            self.assertIn('new', report.read_text(encoding='utf-8'))

    def test_combined_opening_expires_with_browser_cycle(self):
        with tempfile.TemporaryDirectory() as tmp, closing(Trials(Path(tmp)/'trial.db')) as db:
            run = run_data()
            other = dict(run, id='independent')
            db.put(other, summarize(other))
            cycle = dict(id=run['id'], utc=run['utc']-15, state='complete')
            db.save_cycle(cycle, trial=(run, summarize(run)))
            with patch('trial_store.time.time', return_value=run['utc']+RETENTION-5):
                db.prune()
            self.assertFalse(list(db.cycles()))
            self.assertEqual([x['id'] for x in db.list()], ['independent'])

    def test_pruning_and_replay_stability(self):
        with tempfile.TemporaryDirectory() as tmp, closing(Trials(Path(tmp)/'trial.db')) as db:
            r = run_data()
            old = dict(r, id='old', utc=time.time()-RETENTION-1)
            db.put(old, summarize(old))
            db.put(r, summarize(r))
            stored, summary = db.get()
            self.assertEqual(list(db.list()), [summary])
            self.assertEqual(summarize(stored), summary)
            self.assertEqual(summary['dpi']['quality'], 'unavailable')
            with self.assertRaises(ValueError):
                db.get('old')

    def test_report_and_its_retention(self):
        with tempfile.TemporaryDirectory() as tmp, closing(Trials(Path(tmp)/'trial.db')) as db:
            data = run_data()
            db.put(data, summarize(data))
            path = publish(db)
            self.assertIn('2 мин', path.read_text(encoding='utf-8'))
            with patch('trial_store.time.time', return_value=data['utc']+RETENTION+10):
                db.prune()
            self.assertFalse(path.exists())
            db.put(data, summarize(data))
            path.write_text('a user document', encoding='utf-8')
            with self.assertRaises(ValueError):
                publish(db)
            with patch('trial_store.time.time', return_value=data['utc']+RETENTION+10):
                db.prune()
            self.assertEqual(path.read_text(encoding='utf-8'), 'a user document')

    def test_incident_uses_only_complete_seconds_and_matching_dns_transport(self):
        r = run_data()
        w = Window(LOCAL, REMOTE, start=0, adapter='physical', purpose='gateway')
        w.utc = r['utc']
        for i in range(5):
            w.ingest(packet(incoming=i%2==1, flags=16), (i+1)*1_000_000_000)
        r['windows'] = [w.snapshot(10_000_000_000)]
        error = dict(at=1.5, planned=1, name='control', site=1, protocol='h2', ms=4000, completed=0,
                     sent=0, received=0, stage='dns', error='timeout')
        success = dict(at=6, planned=6, name='dns_tcp', site=1, protocol='dns_tcp', ms=100, completed=1,
                       sent=0, received=0, stage='done', dns_ms=100)
        r['events'] = [error, success, dict(success, at=7, protocol='http1',site=0),
                       dict(success,at=9,protocol='http1')]
        report = summarize(r)
        failure, = report['incidents']
        self.assertEqual(failure['next_ok_at'], 9)
        self.assertEqual(failure['outer'], {'seconds': 3, 'sent':40, 'received':80})
        self.assertNotIn(REMOTE, json.dumps(report))
        for change in (dict(filtered=False),dict(purpose='applications'),dict(adapter='virtual')):
            wrong = dict(r,windows=[dict(r['windows'][0],**change)])
            self.assertNotIn('outer', summarize(wrong)['incidents'][0])
        r['windows'][0]['missed'] = 1
        self.assertNotIn('outer', summarize(r)['incidents'][0])

    def test_body_timeout_after_200_is_not_a_bad_status_on_another_probe(self):
        run = run_data()
        a = dict(name='stream', stage='body', error='timeout', status=200, at=3, planned=3,
                 ms=500, site=0, protocol='http1', sent=0, received=120, completed=0)
        b = dict(a, name='loaded', stage='headers', at=5, planned=5)
        del b['status']
        run['events'] = [a, b]
        notes = ' '.join(summarize(run)['conclusions'])
        self.assertNotIn('неожиданным кодом', notes)
        self.assertIn('Разница задержек', notes)
        b.update(error='http_status', status=503)
        self.assertIn('неожиданным кодом', ' '.join(summarize(run)['conclusions']))

    def test_admin_denial_and_explicit_counter_mode(self):
        target = Mock()
        c = trial_capture.Capture()
        with patch.object(trial_capture.c,'windll',create=True) as dll, patch.object(trial_capture, 'launch') as launch:
            dll.shell32.IsUserAnAdmin.return_value = False
            c.start(target,120,uac=False)
            self.assertEqual(c.reason,'needs_admin')
            c.start(target,120,mode='counters')
            self.assertEqual(c.reason,'counters_requested')
            launch.assert_not_called()
            launch.side_effect = PermissionError()
            with patch('trial_capture.SensorPipe.server'):
                c.start(target,120)
            self.assertEqual(c.reason,'uac_declined')

    def test_counter_reset_not_negative_and_not_a_capture(self):
        r = run_data()
        r['samples'] = [dict(vpn=[90,70]), dict(vpn=[6,600])]
        result = summarize(r)
        self.assertEqual(result['dpi']['quality'], 'unavailable')
        self.assertNotIn('vpn', result['counter_delta'])

    def test_comparisons_require_equivalent_and_complete_tests(self):
        baseline = run_data()
        baseline.update(planned=1, events=[dict(stage='done', name='control', planned=30, at=30.01, ms=250,
                                              protocol='h2', sent=0, received=420, completed=1, ttfb_ms=100)])
        previous = summarize(baseline)
        new = dict(baseline, id='updated', events=[dict(baseline['events'][0], ttfb_ms=125)])
        report = compare(summarize(new), previous)
        self.assertEqual(report['cases']['control']['median_ttfb_delta_ms'], 25)
        self.assertFalse(report['outer_available'])
        self.assertNotIn('outer_resets', report)
        for change in (dict(version=99), dict(profile='max'), dict(state='partial'), dict(planned=2)):
            self.assertFalse(compare(summarize(dict(new, **change)), previous)['comparable'])
        other_plan = dict(previous, planned=2, attempted=2)
        self.assertIn('planned',compare(summarize(new),other_plan)['reasons'])

    def test_ipc_rejects_oversize_and_truncated_frames(self):
        fake = Mock()
        fake.recv = io.BytesIO(b'\xff'*4).read
        with self.assertRaises(ValueError):
            trial_capture.message(fake)
        fake.recv = io.BytesIO(b'\0\0\0\x02[').read
        with self.assertRaises(ConnectionError):
            trial_capture.message(fake)


class SchedulerTest(unittest.TestCase):
    def simulate(self, profile='short', stop_at=None, poll_duration=0.):
        import threading
        main = threading.get_ident()
        # Replace only the runner's clocks. Let asyncio itself use real time.
        original_sleep = asyncio.sleep
        clock = Mock()
        clock.now = 0.
        clock.monotonic.side_effect = lambda: clock.now
        clock.time.return_value = time.time()
        scheduled = []
        target = Mock()

        def verify():
            self.assertNotEqual(threading.get_ident(), main)
            if stop_at is not None and clock.now >= stop_at:
                raise network.RouteError('tunnel_changed')
            clock.now += poll_duration
            return {1, 2}

        async def fake_probe(target, job, start, deadline, *, bulk_progress):
            scheduled.append((job.at, clock.now))
            return dict(name=job.name, planned=job.at, protocol=job.protocol, stage='done',
                        ms=20, completed=job.count, sent=0, received=0)

        async def advance(seconds):
            await original_sleep(0)
            clock.now += seconds

        target.verify.side_effect = verify
        target.counters.return_value = {}
        data = run_data()
        data.update(profile=profile, duration=work.DURATIONS[profile], planned=len(work.plan(profile)))
        capture = trial_capture.Capture()
        with (patch.object(trial, 'time', clock), patch.object(work, 'probe', fake_probe),
              patch.object(trial.asyncio, 'sleep', advance), patch.object(trial, 'progress'),
              patch.object(trial, 'summarize', return_value={})):
            asyncio.run(trial.measure(data, target, capture, Mock()))
        return data, scheduled

    def test_clock_and_every_job_once_in_all_profiles(self):
        for profile in work.DURATIONS:
            data, scheduled = self.simulate(profile)
            self.assertEqual(data['state'], 'complete')
            self.assertEqual(data['seconds'], work.DURATIONS[profile])
            self.assertEqual([x for x, _ in scheduled], [j.at for j in work.plan(profile)])
            self.assertTrue(all(x <= y < x+.25 for x, y in scheduled))

    def test_no_requests_after_interface_change(self):
        data, scheduled = self.simulate(stop_at=20)
        self.assertEqual(data['state'], 'partial')
        self.assertEqual(data['stop_reason'], 'tunnel_changed')
        self.assertTrue(all(t < 20 for _, t in scheduled))
        self.assertAlmostEqual(data['seconds'], 20+trial.POLL_PHASE)

    def test_slow_polls_do_not_change_any_nominal_start(self):
        for profile in work.DURATIONS:
            data, scheduled = self.simulate(profile, poll_duration=.033)
            self.assertEqual(data['state'], 'complete')
            self.assertTrue(all(abs(x-y)<1e-6 for x,y in scheduled))
            self.assertTrue(all(s['poll_ms']==33 for s in data['samples']))
            self.assertEqual(data['scheduler_version'], 2)

    def test_poll_cadence_remains_bounded_and_clear_of_launches(self):
        ticks = [0.]
        while ticks[-1] < work.DURATIONS['max']:
            new = trial.next_poll(ticks[-1])
            self.assertTrue(ticks[-1] < new <= ticks[-1]+2.000001)
            ticks.append(new)
        for job in work.plan('max'):
            self.assertGreaterEqual(min(abs(job.at-t) for t in ticks),.34999)

    def test_timer_keeps_only_the_worst_observed_lag_per_second(self):
        loop = Mock()
        run = {}
        with (patch.object(trial.asyncio,'get_running_loop',return_value=loop),
              patch.object(trial,'time') as clock):
            clock.monotonic.side_effect = [100.,100.12,100.237,100.45,102.2]
            timer = trial.EventLoopClock(run, 100.)
            for due in [100.1,100.22,100.337,100.55]:
                timer.pulse(due)
            timer.close()
        self.assertEqual(run['loop_peaks'],[[0,113.],[2,1650.]])
        loop.call_later.return_value.cancel.assert_called_once()
