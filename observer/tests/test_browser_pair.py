"""Paired browser and Betty calibration. No UAC, actual browsers, service or network."""
from contextlib import contextmanager, nullcontext, redirect_stderr
from copy import deepcopy
import io
import json
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch, Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import trial
import trial_betty as betty
import trial_browser as browser
import trial_browser_cycle as cycle
import trial_calibration as cal
import trial_validation as validation
import trial_capture as ipc
from trial_network import Target
from trial_pair_sensor import Phases
from trial_report import summarize, compare
from trial_store import Trials
from test_reconnect import GATEWAY, ON, OFF, LOADING, server, CLIENT
from test_tls_repetitions import segment, MS
from test_trial_diagnostics import sample

# Only byte strings supplied to synthetic frame builders. No socket access.
PEERS = ['1.1.1.1', '8.8.8.8', '9.9.9.9']


def frame(peer, port, local, incoming=False, flags=16, payload=b''):
    raw = bytearray(segment(100, incoming, flags=flags, payload=payload, remote=peer, port=port))
    pos = 22 if incoming else 20
    raw[pos:pos+2] = local.to_bytes(2, 'big')
    return bytes(raw)


def handshake(consume, target, local, count=36):
    base = time.monotonic_ns()
    rows = [(False, 2, b''), (True, 18, b''), (False, 16, CLIENT), (True, 16, server())]
    rows.extend((i%2 == 0, 16, b'') for i in range(count-4))
    for i, args in enumerate(rows):
        consume(frame(target.peer, target.port, local, *args), 0, base+i*200_000)


class SensorTests(unittest.TestCase):
    def test_isolated_clocks_old_ports_and_reuse(self):
        phases = Phases(GATEWAY.local, PEERS, GATEWAY.peer, GATEWAY.port, [40200])
        phases.consume(frame(GATEWAY.peer, GATEWAY.port, 40202, flags=2), 0, time.monotonic_ns())
        phases.consume(frame(PEERS[0], 443, 40200, flags=2), 0, time.monotonic_ns())
        phases.switch()
        start = phases.end
        self.assertIsNone(phases.rotate(start+4999*MS))
        phases.consume(frame(GATEWAY.peer, GATEWAY.port, 40200), 0, start+MS)
        phases.consume(frame(GATEWAY.peer, GATEWAY.port, 40203, flags=2), 0, start-1)
        phases.consume(frame(PEERS[1], 443, 40206, flags=2), 0, start-1)
        phases.consume(frame(GATEWAY.peer, GATEWAY.port, 40200, flags=2), 0, start+2*MS)
        phases.consume(frame(PEERS[0], 443, 40201, flags=2), 0, start+3*MS)
        links, w = phases.rotate(start+5000*MS)
        self.assertEqual(links, [(1, 40200)])
        self.assertEqual(w['packets'], 1)
        self.assertEqual(w['boundary'], 'opening')
        self.assertEqual([x.packets for x in phases.controls], [1, 1, 0])
        self.assertIsNone(phases.rotate(start+10000*MS))
        with self.assertRaises(ValueError):
            phases.switch()

    def test_no_arbitrary_sensor_targets(self):
        for peers in ([], PEERS*2, [PEERS[0]]*2, ['127.0.0.1'], ['192.168.1.2'],
                      ['224.0.0.1'], ['bad'], [42], ['::1'], [GATEWAY.peer]):
            self.assertFalse(ipc.valid_peers(peers, GATEWAY.peer))
        self.assertTrue(ipc.valid_peers(PEERS, GATEWAY.peer))
        with patch.object(ipc, 'launch') as launch, self.assertRaises(ValueError):
            ipc.Capture().start(GATEWAY, 120, reconnect=True, reveal=True, browser_peers=PEERS)
        launch.assert_not_called()

    def test_browser_and_gateway_port_maps_do_not_collide(self):
        cap = ipc.Capture()
        cap.direct = [ipc.ControlCapture()]
        cap.stopping = True
        w = sample()['windows'][0]
        with patch.object(ipc, 'message', side_effect=[
                ('links', [[1, 41234]]), ('final', w), ('direct', [0, [[1, 41235]], w]), ('closed', None)]):
            cap.receive()
        self.assertEqual(cap.links, {1: 41234})
        self.assertEqual(cap.direct[0].links, {1: 41235})


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        self.window = sample()['windows'][0]
        self.capture = ipc.ControlCapture([self.window], {1: 41001})

    def test_all_owned_sockets_and_unattributed_tcp_have_reasons(self):
        self.window['peers'][0]['packets'] = self.window['peers'][0]['packets'][:4]
        report, samples = browser.inspect_site('page', {'chrome': {41001,41002}, 'edge': {41001}}, self.capture)
        self.assertFalse(any(samples.values()))
        self.assertEqual(len(report['tcp']), 2)
        self.assertEqual(report['tcp'][0]['reasons'], ['short', 'ambiguous'])
        self.assertEqual(report['tcp'][1]['reasons'], ['missing_tcp'])
        report, _ = browser.inspect_site('rfc', {'edge': set()}, self.capture)
        self.assertIn('no_owner', report['tcp'][0]['reasons'])
        self.assertNotIn('41001', json.dumps(report))

    def test_quality_and_browser_timeout_cannot_be_accepted(self):
        self.window['offloaded'] = 1
        self.capture.links[4] = 41001
        self.window['peers'][0]['flows'][0]['tcp_progress']['server_features'] = None
        report, profiles = browser.inspect_site('rfc', {'edge': browser.Visit({41001}, 'timeout')}, self.capture)
        self.assertFalse(profiles['edge'])
        self.assertEqual(set(report['tcp'][0]['reasons']), {'offloaded', 'server_hello', 'timeout', 'reused'})

    def test_missing_service_join_does_not_assign_a_role(self):
        run = sample()
        run['reconnect'].update(verified_ms=123, browser_cycle=True, opening_armed=True,
                                diagnostics=dict(state='available', omitted=0, events=[]))
        trace = []
        from collections import Counter
        self.assertFalse(cal.tunnel_samples(run, Counter(), trace)[0])
        self.assertIsNone(trace[0]['role'])
        self.assertIn('unmatched', trace[0]['reasons'])

    def test_connections_after_the_opening_are_reported_but_excluded(self):
        run = sample()
        later = deepcopy(run['windows'][0])
        later.update(utc=later['utc']+5, boundary='stopped')
        later['peers'][0]['flows'][0]['tcp_progress']['connection'] = 2
        run['windows'].append(later)
        run['reconnect'].update(verified_ms=123, browser_cycle=True, opening_armed=True, diagnostics=dict(
            state='available', omitted=0, events=[dict(connection=1, role='main'),
                                                  dict(connection=2, role='parallel')]))
        from collections import Counter
        trace = []
        samples, _ = cal.tunnel_samples(run, Counter(), trace)
        self.assertEqual(len(samples), 1)
        self.assertEqual(trace[1]['reasons'], ['outside_opening'])
        other = dict(sample(), id='normal')
        self.assertIn('browser_cycle', compare(summarize(run), summarize(other))['reasons'])


class PairTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = Trials(Path(tmp.name)/'trials.db')
        self.addCleanup(self.db.close)
        self.guard = Mock(until=time.monotonic()+30)
        self.guard.ready.return_value = True
        self.guard.finish.return_value = 'closed'
        self.actions = []
        self.visits = []
        self.opening_start = None
        self.launches = 0
        self.capture = ipc.Capture()
        for hook in (patch.object(cycle, 'preflight', return_value=(GATEWAY, (4, False),
                                                                   {'chrome': 'chrome', 'edge': 'edge'})),
                     patch.object(cycle, 'destinations', return_value=PEERS),
                     patch.object(cycle, 'Guard', return_value=self.guard),
                     patch.object(cycle, 'Capture', return_value=self.capture),
                     patch.object(browser, 'physical', return_value=GATEWAY.local),
                     patch.object(browser, 'visit', self.visit),
                     patch.object(betty, 'pipe', side_effect=lambda pid: nullcontext(123)),
                     patch.object(betty, 'service_pid', return_value=4),
                     patch.object(betty, 'command', return_value=ON),
                     patch.object(betty, 'dial_snapshot', self.snapshot),
                     patch.object(betty, 'exchange', self.exchange),
                     patch.object(betty, 'discover', return_value=GATEWAY),
                     patch.object(Target, 'verify', return_value={49000}),
                     patch('pktmon.stream', self.fake_stream),
                     patch('pktmon.interface_identity', return_value=('nic',)),
                     patch('pktmon.adapter_kind', return_value='physical'),
                     patch.object(ipc, 'launch', self.launch)):
            hook.start()
            self.addCleanup(hook.stop)

    def visit(self, browser_name, target, *, deadline, check):
        check()
        self.visits.append((browser_name, target.resource))
        n = 49121 if browser_name == 'chrome' else 49122
        handshake(self.consume, target, n, 4 if target.resource == 'small' else 36)
        return browser.Visit({n})

    @contextmanager
    def fake_stream(self, address, consume, **kwargs):
        self.consume = consume
        yield []

    def launch(self, nonce, token, elevate):
        self.launches += 1
        threading.Thread(target=ipc.worker, args=(nonce, token), daemon=True).start()

    def exchange(self, channel, action, timeout=2):
        self.actions.append(action)
        if action == 'disconnect':
            return OFF
        self.opening_start = time.time()
        if self.capture.opening_ready.is_set():
            handshake(self.consume, GATEWAY, 49121)
            time.sleep(.035)
        return LOADING

    def snapshot(self, pid):
        events = [] if not self.opening_start else [dict(role='main', reason='session',
                  port=49121, startMs=int(self.opening_start*1000), tcpUs=100, attempt=1)]
        return dict(events=events, omitted=0)

    def run_pair(self):
        return cycle.run(self.db, 'both', True, lambda _: None, combined=True)

    @unittest.skipUnless(sys.platform == 'win32', 'local Windows named pipe')
    def test_native_pipe_single_cycle_end_to_end(self):
        row = self.run_pair()
        self.assertEqual(row['state'], 'complete', row)
        self.assertTrue(row['calibration_updated'] and row['report_updated'])
        self.assertEqual(self.actions, ['disconnect', 'connect'])
        self.assertEqual(self.launches, 1)
        self.assertEqual(set(self.visits), {(b,s) for b in ('chrome','edge') for s in browser.RESOURCES})
        self.assertEqual([x['accepted'] for x in row['results']], [2, 2])
        self.assertEqual(row['sites'][2]['tcp'][0]['reasons'], ['short'])
        self.assertEqual(row['opening']['accepted'], 1)
        self.assertEqual(row['opening']['tcp'][0]['role'], 'main')
        self.assertEqual(row['opening']['coverage'], 'observed')
        run, saved = self.db.get(row['id'])
        self.assertEqual(summarize(run), saved)
        self.assertEqual(saved['opening']['sni_visible'], 1)
        self.assertEqual(run['windows'][0]['packets'], 36)
        self.assertEqual(self.db.cycle(row['id']), row)
        self.assertTrue(all(x[2] == row['id'] for x in self.db.control_records()))
        recalculated = cal.windows(self.db)
        self.assertEqual(recalculated['fixed']['counts']['groups'], 1)
        self.assertEqual(recalculated['fixed']['counts']['n'], 5)
        exp = recalculated['experiment']
        self.assertEqual({exp['train']['n'],exp['test']['n']}, {0, 5})
        self.assertEqual(recalculated['browser_reasons'], {'short': 2})
        md = self.db.report_path.read_text('utf-8')
        self.assertIn('observer-validation.md', md)
        history = self.db.validation_path.read_text('utf-8')
        self.assertIn(row['id'], history)
        w = validation.local(self.db)
        self.assertEqual(w['cycles'], 1)
        self.assertEqual(w['admission']['total']['n'], 7)
        self.assertEqual(w['admission']['common']['n'], 5)
        self.assertEqual(w['historical']['counts']['n'], 5)
        self.assertEqual(w['historical']['counts']['sources'], {'chrome':2,'edge':2,'main':1})
        self.assertEqual(w['series'][0]['links'][0]['role'], 'main')
        self.assertEqual(w['series'][0]['web_reasons'], {'short': 2})
        self.assertEqual(w['evidence']['sni_present'], 1)
        self.assertEqual(w['evidence']['matched'], 1)
        self.assertEqual(w['evidence']['visits'], 6)
        self.assertFalse(w['evidence']['operator_ground_truth'])
        samples = self.db.db.execute('SELECT samples FROM browser_prefixes').fetchone()[0]
        for item in json.loads(samples):
            self.assertIn(item['connection'], (1, 2))
            self.assertEqual(set(item), {'resource','browser','connection','shapes'})
            for shape in item['shapes'].values():
                self.assertEqual(set(shape), {'sizes', 'directions', 'times'})
        self.assertIn('менее 32 пакетов', md)
        self.assertIn('Совмещённый цикл', md)
        for hidden in ('private.example', *PEERS, GATEWAY.peer, GATEWAY.local, CLIENT.hex()):
            self.assertNotIn(hidden, md+history+samples+json.dumps([run, saved, row, w]))
        damaged = json.loads(samples)
        damaged[0]['shapes']['32']['times'][0] = 0.0001
        self.db.db.execute('UPDATE browser_prefixes SET samples=?', (json.dumps(damaged),))
        with self.assertRaisesRegex(ValueError, 'признаки 32'):
            validation.local(self.db)
        self.db.db.execute('UPDATE browser_prefixes SET samples=?', ('[]',))
        with self.assertRaisesRegex(ValueError, 'длины'):
            validation.local(self.db)
        self.db.db.rollback()

    @unittest.skipUnless(sys.platform == 'win32', 'local Windows named pipe')
    def test_renderer_error_after_commit_preserves_status_and_does_not_repeat(self):
        with patch.object(cal, 'publish', side_effect=TypeError('private.example')) as render:
            row = self.run_pair()
        render.assert_called_once()
        self.assertEqual(row['state'], 'complete')
        self.assertTrue(row['report_updated'] and row['route_verified'])
        self.assertFalse(row['calibration_updated'])
        self.assertEqual(row['calibration_error'], 'TypeError')
        self.assertEqual(self.db.cycle(row['id']), row)
        self.assertNotIn('private.example', str(row))
        self.assertIn('Не удалось обновить калибровку', self.db.report_path.read_text('utf-8'))
        self.assertEqual(self.actions, ['disconnect', 'connect'])

    @unittest.skipUnless(sys.platform == 'win32', 'local Windows named pipe')
    def test_failed_phase_handoff_cannot_block_reconnect(self):
        with patch.object(self.capture, 'begin_opening', side_effect=TimeoutError()):
            row = self.run_pair()
        self.assertEqual(self.actions, ['disconnect', 'connect'])
        self.assertTrue(row['route_verified'])
        self.assertEqual(row['state'], 'partial')
        self.assertEqual(row['opening']['capture'], 'handoff_failed')
        self.assertEqual(row['opening']['accepted'], 0)
        self.assertTrue(list(self.db.controls()))

    @unittest.skipUnless(sys.platform == 'win32', 'local Windows named pipe')
    def test_control_error_does_not_suppress_valid_opening(self):
        with patch.object(browser, 'physical', side_effect=ValueError('not direct')):
            row = self.run_pair()
        self.assertEqual(self.actions, ['disconnect', 'connect'])
        self.assertEqual(row['reason'], 'direct_route')
        self.assertEqual(row['state'], 'partial')
        self.assertEqual(row['opening']['accepted'], 1)
        self.assertFalse(list(self.db.controls()))
        self.assertEqual(cal.windows(self.db)['fixed']['counts']['n'], 1)

    def test_no_diagnostics_or_ambiguous_dns_no_stop(self):
        with patch.object(betty, 'dial_snapshot', return_value=None), self.assertRaises(ValueError):
            self.run_pair()
        with patch.object(cycle, 'destinations', return_value=[PEERS[0]]*3), self.assertRaises(ValueError):
            self.run_pair()
        self.assertEqual(self.actions, [])
        self.assertEqual(self.launches, 0)

    def test_combined_flag_alone_never_authorizes_a_control(self):
        for args in (['run'], ['browser-control', '--allow-direct'], ['connect'], ['browser-cycle']):
            with (patch.object(sys, 'argv', ['trial.py', *args, '--with-opening']),
                  redirect_stderr(io.StringIO()), self.assertRaises(SystemExit)):
                trial.main()
        self.assertFalse(self.actions)

    def test_control_and_trial_are_rolled_back_together(self):
        run = sample()
        row = dict(id=run['id'], utc=run['utc'], state='complete')
        with self.assertRaises(ValueError):
            self.db.save_cycle(row, trial=(run, summarize(run)), samples={'invalid': [object()]})
        self.assertFalse(list(self.db.list()))
        self.assertFalse(list(self.db.cycles()))
