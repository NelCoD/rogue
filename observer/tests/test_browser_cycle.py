"""Only simulated Betty, local pipes and synthetic traffic. Never launch a browser."""
from contextlib import nullcontext, redirect_stderr, redirect_stdout
from copy import deepcopy
from dataclasses import replace
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch, Mock, call

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import trial
import trial_betty as betty
import trial_browser as browser
import trial_browser_cycle as cycle
from trial_store import Trials, RETENTION
from trial_network import Target, RouteError
from test_reconnect import GATEWAY, ON, OFF, LOADING
from test_trial_diagnostics import sample


class GuardTests(unittest.TestCase):
    def test_read_eof_and_timeout_are_distinct(self):
        r, w = os.pipe()
        try:
            self.assertIsNone(cycle.read_byte(r, .03))
            os.close(w)
            w = None
            self.assertEqual(cycle.read_byte(r, 1), b'')
        finally:
            if w is not None:
                os.close(w)
            os.close(r)

    def test_restore_only_after_eof_or_timeout_and_only_if_off(self):
        for final in (b'', None, b'D'):
            for state in (OFF, ON, replace(OFF, direct=True), replace(OFF, sharing=True)):
                with (patch.object(cycle, 'read_byte', side_effect=[b'A', final]),
                      patch.object(cycle.os, 'write') as ready,
                      patch.object(betty, 'command', side_effect=[ON, state, LOADING]) as send):
                    cycle.restore_only(4, False, 8, 9)
                    ready.assert_called_once_with(9, b'Y')
                    commands = [c.args[1] for c in send.call_args_list]
                    self.assertNotIn('disconnect', commands)
                    self.assertEqual(commands.count('connect'), int(final != b'D' and state == OFF))

    def test_real_anonymous_pipe_eof_without_parent_ack(self):
        source, parent = os.pipe()
        reply, child = os.pipe()
        result = []
        with patch.object(betty, 'command', side_effect=[ON, OFF, LOADING]) as cmd:
            t = threading.Thread(target=lambda: result.append(cycle.restore_only(4, False, source, child)))
            t.start()
            try:
                os.write(parent, b'A')
                self.assertEqual(cycle.read_byte(reply, 3), b'Y')
            finally:
                os.close(parent)
                t.join(3)
                for fd in (source, child, reply):
                    os.close(fd)
            self.assertEqual(result, [3])
            self.assertEqual(cmd.call_args_list[-1], call(4, 'connect'))

    def test_not_armed_when_already_off(self):
        with (patch.object(cycle, 'read_byte', return_value=b'A'),
              patch.object(cycle.os, 'write') as ready,
              patch.object(betty, 'command', return_value=OFF) as cmd):
            self.assertEqual(cycle.restore_only(4, False, 8, 9), 2)
            ready.assert_not_called()
            cmd.assert_called_once_with(4, 'status')

    def test_probe_mode_never_arms_recovery(self):
        with (patch.object(cycle, 'read_byte', side_effect=[b'P']) as read,
              patch.object(cycle.os, 'write') as ready,
              patch.object(betty, 'command', return_value=ON) as cmd):
            self.assertEqual(cycle.restore_only(4, False, 8, 9), 0)
            self.assertEqual(read.call_count, 1)
            ready.assert_called_once_with(9, b'Y')
            cmd.assert_called_once_with(4, 'status')


class CycleTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.store = Trials(Path(folder.name)/'db')
        self.addCleanup(self.store.close)
        self.cap = Mock(epoch=100, reason=None, links={1: 49123, 2: 49124})
        w = sample()['windows'][0]
        other = deepcopy(w)
        other['peers'][0]['flows'][0]['tcp_progress']['connection'] = 2
        self.cap.windows = [w, other]
        self.cap.ready.return_value = True
        self.guard = Mock(until=time.monotonic()+30)
        self.guard.finish.return_value = 'closed'
        self.guard.ready.return_value = True
        self.visits = Mock(side_effect=[{49123}, {49124}])
        self.exchange = Mock(side_effect=[OFF, LOADING])
        self.physical = Mock(return_value=GATEWAY.local)
        self.discovery = Mock(return_value=GATEWAY)
        self.commands = Mock(return_value=ON)
        for hook in (patch.object(cycle, 'preflight', return_value=(GATEWAY, (4, False),
                                                                   {'chrome': 'chrome', 'edge': 'edge'})),
                     patch.object(cycle, 'destination', return_value='192.0.2.99'),
                     patch.object(cycle, 'Capture', return_value=self.cap),
                     patch.object(cycle, 'Guard', return_value=self.guard),
                     patch.object(browser, 'physical', self.physical),
                     patch.object(browser, 'visit', self.visits),
                     patch.object(betty, 'pipe', side_effect=lambda pid: nullcontext(123)),
                     patch.object(betty, 'service_pid', return_value=4),
                     patch.object(betty, 'command', self.commands),
                     patch.object(betty, 'exchange', self.exchange),
                     patch.object(betty, 'discover', self.discovery),
                     patch.object(Target, 'verify', return_value={1})):
            hook.start()
            self.addCleanup(hook.stop)

    def execute(self):
        row = cycle.run(self.store, 'both', True, lambda msg: None)
        self.assertEqual(self.store.cycle(row['id']), row)
        self.assertFalse(list(self.store.list()))
        self.cap.stop.assert_called_once()
        return row

    def test_one_cycle_shared_session_separate_status_and_expiry(self):
        row = self.execute()
        self.assertEqual(row['state'], 'complete')
        self.assertTrue(row['route_verified'] and row['restored'] and row['calibration_updated'])
        self.assertEqual([x.args[1] for x in self.exchange.call_args_list], ['disconnect', 'connect'])
        self.assertEqual([x.args[0] for x in self.visits.call_args_list], ['chrome', 'edge'])
        self.assertEqual([c['accepted'] for c in row['results']], [1, 1])
        self.assertEqual({s for _, _, s, _, _ in self.store.control_records()}, {row['id']})
        self.assertTrue(self.cap.start.call_args.kwargs['control'])
        self.assertEqual(self.cap.start.call_args.args[0].local, GATEWAY.local)
        self.guard.finish.assert_called_once_with(True)
        for s in ('49123', '49124', '192.0.2.', 'private.example'):
            self.assertNotIn(s, json.dumps(row))
        with patch('trial_store.time.time', return_value=time.time()+RETENTION+10):
            self.store.prune()
            self.assertFalse(list(self.store.controls()))
            with self.assertRaises(ValueError):
                self.store.cycle()

    def test_sensor_declined_no_disconnect(self):
        self.cap.ready.return_value = False
        self.cap.reason = 'uac_declined'
        row = self.execute()
        self.assertEqual(row['capture'], 'uac_declined')
        self.assertEqual(row['state'], 'cancelled')
        self.exchange.assert_not_called()
        self.visits.assert_not_called()
        self.guard.arm.assert_not_called()

    def test_no_guard_no_stop(self):
        self.guard.arm.side_effect = RouteError('guard_not_ready')
        self.assertFalse(self.execute()['disconnect_attempted'])
        self.exchange.assert_not_called()

    def test_lost_stop_reply_never_authorizes_probes(self):
        self.exchange.side_effect = [TimeoutError(), LOADING]
        row = self.execute()
        self.assertEqual(row['reason'], 'stop_unconfirmed')
        self.assertTrue(row['route_verified'])
        self.visits.assert_not_called()

    def test_error_or_timeout_during_visit_restores_betty(self):
        self.visits.side_effect = RuntimeError('private.example')
        row = self.execute()
        self.assertEqual((row['state'], row['reason']), ('partial', 'browser_failed'))
        self.assertTrue(row['route_verified'])
        self.assertNotIn('private.example', json.dumps(row))
        self.assertEqual([c.args[1] for c in self.exchange.call_args_list], ['disconnect', 'connect'])
        self.assertFalse(list(self.store.controls()))

    def test_guard_deadline_prevents_visit(self):
        self.guard.until = time.monotonic()
        row = self.execute()
        self.assertTrue(row['route_verified'])
        self.assertEqual(row['reason'], 'deadline')
        self.visits.assert_not_called()

    def test_route_change_rejects_both_controls(self):
        self.physical.side_effect = [GATEWAY.local, GATEWAY.local, '192.0.2.88']
        row = self.execute()
        self.assertEqual(row['reason'], 'direct_route')
        self.assertTrue(row['restored'])
        self.visits.assert_called_once()
        self.assertFalse(list(self.store.controls()))

    def test_gateway_change_is_not_complete(self):
        self.discovery.side_effect = [GATEWAY, replace(GATEWAY, peer='192.0.2.77')]
        row = self.execute()
        self.assertEqual(row['state'], 'recovery_unverified')
        self.assertEqual(row['reason'], 'betty_gateway_changed')
        self.assertFalse(list(self.store.controls()))

    def test_off_after_start_hands_off_to_guard(self):
        self.commands.side_effect = [ON, OFF, LOADING, OFF]
        self.guard.finish.return_value = 'requested_restore'
        row = self.execute()
        self.guard.finish.assert_called_once_with(False)
        self.assertEqual(row['state'], 'recovery_unverified')
        self.assertFalse(list(self.store.controls()))

    def test_sensor_lost_during_direct_aborts_second_visit(self):
        def lose(*args, **kwargs):
            self.cap.reason = 'stream_lost'
            self.cap.ready.return_value = False
            return {49123}
        self.visits.side_effect = lose
        row = self.execute()
        self.visits.assert_called_once()
        self.assertTrue(row['restored'])
        self.assertTrue(row['route_verified'])
        self.assertEqual(row['capture'], 'stream_lost')
        self.assertFalse(list(self.store.controls()))


class CLI(unittest.TestCase):
    def test_existing_ids_cannot_start_a_live_action(self):
        for args in (['run', '--id', 'existing'], ['connect', '--id', ''],
                     ['browser-control', '--allow-direct', '--id', 'existing'],
                     ['run', '--against', 'existing'], ['compare', '--against', ' ']):
            with (patch.object(sys, 'argv', ['trial.py', *args]), redirect_stderr(io.StringIO()),
                  patch.object(trial, 'local_worker') as start, patch.object(trial, 'discover') as discover,
                  self.assertRaises(SystemExit) as error):
                trial.main()
            self.assertEqual(error.exception.code, 2)
            start.assert_not_called()
            discover.assert_not_called()

    def test_direct_and_pause_require_separate_consent(self):
        for args in (['browser-cycle'], ['browser-cycle', '--allow-direct'], ['browser-cycle', '--pause-betty'],
                     ['browser-control', '--allow-direct', '--pause-betty'], ['connect', '--pause-betty'],
                     ['run', '--allow-direct'], ['browser-check', '--allow-direct'],
                     ['browser-cycle', '--allow-direct', '--pause-betty', '--id', 'again']):
            with (patch.object(sys, 'argv', ['trial.py', *args]), redirect_stderr(io.StringIO()),
                  patch.object(trial, 'local_worker') as start, self.assertRaises(SystemExit)):
                trial.main()
            start.assert_not_called()

    def test_check_does_not_probe_or_control_service(self):
        with (patch.object(sys, 'argv', ['trial.py', 'browser-check']),
              patch.object(sys, 'platform', 'win32'), redirect_stdout(io.StringIO()) as out,
              patch.object(cycle, 'preflight', return_value=(GATEWAY, (4, False), {'chrome': ''})),
              patch.object(cycle, 'Guard') as guard,
              patch.object(cycle, 'destination') as dns, patch.object(betty, 'reconnect') as toggle):
            guard.return_value.finish.return_value = 'closed'
            self.assertEqual(trial.main(), 0)
            guard.return_value.arm.assert_called_once_with(probe=True)
            self.assertFalse(json.loads(out.getvalue())['capture_started'])
            dns.assert_not_called()
            toggle.assert_not_called()

    def test_status_checks_stale_checkpoint_without_restarting(self):
        for locked, state in ((True, 'armed'), (False, 'interrupted')):
            with (patch.object(sys, 'argv', ['trial.py', 'browser-status', '--id', 'test']),
                  patch.object(trial, 'Trials') as store, patch.object(trial, 'exclusive') as lock,
                  patch.object(trial, 'local_worker') as start, redirect_stdout(io.StringIO()) as out):
                store.return_value.cycle.return_value = dict(id='test', state='armed')
                if locked:
                    lock.side_effect = ValueError()
                self.assertEqual(trial.main(), 0)
                self.assertEqual(json.loads(out.getvalue())['state'], state)
                start.assert_not_called()

    def test_cli_delegates_to_local_process_once(self):
        with (patch.object(sys, 'argv', ['trial.py', 'browser-cycle', '--allow-direct', '--pause-betty']),
              patch.object(sys, 'platform', 'win32'), patch.object(trial, 'local_worker', return_value=0) as start):
            self.assertEqual(trial.main(), 0)
            start.assert_called_once_with()
