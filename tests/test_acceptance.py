"""Offline regression tests for the acceptance runners. No Docker or sockets."""
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent / 'acceptance'))
import run
import link
import workload
import gateway_image
import local_docker
from ssh_lab.build import gateway_overlay, substitute
from vps_server import gateway


class DuplexTests(unittest.TestCase):
    def test_receiver_accepts_full_cli_range_and_excludes_late_blocks(self):
        body = bytes(workload.SIZE - 8)
        start = workload.NS
        for seconds in (5, 301, 600):
            with self.subTest(seconds=seconds):
                wire = io.BytesIO(struct.pack('!QI', start, seconds) + workload.block(body, 0)
                                  + workload.block(body, 1) + workload.FINISH)
                reply = io.BytesIO()
                times = (start, start + 1, start + seconds * workload.NS)
                with patch.object(workload.time, 'monotonic_ns', side_effect=times):
                    workload.receive_upload(SimpleNamespace(recv=wire.read, sendall=reply.write), body)
                payload = reply.getvalue()
                self.assertEqual(struct.unpack('!I', payload[:4])[0], len(payload) - 4)
                summary = json.loads(payload[4:])
                self.assertEqual(summary['verified_blocks'], 2)
                self.assertEqual(summary['bytes_by_second'], [workload.SIZE] + [0] * (seconds - 1))

    def test_off_range_duration_is_rejected_before_io(self):
        for seconds in (4, 601):
            wire = io.BytesIO(struct.pack('!QI', 0, seconds))
            with self.assertRaises(ValueError):
                workload.receive_upload(SimpleNamespace(recv=wire.read), b'')
            with patch.object(workload.socket, 'socket', side_effect=AssertionError), self.assertRaises(ValueError):
                workload.measure(seconds)

    def test_incomplete_upload_is_not_a_passing_duplex_measurement(self):
        with self.assertRaisesRegex(ValueError, 'missing upload'):
            run.metrics({'app': {}}, 5)

    def test_duplex_cpu_counts_both_directions_and_udp_timeout_is_inclusive(self):
        size, ns = workload.SIZE, workload.NS
        samples = 5 * workload.HZ
        app = dict(seconds=5, nat_source=workload.SERVER, start_ns=1,
                   tcp_first_verified_ns=1_000_000, tcp_first_block_ns=3_000_000,
                   tcp_bytes_by_second=[size] * 5, max_read_gap_ns=ns,
                   upload=dict(start_ns=1, verified_blocks=5, bytes_by_second=[size] * 5,
                               max_block_gap_ns=ns), upload_sent_blocks=5,
                   tcp_samples=[dict(at_ns=i * ns) for i in range(5)],
                   udp_send_offset_ns=[i * ns // workload.HZ for i in range(samples)],
                   udp_rtt_ns=[ns, ns + 1] + [None] * (samples - 2))
        def stats(n):
            queue = dict(handle='1', kind='netem', root=True, options=dict(limit=8192),
                         packets=n, bytes=n * 100, drops=0)
            return dict(up=queue, down=queue, oversize=0)
        row = dict(profile='clean', seed=1, app=app, start=stats(1), end=stats(10),
                   cpu_start=dict(entry=0, exit=0), cpu_end=dict(entry=1000, exit=1000),
                   idle_ns=[500_000] * 7, outer_ns=[500_000] * 7)
        result = run.metrics(row, 5)
        self.assertEqual((result['tcp_first_ms'], result['tcp_first_block_ms']), (1, 3))
        self.assertEqual(result['udp_missed_1s'], samples - 1)
        self.assertEqual(result['loaded_udp_p95_ms'], 1000)
        self.assertEqual(result['duplex_cpu_ms_mib'], 2 / (10 * size / 2**20))
        app['upload_sent_blocks'] += 1
        with self.assertRaisesRegex(ValueError, 'unverified upload'):
            run.metrics(row, 5)


class FixtureTests(unittest.TestCase):
    def test_lab_overlay_only_changes_download_bucket(self):
        source = (Path(__file__).resolve().parents[1] / 'server/go/http_linux.go').read_text('utf-8')
        overlay = gateway_overlay(source)
        self.assertIn('access.PaceDownload(w, r, labLimit(dst))', overlay)
        self.assertEqual(overlay.count('access.Pace('), source.count('access.Pace('))
        self.assertNotIn('access.Pace(w, r, labLimit(dst))', overlay)

    def test_waits_until_mtu_and_route_are_installed(self):
        address = f'inet {link.TUN}/30'
        route = f'{link.RESOURCE} dev vpntest0 src {link.TUN}'
        responses = [address, subprocess.CalledProcessError(2, 'ip'), address, route]
        with (patch.object(link.Path, 'read_text', side_effect=['1500', '1400', '1400']),
              patch.object(link, 'cmd', side_effect=responses), patch.object(link.time, 'sleep') as sleep):
            self.assertEqual(link.ready()['route'], route)
            self.assertEqual(sleep.call_count, 2)

    def test_route_via_another_interface_never_counts_as_ready(self):
        with (patch.object(link.Path, 'read_text', return_value='1400'),
              patch.object(link, 'cmd', side_effect=[f'inet {link.TUN}/30', f'dev eth0 src {link.TUN}']),
              patch.object(link.time, 'monotonic', side_effect=[0, 1, 16]),
              patch.object(link.time, 'sleep'), self.assertRaisesRegex(RuntimeError, 'application route')):
            link.ready()

    def test_lab_overlay_rejects_missing_or_ambiguous_markers(self):
        self.assertEqual(substitute('before()', 'before(', 'after('), 'after()')
        for code in ('', 'before(); before()'):
            with self.assertRaises(ValueError):
                substitute(code, 'before(', 'after(')

    def test_skip_and_empty_go_selection_are_not_successes(self):
        gateway.require_pass('--- PASS: TestGatewayLinux (0.01s)\nPASS', 'TestGatewayLinux')
        for text in ('PASS', '--- SKIP: TestGatewayLinux (0.01s)\nPASS',
                     '--- PASS: TestGatewayLinuxOther (0.01s)\nPASS'):
            with self.assertRaises(ValueError):
                gateway.require_pass(text, 'TestGatewayLinux')

    def test_stopped_containers_are_checked(self):
        with patch.object(run.vps, 'command', return_value='stopped') as command:
            with self.assertRaisesRegex(RuntimeError, 'container'):
                run.vps.ensure_no_project_resources('test-project')
            command.assert_called_once_with(['docker', 'container', 'ls', '-aq', '--filter',
                                             'label=com.docker.compose.project=test-project'])

    def test_context_overrides_host_and_remote_engine_is_rejected(self):
        remote = json.dumps([{'Endpoints': {'docker': {'Host': 'tcp://remote.test:2375'}}}])
        cmd = Mock(return_value=remote)
        with patch.dict(os.environ, DOCKER_CONTEXT='lab', DOCKER_HOST='unix:///local.sock'):
            with self.assertRaises(ValueError):
                local_docker.require_local_endpoint(cmd)
        cmd.assert_called_once_with(['docker', 'context', 'inspect', 'lab'])

    def test_only_the_build_base_can_omit_gateway_metadata(self):
        cmd = Mock(return_value='{"Labels":null,"Entrypoint":null}')
        self.assertIsNone(gateway_image.identify(cmd, 'base', allow_base=True))
        with self.assertRaises(ValueError):
            gateway_image.identify(cmd, 'gateway')
        with patch.object(gateway_image, 'sources', return_value={}):
            labels = {'org.rogue.engine': 'go', 'org.rogue.source': gateway_image.source_id({}),
                      'org.rogue.binary': 'a' * 64}
            cmd.return_value = json.dumps(dict(Entrypoint=['/usr/local/bin/rogue-go'], Labels=labels))
            native = gateway_image.identify(cmd, 'gateway')
        with self.assertRaises(ValueError):
            gateway_image.verify(Mock(side_effect=['rogue-go', 'b' * 64]), native)


if __name__ == '__main__':
    unittest.main()
