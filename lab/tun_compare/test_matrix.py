"""Verify TUN profile construction without network access or real credentials."""
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from report_store import read_report
import run
from compare import compare, loss_pair
from fingerprints import analyze


class MatrixTests(unittest.TestCase):
    def test_one_fresh_environment_per_transport_and_condition(self):
        plan = run.plan(20261206, group='full')
        self.assertEqual(len(plan), 21)
        self.assertEqual({(name,p) for name,(p,) in plan},
                         {(t,p) for t in run.GROUPS['full'] for p in run.PROFILES})
        self.assertEqual(run.plan(20261206, group='ab', network='loss'),
                         run.plan(20261208, group='ab', network='loss')[::-1])

    def test_all_xray_variants_are_tun_and_restricted(self):
        images = {'gateway': 'gateway', 'xray': 'xray'}
        for name in run.XRAY:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory, \
                    patch.object(run.streams, 'keypair', return_value=('A'*43, 'B'*43)):
                root = Path(directory)
                topology = run.topology(name, images, root, root, root, root)
                self.assertTrue(all(n['internal'] for n in topology['networks'].values()))
                services = topology['services']
                self.assertTrue(all('ports' not in v for v in services.values()))
                self.assertEqual(services['entry']['network_mode'], 'service:client')
                self.assertEqual(services['exit']['network_mode'], 'service:server')
                client = json.loads((root/'entry.json').read_bytes())
                server = json.loads((root/'exit.json').read_bytes())
                inbound, = client['inbounds']
                self.assertEqual(inbound['protocol'], 'tun')
                self.assertEqual(inbound['settings']['mtu'], 1400)
                outbound, = client['outbounds']
                remote, = outbound['settings']['vnext']
                self.assertEqual(remote['address'], run.LEFT)
                self.assertEqual(remote['port'], 4433)
                self.assertEqual(server['outbounds'][0]['protocol'], 'blackhole')
                for rule in server['routing']['rules']:
                    self.assertEqual(rule['ip'], [run.RESOURCE + '/32'])
                a, b = outbound['streamSettings'], server['inbounds'][0]['streamSettings']
                for cfg in (a,b):
                    self.assertEqual(cfg['network'], 'xhttp' if name.startswith('xhttp') else 'tcp')
                    self.assertEqual(cfg['security'], name.split('_')[-1])
                    if name.startswith('xhttp'):
                        self.assertEqual(cfg['xhttpSettings']['mode'], 'stream-one')
                if name.endswith('reality'):
                    self.assertEqual(b['realitySettings']['target'], '127.0.0.1:10443')
                    self.assertEqual(services['target']['network_mode'], 'service:server')
                    self.assertNotIn('privateKey', a['realitySettings'])
                else:
                    self.assertNotIn('target', services)
                    self.assertFalse(a['tlsSettings']['allowInsecure'])

    def test_reject_unsupported_transport(self):
        with self.assertRaises(ValueError):
            run.adapter('typo')


class CycleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(__file__).resolve().parents[2] / 'research/tun-split-20261206'
        cls.peers, cls.ab, cls.repeat, cls.observed = [
            read_report(root / (f + '.json'))
            for f in ('peers', 'ab', 'repeat', 'observed')]

    def test_archived_matrix_and_reverse_pair(self):
        result = compare([self.peers,self.ab])
        self.assertEqual(len(result), 7)
        self.assertEqual(sum(s['udp_sent'] for r in result.values() for s in r.values()), 12600)
        self.assertEqual(len(loss_pair(self.ab,self.repeat)), 2)
        run.validate(self.observed)

    def test_repeated_signatures_and_project_identity(self):
        root = Path(__file__).resolve().parents[2] / 'research/tun-split-20261206'
        observations = [self.observed] + [
            read_report(root / f'observed-{i}.json') for i in (2, 3)]
        evidence = analyze(observations)
        self.assertEqual(evidence['projects'], 11)
        self.assertEqual(evidence['paired_starts']['rogue_split']['same_four'], 3)
        self.assertEqual(evidence['prefixes']['groups']['rogue/tcp']['total'], 2)
        with self.assertRaises(ValueError):
            analyze([self.observed, self.observed])

    def test_reject_mixed_conditions_and_incomplete_groups(self):
        for reports in ([self.ab], [self.ab,self.ab], [self.ab,self.observed], [self.peers,self.repeat]):
            with self.assertRaises(ValueError):
                compare(reports)
        for key in ('docker','seed','seconds'):
            with self.assertRaises(ValueError):
                compare([self.peers,dict(self.ab,**{key: 'changed'})])
        with self.assertRaises(ValueError):
            loss_pair(self.ab,dict(self.repeat,seed=self.ab['seed']))

    def test_reject_unpaired_or_tampered_observations(self):
        for mode in ('pair','target','verdict','capture'):
            report = deepcopy(self.observed)
            by_name = {p['transport']:p for p in report['projects']}
            if mode == 'pair':
                by_name['rogue_split']['paired'] = False
            elif mode == 'target':
                by_name['xhttp_reality']['target_contacted'] = False
            elif mode == 'verdict':
                by_name['rogue']['observation']['flows'][0]['verdict'] = 'changed'
            else:
                by_name['vless_tls']['observation']['sha256'] = '0'*64
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                run.validate(report)
