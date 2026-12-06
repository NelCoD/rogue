"""Recheck the saved Go comparison with corruptions at the trust boundaries."""
from copy import deepcopy
from pathlib import Path
import unittest

from report_store import read_report, report_paths
from run import validate
from compare import compare, loss_pair
from engines import compare_engines
from https_control import analyze

DATA = Path(__file__).resolve().parents[2]/'research/tun-go-20261206'


def read(name):
    return read_report(DATA/(name+'.json'))


class NativeCycleTests(unittest.TestCase):
    def test_same_binary_queue_experiment(self):
        short, standard = read('ab'),read('stock')
        rows = compare_engines([short,standard])
        self.assertEqual(len(rows),12)
        self.assertEqual({r['engine'] for r in rows},{'go-bounded','go-stock'})
        for key in ('binary_sha256','docker'):
            with self.assertRaises(ValueError):
                compare_engines([short,dict(standard,**{key:'unrelated'})])
        with self.assertRaises(ValueError):
            compare_engines([short,short])

    def test_process_and_counter_consistency(self):
        original = read('ab')
        for change in ('pid','src','mode','paired','drops','count'):
            data = deepcopy(original)
            block = data['projects'][0]
            stats = block['relay_stats']
            if change=='pid':
                block['running_sha256'] = '0'*64
            if change=='src':
                data['sources']['server/go/main_linux.go'] = '0'*64
            if change=='mode':
                data['go_gateway']['mode'] = 'stock'
            if change=='paired':
                stats['paired'] = False
            if change=='drops':
                stats['dropped_batches'][1] = 1
            if change=='count':
                stats['main_retrans'] = -1
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate(data)

    def test_adaptive_matrix_and_reverse_repeat(self):
        main, repeat = read('adaptive'),read('repeat')
        matrix = compare([main,read('peers')])
        self.assertEqual(len(matrix),7)
        self.assertEqual(sum(r['udp_sent'] for variants in matrix.values() for r in variants.values()),12600)
        self.assertEqual(len(loss_pair(main,repeat)),2)
        with self.assertRaises(ValueError):
            loss_pair(read('stock'),repeat)
        main['projects'][0]['relay_stats']['feedback_samples'] = 0
        with self.assertRaises(ValueError):
            validate(main)

    def test_https_controls_are_independent(self):
        samples = [read_report(p) for p in report_paths(DATA, 'https-*.json')]
        result = analyze(samples)
        self.assertGreaterEqual(len(result),2)
        for mtu,item in result.items():
            self.assertGreaterEqual(item['pairs']['rogue_split']['pairs'],2)
            for name in ('go-go','openssl-go','go-openssl','openssl-openssl'):
                self.assertEqual(item['pairs'][name]['pairs'],2*item['pairs']['rogue_split']['pairs'])
        with self.assertRaises(ValueError):
            analyze([samples[0],samples[0]])
        data = deepcopy(samples[0])
        data['projects'][0]['network']['server']['resource_link_mtu'] = 1280
        with self.assertRaises(ValueError):
            analyze([data])
        for change in ('mtu','hash','result','phase','stack'):
            data = deepcopy(samples[0])
            block = data['projects'][0]
            ctrl = block['https']['go-go']
            if change=='mtu':
                block['outer_mtu'][0] = 9000
            if change=='hash':
                ctrl['sha256'] = '0'*64
            if change=='result':
                ctrl['responses'][1] = 'HTTP/2.0 0'
            if change=='phase':
                ctrl['flows'][1]['phase'] = 'first'
            if change=='stack':
                del block['https']['openssl-go']
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate(data)

    def test_outer_mtu_does_not_shrink_the_resource_link(self):
        for filename in report_paths(DATA, 'https-1280-*.json'):
            report = read_report(filename)
            for block in report['projects']:
                net = block['network']['server']
                self.assertEqual(net['resource_link_mtu'],1500)
                self.assertIn('mtu 1280',net['outer_route'])
                self.assertTrue(all(block['sessions'][0]['app']['tcp_bytes_by_second']))
