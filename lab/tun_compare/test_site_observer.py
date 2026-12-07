"""Protocol checks and offline replay of both isolated site-observer series."""
from copy import deepcopy
import hashlib
import json
import socket
import struct
import unittest

from run import ROOT
from report_store import read_report
from site_probe import checksum
from browser_probe import NAME, dns, stun
from traffic_detection import site
from traffic_detection.run import endpoint_report

DATA = ROOT/'research/site-observer-20261207'


def record(mode='rogue_split'):
    return read_report(DATA/'holdout'/(mode+'.json'))


class SiteTests(unittest.TestCase):
    def test_packets(self):
        request = b'\x08\0\0\0' + b'measure!'*3
        self.assertEqual(checksum(request[:2]+struct.pack('!H',checksum(request))+request[4:]),0)
        q = struct.pack('!HHHHHH',5,0x100,1,0,0,0)+NAME+struct.pack('!HH',1,1)
        r,t = dns(q,'10.246.3.3')
        self.assertEqual((r[:2],t,r[-4:]),(q[:2],1,socket.inet_aton('10.246.3.3')))
        self.assertEqual(dns(q.replace(NAME,NAME.upper()),'10.246.3.3')[1],1)
        self.assertEqual(dns(q.replace(b'rogue',b'other'),'10.246.3.3'),(None,None))
        self.assertEqual(dns(q[:-4]+struct.pack('!HH',28,1),'10.246.3.3')[0][6:8],b'\0\0')
        req = struct.pack('!HHI',1,0,0x2112A442)+bytes(range(12))
        reply = stun(req,('10.246.3.2',43900))
        self.assertEqual(reply[4:20],req[4:20])
        port,ip = struct.unpack('!HI',reply[-6:])
        self.assertEqual((port^0x2112,ip^0x2112A442),(43900,0x0af60302))
        self.assertIsNone(stun(req+b'!',('10.246.3.2',43900)))

    def test_context_is_independent(self):
        example = json.loads((DATA/'context.json').read_bytes())
        a = site.context(example)
        self.assertEqual(a['offset_delta_min'],120)
        self.assertTrue(a['hosting'])
        self.assertIsNone(a['reputation'])
        example['sources'].append(dict(provider='other',hosting=False))
        self.assertEqual(site.context(example)['hosting'],'conflict')
        example['browser_time'] = '2026-12-07T19:34:00+03:00'
        with self.assertRaises(ValueError):
            site.context(example)

    def test_no_inference_from_missing_echo(self):
        samples = [[dict(start_ns=i,app_us=40000,tcp_us=100,icmp_us=None,retrans=0)
                    for i in range(10)] for _ in range(3)]
        result = site.timing(samples)
        self.assertEqual(result['app_minus_tcp']['status'],'review')
        self.assertEqual(result['app_minus_icmp']['status'],'inconclusive')
        self.assertEqual(result['icmp_timeouts'],30)
        samples[0][0]['tcp_us'] = -1
        with self.assertRaises(ValueError):
            site.timing(samples)

    def test_negative_controls_and_passive_boundary(self):
        for folder in ('pilot','holdout'):
            replay = site.replay(DATA/folder)
            saved = json.loads((DATA/('pilot-summary.json' if folder=='pilot' else 'summary.json')).read_bytes())
            self.assertEqual(replay,{k:saved[k] for k in replay})
            self.assertEqual(saved['site_analyzer_sha256'],hashlib.sha256(
                (ROOT/'lab/traffic_detection/site.py').read_bytes()).hexdigest())
            values = replay['results']
            self.assertEqual(set(values),set(site.PEERS))
            self.assertEqual(values['direct']['site']['delay']['app_minus_icmp']['status'],'below_margin')
            for mode in ('nat','awg'):
                row = values[mode]['site']['delay']
                self.assertEqual(row['app_minus_tcp']['status'],'below_margin')
                self.assertEqual(row['app_minus_icmp']['status'],'review')
            for mode in ('rogue_split','vless_tls'):
                self.assertEqual(values[mode]['site']['delay']['app_minus_tcp']['status'],'review')
            for mode in values:
                self.assertEqual(values[mode]['two_points']['delay']['events'],30)
        self.assertEqual(values['direct']['site']['slow_app']['app_minus_tcp']['status'],'review')
        self.assertEqual(values['rogue_split']['passive']['verdict'],'inconclusive')
        path = DATA/'holdout/rogue_split.json'
        passive = endpoint_report([path])['results'][0]
        self.assertNotIn('browser',passive)
        self.assertNotIn('site',passive)
        self.assertEqual(passive['verdict'],values['rogue_split']['passive']['verdict'])
        with self.assertRaisesRegex(ValueError,'duplicate'):
            endpoint_report([path,path])

    def test_reject_modified_evidence(self):
        raw = record()
        for path, value in (
            (('profiles','far','sessions',0,'peer'),'10.246.1.2'),
            (('profiles','delay','before','up','options','delay','delay'),.051),
            (('profiles','loss','sessions',0,'samples',0,'start_ns'),1),
            (('profiles','jitter','sessions',0,'samples'),[]),
            (('passive','verdict'),'review'),
            (('observation','sha256'),'0'*64),
            (('blocked_after_stop',),False),
            (('running_sha256',),'0'*64),
            (('cleanup',),False)):
            sample = deepcopy(raw)
            obj = sample['run']
            for key in path[:-1]:
                obj = obj[key]
            obj[path[-1]] = value
            with self.subTest(path=path), self.assertRaises(ValueError):
                site.validate(sample)

    def test_browser_missing_or_conflicting_signals(self):
        b = record()['run']['browser']
        result = site.browser_signals(b)
        self.assertEqual(result['ipv6_lan'],'reachable')
        self.assertEqual(result['dns'],'same_peer')
        self.assertEqual(result['stun'],'same_peer')
        b['checks'] = [dict(kind='dns',peer='10.246.1.2',qtype=1)]
        b['filtered']['echo'] = True
        b['report']['candidates'].append(dict(kind='host',address='10.246.1.2',related=None))
        changed = site.browser_signals(b)
        self.assertEqual(changed['stun'],'inconclusive')
        self.assertEqual(changed['dns'],'different_peer')
        self.assertEqual(changed['ipv6_lan'],'inconclusive')
        self.assertTrue(changed['client_address_in_ice'])


if __name__=='__main__':
    unittest.main()
