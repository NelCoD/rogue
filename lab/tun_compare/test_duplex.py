"""Offline integrity tests for the full-duplex and HTTP/2 comparisons."""
from copy import deepcopy
from pathlib import Path
import unittest

from report_store import read_report, report_paths
from compare import compare
from duplex import detail,matrix,minutes
from handshake import compare as compare_order,socket_info
from run import shape_before_handshake,validate
from visibility import evidence,series

DATA = Path(__file__).resolve().parents[2]/'research/tun-stream-20261206'


def read(stem):
    return read_report(DATA/(stem+'.json'))


class DuplexTests(unittest.TestCase):
    def test_default_shaping_order(self):
        for network in (None,'delay','loss','clean'):
            self.assertEqual(shape_before_handshake(network,None),network!='clean')
            for explicit in (False,True):
                self.assertIs(shape_before_handshake(network,explicit),explicit)

    def test_receiver_ack_and_clock(self):
        original=read('streams-before')
        self.assertEqual(len(detail(original)),2)
        for mode in ('clock','count','partial','outside','sample','direction','truncated'):
            r=deepcopy(original)
            a=r['projects'][0]['sessions'][0]['app']
            if mode=='clock':
                a['upload']['start_ns']+=1
            elif mode=='count':
                a['upload_sent_blocks']+=1
            elif mode=='partial':
                a['upload']['bytes_by_second'][0]+=1
            elif mode=='outside':
                a['upload']['bytes_by_second'][0]+=a['upload_sent_blocks']*65536
            elif mode=='sample':
                a['tcp_samples'][1]['at_ns']=0
            elif mode=='direction':
                r['duplex']=False
            elif mode=='truncated':
                a['upload']['bytes_by_second'].pop()
            with self.subTest(mode=mode),self.assertRaises(ValueError):
                validate(r)

    def test_shape_and_stream_admission(self):
        for mode in ('wrong-route','absent','late','profile','wrong-count','missing-udp','not-h2'):
            r=read('streams-before')
            p=r['projects'][0]
            if mode=='wrong-route':
                p['before_handshake']['down']['handle']='other'
            elif mode=='absent':
                del p['before_handshake']
            elif mode=='late':
                p['before_handshake']['up']['packets']=p['sessions'][0]['start']['up']['packets']
            elif mode=='profile':
                p['before_handshake']['up']['options']['delay']['delay']=0
            elif mode=='wrong-count':
                p['relay_stats']['tcp_streams']=1
            elif mode=='missing-udp':
                p['relay_stats']['max_write_us'][1]=0
            elif mode=='not-h2':
                p['http2_verified']=False
            with self.subTest(mode=mode),self.assertRaises(ValueError):
                validate(r)
        for name in ('ip-before','legacy-before','streams-before'):
            validate(read(name))

    def test_incomplete_or_unmatched_matrix(self):
        for names in (['peers-clean'],['line-loss'],['peers-clean','peers-clean'],['streams-before']):
            with self.subTest(names=names),self.assertRaises(ValueError):
                matrix([read(n) for n in names])
        with self.assertRaises(ValueError):
            compare([read('peers-clean')])
        self.assertEqual(minutes([125000]*60+[250000]*60),[1,2])
        self.assertEqual(minutes([0]*60+[125000]),[0,1])

    def test_full_duplex_matrix(self):
        names = ('line-delay','line-loss','peers-clean','rogue-delay','rogue-loss','rogue-clean')
        reports = [read(n) for n in names]
        result = matrix(reports)
        rows = [r for transports in result.values() for r in transports.values()]
        self.assertEqual((len(result),len(rows)),(7,21))
        self.assertEqual(sum(r['udp_sent'] for r in rows),29400)
        for row in rows:
            count = 5 if row['profile']=='delay' else 1
            for key in ('download','upload'):
                self.assertEqual(len(row[key+'_minutes']),count)
                self.assertAlmostEqual(sum(row[key+'_minutes'])/count,row[key])
        for change in ('mode','timing','build','sensor','retrans','overlap','runtime'):
            sample = deepcopy(reports[3])
            r = sample['projects'][0]['sessions'][0]
            if change=='mode':
                sample['http2']='ip'
            elif change=='timing':
                sample['shape_before']=False
            elif change=='build':
                sample['binary_sha256']='f'*64
            elif change=='sensor':
                r['app']['tcp_samples'].pop()
            elif change=='retrans':
                r['app']['tcp_samples'][0]['upload']['retrans']=10**12
            elif change=='overlap':
                r['utc']=reports[0]['projects'][0]['sessions'][0]['utc']
            elif change=='runtime':
                sample['docker']='changed'
            with self.subTest(change=change),self.assertRaises(ValueError):
                matrix([sample,*reports[:3],*reports[4:]])

    def test_delay_controls_and_socket_evidence(self):
        paths = report_paths(DATA, 'one-*.json')
        reports = [read_report(p) for p in paths]
        self.assertEqual(len(compare_order(reports)),6)
        for path,report in zip(paths,reports):
            stats = socket_info(report,path.with_suffix('.sockets'))
            self.assertGreater(stats['cwnd'],0)
            self.assertGreater(stats['mss'],0)
        with self.assertRaises(ValueError):
            socket_info(reports[0],paths[1].with_suffix('.sockets'))
        with self.assertRaises(ValueError):
            compare_order(reports[1:])
        with self.assertRaises(ValueError):
            compare_order(reports+[reports[0]])
        reports[-1]['binary_sha256']='0'*64
        with self.assertRaises(ValueError):
            compare_order(reports)

    def test_reverse_repeat(self):
        pair = [read('repeat-tls/one-tls-'+side) for side in ('before','after')]
        original = read('one-tls-before')
        self.assertNotEqual(pair[0]['seed'],original['seed'])
        for k in ('binary_sha256','sources','go_gateway','images','docker'):
            self.assertEqual(pair[0][k],original[k])
        self.assertEqual(len(compare_order(pair,tls_repeat=True)),2)
        with self.assertRaises(ValueError):
            compare_order(pair[::-1],tls_repeat=True)

    def test_observation_coverage(self):
        reports = series(DATA)
        self.assertEqual({(r['https_mtu'],r['seed']) for r in reports},
                         {(m,s) for m in (1280,1500) for s in (20261206,20261207,20261208)})
        for row in evidence(reports).values():
            for label,expected in [('main',6),('udp',3),('https',48),('matched-plain',12),('matched-mutual',12)]:
                self.assertEqual(row[label]['count'],expected)
                self.assertEqual(row[label]['complete'],expected)

    def test_split_only_https_controls(self):
        report = read('https-1500-20261206')
        report['only'] = 'rogue_split'
        report['plan'] = [job for job in report['plan'] if job[0]=='rogue_split']
        report['projects'] = [p for p in report['projects'] if p['transport']=='rogue_split']
        row = evidence([report])[1500]
        self.assertEqual((row['main']['count'], row['udp']['count']), (1, 1))
        self.assertTrue(row['reference'])

    def test_observation_workload(self):
        reports=[read('pilot-h2')]
        row=evidence(reports)[1500]
        self.assertEqual(row['main']['count'],2)
        self.assertEqual(row['https']['count'],16)
        reports[0]['projects'][0]['relay_stats']['tcp_streams']=1
        with self.assertRaises(ValueError):
            evidence(reports)

    def test_control_stack_and_integrity(self):
        source = read('https-1500-20261206')
        row = evidence([source])[1500]
        self.assertEqual(set(row['main']['median_components']),
                         {'packet_sizes','directions_and_count','timing'})
        for label in ('matched-plain','matched-mutual'):
            self.assertEqual(row[label]['complete'],4)
        for change in ('compiler','mutual','mtu','missing','sensor','cert'):
            report = deepcopy(source)
            block = report['projects'][0]
            controls = block['https']
            if change=='compiler':
                report['matched_https']['compiler']='other'
            elif change=='mutual':
                controls['matched-mutual']['responses'][0]='HTTP/2.0 262144 plain'
            elif change=='mtu':
                block['network']['server']['resource_link_mtu']=1280
            elif change=='missing':
                del controls['matched-plain']
            elif change=='sensor':
                controls['matched-plain']['sha256']='0'*64
            with self.subTest(change=change),self.assertRaises(ValueError):
                evidence([source,report] if change=='cert' else [report])
