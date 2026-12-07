"""Offline integrity and regression checks on the actual curl and pip runs."""
from copy import deepcopy
import json
import unittest

from real_apps import ROOT, PLAN, replay, validate
from report_store import read_report
from client_profile import FIELDS,profile
from traffic_detection.run import endpoint_report

DATA = ROOT/'research/real-apps-20261207'


class LocalProfileTests(unittest.TestCase):
    def test_numeric_aggregate_excludes_identifiers_direct_and_totals(self):
        def event(name,**extras):
            return json.dumps(dict(component='client',v=1,event=name,session_id='private',**extras))
        def window(n):
            stats=dict.fromkeys(FIELDS,0)
            stats.update(tcp_streams=n,tcp_peak=n,received_bytes=40,direct={'received_bytes':999})
            return event('client_stats',client_stats=stats,client_totals={'received_bytes':10000})
        result=profile([window(99),event('connect_requested'),event('udp_connected'),window(4),window(2)])
        self.assertNotIn('private',json.dumps(result))
        self.assertEqual(result['counters']['tcp_peak'],4)
        self.assertEqual(result['counters']['tcp_streams'],6)
        self.assertEqual(result['counters']['received_bytes'],80)
        self.assertEqual(result['udp_connections_since_start'],1)
        self.assertEqual(profile([window(i) for i in range(12)])['windows'],8)
        with self.assertRaises(ValueError):
            profile([event('client_stats',client_stats={'tcp_peak':'private'})])


class RealApplicationTests(unittest.TestCase):
    def test_whole_pairs_and_independent_replay(self):
        results=replay(DATA,tuple(PLAN))
        paths=[DATA/(case+'.json') for case in PLAN]
        report=endpoint_report(paths)
        self.assertEqual(report['observations'],2*len(PLAN))
        for row in report['results']:
            case=next(p.stem for p in paths if str(p)==row['source'])
            original=results[case][row['scope']]
            self.assertEqual(row['action'],'observe_only')
            self.assertEqual(row['tcp_lengths'],'from_headers')
            self.assertEqual(original,{k:row[k] for k in original})
        with self.assertRaisesRegex(ValueError,'duplicate TUN project'):
            endpoint_report(paths+paths[:1])

    def test_untrusted_reports_cannot_supply_their_own_answers(self):
        orig=read_report(DATA/'curl-8.json')
        for field in ('cleanup','blocked_after_stop','streams','requests','batches','verdict','route'):
            changed=deepcopy(orig)
            b=changed['project']
            obs=b['observation']
            if field in ('cleanup','blocked_after_stop'):
                b[field]=False
            elif field=='streams':
                b['streams']['tcp_streams']-=1
            elif field=='requests':
                obs['requests'][1]['path']=obs['requests'][0]['path']
            elif field=='batches':
                for control in (obs,b['https']['direct']):
                    control['app']['batches'][0]['1']='0'*64
            elif field=='verdict':
                b['endpoint_detection']['observation']['verdict']='high_tunnel_evidence'
            else:
                obs['requests'][0]['route']='direct'
            with self.subTest(field=field),self.assertRaises(ValueError):
                validate(changed)

    def test_pip_requires_all_rounds(self):
        report=read_report(DATA/'pip.json')
        for obs in [report['project']['observation'],report['project']['https']['direct']]:
            obs['app']['batches'].pop()
        with self.assertRaisesRegex(ValueError,'hashes'):
            validate(report)
