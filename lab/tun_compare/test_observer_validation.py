"""The application labels are ground truth for evaluation, never detector inputs."""
from collections import Counter
from copy import deepcopy
import gzip
import json
import unittest
from unittest.mock import patch

from observer_validation import PLAN, ROOT, evaluate
from report_store import read_report
from run import validate
from traffic_detection import endpoints
from traffic_detection.run import endpoint_report

DATA = ROOT/'research/observer-validation-20261207'
HOLDOUT = DATA/'holdout'
HIGH = 'high_tunnel_evidence'


class ObserverValidationTests(unittest.TestCase):
    def test_replay_frozen_plan(self):
        result=evaluate(HOLDOUT)
        self.assertEqual(result,read_report(DATA/'summary.json'))
        self.assertEqual(result['projects'],len(PLAN))
        for counts in result['counts'].values():
            self.assertEqual(sum(counts['rogue'].values()),8)
            self.assertEqual(sum(counts['https'].values()),15)
        self.assertGreater(result['counts']['v1']['https'][HIGH],0)
        self.assertEqual(result['counts']['v2']['https'][HIGH],0)

    def test_replay_rejects_unknown_runner(self):
        plan=read_report(HOLDOUT/'plan.json')
        plan['sources']['lab/tun_compare/run.py']='0'*64
        with patch('observer_validation.read_report',return_value=plan):
            with self.assertRaisesRegex(ValueError,'source digest changed'):
                evaluate(HOLDOUT)

    def test_direct_http2_reproduces_pair(self):
        pilot=DATA/'pilot/rpc-2.json'
        old=endpoint_report([pilot],rules='v1')
        new=endpoint_report([pilot])
        for i in (0,1):
            self.assertEqual(old['results'][i]['verdict'],HIGH)
            item=new['results'][i]
            self.assertEqual(item['verdict'],'review')
            self.assertEqual(item['reason'],'also_seen_in_direct_http2')
            self.assertEqual(item['tcp_lengths'],'from_headers')
        report=read_report(HOLDOUT/'rpc.json')
        obs=report['projects'][0]['https']['full']
        cap=endpoints.unpack(obs)
        self.assertEqual(endpoints.assess(cap),
                         endpoints.assess(dict(cap,run_id='rogue',scenario='game',truth='rogue',
                                               vpn_detection={'verdict':HIGH})))

    def test_integrity(self):
        report=read_report(HOLDOUT/'sync.json')
        for key,value in [('mode','tun'), ('schedule','0'*64), ('channels',2),
                          ('bytes',[1,1]), ('completed_us',[0])]:
            with self.subTest(key=key):
                changed=deepcopy(report)
                changed['projects'][0]['https']['full']['app'][key]=value
                with self.assertRaisesRegex(ValueError,'application evidence'):
                    validate(changed)
        report['endpoint_rules']='v1'
        with self.assertRaisesRegex(ValueError,'endpoint assessment'):
            validate(report)

    def test_reject_changed_plan_and_reused_certificate(self):
        first=read_report(HOLDOUT/'rpc.json')
        def changed(path):
            data=read_report(path)
            if path.name=='sync.json':
                data['certificate_sha256']=first['certificate_sha256']
            return data
        with patch('observer_validation.read_report',side_effect=changed):
            with self.assertRaisesRegex(ValueError,'reused project'):
                evaluate(HOLDOUT)
        plan=read_report(HOLDOUT/'plan.json')
        plan['cases']['rpc']['steps'][0][2]+=1
        with patch('observer_validation.read_report',return_value=plan):
            with self.assertRaisesRegex(ValueError,'holdout plan'):
                evaluate(HOLDOUT)

    def test_repeated_connection_rule_retains_archived_hits(self):
        counts=Counter()
        for number in (1,2,3):
            name=ROOT/f'research/tspu-20261206/block-{number}.packets.json.gz'
            for cap in json.loads(gzip.decompress(name.read_bytes())).values():
                v1=endpoints.assess(cap,rules='v1')
                v2=endpoints.assess(cap)
                self.assertEqual(v1['verdict'],v2['verdict'])
                if v2['verdict']==HIGH:
                    self.assertIn('repeated_tunnel_profile',[e['rule'] for e in v2['evidence']])
                counts[v2['verdict']]+=1
        self.assertEqual(counts,{HIGH:14,'review':1})
