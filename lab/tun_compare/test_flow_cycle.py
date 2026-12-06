"""Integrity checks for the two-channel and bounded-read results."""
from copy import deepcopy
from pathlib import Path
import unittest

from report_store import read_report
from duplex import detail
from flow_audit import (activity, ACTIVITY, audit, controls, CONTROLS, same_build, unique_projects,
                        warm_blocks, windows_result)
from run import validate

DATA = Path(__file__).resolve().parents[2]/'research/tun-flow-20261206'


def read(stem):
    return read_report(DATA/(stem+'.json'))


class FlowCycleTests(unittest.TestCase):
    def test_single_transport_requires_partial_mode(self):
        report=read('control-small')
        with self.assertRaises(ValueError):
            detail(report)
        row,=detail(report,allow_single=True)
        self.assertEqual((row['transport'],row['profile']),('rogue_split','loss'))
        report['status']='incomplete'
        with self.assertRaises(ValueError):
            detail(report,allow_single=True)

    def test_full_cycle(self):
        result=audit(DATA,DATA/'windows-rule.json')
        rows=[row for samples in result['matrix'].values() for row in samples.values()]
        self.assertEqual((len(rows),sum(r['seconds'] for r in rows),sum(r['udp_sent'] for r in rows)),
                         (21,4620,46200))
        self.assertEqual(set(result['short']),{1280,1500})
        self.assertEqual(result['windows']['tcp'],2)
        for mode,n in [('streams',9),('flows',15)]:
            count=sum(len(w) for a in result['activity'] if a['mode']==mode for w in a['warm'].values())
            self.assertEqual(count,n)

    def test_activity_validation(self):
        baseline=read('rogue-loss')
        for change in ('phase','clock','checksum','packet_count'):
            rows=[read(n) for n in ACTIVITY]
            o=rows[1]['projects'][0]['observation']
            if change=='phase':
                o['windows'][1]['label']='messages'
            elif change=='clock':
                o['app']['start_ns']+=1
            elif change=='checksum':
                o['sha256']='0'*64
            elif change=='packet_count':
                o['windows'][0]['flows'][0]['packets']+=1
            with self.subTest(change=change),self.assertRaises(ValueError):
                activity(rows,baseline)

    def test_shifted_blocks(self):
        o=next(p['observation'] for p in read('activity-flows')['projects'] if p['transport']=='rogue_split')
        result=warm_blocks(o,sliding=True)
        for phase in o['windows']:
            for item in phase['flows']:
                block=result[phase['label']][item['kind']]
                self.assertEqual(sum(block['verdicts'].values())*32+block['tail'],item['packets'])
                self.assertEqual(sum(block['sliding']['verdicts'].values()),item['packets']-31)
        self.assertEqual(result['messages']['primary']['sliding']['alarm_starts'],[64])

    def test_guest_binding(self):
        for key,value in [('server','invalid'),('cleanup',False),('binary','invalid'),('udp',4),('paired',False)]:
            r=read('windows-rule')
            r[key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):
                windows_result(r,read('rogue-loss'))
        with self.assertRaises(ValueError):
            windows_result(dict(read('windows-rule'),status='incomplete'),read('rogue-loss'))

    def test_independent_overflow_and_cap(self):
        r=read('control-small')
        validate(r)
        for change in ('cap','usage','no-usage','verification','binary','mode','seed','duplicate'):
            rows=[read(n) for n in CONTROLS]
            last=rows[-1]
            block=last['projects'][0]
            if change=='cap':
                last['flow_read']=65536
            elif change=='usage':
                block['relay_stats']['parallel_streams']=2
            elif change=='no-usage':
                block['relay_stats']['parallel_streams']=0
            elif change=='verification':
                block['read_cap_verified']=0
            elif change=='binary':
                last['binary_sha256']='0'*64
            elif change=='mode':
                last['http2']='streams'
            elif change=='seed':
                last['seed']+=1
            elif change=='duplicate':
                block['project']=rows[0]['projects'][0]['project']
            with self.subTest(change=change),self.assertRaises(ValueError):
                controls(rows,read('rogue-loss'))

    def test_controls(self):
        rows=[read(n) for n in CONTROLS]
        result=controls(rows,read('rogue-loss'))
        self.assertEqual([r['cap'] for r in result],[None,0,16384])
        with self.assertRaises(ValueError):
            controls(rows[1:],read('rogue-loss'))
        with self.assertRaises(ValueError):
            same_build(read('rogue-delay'),read('final-delay'))
        changed=deepcopy(rows[0])
        changed['projects'][0]['project']='new-project'
        with self.assertRaises(ValueError):
            unique_projects([rows[0],changed])
