"""Integrity checks for the two-channel and bounded-read results."""
from copy import deepcopy
import json
from pathlib import Path
import unittest

from report_store import read_report, source_key
from duplex import detail
from flow_audit import (activity, ACTIVITY, audit, controls, CONTROLS, same_build, unique_projects,
                        warm_blocks, windows_result)
from run import validate
from windows_qa import match_sessions
from flows_qa import checked_gateway_events

DATA = Path(__file__).resolve().parents[2]/'research/tun-flow-20261206'


def read(stem):
    return read_report(DATA/(stem+'.json'))


class FlowCycleTests(unittest.TestCase):
    def test_journal_rejects_leaks_and_lost_entries(self):
        row = dict(v=1, ts='2026-12-07T00:00:00.000Z', event='session_started', component='gateway', level='INFO')
        self.assertEqual(checked_gateway_events(json.dumps(row)), [row])
        for change in (dict(lost=1), dict(component='client'), dict(level='DEBUG'), dict(ts='2026-12-07'),
                       dict(reason='192.0.2.5:4433'), dict(reason='Bearer secret'), dict(reason='rogue.test'),
                       dict(reason='-----BEGIN PRIVATE KEY-----')):
            with self.subTest(change=change), self.assertRaises(ValueError):
                checked_gateway_events(json.dumps(dict(row, **change)))

    def test_matching_client_and_gateway_journals(self):
        client, server = 'a'*64, 'b'*64
        ids = ['1'*32, '2'*32]
        summary = dict(hashes=[client], udp_sessions=ids, sessions=[
            dict(session_id=s, build_sha256=client, peer_build_sha256=server) for s in ids])
        events = [dict(event=name, session_id=s, build_sha256=server, peer_build_sha256=client)
                  for s in ids for name in ('session_started', 'udp_connected', 'session_ended')]
        self.assertEqual(match_sessions(summary, events, server), dict(sessions=2,udp=2,builds_match=True))
        for index, change in ((0, {'peer_build_sha256':'c'*64}), (1, {'session_id':ids[1]}),
                              (2, {'session_id':ids[1]}), (3, {'session_id':ids[0]})):
            altered = deepcopy(events)
            altered[index].update(change)
            with self.assertRaises(ValueError):
                match_sessions(summary, altered, server)
        with self.assertRaises(ValueError):
            match_sessions(summary, events[:-1], server)

    def test_multiple_destinations_and_shared_build(self):
        folder = DATA.with_name('tun-flow-20261207')
        runs = [read_report(folder/(name+'.json')) for name in ('clean','delay','loss')]
        linux = read_report(folder/'linux.json')
        win = read_report(folder/'windows.json')
        unique_projects(runs)
        for report, duration in zip(runs, (60,300,300), strict=True):
            same_build(report, runs[0])
            row, = detail(report, allow_single=True)
            self.assertEqual((row['transport'], row['seconds']), ('rogue_split', duration))
            self.assertEqual(report['flow_read'], 16384)
            self.assertEqual(report['binary_sha256'], linux['client'])
            self.assertEqual(report['go_gateway']['binary'], linux['server'])
        self.assertEqual((linux['status'], linux['cleanup'], linux['trap']), ('pass', True, 'ready'))
        self.assertIn('verified after FIN', linux['first'])
        self.assertIn('client reset', linux['second'])
        self.assertIn('--- PASS: TestStreamLoop', linux['test'])
        windows_result(win, runs[0])
        with self.assertRaises(ValueError):
            windows_result(dict(win, targets=[2,0]), runs[0])
        for path in ('client/core/netstack.go', 'client/core/flow_tcp.go'):
            source = source_key(win['sources'], path)
            changed = deepcopy(win)
            changed['sources'][source] = '0'*64
            with self.subTest(source=source), self.assertRaises(ValueError):
                windows_result(changed, runs[0])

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
