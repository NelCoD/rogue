import csv
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import analysis_text
import correlation
import diagnostics
import exports
import history
import measurements
from sensor import Window
from test_observer import LOCAL, REMOTE, packet
from test_progress import start
from test_tls_repetitions import attempt, MS, MINUTE, segment, SERVER

BASE = 1767225600
SID = 'a'*32
META = dict(run='demo', label='QA', adapter='physical', purpose='gateway', filtered=True,
            model='demo', rules='v2', sensor=4)


def event(at, component='client', name='connected', sid=SID, **extra):
    return diagnostics.parse(json.dumps(dict(component=component, event=name,
        ts=datetime.fromtimestamp(BASE+at, timezone.utc).isoformat(), session_id=sid, **extra)))


def stats(at=60, seconds=60, component='client', minute=True, sid=SID, **fields):
    key, name = (('client_stats','client_stats') if component=='client' else ('stats','session_stats'))
    if minute:
        key, name = (('client_minute_stats','client_minute') if component=='client' else ('minute_stats','session_minute'))
    return event(at+1, component, name, sid, **{key:dict(interval_ms=seconds*1000,
        end_unix_ms=(BASE+at)*1000, **fields)})


def window(start=0, seconds=60):
    return dict(utc=BASE+start, seconds=seconds, id=start, received=100, sent=1000, packets=4, resets=0, tcp=[])


def sensor_window():
    w = Window(LOCAL, REMOTE, adapter='physical', purpose='gateway', start=0)
    w.utc = BASE
    return w


def analyze(windows, logs=()):
    return measurements.analyze_run(META, measurements.compact(enumerate(windows,1)), logs)


class JointTest(unittest.TestCase):
    def test_legacy_mode_and_version_are_labelled_unlinked(self):
        logs = [event(0,sid='',mode='full',build_sha256='1'*64),stats(sid='')]
        r = measurements.analyze_run(META,[window()],logs)
        self.assertIn('без ID',exports.summary(r)['Режим Betty'])
        self.assertIn('1'*12,exports.summary(r)['Сборка Betty'])
        self.assertEqual(r['diagnostics']['sessions'],{})

    def test_auto_shift_identity_and_pairing_split_across_windows(self):
        logs = [event(0, mode='full', build_sha256='1'*64, peer_build_sha256='2'*64),
                event(12,'gateway','session_started', build_sha256='2'*64),
                stats(tcp_streams=43), stats(42,30,'gateway', main={'retrans':4}),
                stats(72,30,'gateway', main={'retrans':2}), stats(72,60,'gateway',sid='b'*32)]
        d = correlation.join([window(0,15), window(15,45)], logs)
        self.assertEqual((d['clock']['gateway'],d['excluded'],d['common_s']),(-12,1,60))
        self.assertEqual([p['overlap_s'] for p in d['pairs']], [30,30])
        self.assertEqual(d['sources']['client']['streams'],43)
        self.assertEqual(d['sources']['gateway']['retrans'],6)
        self.assertEqual(d['sessions']['S1']['mode'],['full'])
        self.assertEqual(d['sessions']['S1']['gateway'],['2'*64])

    def test_manual_offsets_disjoint_and_partial_intervals(self):
        logs = [stats(70,60,tcp_streams=500),stats(50,60,'gateway',main={'retrans':2})]
        d = correlation.join([window(0,10),window(20,40)],logs,client=-10,gateway=10)
        self.assertEqual(d['common_s'],50)
        self.assertTrue(all(r['partial'] and not r['used'] for r in d['events']))
        self.assertIsNone(d['sources']['client']['streams'])
        self.assertEqual(correlation.join([window(70,60)], logs)['events'],[])
        with self.assertRaises(ValueError):
            correlation.join([window()],logs,client=float('nan'))

    def test_summaries_only_intersect_at_boundary(self):
        d = correlation.join([window()], [stats(30,30),stats(60,30,'gateway')])
        self.assertEqual((d['common_s'],d['pairs']),(0,[]))

    def test_series_and_terminal_totals(self):
        logs = [stats(30,30,aborted_streams=2),stats(60,30,aborted_streams=3),
                event(60,name='disconnected',reason='user_stop',client_stats=dict(interval_ms=60000,
                      aborted_streams=7),client_totals=dict(aborted_streams=500))]
        for series, total in [('auto',5),('minute',5),('regular',7)]:
            d = correlation.join([window()],logs,series=series)
            self.assertEqual(d['sources']['client']['aborted'],total)
        r = measurements.analyze_run(META,[window()],logs)
        self.assertEqual(r['facts'],[])
        self.assertEqual(exports.summary(r)['Отключено вручную'],0)
        self.assertNotIn('500',json.dumps([r['diagnostics']['events'][-1]['stats']]))

    def test_duplicates_conflicts_and_unreliable(self):
        row = stats(tcp_streams=1)
        result = correlation.join([window()],[row,row])
        self.assertEqual(result['sources']['client']['streams'],1)
        for other in (stats(tcp_streams=2),stats(50,20,tcp_streams=2),stats(sid='',tcp_streams=4)):
            d = correlation.join([window()],[row,other])
            self.assertEqual(d['sources']['client']['quality'],'unreliable')
            self.assertIsNone(d['sources']['client']['streams'])
        bad = stats(aborted_streams=2,flow_end={'main':{'aborted_reasons':{'timeout':1}}})
        self.assertIn('aborted_streams',bad.invalid)

    def test_gaps_unknown_id_and_old_stats(self):
        log = event(60,name='client_stats',sid='',client_stats=dict(interval_ms=60000,aborted_streams=402),lost=3)
        d = correlation.join([window()],[log,stats(component='gateway')])
        self.assertEqual(d['sources']['client']['lost'],3)
        self.assertEqual(d['sources']['client']['quality'],'incomplete')
        self.assertEqual(d['common_s'],0)
        self.assertIn('Причины прерываний не записаны',' '.join(analysis_text.event_lines(d['events'][0],1)))
        self.assertEqual(correlation.join([window()],[])['sources']['client']['quality'],'missing')

    def test_disagreeing_clocks_and_build_conflicts(self):
        logs = [event(0),event(5,'gateway','session_started'),event(12,sid='b'*32),
                event(25,'gateway','session_started','b'*32), stats(60,60,'gateway'),stats()]
        d = correlation.join([window()],logs)
        self.assertEqual(d['sources']['gateway']['quality'],'unreliable')
        self.assertEqual(d['common_s'],0)
        logs = [event(0,peer_build_sha256='1'*64),
                event(0,'gateway','session_started',build_sha256='2'*64),stats(),stats(component='gateway')]
        self.assertTrue(correlation.join([window()],logs)['sessions']['S1']['conflict'])

    def test_weighted_process_cpu_peaks_rtt_and_timings(self):
        def sample(at, seconds, cpu, delay):
            return stats(at,seconds,'gateway',cpu_us=cpu,rss_kib=10240,tcp_peak=3,tcp_active=2,
                         main=dict(samples=22,rtt_p95_us=64000,rtt_skipped=1,retrans=1),
                         flow_open=dict(main=dict(dial=dict(count=2,sum_us=10000))),
                         channels=dict(main=dict(target_write=dict(count=3,p95_us=delay))),
                         flow_end=dict(main=dict(target_write=2)))
        d = correlation.join([window()],[sample(10,10,5000000,1500),sample(60,50,10000000,4000)])
        s = d['sources']['gateway']
        self.assertEqual((s['cpu_pct'],s['rss_mib'],s['tcp_peak'],s['retrans'],s['open_ms']),(25,10,3,2,5))
        self.assertEqual(s['lanes']['main']['max_p95_ms'],dict(target_write=4,rtt=64))
        self.assertEqual(s['lanes']['main']['outcomes']['target_write'],4)
        self.assertEqual(s['rtt_skipped'],2)
        self.assertIn('TCP_INFO RTT',' '.join(analysis_text.event_lines(d['events'][0],1)))

    def test_gateway_limit_wait_and_write_are_independent(self):
        wait = dict(count=1, p95_us=33000000)
        write = dict(count=1, p95_us=1300)
        old = stats(component='gateway', channels=dict(main=dict(client_write=write)))
        key = 'Шлюз · main · ожидание лимита скорости макс. p95, мс'
        self.assertIsNone(exports.summary(measurements.analyze_run(META, [window()], [old]))[key])
        log = stats(component='gateway', channels=dict(main=dict(rate_wait=wait, client_write=write)))
        report = measurements.analyze_run(META, [window()], [log])
        summary = exports.summary(report)
        self.assertEqual(summary[key], 33000)
        self.assertEqual(summary['Шлюз · main · запись клиенту макс. p95, мс'], 1.3)
        lines = analysis_text.event_lines(report['diagnostics']['events'][0], 1)
        self.assertIn('ожидание лимита скорости', ' '.join(lines))

    def test_invalid_line_duplicate_and_allowlist(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td)/'logs.jsonl'
            line = dict(component='client',event='client_stats',ts='2026-01-01T00:01:00Z',
                        reason='private.example',client_stats=dict(interval_ms=60000,
                            channels={'main':{'private.example':1,'active':True}}))
            path.write_text(json.dumps(line)+'\n{bad\n'+json.dumps(line)+'\n',encoding='utf8')
            logs = diagnostics.load([path])
            self.assertEqual((len(logs),logs.skipped,logs.duplicates),(1,1,1))
            self.assertNotIn('private.example',repr(logs))
            self.assertIn('active',logs[0].invalid)


class TransportTest(unittest.TestCase):
    def test_midstream_progress_without_opening_and_opaque_orphan(self):
        w = sensor_window()
        w.ingest(packet(flags=16,seq=71,ack=81,payload=b'abc'),MS)
        w.ingest(packet(incoming=True,flags=16,seq=81,ack=74,payload=b'xyz'),21*MS)
        r = analyze([w.snapshot(MINUTE)])
        self.assertEqual(r['active']['connections'],1)
        self.assertEqual(r['active']['rtt_ms'],20)
        self.assertEqual(r['tcp']['new'],0)
        self.assertEqual(r['tcp']['syn_ack'],0)

    def test_dormant_gateway_retains_id_not_old_handshake(self):
        w = sensor_window()
        start(w)
        a = w.snapshot(MINUTE)
        w = w.rotate(MINUTE).rotate(2*MINUTE)
        w.ingest(packet(flags=16,seq=70000124,payload=b'data'),2*MINUTE+MS)
        r = analyze([a,w.snapshot(3*MINUTE)])
        self.assertEqual(r['tcp']['continued'],1)
        self.assertEqual(r['tcp']['syn_ack'],1)
        self.assertEqual(r['totals']['quality'],'incomplete')
        self.assertEqual(r['totals']['gap_s'],60)

    def test_handshake_spans_three_windows_and_counts_once(self):
        w = sensor_window()
        attempt(w,100,MINUTE-20*MS,'wait')
        first = w.snapshot(MINUTE)
        w = w.rotate(MINUTE)
        w.ingest(segment(100,True,payload=SERVER),MINUTE+10*MS)
        second = w.snapshot(2*MINUTE)
        w = w.rotate(2*MINUTE)
        w.ingest(segment(100,True,payload=SERVER),2*MINUTE+MS)
        last = w.snapshot(3*MINUTE)
        result = analyze([first,second,last])
        t = result['tcp']
        self.assertEqual((t['new'],t['syn_ack'],t['hello'],t['server_hello'],t['continued']),(1,1,1,1,2))
        self.assertEqual(t['down_payload'],len(SERVER)*2)
        self.assertEqual(t['down_overlap'],len(SERVER))
        self.assertEqual(result['windows'][2]['transport']['server_hello'],0)
        self.assertEqual(result['windows'][1]['transport']['up_payload'],0)
        self.assertEqual(analyze([last])['tcp']['server_hello'],0)

    def test_split_syn_across_boundary(self):
        w = sensor_window()
        w.ingest(packet(),MINUTE-10*MS)
        a = w.snapshot(MINUTE)
        w = w.rotate(MINUTE)
        w.ingest(packet(incoming=True,flags=18),MINUTE+MS)
        b = w.snapshot(2*MINUTE)
        self.assertEqual(analyze([a,b])['tcp']['syn_ms'],11)
        self.assertEqual(analyze([b])['tcp']['new'],0)

    def test_closed_late_unknown_and_new_syn(self):
        w = sensor_window()
        start(w)
        w.ingest(packet(flags=17),5*MS)
        w.ingest(packet(incoming=True,flags=17),7*MS)
        a = w.snapshot(MINUTE)
        w = w.rotate(MINUTE)
        w.ingest(packet(incoming=True,flags=17,payload=b'late'),MINUTE+MS)
        w.ingest(packet(incoming=True,flags=4),MINUTE+2*MS)
        attempt(w,101,MINUTE+8*MS,'server')
        b = w.snapshot(2*MINUTE)
        r = analyze([a,b],[event(0),event(20,name='disconnected',reason='user_stop'),
                           event(60,sid='b'*32),event(65,name='connection_lost',sid='b'*32)])
        self.assertEqual((r['tcp']['late'],r['tcp']['closed'],r['tcp']['new']),(2,1,2))
        self.assertEqual(r['tcp']['down_payload'],len(SERVER))
        self.assertEqual(r['active']['connections'],0)
        self.assertEqual(exports.summary(r)['Отключено вручную'],1)
        self.assertEqual(exports.summary(r)['Непредвиденные разрывы'],1)
        self.assertEqual(r['totals']['resets'],1)
        w = sensor_window()
        w.ingest(packet(incoming=True,flags=17,payload=b'late'),MS)
        r = analyze([w.snapshot(MINUTE)])
        self.assertEqual(r['tcp']['unknown'],1)
        self.assertIsNone(r['tcp']['down_ack_ms'])

    def test_data_ack_jitter_and_retransmission_ambiguity(self):
        w = sensor_window()
        start(w)
        for i, t in enumerate([20,34,40]):
            p = packet(flags=16,seq=70000124+i,payload=b'x')
            w.ingest(p,(10+i*100)*MS)
            if i==2:
                w.ingest(p,220*MS)
            w.ingest(packet(incoming=True,flags=16,ack=70000125+i),(10+i*100+t)*MS)
        r = analyze([w.snapshot(MINUTE)])['tcp']
        self.assertEqual((r['rtt_n'],r['rtt_ms'],r['jitter_ms'],r['up_ack_ms']),(2,27,14,40))
        self.assertEqual(r['up_overlap'],1)

    def test_v3_ambiguous_continuation_does_not_add_lifetime_again(self):
        w = sensor_window()
        start(w)
        a = w.snapshot(MINUTE)
        w = w.rotate(MINUTE)
        w.ingest(packet(flags=16,seq=70000124,payload=b'data'),MINUTE+MS)
        b = w.snapshot(2*MINUTE)
        for d in [a,b]:
            p = d['peers'][0]['flows'][0]['tcp_progress']
            for k in ('connection','interval','origin_ms'):
                del p[k]
        self.assertEqual(analyze([a,b])['tcp']['up_payload'],4)
        self.assertEqual(analyze([b])['totals']['excluded'],1)


class ArchiveTest(unittest.TestCase):
    def test_migration_idempotence_marks_rollover_and_clear(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)/'copy.db'
            db = history.History(p)
            w = sensor_window().snapshot(MINUTE)
            w.update(utc=time.time(),marks=[measurements.marker(k,'test',time.time()) for k in measurements.MARKS])
            db.add(w,'QA',[])
            blob = db.db.execute('select data from windows').fetchone()[0]
            with db.db:
                db.db.execute('drop trigger drop_capture')
                db.db.execute('drop table captures')
            db.close()
            for _ in range(2):
                db = history.History(p)
                run, = db.runs(1)
                self.assertEqual(run['marks'],11)
                self.assertEqual(list(db.windows(run))[0][1],w)
                self.assertEqual(db.db.execute('select data from windows').fetchone()[0],blob)
                db.close()
            db = history.History(p)
            db.clear()
            self.assertEqual(db.runs(1),[])
            self.assertEqual(db.db.execute('select count(*) from captures').fetchone()[0],0)
            db.close()

    def test_export_and_timeline(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)/'test'
            w = window()
            w['marks'] = [measurements.marker('note','Сбой видео',BASE+30)]
            a = measurements.analyze_run(dict(META,label='+test'),[w],[event(2),stats()])
            b = measurements.analyze_run(META,[window()],[])
            exports.save(p,[a,b])
            with p.open(encoding='utf-8-sig') as f:
                rows = list(csv.DictReader(f,delimiter=';'))
            self.assertEqual(len(rows),2)
            self.assertEqual(rows[0]['Метка'],"'+test")
            self.assertNotIn('Сбой видео',p.read_text(encoding='utf8'))
            exports.save(p,[a,b],True)
            raw = p.read_text(encoding='utf8')
            self.assertNotIn(SID,raw)
            self.assertEqual(json.loads(raw)['runs'][0]['marks'],w['marks'])
            self.assertIn('Сбой видео',' '.join(analysis_text.timeline(a)))
            with self.assertRaises(ValueError):
                measurements.marker('note','',BASE)
