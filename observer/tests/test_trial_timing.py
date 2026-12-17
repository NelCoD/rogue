"""Independent accounting of setup, response and actual overlapping application reads."""
import asyncio
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import trial_workload as work
from trial_report import under_load, summarize, compare, previous_for
from trial_markdown import markdown
from test_trial import run_data


def probes(reads=None):
    rows = []
    for name, at, tls, waiting in [('small', 14, .2, .1), ('bulk', 68, .15, .12),
                                   ('loaded',68.2, 1.3, .7), ('recover',108,.4,.3)]:
        request = at+.1+.01+tls
        headers = request+waiting
        stop = 72 if name == 'bulk' else headers+.005
        size = 1<<20 if name == 'bulk' else 4096
        event = dict(name=name, at=at, planned=at, stage='done', site=0, protocol='http1', sent=0, received=size,
                     completed=1, ms=(stop-at)*1000, request_at=request, headers_at=headers, end_at=stop,
                     ttfb_ms=waiting*1000, tcp_ms=10, dns_ms=100, tls_ms=tls*1000)
        if name == 'loaded' and reads is not None:
            event['bulk_read'] = dict(zip(('start','request','headers'), reads))
        rows.append(event)
    return rows


class HeaderCostTests(unittest.TestCase):
    def test_long_plan_avoids_systematic_overlap_without_relabelling_short_runs(self):
        for profile in ('short','connect'):
            self.assertEqual(work.profile_version(profile),2)
        self.assertFalse(any(j.name=='interactive' for j in work.plan('short')))
        for profile, n in [('extended',107),('max',357)]:
            jobs = work.plan(profile)
            self.assertEqual(work.profile_version(profile),3)
            self.assertEqual(len(jobs),n)
            interactive, = (j for j in jobs if j.name=='interactive')
            checks = [j.at for j in jobs if j.name in ('small','loaded','recover')]
            self.assertEqual(interactive.spacing,20)
            self.assertEqual(interactive.count,work.DURATIONS[profile]//20)
            for i in range(interactive.count):
                scheduled = interactive.at + interactive.spacing*i
                self.assertGreaterEqual(min(abs(scheduled-t) for t in checks),6.799999)
        now = summarize(dict(run_data(),profile='max',version=3,events=probes(),planned=4))
        old = dict(now,id='old',version=2,utc=now['utc']-1)
        self.assertIsNone(previous_for(now,[old]))
        self.assertIn('version',compare(now,old)['reasons'])

    def test_choice_of_control_preserves_the_original_denominator(self):
        rows = probes()
        controls = under_load(rows)['controls']
        self.assertEqual(controls['ttfb'],dict(n=1,vs_before_ms=600,vs_after_ms=400,control_shift_ms=200))
        self.assertEqual(controls['to_headers'],dict(n=1,vs_before_ms=1700,vs_after_ms=1300,control_shift_ms=400))
        rows[1]['end_at'] = 68.9
        setup = under_load(rows)
        self.assertIsNone(setup['controls']['ttfb'])
        self.assertEqual(setup['controls']['to_headers'],controls['to_headers'])
        rows[2].update(stage='dns',error='timeout')
        self.assertEqual(under_load(rows)['controls'],dict(ttfb=None,to_headers=None))

    def test_other_requests_may_overlap_both_loaded_and_control_probes(self):
        events = probes()
        request = events[2]['request_at']
        after = events[3]['request_at']
        interactive = dict(events[0],name='interactive',protocol='h2',h2_batches=[
            dict(request_at=68.2, end_at=request),dict(request_at=after, end_at=after+.02)])
        upload = dict(events[0],name='duplex',planned=68.1,request_at=request-.02,end_at=request+.1)
        additional = dict(events[0],name='parallel_loaded',planned=68.3,protocol='h2',
                          h2_batches=[dict(request_at=10,end_at=12),dict(request_at=71,end_at=72)])
        events += [interactive,upload,additional]
        result = under_load(events)
        first = result['cycles'][0]['background']
        self.assertEqual(first['duplex']['loaded'],dict(setup_ms=20,waiting_ms=100))
        self.assertEqual(first['interactive']['recover'],dict(setup_ms=0,waiting_ms=20))
        self.assertEqual(first['parallel_loaded']['loaded'],dict(setup_ms=0,waiting_ms=0))
        counts = result['background']['interactive']
        self.assertEqual(counts['small'],dict(known=1,unknown=0,setup=0,waiting=0))
        self.assertEqual(counts['loaded'],dict(known=1,unknown=0,setup=1,waiting=0))
        self.assertEqual(counts['recover'],dict(known=1,unknown=0,setup=0,waiting=1))
        self.assertEqual(result['delta_ms'],under_load(events[:4])['delta_ms'])
        self.assertIn('Другие запросы',markdown([summarize(dict(run_data(),events=events,planned=7))]))

    def test_failed_or_incomplete_tasks_are_unknown_not_idle(self):
        events = probes()
        for change in (dict(stage='dns'),dict(h2_batches=[]),dict(h2_batches=[{}]),
                       dict(h2_batches=[dict(request_at=10,end_at=9)]),
                       dict(h2_batches=[dict(request_at=10,end_at=15),dict(request_at=14,end_at=17)])):
            other = dict(events[0],name='interactive',**change)
            data = under_load(events+[other])['background']
            self.assertEqual(data['interactive']['loaded'],dict(known=0,unknown=1,setup=0,waiting=0))
        self.assertFalse(under_load(events)['background'])

    def test_setup_delay_does_not_disappear_into_ttfb(self):
        for reads in (None, (0, 1000, 1350), (50, 50, 50), (100, 100, 115), (120, 420, 420)):
            result = under_load(probes(reads))
            header = result['cycles'][0]['to_headers']
            self.assertEqual(header['phases'], dict(dns_ms=0,tcp_ms=0,tls_ms=1000,ttfb_ms=500))
            self.assertEqual(header['delta_ms'], 1500)
            self.assertEqual(header['loaded_ms'], 2110)
            self.assertEqual(header['control_ms'], 610)
            self.assertEqual(result['delta_ms']['median'],500)
            combined = result['to_headers']
            self.assertEqual(combined['delta_ms']['median'],1500)
            self.assertEqual(combined['counted'], int(bool(reads)))
            self.assertEqual(combined['receiving'], int(bool(reads and reads[2]>reads[0])))
            self.assertEqual(combined['waiting'], int(bool(reads and reads[2]>reads[1])))
            if reads:
                self.assertEqual(header['bytes_read'], dict(setup=reads[1]-reads[0], waiting=reads[2]-reads[1],
                                                            total=reads[2]-reads[0]))
            else:
                self.assertIsNone(header['bytes_read'])

    def test_only_setup_overlaps(self):
        events = probes((0, 1<<20, 1<<20))
        events[1]['end_at'] = 68.9
        result = under_load(events)
        self.assertIsNone(result['delta_ms'])
        self.assertEqual(result['to_headers']['delta_ms']['median'], 1500)
        self.assertEqual(result['to_headers']['receiving'], 1)
        self.assertIsNone(result['to_headers']['waiting_ttfb_delta_ms'])
        self.assertEqual(result['cycles'][0]['overlap'], 'none')
        events[1].update(headers_at=70.9, end_at=72)
        self.assertIsNone(under_load(events)['to_headers']['delta_ms'])

    def test_strict_overlap_has_no_arbitrary_ms_cutoff(self):
        events = probes()
        start, stop = events[2]['request_at'],events[2]['headers_at']
        for end,fraction,strict in [(start,0,False),(start+.00035,.05,False),
                                    (start+.35,50,False),(stop,100,True)]:
            events[1]['end_at'] = end
            result = under_load(events)
            self.assertEqual(result['cycles'][0]['wait_overlap_pct'],fraction)
            self.assertEqual(bool(result['full_wait_delta_ms']),strict)

    def test_running_cycle_not_counted_as_failure(self):
        run = dict(run_data(), events=probes()[:2], seconds=90, state='running')
        current = summarize(run)
        self.assertEqual(current['load']['excluded'], [])
        self.assertEqual(current['load']['considered'], 0)
        self.assertEqual(summarize(dict(run,state='partial'))['load']['excluded'][0]['cycle'],1)

    def test_automatic_comparison_separates_start_modes_and_prefers_same_context(self):
        run = dict(run_data(), events=probes(), planned=4)
        today = summarize(run)
        original = dict(today,utc=10,id='same')
        mixed = dict(today,utc=20,id='mixed',opening=dict(browser_cycle=True))
        reconnect = dict(today,utc=30,id='connect',opening={})
        changed = dict(today,utc=40,id='changed',label='other')
        earlier = [mixed,changed,original,reconnect,
                   dict(today,utc=50,id='reduced',planned=3,attempted=3),
                   dict(today,utc=60,id='missing',attempted=3)]
        self.assertEqual(previous_for(today,earlier)['id'],'same')
        self.assertEqual(previous_for(dict(today, opening={}),earlier)['id'],'connect')
        self.assertEqual(previous_for(dict(today, opening=dict(browser_cycle=True)),earlier)['id'],'mixed')
        self.assertEqual(compare(today,changed)['different_context'], ['label'])
        self.assertIsNone(previous_for(today,earlier[-2:]))

    def test_missing_and_invalid_read_counters_are_unknown(self):
        for reads in ((0, 1), (-1, 0, 1), (0, 2, 1), (0, 2, 2<<20), (0, True, 2)):
            result = under_load(probes(reads))
            self.assertEqual(result['to_headers']['counted'], 0)
            self.assertIsNone(result['cycles'][0]['to_headers']['bytes_read'])
        events = probes()
        del events[0]['tls_ms']
        self.assertIsNone(under_load(events)['to_headers']['phases']['tls_ms'])
        del events[0]['headers_at']
        self.assertIsNone(under_load(events)['to_headers']['delta_ms'])
        self.assertEqual(under_load(events)['delta_ms']['median'],500)

    def test_compare_and_render(self):
        run = dict(run_data(), events=probes((0, 600, 800)), planned=4)
        now = summarize(run)
        previous = summarize(dict(run, id='prior', events=probes()))
        comparison = compare(now,previous)
        self.assertEqual(comparison['to_headers_ms'],[1500,1500])
        self.assertEqual(comparison['load_ms'],[500,500])
        md = markdown([now], {now['id']: comparison})
        self.assertIn('Δ TLS', md)
        self.assertIn('600 | 200', md)

    def test_scheduling_is_separate_from_network_delay(self):
        run = dict(run_data(), events=probes(), planned=4)
        previous = summarize(run)
        self.assertIsNone(previous['schedule']['poll_ms'])
        self.assertIsNone(previous['schedule']['loop_peak_ms'])
        run.update(id='changed',scheduler_version=2,loop_peaks=[[0,2],[1,4],[2,6]],
                   samples=[dict(at=0,poll_ms=31),dict(at=1,poll_ms=35)])
        run['events'][1]['at'] += .010
        now = summarize(run)
        self.assertEqual(now['schedule']['poll_ms']['median'],33)
        self.assertEqual(now['schedule']['loop_peak_ms']['maximum'],6)
        self.assertEqual(now['latency'],previous['latency'])
        pair = compare(now,previous)
        self.assertEqual(pair['scheduler_versions'],[1,2])
        self.assertEqual(pair['different_context'],['scheduler'])
        self.assertEqual(pair['bulk_spacing_ms'],[200,190])
        text = markdown([now], {now['id']:pair})
        self.assertIn('Синхронизация задач',text)
        self.assertIn('Изменилось время опроса',text)
        self.assertNotIn('Отличается VPN',text)


class CountingTest(unittest.TestCase):
    def test_two_cycles_http1_accounting_without_network(self):
        class Writer:
            def write(self, data):
                pass
            async def drain(self):
                pass

        async def run():
            counts = {0: 12345}
            large = asyncio.StreamReader()
            large.feed_data(b'HTTP/1.1 200 OK\r\nContent-Length: 8192\r\n\r\n'+bytes(1000))
            now = work.now()
            bulk = work.Job(188, 'bulk', 'http1', download=8192)
            small = work.Job(188.2, 'loaded', 'http1', download=4096)
            async def resolve(*args):
                if counts.get(1):
                    large.feed_data(bytes(500))
                    await asyncio.sleep(0)
                return '192.0.2.1'
            async def fake(target, ip, job, event):
                if job.name=='bulk':
                    return await work.http1(job, event, large, Writer())
                class Body:
                    async def read(self, size):
                        large.feed_data(bytes(8192-1500))
                        await asyncio.sleep(0)
                        return b'HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\n'+bytes(4096)
                await work.http1(job,event,Body(),Writer())
            with patch.object(work,'resolve',resolve),patch.object(work,'https',fake):
                task = asyncio.create_task(work.probe(None,bulk,now,now+2,bulk_progress=counts))
                await asyncio.sleep(0)
                tiny = await work.probe(None,small,now,now+2,bulk_progress=counts)
                complete = await task
            self.assertEqual(complete['stage'],'done')
            self.assertEqual(tiny['stage'],'done')
            self.assertEqual(tiny['bulk_read'],{'start':1000, 'request':1500, 'headers':8192})
            self.assertEqual(counts, {0:12345,1:8192})
            self.assertNotIn('_bulk_progress',json.dumps([tiny,complete]))
            self.assertNotIn('12345',str(tiny['bulk_read']))
        asyncio.run(run())


if __name__ == '__main__':
    unittest.main()
