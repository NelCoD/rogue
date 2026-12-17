"""Only comparable, completed runs contribute to run-level distributions."""
from contextlib import closing, nullcontext, redirect_stdout, redirect_stderr
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import trial
from test_trial_timing import probes
from test_trial import run_data
from test_reconnect import capture
from test_ssh import sample as ssh_capture
from trial_opening import protocol
from trial_store import Trials
from trial_report import summarize, compare, previous_for, brief
from trial_series import row, aggregate, repeatability, view, ledger
from trial_markdown import publish


def sample(key='now'):
    run = dict(run_data(),id=key,planned=4,events=probes())
    return row(run,summarize(run))


class SeriesTests(unittest.TestCase):
    def test_external_protocol_separates_series_reports_and_automatic_baselines(self):
        with tempfile.TemporaryDirectory() as tmp, closing(Trials(Path(tmp)/'trial.db')) as db:
            now = run_data()['utc']
            for i, (name, data) in enumerate((('ssh-old', ssh_capture()), ('tls', capture()),
                                              ('unknown', capture(ready=5)), ('ssh-new', ssh_capture()))):
                data.update(id=name, profile='short', utc=now+i, events=probes(), planned=4)
                if i == 0:
                    data['label'] = 'another label'
                db.put(data, summarize(data))
            self.assertEqual(previous_for(summarize(data), db.list())['id'], 'ssh-old')
            old = db.get('ssh-old')[0]
            old['label'] = data['label']
            db.put(old, summarize(old))
            groups = repeatability(db)['groups']
            self.assertEqual({g['opening_protocol']: g['sessions'] for g in groups},
                             {'ssh': 2, 'tls': 1, 'unknown': 1})
            front = publish(db).read_text('utf8').split('TTFB здесь')[0]
            for name in ('ssh-new', 'tls', 'unknown'):
                self.assertIn(f'`{name}`', front)
            self.assertNotIn('`ssh-old`', front)
            self.assertIn('· SSH', front)
            self.assertIn('· TLS', front)
            self.assertEqual(protocol(dict(coverage='observed', observed=1)), 'tls')
            self.assertEqual(protocol(dict(coverage='observed', tls_observed=1, ssh_observed=1)), 'mixed')
            self.assertIsNone(protocol(None))

    def test_brief_preserves_uncertainty_and_exact_matches(self):
        run = capture()
        run['reconnect']['diagnostics'] = dict(state='not_recorded',events=[])
        summary = summarize(run)
        summary['opening']['diagnostics'] = dict(state='available',
            events=[dict(role='main',connection=1),dict(role='udp',connection=None),
                    dict(role='parallel',connection=99)])
        small = brief(summary)
        self.assertEqual(small['opening']['matched_roles'],{'main':1})
        self.assertEqual(small['opening']['sni_visible'],1)
        self.assertEqual(small['opening']['selected_tls'],{'1.3':1})
        self.assertNotIn('sni_group',json.dumps(small))
        summary['opening']['diagnostics']['events'].append(dict(role='udp',connection=1))
        self.assertFalse(brief(summary)['opening']['matched_roles'])
        sample = brief(summarize(dict(run_data(),events=probes((0,5,20)),planned=4)))
        self.assertIsNone(sample['dpi']['counts'])
        self.assertIsNone(sample['dpi']['conditional'])
        self.assertEqual(sample['load']['largest_header_delta']['bytes_read']['waiting'],15)
        interrupted = brief(summarize(dict(run,capture='sensor_lost')))
        self.assertEqual(interrupted['dpi']['quality'],'partial')
        self.assertTrue(interrupted['dpi']['partial_policies'])

    def test_brief_cli_uses_only_saved_measurements(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'trial.db'
            run = dict(run_data(),events=probes(),planned=4)
            run['events'][0].update(stage='dns',error='timeout')
            with closing(Trials(path)) as db:
                db.put(run,summarize(run))
            with (patch.object(sys,'argv',['trial.py','replay','--id',run['id'],'--brief']),
                  patch.object(trial,'Trials',side_effect=lambda:Trials(path)),
                  patch.object(trial,'discover') as discover, patch('socket.socket') as sock,
                  redirect_stdout(io.StringIO()) as stdout):
                self.assertEqual(trial.main(),0)
                result = json.loads(stdout.getvalue())
                self.assertEqual(result['failures'],{'dns':1})
                self.assertEqual(result['failure_types'],{'timeout':1})
                self.assertEqual(result['load']['excluded'],{'incomplete':1})
                self.assertNotIn('events',result)
                discover.assert_not_called()
                sock.assert_not_called()

    def test_latest_counter_run_keeps_the_packet_trial_and_ledger(self):
        with tempfile.TemporaryDirectory() as tmp, closing(Trials(Path(tmp)/'trial.db')) as db:
            base = dict(run_data(),events=probes(),planned=4)
            full = dict(base,windows=capture()['windows'],capture=None,id='full')
            latest = dict(base,id='counters',utc=base['utc']+2)
            earlier = dict(base,id='previous',utc=base['utc']-2)
            for item in (earlier,full,latest):
                db.put(item,summarize(item))
            summary = repeatability(db)
            sessions = summary['sessions']
            self.assertIsNone(sessions[0]['packet_counts'])
            self.assertGreater(sessions[1]['packet_counts']['packets'],0)
            self.assertIsNone(sessions[2]['packet_counts'])
            journal = '\n'.join(ledger(summary))
            self.assertIn('счётчики | — |',journal)
            self.assertIn('пакеты v',journal)
            self.assertTrue(all(x['id'] in journal for x in sessions))
            self.assertEqual(previous_for(summarize(latest),db.list())['id'],'previous')
            text = publish(db).read_text('utf8')
            front = text.split('TTFB здесь')[0]
            self.assertIn('`full`',front)
            self.assertIn('`counters`',front)
            self.assertNotIn('`previous`',front)
            self.assertIn(journal,text)

    def test_worker_must_have_released_lock_before_marking_interruption(self):
        with (tempfile.TemporaryDirectory() as tmp, closing(Trials(Path(tmp)/'trial.db')) as db,
              patch.object(sys,'platform','win32'), patch.object(trial,'discover') as discover,
              patch.object(trial.betty,'reconnect') as reconnect):
            for state in ('running','reconnecting'):
                data = dict(run_data(),state=state,capture=None,seconds=12)
                if state=='reconnecting':
                    data.update(reconnect={})
                saved = summarize(data)
                db.put(data,saved)
                with patch.object(trial,'exclusive',side_effect=ValueError('busy')):
                    self.assertIs(trial.current_snapshot(db,data),data)
                    self.assertEqual(trial.list_row(db,saved)['state'],state)
                with patch.object(trial,'exclusive',return_value=nullcontext()):
                    current = trial.current_snapshot(db,data)
                    self.assertEqual(current['state'],'partial')
                    self.assertEqual(current['stop_reason'],'worker_lost')
                    self.assertEqual(trial.list_row(db,saved)['state'],'partial')
                    self.assertIn('check',' '.join(summarize(current)['conclusions']))
                    self.assertEqual(db.get()[0]['state'],state)
                    final = run_data()
                    db.put(final,summarize(final))
                    self.assertEqual(trial.current_snapshot(db,data),final)
                    self.assertEqual(trial.list_row(db,saved)['state'],'complete')
            reconnect.assert_not_called()
            discover.assert_not_called()

    def test_publication_error_after_final_commit_preserves_result(self):
        trial.prepare_reports()
        for module in ('trial_series','trial_browser','trial_audit','trial_calibration','trial_validation'):
            self.assertIn(module,sys.modules)
        with tempfile.TemporaryDirectory() as tmp, closing(Trials(Path(tmp)/'trial.db')) as db:
            data = dict(run_data(), events=probes(), planned=4)
            saved = summarize(data)
            db.put(data,saved)
            for failure in (TypeError, ValueError, OSError, RuntimeError):
                result = saved.copy()
                with (patch.object(trial,'publish',side_effect=failure('private.example')),
                      redirect_stderr(io.StringIO()) as err):
                    trial.publish_saved(db,result)
                self.assertEqual(result.pop('report_error'), failure.__name__)
                self.assertEqual(result,saved)
                self.assertIn(data['id'],err.getvalue())
                self.assertNotIn('private.example',err.getvalue())
                self.assertEqual(db.get()[1],saved)
            self.assertIn(data['id'],publish(db).read_text('utf8'))

    def test_group_integrity_and_partial_sessions(self):
        base = sample()
        rows = [base,dict(base,id='bad',ttfb_ms=10000,state='partial',comparable=False),
                dict(base,id='changed',ttfb_ms=0,errors={'dns':1},ok=3)]
        groups = aggregate(rows)
        self.assertEqual(len(groups),1)
        group = groups[0]
        self.assertEqual(group['successful'],7)
        self.assertEqual(group['tasks'],8)
        self.assertEqual(group['errors'],{'dns':1})
        self.assertEqual(group['usable'],2)
        self.assertEqual(group['sessions'],3)
        self.assertEqual(group['distributions']['ttfb_ms']['median'],base['ttfb_ms']/2)
        self.assertEqual(group['distributions']['ttfb_ms']['n'],2)
        self.assertIsNone(group['distributions']['receiving_delta_ms'])
        self.assertIn('2/3', '\n'.join(view(dict(groups=groups))))
        for changed in (dict(profile='max'),dict(vpn='other'),dict(mode='reconnect'),dict(label='B'),
                        dict(capture='partial'),dict(version=45),dict(planned=1),dict(scheduler=2)):
            self.assertEqual(len(aggregate(rows+[dict(base,id='different',**changed)])),2)

    def test_reads_during_setup_alone_do_not_count_toward_waiting(self):
        sessions = []
        for n, reads in enumerate((None,(1,1,1),(0,10,10),(0,1,3))):
            run = dict(run_data(),id=str(n),events=probes(reads),planned=4)
            sessions.append(row(run,summarize(run)))
        group, = aggregate(sessions)
        self.assertEqual((group['counted'],group['receiving'],group['waiting']),(3,2,1))
        d = group['distributions']
        self.assertEqual(d['load_ms']['n'],4)
        self.assertEqual(d['receiving_delta_ms']['n'],2)
        self.assertEqual(d['waiting_ttfb_delta_ms']['n'],1)
        self.assertEqual(d['waiting_ttfb_delta_ms']['median'],500)

    def test_different_sensors_block_outer_comparison_only(self):
        ref = dict(capture(),id='older')
        case = dict(capture(),id='new')
        ref['windows'][0]['sensor_version'] = 5
        case['windows'][0]['sensor_version'] = 6
        pair = compare(summarize(case),summarize(ref))
        self.assertTrue(pair['comparable'])
        self.assertFalse(pair['outer_available'])
        self.assertEqual(pair['sensor_versions'],[5,6])
        self.assertEqual(pair['outer_reasons'],['sensor_version'])
        for key in ('opening_tcp','outer_resets','outer_ack_delta_ms','shapes'):
            self.assertNotIn(key,pair)
        ref['windows'][0]['sensor_version'] = 6
        self.assertTrue(compare(summarize(case),summarize(ref))['outer_available'])
        for key in ('offloaded','unknown_length'):
            ref['windows'][0][key] = 1
            result = compare(summarize(case),summarize(ref))
            self.assertTrue(result['comparable'])
            self.assertFalse(result['outer_available'])
            self.assertEqual(result['outer_reasons'],['segmentation'])
            ref['windows'][0][key] = 0

    def test_quality_recomputed_even_with_an_old_summary(self):
        run = capture()
        saved = summarize(run)
        self.assertEqual(row(run,saved)['capture'],'local')
        run['capture'] = 'sensor_lost'
        self.assertEqual(row(run,saved)['capture'],'partial')
        run['windows'].clear()
        self.assertEqual(row(run,saved)['capture'],'unavailable')
        run['capture'] = 'counters_requested'
        self.assertEqual(row(run,saved)['capture'],'counters')

    def test_cli_and_document_use_complete_runs_only_for_statistics(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'test.db'
            with closing(Trials(path)) as db:
                base = dict(run_data(),events=probes(),planned=4)
                for i,state in enumerate(('complete','complete','partial','running','failed')):
                    run = dict(base, state=state,id='case'+str(i),utc=base['utc']+i)
                    db.put(run,summarize(run))
                other = capture()
                db.put(other,summarize(other))
                result = repeatability(db)
                self.assertEqual(len(result['sessions']),4)
                self.assertEqual(result['groups'][0]['usable'],2)
                text = publish(db).read_text('utf8')
                self.assertIn('Повторяемость нагрузки',text)
                self.assertIn('относительно предыдущего замера',text)
                self.assertIn('case4',text)
                self.assertNotIn('case3',text)
                settled = publish(db,worker_idle=True).read_text('utf8')
                self.assertIn('case3',settled)
                self.assertIn('worker_lost',settled)
                self.assertEqual(db.get('case3')[0]['state'],'running')
            with (patch.object(sys,'argv',['trial.py','repeatability','--json']),
                  patch.object(trial,'Trials',side_effect=lambda:Trials(path)),
                  patch.object(sys,'platform','win32'),
                  patch.object(trial,'exclusive',side_effect=ValueError('busy')),
                  patch.object(trial,'discover') as discover, patch('socket.socket') as sock,
                  redirect_stdout(io.StringIO()) as stdout):
                self.assertEqual(trial.main(),0)
                self.assertEqual(json.loads(stdout.getvalue()),result)
                discover.assert_not_called()
                sock.assert_not_called()
            with (patch.object(sys,'argv',['trial.py','repeatability','--json']),
                  patch.object(trial,'Trials',side_effect=lambda:Trials(path)),
                  patch.object(sys,'platform','win32'),
                  patch.object(trial,'exclusive',return_value=nullcontext()),
                  redirect_stdout(io.StringIO()) as stdout):
                self.assertEqual(trial.main(),0)
                closed = json.loads(stdout.getvalue())
                lost, = [s for s in closed['sessions'] if s['id']=='case3']
                self.assertEqual(lost['state'],'partial')
                self.assertEqual(lost['stop_reason'],'worker_lost')
                self.assertEqual(closed['groups'][0]['usable'],2)
                self.assertEqual(closed['groups'][0]['sessions'],5)


if __name__ == '__main__':
    unittest.main()
