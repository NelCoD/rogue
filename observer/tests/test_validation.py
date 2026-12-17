"""Protocol invariants. No live service or packet capture required."""
from contextlib import nullcontext, redirect_stdout
from copy import deepcopy
from dataclasses import asdict, replace
import io
import json
from pathlib import Path
import random
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import trial_browser
import trial
import trial_calibration
import trial_validation as report
from sensor import SENSOR_VERSION
from test_trial_diagnostics import sample
from traffic_detection.calibration import (TUNNEL, WEB, UNKNOWN, WIDTHS, qualified, scores, predict,
                                           signature, stored_profile, check_prefixes)
from traffic_detection.validation import (Observation, admission, feature_sensitivity, nearest_by_group,
                                          leave_session_out, outgoing_repeats,
                                          predictions, report_split, score, sizes_only, time_only,
                                          unseen_domains, validate, without_time)
from trial_capture import ControlCapture
from trial_store import RETENTION, Trials


def packets(seed=0, size=48):
    return [dict(tcp_flags={'syn': i < 2, 'ack': i != 0},
                 direction=('client_to_server', 'server_to_client')[i%2],
                 ip_bytes=size + (i*3+seed)%20,
                 capture_elapsed_ns=i*(1_000_000 + seed*1000)) for i in range(32)]


def cohort(i):
    name = 'group'+str(i)
    return [Observation(name, name, source, resource, label,
                        {n: qualified(packets(i, size), n)[0] for n in WIDTHS})
            for label, size, source, resource in ((TUNNEL, 1400, 'main', 'betty'), (WEB, 54, 'edge', 'page'))]


class InboundTests(unittest.TestCase):
    def test_two_parsed_messages_are_not_always_a_valid_hello_pair(self):
        from trial_report import brief, summarize
        summary = summarize(sample())
        opening = summary['opening']
        opening['diagnostics'] = dict(state='not_recorded',events=[])
        original = opening['connections'][0]
        self.assertTrue(original['complete'])
        opening['connections'].append(dict(original,connection=2,version_conflict=True,complete=False))
        opening['connections'].append(dict(original,connection=3,reply_ms=None,complete=False))
        cycle = dict(id='test',utc=1700000000,sites=[],guard='closed',route_verified=True,restored=True)
        trace = [dict(connection=1,reasons=[],role='main')]
        evidence = report.cycle_summary(cycle,opening,trace,None)
        w = dict(series=[evidence],admission=admission([]))
        for result in (brief(summary)['opening'], report.evidence(w)):
            self.assertEqual(result['parsed_hello_pairs'],3)
            self.assertEqual(result['hello_pairs'],1)
            self.assertEqual(result['version_conflicts'],1)
        self.assertEqual(report.evidence(w)['matched'],0)
        self.assertTrue(all(f['role'] is None for f in evidence['links']))

    def example(self, n, *, repeat=False):
        from test_tspu import window
        from test_tls_repetitions import connect, segment, CLIENT, SERVER, MS
        w = window(tcp_port=4433)
        connect(w)
        w.ingest(segment(100,payload=CLIENT),2*MS)
        w.ingest(segment(100,True,payload=SERVER),3*MS)
        pos = len(SERVER)
        for i in range(n-1):
            payload = bytes(15+i)
            w.ingest(segment(100,True,pos=pos,payload=payload), (2*i+4)*MS)
            pos += len(payload)
            w.ingest(segment(100, True,pos=pos), (2*i+5)*MS)  # pure ACK
        if repeat:
            w.ingest(segment(100,True,pos=0,payload=SERVER),500*MS)
        return w.snapshot(5000*MS, boundary='opening')

    def test_strictly_more_than_threshold_excluding_acks_and_repeats(self):
        links = []
        for n in (8,9,25,26):
            inbound = report.inbound_prefix(self.example(n),1)
            self.assertEqual(inbound,dict(count=n, limited=False, reason=None))
            links.append(dict(inbound=inbound))
        total = report.segment_totals(links)
        self.assertEqual(total['above'],{'8':3,'25':1})
        duplicate = report.inbound_prefix(self.example(26,repeat=True),1)
        self.assertIsNone(duplicate['count'])
        self.assertEqual(duplicate['reason'],'overlap_or_unknown')
        self.assertEqual(report.segment_totals([*links,dict(inbound=duplicate)])['eligible'],4)

    def test_bounded_sample_does_not_extrapolate_or_include_another_connection(self):
        win = self.example(120)
        counted = report.inbound_prefix(win,1)
        self.assertEqual(counted,dict(count=47, limited=True, reason=None))
        self.assertIsNone(report.inbound_prefix(win,2)['count'])
        for change in (dict(missed=1),dict(offloaded=1),dict(unknown_length=1),dict(adapter='virtual'),
                       dict(boundary='later'),dict(sensor_version=-1),dict(failed=True)):
            self.assertIsNone(report.inbound_prefix(dict(win,**change),1)['count'])
        win['peers'][0]['packets'][3]['tcp_payload_bytes'] = 99999
        self.assertEqual(report.inbound_prefix(win,1)['reason'],'length')

    def test_incomplete_measurement_is_not_evidence_for_a_threshold(self):
        for key in ('continued','approximate'):
            win = self.example(25)
            win['peers'][0]['flows'][0]['tcp_progress'][key] = True
            self.assertIsNone(report.inbound_prefix(win,1)['count'])
        win = self.example(25)
        progress = win['peers'][0]['flows'][0]['tcp_progress']['progress']
        progress[1]['unique'] -= 1
        self.assertEqual(report.inbound_prefix(win,1)['reason'],'length')
        progress[1] = None
        self.assertIsNone(report.inbound_prefix(win,1)['count'])


class WidthTests(unittest.TestCase):
    def test_feature_store_rejects_nonfinite_malformed_and_wrong_width(self):
        for n in WIDTHS:
            p = cohort(2)[0].shapes[n]
            row = json.loads(json.dumps(asdict(p)))
            self.assertEqual(signature(stored_profile(row, n)), signature(p))
            for bad in (dict(times=[0, float('nan')]), dict(times=[3, 1]), dict(times=[False,0]),
                        dict(times=[0, float('inf')]), dict(directions=[.5, 1, True]),
                        dict(directions=[.5, 2, n/32]), dict(sizes=[]), dict(sizes=[1,2]),
                        dict(sizes=[[[5,5], 5], [[6,6], 6]]), dict(sizes=None), dict(unexpected=True)):
                with self.assertRaises(ValueError):
                    stored_profile({**row, **bad}, n)
            with self.assertRaises(ValueError):
                stored_profile(row, 32 if n<32 else 16)

    def test_strict_window_and_next_packet_independence(self):
        raw = packets()
        for bad in (0, 7, 9, 15, 23, 31, 33, 8.0, False, None):
            with self.assertRaises(ValueError):
                qualified(raw, bad)
        for n in WIDTHS:
            self.assertEqual(qualified(raw[:n-1], n), (None, 'short'))
            self.assertEqual(qualified(raw, n), qualified(raw[:n], n))
            self.assertEqual(qualified(raw, n)[0].directions[2], n / 32)
        raw[16]['ip_bytes'] = 1501
        self.assertEqual(qualified(raw, 16)[1], None)
        self.assertEqual(qualified(raw, 24)[1], 'oversize')
        raw[1]['tcp_flags'] = {'ack': True}
        self.assertEqual(qualified(raw, 8)[1], 'opening')
        raw = packets()
        raw[-1]['capture_elapsed_ns'] = 5_000_000_000
        self.assertEqual(qualified(raw)[1], None)
        raw[-1]['capture_elapsed_ns'] += 1
        self.assertEqual(qualified(raw)[1], 'slow_window')
        self.assertEqual(qualified(raw, 24)[1], None)

    def test_prefix_constraints_on_realizable_tcp_sequences(self):
        rng = random.Random(1729)
        # Include patterns where the first usable width is greater than 8.
        for i in range(500):
            seq = packets(i)
            for j, packet in enumerate(seq[2:]):
                packet['direction'] = ('client_to_server' if j < i%22 or rng.randrange(2)
                                       else 'server_to_client')
            windows = {n:s for n in WIDTHS if (s := qualified(seq,n)[0]) is not None}
            restored = {n:stored_profile(json.loads(json.dumps(asdict(p))),n) for n,p in windows.items()}
            check_prefixes(restored)

    def test_impossible_nested_windows(self):
        shapes = cohort(1)[1].shapes
        other = cohort(2)[1].shapes
        p, q = shapes[8], shapes[16]
        for bad in ({8:p, 16:other[16]}, {8:p, 24:shapes[24]},
                    {8:p, 16:replace(q,times=(0,0))},
                    {8:p, 16:replace(q,directions=(.5, 6/15, .5))},
                    {8:p, 16:replace(q,directions=(.5, 7/15, .5))},
                    {8:replace(p,directions=(.25,1,.25))}):
            with self.assertRaises(ValueError):
                check_prefixes(bad)
        for bad in (replace(p,times=(1,1)),
                    replace(p,sizes=((p.sizes[0][0],5),p.sizes[1]))):
            with self.assertRaises(ValueError):
                stored_profile(asdict(bad),8)

    def test_short_control_has_independent_features_and_privacy(self):
        win = sample()['windows'][0]
        peer = win['peers'][0]
        peer['packets'] = peer['packets'][:20]
        prefix = []
        site, legacy = trial_browser.inspect_site('page', {'edge': {41234}},
                                                  ControlCapture([win], {1: 41234}), prefixes=prefix)
        self.assertEqual(legacy, {'edge': []})
        self.assertEqual(site['tcp'][0]['widths'], [8,16])
        self.assertEqual(site['tcp'][0]['reasons'], ['short'])
        self.assertEqual(set(prefix[0]), {'browser','resource','connection','shapes'})
        self.assertEqual(set(prefix[0]['shapes']), {'8','16'})
        for n, shape in prefix[0]['shapes'].items():
            self.assertEqual(shape, qualified(peer['packets'], int(n))[0])
        for owner, reason in (({}, None), ({'edge': {41234}}, 'capture'),
                              ({'chrome':{41234}, 'edge':{41234}}, None)):
            blocked = []
            site, _ = trial_browser.inspect_site('page', owner, ControlCapture([win], {1:41234}),
                                                  exclude=reason, prefixes=blocked)
            self.assertFalse(blocked)
            self.assertFalse(site['tcp'][0]['widths'])


class NestedTests(unittest.TestCase):
    def test_control_alerts_count_browsers_and_sessions_only_once(self):
        x,y = cohort(0)
        c = replace(y,source='chrome')
        other = cohort(1)[1]
        web = [c,c,y,other,replace(other,resource='small'),replace(c,resource='small',shapes={})]
        alarms = [dict(verdict=TUNNEL,stable_verdict=verdict) for verdict in (UNKNOWN,UNKNOWN,TUNNEL,TUNNEL)]
        alarms.append(dict(verdict=UNKNOWN,stable_verdict=UNKNOWN))
        with patch('trial_shapes.decisions',side_effect=[(v,None,None) for v in alarms]):
            data = report.browser_alerts([x,*web])
        self.assertEqual(data['page']['browsers'],dict(chrome=dict(eligible=2,fp=2),edge=dict(eligible=2,fp=2)))
        self.assertEqual(data['page']['fp'],4)
        self.assertEqual(data['page']['unstable'],2)
        self.assertEqual(data['page']['alerted'],2)
        self.assertEqual(data['page']['both_alerted'],1)
        self.assertEqual(data['page']['paired'],1)
        self.assertEqual(data['small']['total'],2)
        self.assertEqual(data['small']['eligible'],1)
        self.assertEqual(data['small']['paired'],0)
        self.assertEqual(data['small']['fp'],0)

    def test_repeated_outgoing_lengths_are_not_a_session_split(self):
        x,y = cohort(0)
        a = replace(x,project='a')
        b = replace(y,project='b')
        c = replace(x,project='c')
        d = replace(cohort(4)[0],project='d')
        four = x.shapes[8]
        three = replace(four,sizes=((four.sizes[0][0][:3],0),four.sizes[1]))
        e = replace(x,project='e',shapes={8:three})
        # A and B share one key, B and C another. D repeats only within D.
        rows = [a,replace(a,project='b'),b,replace(b,project='c'),d,d,e]
        data = outgoing_repeats(rows,8)
        self.assertEqual((data['groups'],data['components'],data['largest']),(4,2,3))
        self.assertEqual(data['membership'],dict(unseen=2,same_only=4,other_only=0,both=0,incomplete=1))
        other = replace(c,truth=WEB)
        data = outgoing_repeats([a,other,replace(a,project='x')],8)
        self.assertEqual(data['membership']['both'],2)
        self.assertEqual(data['membership']['other_only'],1)
        self.assertEqual(data['components'],1)
        self.assertEqual(outgoing_repeats([],8)['largest'],0)

    def test_every_fold_matches_the_slow_nested_calculation(self):
        rows = sum((cohort(i) for i in range(6)),[])
        rows += [replace(rows[0],shapes={}),replace(rows[1],shapes={8:cohort(10)[1].shapes[8]})]
        # A mislabeled observation exercises a real error, rather than only clear cases.
        rows.append(replace(cohort(11)[0],project='group4',fold='group4',truth=WEB))
        for width in WIDTHS:
            data = leave_session_out(rows,width)
            self.assertEqual(data['status'],'experimental')
            self.assertEqual(len(data['folds']),6)
            counts = {k:[] for k in ('candidate','stable')}
            for name, result in data['folds'].items():
                train = [r for r in rows if r.project!=name]
                test = [r for r in rows if r.project==name]
                direct = validate(train,test,width,strata=False)
                self.assertEqual(result['config'],direct['config'])
                for kind in counts:
                    counts[kind].append(direct['rules'][kind])
                self.assertEqual(result['candidate']['fp'],direct['rules']['candidate']['fp'])
            for kind, samples in counts.items():
                for key in ('tp','tn','fp','fn','uncertain_web','uncertain_tunnel'):
                    self.assertEqual(data['rules'][kind][key],sum(m[key] for m in samples))
            overall = data['including_excluded']
            self.assertEqual(overall['tunnel']+overall['web'],len(rows))
            self.assertNotIn('wilson95_pct',overall['web_projects_alerted'])
            self.assertEqual(data['excluded'],1 if width==8 else 2)
            self.assertEqual(data,leave_session_out(list(reversed(rows)),width))

    def test_held_out_truth_and_features_cannot_tune_their_own_fold(self):
        rows = sum((cohort(i) for i in range(5)),[])
        current = cohort(7)
        trial = leave_session_out(rows+current,16)
        flipped = [replace(row,truth=TUNNEL if row.truth==WEB else WEB) for row in current]
        again = leave_session_out(rows+flipped,16)
        before, after = [item['folds']['group7'] for item in (trial,again)]
        self.assertEqual(before['config'],after['config'])
        self.assertEqual((after['candidate']['fp'],after['candidate']['fn']),(1,1))
        distant = [replace(x,shapes=cohort(18)[i].shapes) for i,x in enumerate(current)]
        self.assertEqual(before['config'],leave_session_out(rows+distant,16)['folds']['group7']['config'])

    def test_overlap_small_groups_and_other_fold_conventions(self):
        rows = sum((cohort(i) for i in range(4)),[])
        self.assertEqual(leave_session_out(rows[:-1],8)['status'],'insufficient')
        self.assertEqual(leave_session_out(rows,8)['status'],'experimental')
        duplicate = replace(rows[0],project='duplicate',fold='duplicate')
        rejected = leave_session_out(rows+[duplicate],8)
        self.assertEqual(rejected['status'],'overlap')
        self.assertIsNone(rejected['rules'])
        self.assertFalse(rejected['folds'])
        with self.assertRaises(ValueError):
            leave_session_out(rows+[replace(rows[0],fold='mixed')],8)
        with self.assertRaises(ValueError):
            leave_session_out(rows,7)


class GroupTests(unittest.TestCase):
    def setUp(self):
        self.train = sum((cohort(i) for i in range(5)), [])
        self.test = cohort(7)

    def test_split_isolation_and_leak_detection(self):
        v = validate(self.train, self.test, 16)
        self.assertEqual(v['status'], 'experimental')
        self.assertEqual(v['config']['candidates'], 36)
        self.assertEqual(v['rules']['candidate']['coverage_pct'], 100)
        changed = [replace(row, truth=WEB if row.truth == TUNNEL else TUNNEL) for row in self.test]
        other = validate(self.train, changed, 16)
        self.assertEqual(other['config'], v['config'])
        self.assertEqual(other['rules']['candidate']['fp'], 1)
        self.assertEqual(other['rules']['candidate']['fn'], 1)
        with self.assertRaises(ValueError):
            validate(self.train, self.test + self.train[:1], 16)
        duplicate = replace(self.test[0], shapes=self.train[0].shapes)
        self.assertEqual(validate(self.train, self.test+[duplicate], 16)['status'], 'overlap')
        self.assertEqual(validate(self.train[:4], self.test, 16)['status'], 'insufficient')

    def test_same_support_per_common_comparison_and_coverage(self):
        few = replace(self.test[1], shapes={8: cohort(11)[1].shapes[8]})
        train = self.train + [replace(few, project='x', fold='x')]
        few = replace(few, shapes={8: cohort(12)[1].shapes[8]})
        report = report_split(train, self.test+[few])
        self.assertEqual(report['all']['8']['test']['n'], 3)
        self.assertEqual(report['all']['32']['test']['n'], 2)
        self.assertEqual(report['all']['32']['including_excluded']['coverage_pct'], 66.67)
        self.assertEqual(report['all']['32']['including_excluded']['uncertain_web'], 1)
        self.assertEqual(admission(self.test+[few])['widths']['32']['web_pct'], 50)
        for item in report['common'].values():
            self.assertEqual(item['test']['n'], 2)
            self.assertEqual(item['train']['n'], 10)

    def test_domain_removed_before_fitting_and_denominator_includes_short(self):
        alt = [replace(cohort(i)[1], source='chrome', resource='small') for i in range(10,15)]
        test = [self.test[1], replace(self.test[1], shapes={})]
        result = unseen_domains(self.train + alt, test)
        edge = result['source']['edge']['16']
        self.assertEqual(edge, result['resource']['page']['16'])
        self.assertEqual(edge['config']['train'], 10)
        self.assertEqual(edge['correct'], 1)
        self.assertEqual(edge['total'], 2)
        self.assertEqual(edge['excluded'], 1)
        self.assertEqual(edge['errors'] + edge['uncertain'], 0)
        missing = unseen_domains(self.train, test)
        self.assertEqual(missing['resource']['page']['32']['status'], 'insufficient')
        # A training row identical to the held-out TCP is permitted only
        # when removal of that domain has already excluded the row.
        trap = replace(test[0], project='trap', fold='trap', resource='rfc')
        overlap = unseen_domains(self.train+alt+[trap], test)
        self.assertEqual(overlap['resource']['page']['8']['status'], 'overlap')
        self.assertEqual(overlap['source']['edge']['8'], result['source']['edge']['8'])

    def test_no_decision_and_unbalanced_sessions(self):
        a,b = self.test
        s = score([(a, UNKNOWN), (b, UNKNOWN)])
        self.assertIsNone(s['accuracy_decided_pct'])
        self.assertEqual(s['missed_tunnel_pct'], 100)
        self.assertEqual(s['tunnel_projects_missed']['count'], 1)
        self.assertEqual(s['web_projects_alerted']['wilson95_pct'], [0.0, 79.35])
        s = score([(a, TUNNEL)]*50 + [(b, WEB), (self.train[0], WEB)])
        self.assertEqual(s['balanced_utility'], .5)

    def test_feature_repeats_block_only_the_affected_diagnostic(self):
        x = self.train[0]
        row = replace(self.test[0], shapes={n: replace(shape, sizes=x.shapes[n].sizes)
                                           for n, shape in self.test[0].shapes.items()})
        tests = [row,self.test[1]]
        result = feature_sensitivity(self.train, tests)
        for n in WIDTHS:
            data = result[str(n)]['variants']
            self.assertEqual(data['all']['status'], 'experimental')
            self.assertEqual(data['all']['repeated'], 0)
            for name in ('up_first4','down_first4','no_time'):
                self.assertEqual(data[name]['repeated'], 1)
                self.assertEqual(data[name]['membership'],dict(same_only=1,other_only=0,both=0,unseen=1))
                self.assertEqual(data[name]['status'], 'overlap')
                self.assertNotIn('tp', data[name])
            self.assertEqual(data['time_only']['repeated'], 0)
            self.assertEqual(data['time_only']['status'], 'experimental')
            self.assertEqual(sizes_only(0)(x.shapes[n], row.shapes[n])[0], 0)
            self.assertEqual(without_time(x.shapes[n], row.shapes[n])[0], 0)
            self.assertGreater(time_only(x.shapes[n], row.shapes[n])[0], 0)
            self.assertEqual(data['all']['config'], validate(self.train, tests, n)['config'])
        other = replace(row, project='new', fold='new')
        data = feature_sensitivity(self.train+[other], cohort(11))['8']['variants']['up_first4']
        self.assertEqual(data['training_collisions'], 1)
        self.assertEqual(data['status'], 'overlap')

    def test_exact_repeats_are_not_automatically_class_specific(self):
        from traffic_detection.validation import overlap_classes
        x, y = self.train[:2]
        other = replace(x,truth=WEB)
        key = lambda shape: tuple(shape.sizes[0][0])
        result = overlap_classes([x,other,y], [x,other,y,replace(y,truth=TUNNEL),self.test[0]], 8,key)
        self.assertEqual(result['repeated'],4)
        self.assertEqual(result['membership'], dict(both=2,same_only=1,other_only=1,unseen=1))

    def test_sensitivity_uses_exactly_four_sizes_in_both_directions(self):
        raw = packets()
        raw[6]['direction'] = raw[7]['direction']
        p = qualified(raw, 8)[0]
        with self.assertRaises(ValueError):
            sizes_only(0)(p,p)
        row = replace(self.test[1], shapes={8:p})
        d = feature_sensitivity(self.train, [self.test[0], row])
        self.assertEqual(d['8']['testing']['n'], 1)
        self.assertEqual(d['8']['variants']['all']['status'], 'insufficient')

    def test_exclusion_matches_brute_force_for_mixed_groups(self):
        rng = random.Random(137)
        for n in WIDTHS:
            bank = [row.example(n) for row in self.train]
            for i in range(12):
                rng.shuffle(bank)
                shape = qualified(packets(i, rng.randint(55,1400)), n)[0]
                cfg = dict(limit=.18, margin=.8)
                direct = scores(shape, bank)
                best, alternates = nearest_by_group(shape, bank)
                self.assertEqual(best, direct)
                brute = [scores(shape, [x for x in bank if x.project != group])
                         for group in {x.project for x in bank}]
                self.assertEqual(set([best, *alternates]), set([direct, *brute]))
                expected = {predict(pair, **cfg) for pair in [direct, *brute]}
                result = predictions(replace(bank[0], shape=shape), bank, cfg)
                self.assertEqual(result['stable'], expected.pop() if len(expected)==1 else UNKNOWN)


class PersistenceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = Trials(Path(tmp.name)/'trials.db')
        self.addCleanup(self.store.close)

    def test_retention_and_atomicity(self):
        row = dict(id='123', utc=time.time(), combined=True, disconnect_attempted=True, sites=[{}])
        prefixes = [dict(resource='page', browser='edge', connection=1, shapes=cohort(0)[1].shapes)]
        self.store.save_cycle(row, prefixes=prefixes)
        key, utc, sensor, samples = next(self.store.prefix_records())
        self.assertEqual((key, utc, sensor), ('123', row['utc'], SENSOR_VERSION))
        self.assertEqual(list(samples[0]['shapes']), list(WIDTHS))
        self.store.save_cycle(dict(row, state='complete'))
        self.assertEqual(len(list(self.store.prefix_records())), 1)
        with self.assertRaises(ValueError):
            self.store.save_cycle(dict(row, id='invalid'), samples={'chrome': [cohort(2)[1].shapes[32]]},
                                  prefixes=[{'nonfinite': float('nan')}])
        self.assertFalse(list(self.store.control_records()))
        with patch('trial_store.time.time', return_value=utc+RETENTION+10):
            self.store.prune()
        self.assertFalse(list(self.store.prefix_records()))
        self.assertFalse(list(self.store.cycles()))

    def test_feature_store_rejects_stray_identifiers_before_commit(self):
        row = dict(id='safe', utc=time.time(), combined=True, disconnect_attempted=True, sites=[{}])
        prefix = dict(resource='page', browser='edge', connection=1, shapes=cohort(0)[1].shapes)
        for invalid in ([dict(prefix, port=49123)], [dict(prefix, resource='private.example')],
                        [dict(prefix, connection=False)], [prefix, dict(prefix, browser='chrome')],
                        [dict(prefix, shapes={'16':cohort(0)[1].shapes[8]})],
                        [dict(prefix, shapes={**prefix['shapes'],8:cohort(1)[1].shapes[8]})]):
            with self.assertRaises(ValueError):
                self.store.save_cycle(row, prefixes=invalid)
            self.assertFalse(list(self.store.prefix_records()))
            self.assertFalse(list(self.store.cycles()))
        self.store.save_cycle(row, prefixes=[prefix])
        self.store.db.execute("UPDATE browser_prefixes SET sensor=-1, samples='invalid'")
        self.assertEqual(report.local(self.store)['excluded'], {'sensor':1})

    def test_expiry_uses_one_cutoff_for_all_tables(self):
        cutoff = time.time()
        row = dict(id='123', utc=cutoff, combined=True, disconnect_attempted=True, sites=[{}])
        self.store.save_cycle(row, prefixes=[])
        with patch('trial_store.time.time', side_effect=[cutoff+RETENTION]) as clock:
            self.store.prune()
            clock.assert_called_once()
        self.assertEqual(len(list(self.store.cycles())), 1)
        self.assertEqual(len(list(self.store.prefix_records())), 1)

    def test_self_check_rejects_disagreement(self):
        lab = deepcopy(trial_calibration.lab())
        self.assertEqual(report.check_lab(lab)['samples'], 475)
        lab['repeat']['rules']['candidate']['tp'] += 1
        with self.assertRaisesRegex(ValueError, 'результаты'):
            report.check_lab(lab)

    def test_offline_cli_brief_keeps_full_report_without_opening_network(self):
        path = self.store.validation_path
        with (patch.object(sys, 'argv', ['trial.py','validate','--brief']),
              patch.object(trial, 'Trials', return_value=self.store),
              patch.object(trial, 'exclusive', return_value=nullcontext()),
              patch.object(trial, 'discover') as discover, patch('trial_browser_cycle.run') as cycle,
              patch('socket.socket') as sock, patch('socket.getaddrinfo') as lookup,
              redirect_stdout(io.StringIO()) as stdout):
            self.assertEqual(trial.main(), 0)
            for fn in (discover, cycle, sock, lookup):
                fn.assert_not_called()
        data = json.loads(stdout.getvalue())
        self.assertEqual(data['holdout']['all']['16']['status'], 'insufficient')
        self.assertNotIn('series', stdout.getvalue())
        self.assertIsNone(data['temporal'])
        self.assertIn('Стенд Linux', path.read_text('utf8'))

    def test_brief_matrices_match_reports(self):
        rows = sum((cohort(i) for i in range(6)), [])
        pairs = [('group'+str(i), i) for i in range(6)]
        with patch.object(report, 'combined_rows', return_value=(rows, pairs, {})):
            data = report.publish(self.store)
        summary = report.brief(data)
        self.assertLess(len(json.dumps(summary)), 12000)
        self.assertEqual(summary['temporal']['all']['16']['tp'], 2)
        self.assertEqual(summary['temporal']['all']['8']['coverage_all_pct'], 100)
        self.assertEqual(summary['temporal']['common']['8']['alarm_groups']['n'], 2)
        self.assertEqual(summary['leave_session_out']['8']['groups'],6)
        self.assertEqual(summary['leave_session_out']['8']['correct'],12)
        self.assertEqual(summary['browser_alerts']['page']['eligible'],6)
        self.assertIn('проверка каждого сеанса',self.store.validation_path.read_text('utf8'))
        self.assertIn('тревоги старого правила по ресурсам',self.store.validation_path.read_text('utf8'))
        self.assertEqual(summary['transfer']['unseen']['source']['edge']['16']['status'], 'insufficient')
        self.assertEqual(summary['transfer']['linux']['32']['tn'],
                         data['windows']['transfer']['linux']['32']['rules']['candidate']['tn'])

    def test_legacy_not_reconstructed_foreign_file_preserved(self):
        self.store.save_cycle(dict(id='old', utc=time.time(), combined=True, disconnect_attempted=True))
        self.assertEqual(report.local(self.store)['excluded'], {'no_prefix_history':1})
        self.store.validation_path.write_text('private', encoding='utf8')
        with self.assertRaises(ValueError):
            report.publish(self.store)
        self.assertEqual(self.store.validation_path.read_text('utf8'), 'private')
        self.store.validation_path.unlink()
        data = report.publish(self.store)
        self.assertEqual(data['windows']['cycles'], 0)
        self.assertEqual(data['lab']['repeat']['all']['32']['rules']['candidate']['tp'], 15)
        self.assertEqual(data['lab']['repeat']['all']['32']['rules']['candidate']['tn'], 28)
        self.assertEqual(data['lab']['apps']['all']['32']['rules']['candidate']['uncertain_web'], 367)
        self.assertIn('проверка длины окна', self.store.validation_path.read_text('utf8'))
        json.dumps(data, allow_nan=False)

    def test_temporal_no_future_in_train(self):
        pairs = [('group'+str(i), i) for i in range(7)]
        rows = sum((cohort(i) for i in range(7)), [])
        with patch.object(report, 'combined_rows', return_value=(rows, pairs, {})):
            result = report.local(self.store)['temporal']
        self.assertEqual(result['training']['groups'], 4)
        self.assertEqual(result['testing']['groups'], 3)
        self.assertEqual(result, report_split(rows[:8], rows[8:]))
        pairs[3] = ('group3', 4)
        with patch.object(report, 'combined_rows', return_value=(rows, pairs, {})):
            tied = report.local(self.store)['temporal']
        self.assertEqual(tied, report_split(rows[:6], rows[6:]))


if __name__ == '__main__':
    unittest.main()
