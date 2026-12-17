"""An independent arithmetic check of the validation report. No network or live sensor.

Ordinary unit tests only read the pinned, anonymous laboratory fixture.
With --windows, also compare the saved paired controls in a private in-memory snapshot.
Never print individual vectors or observation IDs.
"""
from collections import Counter, defaultdict
from contextlib import closing
from copy import deepcopy
from fractions import Fraction
import gzip
import hashlib
import itertools
import json
import math
from pathlib import Path
import sqlite3
import sys
import time
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import trial_validation as subject

CLASSES = ('possible_tunnel','web_like')
SKIP = 'inconclusive'
WIDTHS = (8,16,24,32)


def middle(values):
    ordered = sorted(values)
    count = len(ordered)
    return (ordered[count//2]+ordered[(count-1)//2])/2


def raw_vector(flow, width):
    """Decode signed lengths directly, independently of profile() and qualified()."""
    piece = flow[:width]
    if len(piece)!=width:
        return None
    clock, lengths, flags = zip(*piece,strict=True)
    if not (lengths[0]>0>lengths[1] and flags[:2]==(1,3)):
        return None
    if (clock[-1]-clock[0]>5_000_000_000 or list(clock)!=sorted(clock)
            or any(not 20<=abs(n)<=1500 for n in lengths)):
        return None
    signs = [1 if n>0 else -1 for n in lengths]
    counts = [signs.count(i) for i in (1,-1)]
    if min(counts)<2:
        return None
    sides = []
    for sign in (1,-1):
        nums = [math.log2(abs(n)) for n in lengths if n*sign>0]
        sides.append((nums[:4],middle(nums)))
    changes = sum(x*y<0 for x,y in itertools.pairwise(lengths))
    gaps = [b-a for a,b in itertools.pairwise(clock)]
    return (sides,(counts[0]/width,changes/(width-1),width/32),
            (math.log2(1+middle(gaps)/1e6),math.log2(1+sum(gaps)/1e6)))


def normalized_difference(a,b,scale):
    return min(abs(a-b)/scale,1)


def metric(a,b):
    # Calculate each component directly. No use of production errors, distance,
    # classification thresholds, grid, fold utility or confusion-matrix code.
    sizes = []
    for side in range(2):
        x, xm = a.sizes[side]
        y, ym = b.sizes[side]
        sizes += [normalized_difference(x[k],y[k],3) for k in range(min(len(x),len(y)))]
        sizes.append(normalized_difference(xm,ym,3))
    directions = sum(abs(a.directions[k]-b.directions[k]) for k in range(3))/3
    clocks = sum(normalized_difference(a.times[k],b.times[k],12) for k in (0,1))/2
    return .65*sum(sizes)/len(sizes) + .25*directions + .10*clocks


def distances(observation, train, width):
    return [(b.project,b.truth,metric(observation.shapes[width],b.shapes[width])) for b in train]


def best(rows, removed=None):
    return [min((v for project,truth,v in rows if project!=removed and truth==key),default=math.inf)
            for key in CLASSES]


def answer(pair, options):
    limit, ratio = options
    lo, hi = sorted(pair)
    if lo==hi or not math.isfinite(hi) or lo>limit or lo>ratio*hi:
        return SKIP
    return CLASSES[pair.index(lo)]


def train_grid(train, width):
    batches = defaultdict(list)
    for r in train:
        other = [x for x in train if x.fold!=r.fold]
        batches[r.truth,r.fold].append(best(distances(r,other,width)))

    def utility(options):
        by_class = []
        for label in CLASSES:
            totals = []
            for (truth,_), items in batches.items():
                if truth==label:
                    votes = Counter(answer(pair,options) for pair in items)
                    totals.append(Fraction(2*votes[truth]+votes[SKIP]-len(items),len(items)))
            by_class.append(sum(totals)/len(totals))
        return sum(by_class)/2

    grid = list(itertools.product([n/100 for n in range(3,19,3)],[.5,.6,2/3,.75,.8,.9]))
    scores = [utility(opts) for opts in grid]
    return grid[scores.index(max(scores))], round(float(max(scores)),6)


def classify_holdout(train, test, width, options):
    """Remove every project in turn, including those without a nearest example."""
    predictions = defaultdict(Counter)
    projects = set(x.project for x in train)
    for r in test:
        measures = distances(r,train,width)
        normal = best(measures)
        proposed = answer(normal,options)
        answers = {answer(best(measures,removed=p),options) for p in projects}
        stable = proposed if answers=={proposed} else SKIP
        for kind, label in [('fixed',answer(normal,(.18,2/3))),('candidate',proposed),('stable',stable)]:
            predictions[kind][r.truth,label] += 1
    return predictions


def verify_split(check, train, test, report):
    matched = 0
    for series in ('all','common'):
        def eligible(row):
            return width in row.shapes and (series=='all' or all(n in row.shapes for n in WIDTHS))
        for width in WIDTHS:
            item = report[series][str(width)]
            base = [x for x in train if eligible(x)]
            cases = [x for x in test if eligible(x)]
            check.assertEqual(len(base),item['train']['n'])
            check.assertEqual(len(cases),item['test']['n'])
            if item['status']!='experimental':
                check.assertIsNone(item['rules'])
                continue
            config = item['config']
            options, score = train_grid(base,width)
            check.assertEqual(options,(config['limit'],config['margin']))
            check.assertEqual(score,config['score'])
            outcomes = classify_holdout(base,cases,width,options)
            for name in ('fixed','candidate','stable'):
                matrix = outcomes[name]
                expected = [matrix[truth,answer] for truth in CLASSES for answer in (*CLASSES,SKIP)]
                result = item['rules'][name]
                actual = [result[k] for k in ('tp','fn','uncertain_tunnel','fp','tn','uncertain_web')]
                check.assertEqual(expected,actual,(series,width,name))
                matched += 1
    return matched


def verify_repetition(check, cases, width, report):
    """Direct pairwise membership and set merging, independent of the graph traversal."""
    groups = []
    seen = set()
    tally = Counter()
    for row in cases:
        key = tuple(row.shapes[width].sizes[0][0])
        if len(key)!=4:
            tally['incomplete'] += 1
            continue
        seen.add(key)
        same = [x for x in cases if x.project != row.project and tuple(x.shapes[width].sizes[0][0])==key]
        classes = set(x.truth for x in same)
        if not same:
            tally['unseen'] += 1
        elif len(classes)>1:
            tally['both'] += 1
        else:
            tally['same_only' if row.truth in classes else 'other_only'] += 1
        group = {row.project,*(x.project for x in same)}
        for old in groups.copy():
            if not old.isdisjoint(group):
                group |= old
                groups.remove(old)
        groups.append(group)
    check.assertEqual(len(seen),report['distinct'])
    check.assertEqual(sum(map(len,groups)),report['groups'])
    check.assertEqual(len(groups),report['components'])
    check.assertEqual(max(map(len,groups),default=0),report['largest'])
    check.assertEqual(tally,Counter(report['membership']))


def verify_nested(check, observations, report):
    matched = folds = 0
    for width in WIDTHS:
        data = report[str(width)]
        cases = [row for row in observations if width in row.shapes]
        check.assertEqual(len(observations)-len(cases),data['excluded'])
        verify_repetition(check,cases,width,data['outgoing'])
        if data['status']!='experimental':
            check.assertIsNone(data['rules'])
            continue
        projects = {r.project for r in cases}
        check.assertEqual(projects,set(data['folds']))
        pooled = defaultdict(Counter)
        for project in sorted(projects):
            train = [r for r in cases if r.project!=project]
            test = [r for r in cases if r.project==project]
            options, score = train_grid(train,width)
            fold = data['folds'][project]
            config = fold['config']
            check.assertEqual(len(train),config['train'])
            check.assertEqual(options,(config['limit'],config['margin']))
            check.assertEqual(score,config['score'])
            predictions = classify_holdout(train,test,width,options)
            for name in ('candidate','stable'):
                pooled[name].update(predictions[name])
            matrix = predictions['candidate']
            cols = ('tp','fn','uncertain_tunnel','fp','tn','uncertain_web')
            check.assertEqual([matrix[t,a] for t in CLASSES for a in (*CLASSES,SKIP)],
                              [fold['candidate'][k] for k in cols])
            folds += 1
        for key, matrix in pooled.items():
            check.assertEqual([matrix[t,a] for t in CLASSES for a in (*CLASSES,SKIP)],
                              [data['rules'][key][k] for k in cols])
            matched += 1
    return dict(folds=folds,matrices=matched)


class ArithmeticTests(unittest.TestCase):
    def test_pinned_packet_vectors(self):
        blob = subject.BENCHMARK.read_bytes()
        captures = json.loads(gzip.decompress(blob))['captures']
        values = {k: iter(v) for k,v in subject.lab_rows().items()}
        checked = 0
        for source in captures:
            for flow in source['flows']:
                row = next(values[source['split']])
                self.assertEqual(row.truth,CLASSES[int(source['label']!='rogue')])
                for n in WIDTHS:
                    calculated = raw_vector(flow,n)
                    if calculated is None:
                        self.assertNotIn(n,row.shapes)
                    else:
                        sizes,directions,times = calculated
                        actual = row.shapes[n]
                        self.assertEqual(tuple(sizes),actual.sizes)
                        self.assertEqual(directions,actual.directions)
                        for a,b in zip(times,actual.times,strict=True):
                            self.assertAlmostEqual(a,b,13)
                    checked += 1
        self.assertEqual(checked,475*4)
        self.assertTrue(all(not list(group) for group in values.values()))

    def test_lab_thresholds_and_matrices(self):
        groups = subject.lab_rows()
        result = subject.laboratory()
        for key in ('repeat','apps'):
            total = verify_split(self,groups['train'],groups[key],result[key])
            self.assertEqual(total,24)

    def test_independent_check_rejects_modified_threshold_or_count(self):
        groups = subject.lab_rows()
        for field in ('config','rules'):
            report = deepcopy(subject.laboratory()['repeat'])
            first = report['all']['8']
            if field=='config':
                first['config']['margin'] = .49
            else:
                first['rules']['stable']['uncertain_tunnel'] += 1
            with self.assertRaises(AssertionError):
                verify_split(self,groups['train'],groups['repeat'],report)


def check_windows():
    from trial_store import ROOT, RETENTION, Trials

    class Snapshot(Trials):
        def __init__(self):
            self.db = sqlite3.connect(':memory:')
            uri = (ROOT/'trials.sqlite3').resolve().as_uri()+'?mode=ro'
            with closing(sqlite3.connect(uri,uri=True)) as src:
                src.backup(self.db)
            cutoff = time.time()-RETENTION
            for table in ('trials','browser_controls','browser_cycles','browser_prefixes'):
                self.db.execute(f'DELETE FROM {table} WHERE utc < ?', (cutoff,))

    check = unittest.TestCase()
    with closing(Snapshot()) as store:
        report = subject.local(store)
        observations, keys, _ = subject.combined_rows(store)
    if not keys:
        return dict(groups=0, matched={})
    check.assertEqual(len(keys),len(set(k for k,_ in keys)))
    splits = {'holdout':{k for k,_ in keys if int(hashlib.sha256(k.encode()).hexdigest()[:2],16)<=63}}
    if len(keys)>=6:
        cutoff = sorted(t for _,t in keys)[(2*len(keys))//3]
        splits['temporal'] = {k for k,t in keys if t>=cutoff}
    matched = {}
    for key,ids in splits.items():
        train = [r for r in observations if r.project not in ids]
        test = [r for r in observations if r.project in ids]
        matched[key] = verify_split(check,train,test,report[key])
    nested = verify_nested(check,observations,report['leave_session_out'])
    return dict(groups=len(keys), observations=len(observations), matched=matched, nested=nested)


if __name__ == '__main__':
    if sys.argv[1:]==['--windows']:
        print(json.dumps(check_windows(),allow_nan=False))
    else:
        unittest.main()
