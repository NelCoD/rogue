"""Recheck legacy claims without opening the GUI database for writing."""
from collections import Counter
from functools import lru_cache
import gzip
import json
import os
from pathlib import Path
import sqlite3
import time

from history import decode, RETENTION
from traffic_detection.endpoints import assess
from traffic_detection import tspu
from traffic_detection.classify import WINDOW, DIRECTIONS, behavioral_evidence, profile
from trial_shapes import calibration, controls, explain
from traffic_detection.runtime import published_references


def cases():
    source = Path(__file__).parent / 'tests/validation.json.gz'
    with gzip.open(source, 'rb') as file:
        return json.load(file)


def calibrated():
    """Regression cases, not independent samples of a provider's ground truth."""
    totals = Counter()
    for _, label, capture, expected in cases():
        result = assess(capture)
        if any(result[key] != value for key, value in expected.items()):
            raise ValueError('Изменились контрольные решения v2.')
        kind = 'direct_https' if label.startswith('https/') else 'observation'
        totals[kind] += 1
        totals[kind + '_review'] += int(result['verdict'] == 'review')
    return dict(totals)


def initial_windows(peer):
    """Compare complete initial TCP samples only. Never start a sample midstream."""
    packets = {}
    for p in peer['packets']:
        if p['transport'] == 'tcp':
            packets.setdefault(p['flow_id'], []).append(p)
    for key, rows in packets.items():
        flags = rows[0].get('tcp_flags', {})
        if (len(rows) >= WINDOW and rows[0]['direction'] == DIRECTIONS[0]
                and flags.get('syn') and not flags.get('ack')):
            yield key, rows[:WINDOW]


def initial_shapes(peer):
    refs, _ = published_references()
    for key, packets in initial_windows(peer):
        result = behavioral_evidence('tcp', packets, refs)
        if result.get('distances'):
            yield key, result['verdict']


@lru_cache(maxsize=1)
def held_out():
    return controls(p for _, label, peer, _ in cases()
                    if label.startswith('https/') and peer['quality'] == 'no_known_capture_loss'
                    for _, packets in initial_windows(peer) if (p := profile(packets)) is not None)


@lru_cache(maxsize=1)
def control_shapes():
    """One unit is a TCP flow, not the endpoint-wide 'review' decision."""
    verdicts = Counter()
    for _, label, peer, _ in cases():
        if label.startswith('https/') and peer['quality'] == 'no_known_capture_loss':
            verdicts.update(v for _, v in initial_shapes(peer))
    return sum(verdicts.values()), verdicts['possible_tunnel']


def opening_reference(windows, opening):
    """Optional historical comparison, isolated from the conditional TSPU rules."""
    if opening['coverage'] != 'observed':
        return None
    valid = {f['connection'] for f in opening['connections'] if f['complete']}
    outcomes = {}
    try:
        for w in windows:
            if (w.get('boundary') != 'opening' or w.get('adapter') != 'physical'
                    or w.get('purpose') != 'gateway' or not w.get('filtered')
                    or any(w.get(k) for k in ('offloaded', 'failed', 'invalid', 'untracked', 'missed'))):
                continue
            for peer in w['peers']:
                if peer.get('quality') == 'incomplete':
                    continue
                links = {f['flow_id']: f['tcp_progress']['connection'] for f in peer['flows']
                         if f.get('tcp_progress') and not f['tcp_progress']['continued']}
                for key, packets in initial_windows(peer):
                    if links.get(key) in valid and (row := explain(packets)):
                        outcomes[links[key]] = row
        if not outcomes:
            return None
        checks = held_out()
        total = sum(checks['legacy'].values())
        return dict(packets=WINDOW, n=len(outcomes), references_sha256=published_references()[1],
                    possible_tunnel=sum(v['verdict'] == 'possible_tunnel' for v in outcomes.values()),
                    aligned_tunnel=sum(v['full']['verdict'] == 'possible_tunnel' for v in outcomes.values()),
                    robust_tunnel=sum(v['robust'] == 'possible_tunnel' for v in outcomes.values()),
                    unstable=sum(bool(v['legacy']['changed'] or v['full']['changed'])
                                 or v['verdict'] != v['full']['verdict'] for v in outcomes.values()),
                    flows=[dict(connection=k, **v) for k, v in sorted(outcomes.items())],
                    calibration=calibration()[2], https=checks,
                    https_n=total, https_possible_tunnel=checks['legacy'].get('possible_tunnel', 0))
    except (OSError, ValueError, KeyError, TypeError):
        # A missing or incompatible legacy dataset must not break the trial.
        return None


def legacy_runs(path):
    uri = path.resolve().as_uri() + '?mode=ro'
    db = sqlite3.connect(uri, uri=True)
    try:
        # The GUI writes consecutive windows of one run, but launches may interleave.
        ids = {}
        for key, payload in db.execute('SELECT id,data FROM windows WHERE utc>=? ORDER BY utc,id',
                                       (time.time()-RETENTION,)):
            w = decode(payload)
            if (w.get('adapter') == 'physical' and w.get('purpose') == 'gateway'
                    and w.get('filtered') and w.get('run')):
                ids.setdefault(w['run'], []).append(key)
        for group in ids.values():
            yield [decode(db.execute('SELECT data FROM windows WHERE id=?', (key,)).fetchone()[0])
                   for key in group]
    finally:
        db.close()


def audit(path=None):
    rows = Counter()
    markers = Counter()
    verdicts = Counter()
    history = path or Path(os.environ.get('LOCALAPPDATA', '.')) / 'RogueObserver/history.sqlite3'
    if history.is_file():
        for windows in legacy_runs(history):
            rows['runs'] += 1
            rows['windows'] += len(windows)
            for w in windows:
                for peer in w['peers']:
                    old = assess(peer)
                    if old['verdict'] == 'review':
                        rows['v2_reviews'] += 1
                        if peer['flows'] and all(f.get('tcp_progress') and not f['tcp_progress']['syns']
                                                 for f in peer['flows']):
                            rows['v2_reviews_no_syn'] += 1
                    for decision in old.get('decisions', []):
                        verdicts[decision['verdict']] += 1
            model = tspu.inspect(windows)
            markers.update(model['counts'])
    return dict(regression=calibrated(), history=dict(rows), v2_flow_windows=dict(verdicts),
                model=tspu.VERSION, outer=dict(markers))
