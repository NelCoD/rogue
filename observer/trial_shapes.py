"""Reproduce the legacy decision and test its sensitivity, without training on a trial."""
from collections import Counter
from functools import lru_cache
import math

from traffic_detection.classify import WINDOW, WEIGHTS, profile, errors, decision
from traffic_detection.runtime import published_references

KINDS = ('tunnel', 'web')


@lru_cache(maxsize=1)
def calibration():
    rows, _ = published_references()
    tcp = {i: r for i, r in enumerate(rows) if r.transport == 'tcp'}
    full = {i: r for i, r in tcp.items() if r.profile.directions[2] == 1}
    # A compressed reference lacks the original SYN flag, adapter and full
    # packet list. Even a small maximum here cannot certify matching captures.
    oversized = sum(any(x > math.log2(1500) for first, _ in r.profile.sizes for x in first)
                    for r in full.values())
    return tcp, full, dict(all=dict(Counter(r.kind for r in tcp.values())),
                          full=dict(Counter(r.kind for r in full.values())), oversized=oversized)


def describe(p):
    sizes = {}
    for side, (first, m) in zip(('up', 'down'), p.sizes):
        sizes.update({side+str(i): round(2**x) for i, x in enumerate(first, 1)})
        sizes[side+'_median'] = round(2**m, 2)
    count = round(p.directions[2]*WINDOW)
    return dict(**sizes, count=count, turns=round(p.directions[1]*(count-1)),
                share=round(p.directions[0], 4), gap=round(2**p.times[0]-1, 4),
                span=round(2**p.times[1]-1, 3))


def weighted(parts):
    return {key: WEIGHTS[group] * value / len(items)
            for group, items in parts.items() for key, value in items.items()}


def evaluate(p, refs, *, details=True):
    """Deleting any non-winner leaves the minimum unchanged, including ties."""
    ranked = {kind: [] for kind in KINDS}
    for i, ref in refs.items():
        parts = errors(p, ref.profile)
        score = sum(WEIGHTS[k]*(sum(v.values())/len(v)) for k, v in parts.items())
        ranked[ref.kind].append((score, i, parts))
    if not all(ranked.values()):
        return dict(verdict='unavailable', reason='missing_reference_class')
    for group in ranked.values():
        group.sort(key=lambda row: row[0])
    (t, ti, tp), (w, wi, wp) = (ranked[k][0] for k in KINDS)
    verdict, reason = decision(t, w)
    changed = []
    for kind in KINDS:
        rows = ranked[kind]
        if len(rows) < 2:
            alternate = 'unavailable'
        else:
            second = rows[1][0]
            alternate = decision(second, w)[0] if kind == 'tunnel' else decision(t, second)[0]
        if alternate != verdict:
            changed.append(dict(kind=kind, index=rows[0][1], verdict=alternate))
    out = dict(verdict=verdict, reason=reason, tunnel=round(t, 6), web=round(w, 6),
               ratio=round(t/w, 6) if w else None, exclusions=len(refs), changed=changed,
               stable_verdict=verdict if not changed else 'inconclusive')
    if details:
        # A missing fourth sample changes the denominator for other features.
        # Compute both weighted vectors before subtracting them.
        a, b = weighted(tp), weighted(wp)
        delta = {k: b.get(k, 0) - a.get(k, 0) for k in sorted(a.keys() | b.keys())}
        out.update(nearest={kind: dict(index=i, **describe(refs[i].profile))
                            for kind, i in zip(KINDS, (ti, wi))},
                   contributions={k: round(v, 7) for k, v in delta.items()},
                   groups={g: round(sum(delta[k] for k in tp[g].keys() | wp[g].keys()), 7)
                           for g in WEIGHTS})
    return out


def decisions(current, *, details=False):
    """Keep the live trial, browser audit and calibration on the same rules."""
    refs, full, _ = calibration()
    old = evaluate(current, refs, details=details)
    aligned = evaluate(current, full, details=details)
    stable = old.get('stable_verdict', 'inconclusive')
    if stable != aligned.get('stable_verdict'):
        stable = 'inconclusive'
    return old, aligned, stable


def explain(packets):
    current = profile(packets)
    if current is None or len(packets) < WINDOW:
        return None
    old, aligned, stable = decisions(current, details=True)
    return dict(verdict=old['verdict'], legacy=old, full=aligned, robust=stable,
                measured=describe(current))


def controls(profiles):
    counts = {k: Counter() for k in ('legacy', 'full', 'robust')}
    for p in profiles:
        a, b, stable = decisions(p)
        counts['legacy'][a['verdict']] += 1
        counts['full'][b['verdict']] += 1
        counts['robust'][stable] += 1
    return {k: dict(v) for k, v in counts.items()}
