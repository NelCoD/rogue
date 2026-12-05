"""Explain historical Rogue/Xray decisions by replaying the published, unchanged classifier."""
import argparse
from collections import Counter
import hashlib
import json
import math
from pathlib import Path
from statistics import median
import sys

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB))
from traffic_detection import classify
from traffic_detection.run import DEFAULT_DATA, calibrate, dataset
from traffic_detection.runtime import REFERENCE_FILE, encode_references, published_references

GROUPS = {'packet_sizes': .65, 'directions_and_count': .25, 'timing': .10}
DIRECTION_FEATURES = ('client_fraction', 'direction_change_fraction', 'window_fill_fraction')
TIME_FEATURES = ('median_gap', 'window_duration')
SESSION_FIELDS = ('group', 'phase', 'load', 'project')


def dimensions(a, b):
    """Expand the production distance as {dimension: (family, weight, normalized error)}."""
    sizes = {}
    for direction, (early, middle), (other_early, other_middle) in zip(classify.DIRECTIONS, a.sizes, b.sizes):
        for i, (x, y) in enumerate(zip(early, other_early), 1):
            sizes[f'{direction}.packet_{i}'] = min(1., abs(x - y) / 3)
        sizes[direction + '.median_size'] = min(1., abs(middle - other_middle) / 3)
    parts = {'packet_sizes': sizes,
             'directions_and_count': dict(zip(DIRECTION_FEATURES, (abs(x - y) for x, y in zip(a.directions, b.directions)))),
             'timing': dict(zip(TIME_FEATURES, (min(1., abs(x - y) / 12) for x, y in zip(a.times, b.times))))}
    return {name: (family, GROUPS[family] / len(values), error)
            for family, values in parts.items() for name, error in values.items()}


def masked_distance(terms, excluded):
    kept = [(weight, error) for feature, (family, weight, error) in terms.items()
            if excluded != family and excluded != feature]
    return sum(weight * error for weight, error in kept) / sum(weight for weight, _ in kept)


def named_references(cases):
    references, digest = published_references()
    if encode_references(calibrate(cases)) != REFERENCE_FILE.read_bytes():
        raise ValueError('dataset does not reproduce the published reference set')
    # Recover provenance in calibration order, after verifying the file exactly.
    labels = [{key: row[key] for key in SESSION_FIELDS} for row, cap in cases if calibrate([(row, cap)])]
    return list(zip(references, labels, strict=True)), digest


def closest(pairs, excluded=None):
    nearest = {}
    for kind, label, full_score, terms in pairs:
        score = full_score if excluded is None else masked_distance(terms, excluded)
        if kind not in nearest or score < nearest[kind][0]:
            nearest[kind] = (score, label, terms)
    return nearest


def nearest_result(nearest):
    dt = nearest['tunnel'][0]
    dw = nearest['web'][0]
    left, right = sorted((dt, dw))
    if left > classify.MAX_DISTANCE or dt == dw or left > right * classify.MARGIN_RATIO:
        verdict = 'inconclusive'
    else:
        verdict = 'possible_tunnel' if dt < dw else 'web_like'
    return {'verdict': verdict, 'd_tunnel': round(dt, 8), 'd_web': round(dw, 8),
            'ratio': round(left / right, 8) if right else None,
            'nearest': {kind: {k: v for k, v in label.items() if k != 'project'}
                        for kind, (_, label, _) in nearest.items()}}


def describe(row, capture, labeled, archived):
    packets = capture['packets']
    signature = classify.profile(packets)
    decision, = classify.inspect_capture(capture, [ref for ref, _ in labeled])
    if any(archived.get(key) != value for key, value in decision.items()):
        raise ValueError('live decision disagrees with archived report')
    first = packets[:classify.WINDOW]
    sizes = {direction: [p['ip_bytes'] for p in first if p['direction'] == direction] for direction in classify.DIRECTIONS}
    result = {key: row[key] for key in SESSION_FIELDS}
    result.update(packets_observed=len(packets), packets_in_window={d: len(v) for d, v in sizes.items()},
                  early_ip_bytes={d: v[:4] for d, v in sizes.items()}, verdict=decision['verdict'], reason=decision['reason'])
    if signature is None:
        return result

    pairs = []
    for ref, label in labeled:
        if ref.transport != decision['transport']:
            continue
        terms = dimensions(signature, ref.profile)
        score, parts = classify.distance(signature, ref.profile)
        for family, observed in parts.items():
            expanded = sum(w * error for f, w, error in terms.values() if f == family)
            if not math.isclose(expanded, observed * GROUPS[family], abs_tol=1e-14):
                raise ValueError('attribution differs from the classifier')
        pairs.append((ref.kind, label, score, terms))
    nearest = closest(pairs)
    baseline = nearest_result(nearest)
    if baseline['verdict'] != decision['verdict']:
        raise ValueError('decision threshold disagrees with the classifier')
    result['baseline'] = baseline
    result['timing_ms'] = {}
    profiles = {'observed': signature}
    for kind, (_, label, _) in nearest.items():
        profiles[kind] = next(ref.profile for ref, origin in labeled if origin == label)
    for kind, sig in profiles.items():
        result['timing_ms'][kind] = {name: round(math.expm1(value * math.log(2)), 5)
                                     for name, value in zip(TIME_FEATURES, sig.times)}
    result['weighted_distance_to_reference'] = {
        kind: {group: round(sum(weight * error for family, weight, error in terms.values()
                                if family == group), 8) for group in GROUPS}
        for kind, (_, _, terms) in nearest.items()}
    # Positive contributions to web minus tunnel distance support a tunnel
    # decision; negative ones indicate greater similarity to the web reference.
    weighted = {kind: {name: weight * error for name, (_, weight, error) in terms.items()}
                for kind, (_, _, terms) in nearest.items()}
    terms_by_name = {name: family for _, _, _, terms in pairs for name, (family, _, _) in terms.items()}
    deltas = {name: weighted['web'].get(name, 0.) - weighted['tunnel'].get(name, 0.) for name in terms_by_name}
    result['web_minus_tunnel'] = {
        'by_group': {family: round(sum(v for name, v in deltas.items() if terms_by_name[name] == family), 8)
                     for family in GROUPS},
        'by_feature': {name: round(v, 8) for name, v in deltas.items()},
    }
    result['without_group'] = {family: nearest_result(closest(pairs, family)) for family in GROUPS}
    single = {name: nearest_result(closest(pairs, name)) for name in terms_by_name}
    # Keep only verdict changes in JSON. All individual omissions use a new
    # search across the complete same-transport reference population.
    result['individual_omissions_tested'] = list(single)
    result['individual_omissions_changing_verdict'] = {name: detail for name, detail in single.items()
                                                      if detail['verdict'] != result['verdict']}
    return result


def summarize(rows):
    observed = [r for r in rows if 'baseline' in r]
    return {
        'n': len(rows), 'with_distances': len(observed),
        'verdicts': dict(Counter(r['verdict'] for r in rows)),
        'median_web_minus_tunnel': {g: round(median(r['web_minus_tunnel']['by_group'][g] for r in observed), 8)
                                    for g in GROUPS},
        'without_group_verdicts': {
            g: dict(Counter(r['without_group'][g]['verdict'] if 'baseline' in r else r['verdict'] for r in rows))
            for g in GROUPS},
        'individual_verdict_changes': dict(Counter(
            name for r in observed for name in r['individual_omissions_changing_verdict'])),
    }


def analyze(root, original):
    cases = dataset(root)
    labeled, digest = named_references(cases)
    prior = json.loads(original.read_text())
    source_digest = hashlib.sha256(Path(classify.__file__).read_bytes()).hexdigest()
    if (digest, source_digest) != (prior['references_sha256'], prior['classifier_sha256']):
        raise ValueError('detector or references differ from the original experiment')
    archive = {tuple(r[k] for k in SESSION_FIELDS): r for r in prior['results']}
    rows = [describe(row, cap, labeled, archive[tuple(row[k] for k in SESSION_FIELDS)]) for row, cap in cases
            if row['repetition'] == 2 and row['group'] in ('rogue', 'xray')]
    rows.sort(key=lambda r: (r['group'], r['phase'], r['load']))
    return {'schema': 'rogue-detection-explanation-v1', 'references_sha256': digest,
            'classifier_sha256': source_digest, 'archived_report_sha256': hashlib.sha256(original.read_bytes()).hexdigest(),
            'reference_counts_tcp': dict(Counter(ref.kind for ref, _ in labeled if ref.transport == 'tcp')),
            'method': 'Signed contributions decompose D(web) minus D(tunnel) for the actual nearest references. '
                      'Omissions remove the named terms, rescale surviving weights to sum to one per comparison, '
                      'search all TCP references again and retain original thresholds. Omission outcomes are diagnostics. '
                      'The candidate group, load, phase and project select evaluation rows but never enter the score.',
            'summary': {f'{g}/{p}': summarize([r for r in rows if r['group'] == g and r['phase'] == p])
                        for g in ('rogue', 'xray') for p in ('cold', 'warm')},
            'sessions': rows}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dataset', type=Path, default=DEFAULT_DATA)
    parser.add_argument('--held-out', type=Path, default=LAB.parent/'research'/'dpi-cycle-20261205'/'held-out.json')
    parser.add_argument('--output', type=Path, required=True, help='new report path')
    args = parser.parse_args()
    report = analyze(args.dataset, args.held_out)
    with args.output.open('x') as out:
        json.dump(report, out, indent=2, allow_nan=False)
        out.write('\n')
    print(json.dumps(report['summary'], indent=2))
