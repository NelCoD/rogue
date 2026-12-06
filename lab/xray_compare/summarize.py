"""Audit and summarize paired --matrix --matrix-capture reports offline."""
import argparse
from collections import Counter
import gzip
import hashlib
import json
from pathlib import Path
from statistics import median
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from traffic_detection.runtime import annotate
import workload_contract as contract
from xray_compare import profiles


CHECKS = {'control_allowed', 'app_cannot_directly_reach_dpi', 'app_cannot_directly_reach_xray_server',
          'app_cannot_directly_reach_control', 'canary_positive_echo', 'canary_positive_logged',
          'canary_xray_request_sent', 'canary_no_xray_connection', 'canary_no_negative_nonce',
          'canary_no_xray_echo'}


def fresh(row):
    return (row['outer_connections'] == 1 and row['fresh_transport'] is True
            and row['observer']['action'] == 'pass' and row['observer']['sni_present'] is True)


def validate(report):
    if (report.get('schema') not in ('rogue-xray-matrix-v1',profiles.REUSE_SCHEMA) or report.get('status') != 'ok'
            or not report.get('cleanup_ok') or not report.get('workload_alignment_verified')
            or report.get('workload_spec_sha256') != contract.SPEC_SHA256
            or report.get('workload_spec') != contract.SPEC
            or report.get('warmup') != dict.fromkeys(profiles.GROUPS, True)):
        raise ValueError('incompatible or incomplete matrix report')
    controls = report['profile_checks']
    if set(controls) != set(profiles.XRAY.values()) or not all(
            set(c) == CHECKS and all(v is True for v in c.values()) for c in controls.values()):
        raise ValueError('missing isolation checks')
    plan = profiles.plan(report['seed'], report['per_cell'])
    if plan != report['plan'] or len(report['sessions']) != len(plan):
        raise ValueError('incomplete or unexpected schedule')
    previous_end = 0
    primers = report.get('primers',{})
    expected = profiles.XHTTP if report['schema'] == profiles.REUSE_SCHEMA else ()
    if set(primers) != set(expected):
        raise ValueError('incorrect set of XHTTP primers')
    for group in expected:
        row = primers[group]
        if (row['group'] != group or row['load'] != 'short' or not profiles.verified(row)
                or not fresh(row) or not previous_end <= row['start_ns'] < row['end_ns']):
            raise ValueError('unverified XHTTP primer')
        previous_end = row['end_ns']
    for case, row in zip(plan, report['sessions']):
        transport_ok = (row['outer_connections'] == 0 and row['fresh_transport'] is False
                        if case['group'] in primers else fresh(row))
        if (any(row[k] != value for k, value in case.items()) or not profiles.verified(row)
                or not transport_ok
                or not previous_end <= row['start_ns'] < row['end_ns']):
            raise ValueError('failed or mismatched session')
        previous_end = row['end_ns']


def read_block(path):
    report = json.loads(path.read_text(encoding='utf-8'))
    validate(report)
    archive = path.with_suffix('.packets.json.gz')
    packed = archive.read_bytes()
    if (report['capture']['file'] != archive.name or
            hashlib.sha256(packed).hexdigest() != report['capture']['sha256']):
        raise ValueError('wrong capture archive')
    captures = json.loads(gzip.decompress(packed))
    if set(captures) != set(profiles.GROUPS):
        raise ValueError('missing branch capture')
    for group, data in captures.items():
        if not data['run_id'].startswith(report['project']+'-aligned-'):
            raise ValueError('capture belongs to a different project')
        published = data['vpn_detection']
        if annotate(data)['vpn_detection'] != published:
            raise ValueError('detector replay mismatch')
        rows = [r for r in report['sessions'] if r['group'] == group]
        original = [r['wire'] for r in rows]
        if group in report.get('primers',{}):
            primer = report['primers'][group]
            flow = primer['wire']
            profiles.attach_reused(primer,rows,data)
            if primer['wire'] != flow:
                raise ValueError('XHTTP transport differs from the report')
        else:
            profiles.attach_flows(rows, data)
        if [r['wire'] for r in rows] != original:
            raise ValueError('flow mapping differs from the report')
    return report


def summarize(reports):
    if not reports or len({r['project'] for r in reports}) != len(reports):
        raise ValueError('expected distinct projects')
    if len({r['schema'] for r in reports}) != 1:
        raise ValueError('cannot pool fresh and reused connections')
    fields = ('lab_image_id', 'xray_image_id', 'xray_version', 'runner_sha256',
              'app_sha256', 'profiles_sha256', 'workload_spec_sha256', 'per_cell')
    if any(len({r[k] for r in reports}) != 1 for k in fields):
        raise ValueError('mismatched versions or repetitions')
    result = {'schema': 'rogue-xray-summary-v1', 'projects': [r['project'] for r in reports],
              'seeds': [r['seed'] for r in reports], 'identity': {k:reports[0][k] for k in fields},
              'sessions': sum(len(r['sessions']) for r in reports), 'groups': {}}
    reuse = reports[0]['schema'] == profiles.REUSE_SCHEMA
    if reuse:
        result.update(schema='rogue-xray-reuse-summary-v1', shared_xhttp=True)
    for group in profiles.GROUPS:
        rows = [s for r in reports for s in r['sessions'] if s['group'] == group]
        shared = reuse and group in profiles.XHTTP
        # A classifier verdict belongs to a transport, never to each stream inside it.
        flows = [r['primers'][group] for r in reports] if shared else rows
        cells = {}
        result['groups'][group] = {
            'sessions': len(rows), 'requests': sum(len(s['attempts']) for s in rows),
            'verified_bytes': sum(s['useful_down'] for s in rows),
            'detector': dict(Counter(s['wire']['verdict'] for s in flows)),
            'teardown_seen': sum(s['wire']['teardown_seen'] for s in flows),
            'loads': cells}
        if reuse:
            result['groups'][group].update(outer_flows=len(flows),reused_sessions=len(rows) if shared else 0)
        for load in contract.LOADS:
            cell = [s for s in rows if s['load'] == load]
            times = [s['session_duration_ms'] for s in cell]
            # Identical order within each group is required by validate().
            baseline = [s['session_duration_ms'] for r in reports for s in r['sessions']
                        if s['load'] == load and s['group'] == 'vless_tls']
            differences = [a-b for a,b in zip(times, baseline, strict=True)]
            cells[load] = {
                'n': len(cell), 'median_ms': round(median(times), 3),
                'min_ms': min(times), 'max_ms': max(times),
                'median_first_verified_ms': round(median(s['first_verified_ms'] for s in cell), 3),
                'median_request_ms_after_socks': [
                    round(median(s['attempts'][i]['latency_ms'] for s in cell), 3)
                    for i in range(contract.LOADS[load]['requests'])],
                'median_paired_delta_vs_vless_tls_ms': round(median(differences), 3),
                'faster_than_vless_tls': sum(d < 0 for d in differences),
                'project_medians_ms': [round(median(s['session_duration_ms'] for s in r['sessions']
                                       if s['group'] == group and s['load'] == load), 3) for r in reports]}
            if shared:
                cells[load].update(median_window_ip_bytes=median(s['wire']['window_ip_bytes'] for s in cell),
                                   median_window_packets=median(s['wire']['window_packets'] for s in cell))
            else:
                cells[load].update(median_ip_bytes=median(s['wire']['ip_bytes'] for s in cell),
                                   median_packets=median(s['wire']['packets'] for s in cell),
                                   detector=dict(Counter(s['wire']['verdict'] for s in cell)))
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('reports', type=Path, nargs='+')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    summary = summarize([read_block(p) for p in args.reports])
    text = json.dumps(summary, indent=2, allow_nan=False)
    if args.output:
        with args.output.open('x', encoding='utf-8') as stream:
            stream.write(text+'\n')
    else:
        print(text)
