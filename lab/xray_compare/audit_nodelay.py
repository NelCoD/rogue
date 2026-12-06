"""Reconcile Linux TCP queue samples with the relay/exit capture, offline."""
import argparse
from collections import Counter, defaultdict
import gzip
import hashlib
import json
from pathlib import Path
from statistics import median
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import workload_contract as contract
from xray_compare import nodelay, profiles
from xray_compare.summarize import CHECKS


def observed_write(row, packets, origin):
    write = row['writes']['exit']
    after = [p for p in packets if origin + p['capture_elapsed_ns'] >= write['start_ns']]
    # On this test path 52 bytes is an IPv4 + TCP timestamp ACK. Ignore
    # control-only segments when locating the first outgoing TLS data.
    for i, p in enumerate(after):
        if p['direction'] == 'server_to_client' and p['ip_bytes'] > 60:
            prev = after[i-1] if i else None
            ack = (prev is not None and prev['direction'] == 'client_to_server'
                   and prev['ip_bytes'] == 52 and prev['tcp_flags'] ==
                   {'ack':True,'syn':False,'rst':False,'fin':False})
            t = origin + p['capture_elapsed_ns']
            if t > row['end_ns']:
                break
            return {'unsent_before':write['before']['unsent'], 'unsent_after':write['after']['unsent'],
                    'unacked_before':write['before']['unacked'],
                    'write_to_packet_us':(t-write['start_ns'])/1000,
                    'ack_to_packet_us':(p['capture_elapsed_ns']-prev['capture_elapsed_ns'])/1000 if ack else None,
                    'first_after_socks_ms':row['attempts'][0]['latency_ms'],
                    'first_verified_ms':row['first_verified_ms']}
    raise ValueError('missing first reply at exit')


def read(path):
    report = json.loads(path.read_text(encoding='utf-8'))
    if (report['schema'] != 'rogue-nodelay-ab-v1' or report['status'] != 'ok'
            or not report['cleanup_ok'] or not report['workload_alignment_verified']
            or report['workload_spec_sha256'] != contract.SPEC_SHA256
            or report['workload_spec'] != contract.SPEC
            or report['isolation_checks'] != dict.fromkeys(CHECKS,True)
            or (report['num_tickets'] == 0) != report['no_tickets']):
        raise ValueError('invalid diagnostic block')
    plan = nodelay.plan(report['seed'], report['per_cell'])
    rows = report['sessions']
    if report['plan'] != plan or len(plan) != len(rows):
        raise ValueError('wrong diagnostic schedule')
    for role in ('client','exit'):
        nodelay.verify_traces(rows, role, [row['writes'][role] for row in rows])
    previous = 0
    for case, row in zip(plan, rows, strict=True):
        if (not profiles.verified(row) or any(row[k] != v for k,v in case.items())
                or not previous <= row['start_ns'] < row['end_ns']
                or row['writes']['exit']['tickets'] != report['num_tickets']):
            raise ValueError('mismatched measurement')
        previous = row['end_ns']
    archive = path.with_suffix('.packets.json.gz')
    packed = archive.read_bytes()
    if (report['capture']['file'] != archive.name
            or hashlib.sha256(packed).hexdigest() != report['capture']['sha256']):
        raise ValueError('wrong diagnostic archive')
    data = json.loads(gzip.decompress(packed))
    if not data['run_id'].startswith(report['project']+'-aligned-'):
        raise ValueError('capture belongs to another run')
    published = [row['wire'] for row in rows]
    profiles.attach_flows(rows, data)
    if [row['wire'] for row in rows] != published:
        raise ValueError('flow assignment mismatch')
    packets = defaultdict(list)
    for p in data['packets']:
        packets[p['flow_id']].append(p)
    for row in rows:
        row['observation'] = observed_write(row, packets[row['wire']['flow_id']], data['capture_origin_ns'])
    return report


def summarize(reports):
    if not reports or len({r['project'] for r in reports}) != len(reports):
        raise ValueError('expected distinct projects')
    for key in ('lab_image_id','app_sha256','diagnostic_sha256','workload_spec_sha256'):
        if len({r[key] for r in reports}) != 1:
            raise ValueError('incompatible diagnostics')
    groups = defaultdict(list)
    for r in reports:
        for row in r['sessions']:
            groups[r['num_tickets'],row['client'],row['exit']].append(row['observation'])
    result = []
    for (tickets,client,exit_enabled), values in sorted(groups.items()):
        acks = [v['ack_to_packet_us'] for v in values if v['ack_to_packet_us'] is not None]
        times = [v['write_to_packet_us'] for v in values]
        result.append(dict(tickets=tickets,client=client,exit=exit_enabled,sessions=len(values),
            first_after_socks_ms=round(median(v['first_after_socks_ms'] for v in values),3),
            first_verified_ms=round(median(v['first_verified_ms'] for v in values),3),
            unacked_before=dict(Counter(v['unacked_before'] for v in values)),
            unsent_before=dict(Counter(v['unsent_before'] for v in values)),
            unsent_after=dict(Counter(v['unsent_after'] for v in values)),
            write_to_packet_us=dict(min=min(times),median=round(median(times),3),max=max(times)),
            preceding_acks=len(acks),max_ack_to_packet_us=max(acks) if acks else None))
    return {'schema':'rogue-nodelay-summary-v1','projects':[r['project'] for r in reports],
            'sessions':sum(len(r['sessions']) for r in reports),'groups':result}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('reports',type=Path,nargs='+')
    parser.add_argument('--output',type=Path)
    args = parser.parse_args()
    text = json.dumps(summarize([read(path) for path in args.reports]),indent=2,allow_nan=False)
    if args.output:
        with args.output.open('x',encoding='utf-8') as stream:
            stream.write(text+'\n')
    else:
        print(text)
