"""Verify inner TCP setup and teardown over a single fresh baseline Rogue tunnel."""
import argparse
from functools import partial
import ipaddress
import json
import os
from pathlib import Path
import sys
import tempfile
import time
from unittest.mock import patch

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB))
from aligned import capture, record_padding_ab as ab, run_tunnels
from awg_lab.run import ensure_image, ensure_subnets, local_docker
from xray_compare.run import execute


def describe(raw):
    if (len(raw['flows']) != 1 or raw['quality'] != 'no_known_capture_loss'
            or raw['kernel']['drops'] != 0 or not raw['drain_complete']):
        raise ValueError(f"{raw['run_id']}: expected a single complete flow")
    return {'start_ns': raw['capture_origin_ns'],
            'end_ns': raw['capture_origin_ns'] + raw['capture_duration_ns'],
            'interface': raw['interface'], 'kernel_drops': raw['kernel']['drops'],
            'capture_id': raw['run_id'], 'flow_count': len(raw['flows']),
            'packets': [{k: p[k] for k in ('direction', 'capture_elapsed_ns', 'ip_bytes', 'tcp_flags')}
                        for p in raw['packets']]}


def check_inner(packets):
    start = [(p['direction'], p['tcp_flags']['syn'], p['tcp_flags']['ack']) for p in packets[:3]]
    if start != [('client_to_server', True, False), ('server_to_client', True, True),
                 ('client_to_server', False, True)]:
        raise ValueError('missing inner TCP three-way handshake')
    fin = [p for p in packets if p['tcp_flags']['fin']]
    if any(p['tcp_flags']['rst'] for p in packets):
        return 'reset_seen'
    if len({p['direction'] for p in fin}) == 2:
        return 'fin_seen_from_both_peers'
    if fin:
        return 'one_sided_fin_seen'
    return 'no_close_seen'


def run(args, root):
    inner_reports = []
    workload = run_tunnels.workload
    resource = args.prefix + '.3.3'
    source_nat = args.prefix + '.3.2'

    def observe_workload(comp, group, load, project, prefix):
        # one_case has already started the independent outer observer. The
        # resource observer is ready before workload() opens its inner socket.
        sensor = capture.start(execute, comp, root, os.environ.copy(), project, args.lab_image,
                               'resource', resource, source_nat, 11000, 'tcp')
        try:
            return workload(comp, group, load, project, prefix)
        finally:
            time.sleep(.5)
            inner_reports.append(capture.stop(execute, sensor))

    item = {'group': 'rogue', 'load': 'short', 'repetition': 1}
    old_peer = partial(ab.topology, ab.PREVIOUS_PEER, True)
    with patch.object(run_tunnels, 'workload', observe_workload):
        result = run_tunnels.one_case(args, item, root/'case.json', rogue_topology=old_peer,
                                      rogue_readback=ab.readback)
    if result['status'] != 'pass' or not result['cleanup_ok']:
        raise RuntimeError(f"diagnostic failed: {result.get('reason')}, cleanup={result['cleanup_ok']}")
    if (set(result['peer_readback']) != {'client', 'server'} or any(
        p['peer_sha256'] != ab.PREVIOUS_PEER_SHA or p['config_sha256'] != ab.PADDING_SHA or
        p['tls'] != 'TLSv1.3' for p in result['peer_readback'].values())):
        raise ValueError('unexpected baseline on a measured peer')
    report = {'schema': 'rogue-inner-outer-tcp-check-v1', 'status': 'pass', 'project': result['project'],
              'load': 'short', 'lab_image': args.lab_image, 'cleanup_ok': result['cleanup_ok'],
              'peer_readback': result['peer_readback'], 'script_sha256': ab.sha(Path(__file__)),
              'outer_filter': [args.prefix+'.2.2', args.prefix+'.2.3', 4433],
              'inner_filter': [source_nat, resource, 11000],
              'clock': 'CLOCK_MONOTONIC on the same Linux VM; each packet time is relative to its own start_ns',
              'phases': {}}
    if [c['phase'] for c in result['cases']] != ['cold', 'warm']:
        raise ValueError('expected a cold phase followed by warm')
    for case, inner_raw in zip(result['cases'], inner_reports, strict=True):
        phase = case['phase']
        outer = describe(case['capture_raw'])
        inner = describe(inner_raw)
        if not (outer['start_ns'] <= inner['start_ns'] < inner['end_ns'] <= outer['end_ns']):
            raise ValueError('inner capture outside outer capture bounds')
        termination = check_inner(inner['packets'])
        if phase == 'warm' and any(any(p['tcp_flags'][flag] for flag in ('syn', 'fin', 'rst'))
                                   for p in outer['packets']):
            raise ValueError('warm outer connection did not persist')
        if case['capture']['phase_check'] != 'valid' or case['application']['outcome'] != 'success':
            raise ValueError('invalid phase or incomplete application exchange')
        report['phases'][phase] = {'outer': outer, 'inner': inner, 'inner_termination': termination,
                                   'verified_reply_bytes': case['application']['useful_down']}
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prefix', default='10.244')
    parser.add_argument('--lab-image', required=True)
    parser.add_argument('--output', type=Path, required=True, help='new report path')
    args = parser.parse_args()
    network = ipaddress.IPv4Network(args.prefix + '.0.0/16')
    if not network.is_private or network.overlaps(ipaddress.IPv4Network('10.253.240.0/30')):
        parser.error('choose an unused private prefix outside the tunnel network')
    if args.output.exists() or not args.output.parent.is_dir():
        parser.error('output must be a new file in an existing directory')
    local_docker()
    ensure_image(args.lab_image)
    ensure_subnets(args.prefix)
    with tempfile.TemporaryDirectory(prefix='rogue-inner-check-') as tmp:
        report = run(args, Path(tmp))
    with args.output.open('x') as out:
        json.dump(report, out, indent=2, allow_nan=False)
        out.write('\n')
