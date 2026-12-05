"""Paired cold/warm measurements of the Rogue peer with a frozen detector."""
import argparse
from collections import Counter
from functools import partial
import gzip
import hashlib
import ipaddress
import json
from pathlib import Path
import random
import sys
import tempfile

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB))
from aligned import analyze, run_tunnels
from awg_lab.run import ensure_image, ensure_subnets, local_docker
from nat_poc.run import RECORD_CONFIG
from packet_dataset import scenarios
from packet_dataset.run_controls import atomic
from traffic_detection import runtime
from tun_poc.run import certs, cmd

BASELINE = LAB.parent / 'research' / 'rogue-baseline-20261115' / 'source' / 'lab'
PREVIOUS_PEER = BASELINE / 'nat_poc/peer.py'
CURRENT_PEER = LAB / 'nat_poc/peer.py'
# Published in the second cycle's run_sources alongside the measured image.
PREVIOUS_PEER_SHA = '9a4c073fdce14033100a148ea0a0654a820aa0dfade3327fdca42e83973ce688'
PADDING_SHA = 'be0d428469cc1b2b5da6543d5561fa89396c3ed6800b30fb9cf79cf4f233db2f'
PINNED = {
    'traffic_detection/classify.py': 'a50caa7ac74a89a27b12f020a01df32943b4828426960362b2f628633b93b560',
    'traffic_detection/references.json': 'e0deb581c8024a565ae937d3e761f4d7b32a00c2932bffb96c23caa4d688f24a',
    'packet_capture.py': '6fbb318ae7301c95dab73bc74d125403f747c987a28cefda81fda46d39ae8ae9',
    'aligned/observer.py': '44b8434bae37c0504d323629dc0723e130953ac20950a5ceda1d0c4c59ec048f',
}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def paired_order(seed):
    rng = random.Random(seed)
    first_order = {load: rng.choice(('before', 'after')) for load in scenarios.LOADS}
    pairs = []
    for block in (1, 2):
        loads = list(scenarios.LOADS)
        rng.shuffle(loads)
        for load in loads:
            first = first_order[load]
            order = [first, 'before' if first == 'after' else 'after']
            pairs.append({'block': block, 'load': load, 'order': order if block == 1 else order[::-1]})
    return pairs


def arm_settings(comparison, arm):
    if comparison == 'record-padding':
        return PREVIOUS_PEER, arm == 'after'
    return (PREVIOUS_PEER if arm == 'before' else CURRENT_PEER), True


def topology(peer_path, padding, *args):
    doc = run_tunnels.rogue_compose(*args)
    config_path = '/work/rogue-record-padding.cnf'
    for role in ('client', 'server'):
        service = doc['services'][role]
        if service['environment'].get('OPENSSL_CONF') != config_path:
            raise ValueError('unexpected TLS configuration mount')
        # A file bind over the NAT directory selects only the peer, leaving the
        # workload, packet filter and supporting libraries identical.
        service['volumes'].append(f'{peer_path}:/work/nat/peer.py:ro')
        if not padding:
            del service['environment']['OPENSSL_CONF']
            service['volumes'].remove(f'{RECORD_CONFIG}:{config_path}:ro')
    return doc


def readback(compose):
    # Check only after both phase windows close. Record the effective container
    # environment and the actual handshake version seen by each peer.
    script = ("import hashlib,json,os,ssl,pathlib;"
              "p=os.getenv('OPENSSL_CONF');"
              "print(json.dumps({'config':p,'openssl':ssl.OPENSSL_VERSION,"
              "'peer_sha256':hashlib.sha256(pathlib.Path('/work/nat/peer.py').read_bytes()).hexdigest(),"
              "'config_sha256':hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest() if p else None}))")
    peers = {}
    for role in ('client', 'server'):
        info = json.loads(cmd(compose + ['exec', '-T', role, 'python', '-c', script]))
        lines = cmd(compose + (['exec', '-T', 'client', 'cat', '/tmp/peer.log'] if role == 'client'
                               else ['logs', '--no-log-prefix', '--no-color', 'server']))
        events = [json.loads(line) for line in lines.splitlines() if line.startswith('{')]
        authenticated, = [e for e in events if e['event'] == 'authenticated']
        info.update(tls=authenticated['tls'], tcp_nodelay=authenticated['tcp_nodelay'])
        for field in ('max_packets_per_write', 'num_tickets', 'session_reused'):
            if field in authenticated:
                info[field] = authenticated[field]
        peers[role] = info
    return peers


def session_result(result, capture_path, reference_sha):
    if result['status'] != 'pass' or not result['cleanup_ok']:
        raise RuntimeError(f"session failed: {result.get('reason')}, cleanup={result['cleanup_ok']}")
    if [case['phase'] for case in result['cases']] != ['cold', 'warm']:
        raise ValueError('missing or duplicate measurement phase')
    sections = {}
    rows = []
    for case in result['cases']:
        # Apply the same phase/workload validation used on the archived corpus.
        analyze.add_case([], case, result['project'], result['repetition'], 'fresh')
        section = case['capture']
        raw = case['capture_raw']
        if not raw['drain_complete'] or raw['kernel']['drops'] != 0:
            raise ValueError('incomplete capture')
        if section['vpn_detection']['references_sha256'] != reference_sha:
            raise ValueError('unexpected calibration')
        decision, = section['vpn_detection']['flows']
        sections[case['phase']] = section
        app = case['application']
        rows.append({'phase': case['phase'], 'decision': decision, 'quality': section['quality'],
                     'phase_check': section['phase_check'], 'kernel_drops': raw['kernel']['drops'],
                     'drain_complete': raw['drain_complete'], 'totals': section['flows'][0]['totals'],
                     'verified_response_bytes': app['useful_down'], 'verified_request_count': len(app['attempts']),
                     'request_bytes': app['useful_up'], 'application_duration_ms': app['session_duration_ms']})
    data = json.dumps(sections, separators=(',', ':'), allow_nan=False).encode()
    capture_path.write_bytes(gzip.compress(data, mtime=0))
    return {'project': result['project'], 'capture': capture_path.name,
            'capture_sha256': sha(capture_path), 'cleanup_ok': result['cleanup_ok'], 'phases': rows}


def summarize(sessions):
    summary = {}
    for session in sessions:
        for phase in session['phases']:
            group = summary.setdefault(session['arm'] + '/' + phase['phase'],
                                       {'verdicts': Counter(), 'ip_bytes': Counter(), 'packets': Counter(),
                                        'verified_response_bytes': 0})
            group['verdicts'][phase['decision']['verdict']] += 1
            for direction, counts in phase['totals'].items():
                group['ip_bytes'][direction] += counts['ip_bytes']
                group['packets'][direction] += counts['packets']
            group['verified_response_bytes'] += phase['verified_response_bytes']
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--comparison', choices=('record-padding', 'peer-exchange'), default='record-padding')
    parser.add_argument('--lab-image', required=True)
    parser.add_argument('--prefix', default='10.246')
    parser.add_argument('--seed', type=int, default=20261205)
    parser.add_argument('--output-dir', type=Path, required=True, help='new directory')
    args = parser.parse_args()
    local_docker()
    ensure_image(args.lab_image)
    ensure_subnets(args.prefix)
    if ipaddress.ip_network(args.prefix + '.0.0/16').overlaps(ipaddress.ip_network('10.253.240.0/30')):
        raise ValueError('lab subnet overlaps TUN')
    if {name: sha(LAB / name) for name in PINNED} != PINNED:
        raise ValueError('published detector or sensor changed')
    if sha(PREVIOUS_PEER) != PREVIOUS_PEER_SHA or sha(RECORD_CONFIG) != PADDING_SHA:
        raise ValueError('previous peer or padding differs from the published second cycle')
    if args.comparison == 'peer-exchange' and sha(CURRENT_PEER) == PREVIOUS_PEER_SHA:
        raise ValueError('the peer exchange comparison requires different peer sources')
    for name in ('nat_poc/nft_kernel.py', 'tun_poc/peer.py'):
        if sha(LAB / name) != sha(BASELINE / name):
            raise ValueError('common transport code differs from before version: ' + name)
    sources = (Path(__file__), Path(run_tunnels.__file__), LAB/'aligned/capture.py', RECORD_CONFIG,
               LAB/'nat_poc/run.py', LAB/'dpi_tcp_poc/run.py', PREVIOUS_PEER, CURRENT_PEER, LAB/'tun_poc/peer.py',
               LAB/'nat_poc/nft_kernel.py', LAB/'nat_poc/workload.py', LAB/'workload_contract.py',
               Path(runtime.__file__))
    locks = {str(f.relative_to(LAB.parent)): sha(f) for f in sources}
    plan = paired_order(args.seed)
    args.output_dir.mkdir(mode=0o700)
    path = args.output_dir / 'report.json'
    report = {'schema': f'rogue-aligned-{args.comparison}-ab-v1', 'status': 'incomplete', 'seed': args.seed,
              'lab_image': args.lab_image, 'prefix': args.prefix, 'plan': plan, 'sessions': [],
              'published_sources': PINNED, 'run_sources': locks, 'workload_sha256': scenarios.SHA256,
              'config': {}, 'arm_peer_sha256': {},
              'paired_identity': 'same certificates in both arms of each pair; new identities across pairs'}
    for arm in ('before', 'after'):
        source, padding = arm_settings(args.comparison, arm)
        report['arm_peer_sha256'][arm] = sha(source)
        report['config'][arm] = RECORD_CONFIG.read_text() if padding else 'image system defaults'
    atomic(path, report)
    try:
        for index, pair in enumerate(plan, 1):
            with tempfile.TemporaryDirectory(prefix='rogue-paired-', dir=str(Path('/tmp').resolve())) as directory:
                temp = Path(directory)
                key_dir = temp / 'pki'
                certs(key_dir)
                # Record public certificate digests to check the pairing without retaining any keys.
                public = {role: sha(key_dir / f'{role}.crt') for role in ('server', 'client')}
                for arm in pair['order']:
                    source, padding = arm_settings(args.comparison, arm)
                    item = {'group': 'rogue', 'load': pair['load'], 'repetition': pair['block']}
                    report['current'] = {'pair': index, 'arm': arm, **item}
                    atomic(path, report)
                    result = run_tunnels.one_case(args, item, temp/'case.json', rogue_cert_dir=key_dir,
                                                  rogue_topology=partial(topology, source, padding),
                                                  rogue_readback=readback)
                    capture_path = args.output_dir / f"{index:02d}-{pair['load']}-{arm}.json.gz"
                    if result['status'] != 'pass' or not result['cleanup_ok']:
                        atomic(args.output_dir / f'{index:02d}-{arm}-failed.json', result)
                    sample = session_result(result, capture_path, PINNED['traffic_detection/references.json'])
                    for role, peer in result['peer_readback'].items():
                        if (peer['tls'] != 'TLSv1.3' or peer['tcp_nodelay'] != 0 or
                                peer['peer_sha256'] != report['arm_peer_sha256'][arm] or
                                peer['config_sha256'] != (PADDING_SHA if padding else None)):
                            raise ValueError('unexpected source or transport configuration in ' + role)
                        if args.comparison == 'peer-exchange' and arm == 'after':
                            if (peer.get('max_packets_per_write') != 8 or peer.get('session_reused') is not False or
                                    (role == 'server' and peer.get('num_tickets') != 0)):
                                raise ValueError('unexpected peer exchange settings in ' + role)
                    report['sessions'].append({'pair': index, 'block': pair['block'], 'load': pair['load'],
                                               'arm': arm, 'certificate_sha256': public,
                                               'peer_readback': result['peer_readback'], **sample})
                    del report['current']
                    atomic(path, report)
        if ({name: sha(LAB / name) for name in PINNED} != PINNED or
                any(sha(LAB.parent / name) != digest for name, digest in locks.items())):
            raise ValueError('source changed during measurement')
        report['summary'] = summarize(report['sessions'])
        report['status'] = 'pass'
    finally:
        atomic(path, report)
    print(json.dumps(report['summary'], indent=2))


if __name__ == '__main__':
    main()
