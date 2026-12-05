"""Compare two local, deployed gateway images on the same isolated packet workload."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import gzip
import hashlib
import ipaddress
import json
from pathlib import Path
import random
import secrets
import sys
import tempfile

import run as vps
import packet_capture_lab
from traffic_detection import classify, runtime


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def image_info(image):
    meta = json.loads(vps.command(['docker', 'image', 'inspect', image]))[0]
    source = vps.command(['docker', 'run', '--rm', '--network', 'none', '--read-only',
                          '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true',
                          '--entrypoint', 'sha256sum', meta['Id'], '/opt/rogue/gateway.py'])
    return {'id': meta['Id'], 'platform': meta['Os'] + '/' + meta['Architecture'],
            'gateway_sha256': source.split()[0]}


def capture_one(image, probe_image, directory, saved, network, root, run_id):
    doc, addr = vps.topology(image, probe_image, directory, saved, network)
    capture = packet_capture_lab.service(probe_image, run_id, addr['gateway'], addr['probe'], 4433, 'tcp')
    capture['network_mode'] = 'service:gateway'
    doc['services']['packet_capture'] = capture
    config = root / 'compose.json'
    config.write_text(json.dumps(doc))
    project = 'rogue-detect-ab-' + secrets.token_hex(6)
    vps.ensure_project_unused(project)
    compose = ['docker', 'compose', '-p', project, '-f', str(config)]
    try:
        vps.command([*compose, 'up', '-d', '--no-build', '--pull', 'never',
                     'gateway', 'probe', 'resource'], timeout=90)
        for role, ready in (('gateway', 'listening'), ('resource', 'echo listening')):
            vps.wait_for(lambda: ready in vps.command([*compose, 'logs', '--no-color', '--no-log-prefix', role]).splitlines())
        packet_capture_lab.start(compose, vps.command, vps.wait_for)
        result = vps.command([*compose, 'exec', '-T', 'probe', 'python3', '/fixture.py',
                              'traffic', addr['resource'], addr['trap']], timeout=45)
        observation = packet_capture_lab.stop(compose, vps.command, run_id)
        if observation['quality'] != 'no_known_capture_loss' or len(observation['flows']) != 1:
            raise RuntimeError(f'{run_id}: expected one complete flow, got {len(observation["flows"])}; '
                               f'quality={observation["quality"]}, kernel={observation["kernel"]}')
        return observation, json.loads(result)
    finally:
        vps.command([*compose, '--profile', 'packet-capture', 'down', '--remove-orphans',
                     '--timeout', '2'], timeout=45)
        for resource in ('container', 'volume', 'network'):
            if vps.command(['docker', resource, 'ls', '-aq' if resource == 'container' else '-q',
                            '--filter', 'label=com.docker.compose.project=' + project]):
                raise RuntimeError('A/B project retained ' + resource)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--before', required=True, help='local image of the previous gateway')
    parser.add_argument('--after', required=True, help='local image of the revised gateway')
    parser.add_argument('--probe-image', help='fixed local client and observer image (defaults to --after)')
    parser.add_argument('--output-dir', type=Path, required=True, help='new directory for report and captures')
    parser.add_argument('--subnet', default='10.230.247.0/24')
    parser.add_argument('--pairs', type=int, default=3)
    parser.add_argument('--seed', type=int, default=20261205)
    args = parser.parse_args()
    network = ipaddress.IPv4Network(args.subnet)
    private = tuple(map(ipaddress.IPv4Network, ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')))
    if network.prefixlen != 24 or not any(network.subnet_of(n) for n in private) or network.overlaps(
            ipaddress.IPv4Network('10.253.240.0/30')):
        parser.error('choose an available RFC1918 /24 outside the tunnel prefix')
    if not 2 <= args.pairs <= 10:
        parser.error('pairs must be between 2 and 10')
    refs, reference_digest = runtime.published_references()
    vps.local_docker()
    images = {name: image_info(image) for name, image in (('before', args.before), ('after', args.after))}
    if images['before']['platform'] != images['after']['platform']:
        parser.error('images must use the same platform')
    # TLS settings can change in the image even when gateway.py stays identical.
    if images['before']['id'] == images['after']['id']:
        parser.error('supply two different gateway images')
    probe_image = (json.loads(vps.command(['docker', 'image', 'inspect', args.probe_image]))[0]['Id']
                   if args.probe_image else images['after']['id'])
    sequence = []
    rng = random.Random(args.seed)
    for pair in range(1, args.pairs + 1):
        order = ['before', 'after']
        rng.shuffle(order)
        sequence.extend((pair, name) for name in order)
    args.output_dir.mkdir(mode=0o700)
    report = {'schema': 'rogue-vps-detection-ab-v1', 'status': 'incomplete', 'images': images,
              'probe_image_id': probe_image,
              'utc': datetime.now(timezone.utc).isoformat(), 'seed': args.seed, 'order': sequence,
              'workload': 'one fresh mTLS session; 262144-byte TCP echo, then UDP echoes of 1, 1200, 4000 bytes',
              'capture_point': 'gateway-facing eth0, peer IPv4 and gateway TCP port 4433',
              'reference_count': len(refs), 'published_references_sha256': reference_digest, 'sessions': [],
              'source_sha256': {path.name: digest(path.read_bytes()) for path in
                                (Path(__file__), Path(classify.__file__), Path(runtime.__file__),
                                 vps.HERE / 'fixture.py', vps.HERE / 'run.py', packet_capture_lab.CAPTURE,
                                 Path(packet_capture_lab.__file__))}}
    out = args.output_dir / 'report.json'
    try:
        with tempfile.TemporaryDirectory(prefix='rogue-ab-') as tmp:
            root = Path(tmp)
            directory, saved = vps.identities(root)
            for pair, name in sequence:
                run_id = f'{name}-{pair:02d}'
                capture, checked = capture_one(images[name]['id'], probe_image, directory,
                                               saved, network, root, run_id)
                decision, = classify.inspect_capture(capture, refs)
                blob = json.dumps(capture, separators=(',', ':')).encode()
                path = args.output_dir / (run_id + '.json.gz')
                path.write_bytes(gzip.compress(blob, mtime=0))
                report['sessions'].append({'pair': pair, 'version': name, 'workload_verified': checked,
                                           'decision': decision, 'totals': capture['flows'][0]['totals'],
                                           'capture': path.name, 'capture_json_sha256': digest(blob),
                                           'quality': capture['quality'], 'kernel': capture['kernel'],
                                           'cleanup_verified': True})
                out.write_text(json.dumps(report, indent=2) + '\n')
        report['verdicts'] = {name: dict(Counter(s['decision']['verdict'] for s in report['sessions']
                                                  if s['version'] == name)) for name in images}
        report['status'] = 'pass'
    finally:
        out.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'report': str(out), 'verdicts': report['verdicts']}))


if __name__ == '__main__':
    main()
