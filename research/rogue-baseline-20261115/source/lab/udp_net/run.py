#!/usr/bin/env python3
"""Run an isolated, temporary three-container UDP experiment with a local image."""
import argparse
import hashlib
import json
import os
import secrets
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent))
import udp_benchmark
import quic_observer


def command(args, env=None, timeout=30):
    result = subprocess.run(args, env=env, capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f'{args[0]} command failed ({result.returncode}): {result.stderr.strip()}')
    return result.stdout.strip()


def json_log(text, role):
    records = []
    for line in text.splitlines():
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if isinstance(item, dict) and item.get('role') == role:
            records.append(item)
    if len(records) != 1:
        raise RuntimeError(f'expected one {role} JSON record, found {len(records)}')
    return records[0]


def container_log(container):
    result = subprocess.run(['docker', 'logs', container], capture_output=True, text=True, timeout=30)
    if result.returncode:
        raise RuntimeError('docker logs failed: ' + result.stderr.strip())
    return result.stdout + result.stderr


def assess(profile, client, proxy, server):
    observation = {'send_errors': 0, 'server_echo_errors': 0,
                   'corrupt_responses': client['corrupt'] + server['corrupt'],
                   'duplicate_responses': client['duplicates'],
                   'unexpected_datagrams': client['unexpected'],
                   'unanswered': client['unanswered'], 'server_reorder_events': server['reorder_events'],
                   'proxy': proxy}
    assessment = udp_benchmark.assess(profile, observation)
    if client['sent'] != 40 or client['valid_responses'] + client['unanswered'] != client['sent']:
        assessment['failures'].append('client request accounting mismatch')
        assessment['status'] = 'fail'
    return assessment


def verify_compose(config, image_id):
    services, networks = config.get('services', {}), config.get('networks', {})
    if set(services) != {'client', 'proxy', 'server'} or set(networks) != {'front', 'back'}:
        raise RuntimeError('unexpected Compose services or networks')
    if any(not network.get('internal') for network in networks.values()):
        raise RuntimeError('all experiment networks must be internal')
    expected_networks = {'client': {'front'}, 'proxy': {'front', 'back'}, 'server': {'back'}}
    allowed_mounts = {str(ROOT / 'session.py'), str(ROOT.parent / 'udp_impair.py'), str(ROOT.parent / 'udp_benchmark.py'),
                      str(ROOT / 'quic_observation.py'), str(ROOT.parent / 'quic_observer.py'), str(ROOT.parent / 'quic_test_vectors.py')}
    for name, service in services.items():
        volumes = service.get('volumes', [])
        if (service.get('image') != image_id or service.get('pull_policy') != 'never' or
                service.get('build') or service.get('ports') or service.get('network_mode') or
                service.get('privileged') or not service.get('read_only') or
                'ALL' not in service.get('cap_drop', []) or
                set(service.get('networks', {})) != expected_networks[name] or
                len(volumes) != len(allowed_mounts) or {v.get('source') for v in volumes} != allowed_mounts or
                any(v.get('type') != 'bind' or not v.get('read_only') for v in volumes)):
            raise RuntimeError('unsafe or unexpected Compose configuration for ' + name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', required=True, help='pre-existing local image ID or tag with Python')
    parser.add_argument('--profile', choices=list(udp_benchmark.PROFILES), default='baseline')
    parser.add_argument('--seed', type=int, default=20261114)
    parser.add_argument('--quic-observe', action='store_true', help='enable best-effort passive QUIC Initial observer')
    parser.add_argument('--quic-blocked-name', action='append', default=[], help='DNS suffix for QUIC SNI match; requires --quic-observe')
    parser.add_argument('--quic-rfc-vector', action='store_true', help='send a public RFC 9001 v1 vector as an additional fixture')
    args = parser.parse_args()
    if args.quic_blocked_name and not args.quic_observe:
        parser.error('--quic-blocked-name requires --quic-observe')
    if args.quic_rfc_vector and (not args.quic_observe or args.profile!='baseline'):
        parser.error('--quic-rfc-vector requires --quic-observe and baseline profile')
    try: quic_observer.inspect_datagram(b'',args.quic_blocked_name)
    except ValueError: parser.error('invalid QUIC DNS suffix list')
    created = False
    cleanup_error = None
    try:
        docker_host = os.environ.get('DOCKER_HOST')
        if docker_host and not os.environ.get('DOCKER_CONTEXT'):
            if not docker_host.startswith('unix://'):
                raise RuntimeError('only a local unix Docker socket is supported')
        else:
            context = os.environ.get('DOCKER_CONTEXT') or command(['docker', 'context', 'show'])
            endpoint = json.loads(command(['docker', 'context', 'inspect', '--format', '{{json .Endpoints.docker.Host}}', context]))
            if not isinstance(endpoint, str) or not endpoint.startswith('unix://'):
                raise RuntimeError('only a local unix Docker socket is supported')
        image_id = command(['docker', 'image', 'inspect', '--format', '{{.Id}}', args.image])
        if not image_id.startswith('sha256:') or len(image_id) != 71:
            raise RuntimeError('image inspect returned an unexpected ID')
        project = 'rogue-udp-' + secrets.token_hex(8)
        existing_projects = json.loads(command(['docker', 'compose', 'ls', '--all', '--format', 'json']) or '[]')
        if any(x.get('Name') == project for x in existing_projects):
            raise RuntimeError('generated Compose project already exists')
        for resource in ('container', 'network', 'volume'):
            existing = command(['docker', resource, 'ls', '-q', '--filter', 'label=com.docker.compose.project=' + project])
            if existing:
                raise RuntimeError('generated Compose project already has ' + resource + ' resources')
        compose = ['docker', 'compose', '-p', project, '-f', str(ROOT / 'compose.yaml')]
        env = dict(os.environ, UDP_LAB_IMAGE=image_id, UDP_LAB_PROFILE=args.profile, UDP_LAB_SEED=str(args.seed),
                   UDP_LAB_QUIC_OBSERVE='1' if args.quic_observe else '0',
                   UDP_LAB_QUIC_NAMES=json.dumps(args.quic_blocked_name),
                   UDP_LAB_QUIC_VECTOR='1' if args.quic_rfc_vector else '0')
        verify_compose(json.loads(command(compose + ['config', '--format', 'json'], env=env)), image_id)
        created = True
        try:
            command(compose + ['up', '-d', '--no-build', '--pull', 'never'], env=env, timeout=45)
            ids = command(['docker', 'network', 'ls', '-q', '--filter', 'label=com.docker.compose.project=' + project]).splitlines()
            if len(ids) != 2:
                raise RuntimeError('expected exactly two project networks')
            networks = json.loads(command(['docker', 'network', 'inspect', *ids]))
            if any(not n.get('Internal') or n.get('Labels', {}).get('com.docker.compose.project') != project for n in networks):
                raise RuntimeError('project network is not internal')
            containers = {role: command(compose + ['ps', '-a', '-q', role], env=env)
                          for role in ('client', 'proxy', 'server')}
            if any(not value or '\n' in value for value in containers.values()):
                raise RuntimeError('expected one container per role')
            statuses = {role: command(['docker', 'wait', container], timeout=30)
                        for role, container in containers.items()}
            if any(status != '0' for status in statuses.values()):
                logs = {role: container_log(container) for role, container in containers.items()}
                raise RuntimeError('nonzero container exit: ' + json.dumps({'exit_codes': statuses, 'logs': logs}))
            logs = {role: json_log(container_log(container), role)
                    for role, container in containers.items()}
            assessment = assess(args.profile, logs['client'], logs['proxy'], logs['server'])
            if args.quic_rfc_vector:
                observer=logs['proxy'].get('quic_observer',{})
                counts=observer.get('counts') or {}
                if not (logs['client'].get('quic_fixture_verified') and logs['server'].get('quic_fixture_verified')
                        and observer.get('status')=='complete' and counts.get('parsed',0)>=1
                        and counts.get('v1',0)>=1 and counts.get('sni_present',0)>=1):
                    assessment['failures'].append('RFC vector was not forwarded and observed as QUIC v1 Initial')
                    assessment['status']='fail'
            files = [ROOT / 'compose.yaml', ROOT / 'session.py', ROOT.parent / 'udp_impair.py', ROOT.parent / 'udp_benchmark.py',
                     ROOT / 'quic_observation.py', ROOT.parent / 'quic_observer.py', ROOT.parent / 'quic_test_vectors.py']
            hashes = {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in files}
            result = {'schema': 1, 'model': 'three containers, two internal Docker networks; UDP echo',
                      'project': project, 'image_id': image_id, 'profile': args.profile, 'seed': args.seed,
                      'profile_parameters': udp_benchmark.PROFILES[args.profile], 'source_sha256': hashes,
                      'network_internal': True, 'quic_observe_enabled':args.quic_observe, 'quic_rfc_vector':args.quic_rfc_vector,
                      'container_exit_codes': statuses,
                      'client': logs['client'], 'proxy': logs['proxy'], 'server': logs['server'],
                      'acceptance': assessment}
        finally:
            if created:
                try:
                    command(compose + ['down', '--remove-orphans'], env=env, timeout=45)
                except Exception as exc:
                    cleanup_error = str(exc)
        if cleanup_error:
            raise RuntimeError('cleanup failed for ' + project + ': ' + cleanup_error)
        print(json.dumps(result, sort_keys=True))
        status = result['acceptance']['status']
        return 1 if status == 'fail' else 2 if status == 'inconclusive' else 0
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired, RuntimeError) as exc:
        if cleanup_error:
            print('cleanup failure: ' + cleanup_error, file=sys.stderr)
        print('udp_net: ' + str(exc), file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
