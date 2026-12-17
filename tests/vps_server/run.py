#!/usr/bin/env python3
"""Verify the deployable gateway using an isolated Linux Docker network."""
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time


HERE = Path(__file__).resolve().parent
SERVER_DIR = HERE.parents[1] / 'server'
sys.path.insert(0, str(HERE.parent))
from local_docker import require_local_endpoint

# Number the second isolated bridge like a public egress network to exercise
# the shipped public-address policy. It has no uplink, gateway IP or host route.
PUBLIC_FIXTURE = ipaddress.IPv4Network('93.184.216.192/28')


def command(args, timeout=30, **kwargs):
    p = subprocess.run(args, text=True, capture_output=True, timeout=timeout, **kwargs)
    if p.returncode:
        detail = (p.stdout + '\n' + p.stderr).strip()[-3500:]
        raise RuntimeError(f'{args[0]} returned {p.returncode}\n{detail}')
    return p.stdout.strip()


def copy_peer(directory, saved, name):
    for suffix in ('.key', '.crt'):
        shutil.copy2(directory / 'peer' / ('peer' + suffix), saved / (name + suffix))


def readable_in_fixture(directory):
    # The per-run 0700 temporary parent remains private. Bind-mounts expose
    # these throwaway files to a different UID in rootful Docker on Linux.
    directory.chmod(0o755)
    for item in directory.iterdir():
        item.chmod(0o644)


def identities(root):
    directory = root / 'deployment'
    provision = [sys.executable, str(SERVER_DIR / 'provision.py')]
    command([*provision, 'init', directory, 'rogue-server'])
    saved = root / 'test-identities'
    saved.mkdir(mode=0o700)

    copy_peer(directory, saved, 'old')
    command([*provision, 'rotate', directory])
    copy_peer(directory, saved, 'peer')
    shutil.copy2(directory / 'peer' / 'ca.crt', saved / 'ca.crt')
    foreign = root / 'different-deployment'
    command([*provision, 'init', foreign, 'foreign.invalid'])
    copy_peer(foreign, saved, 'foreign')
    readable_in_fixture(saved)
    readable_in_fixture(directory / 'runtime')
    return directory, saved


def topology(image, probe_image, directory, saved, network, *, journal_project=None):
    env = dict(os.environ, ROGUE_BLOCKED_NETWORKS=str(PUBLIC_FIXTURE[11]) + '/32',
               ROGUE_CONFIG_DIR=str(directory / 'runtime'))
    project_args = []
    if journal_project is not None:
        if not re.fullmatch(r'rogue-flows-[0-9a-f]{12}', journal_project):
            raise ValueError('expected a disposable flows project')
        project_args = ['-p', journal_project]
    production = json.loads(command(['docker', 'compose', *project_args, '-f', str(SERVER_DIR / 'compose.yaml'),
                                     'config', '--format', 'json'], env=env))
    gateway = production['services']['gateway']
    # Keep the actual service's capabilities, TUN mapping, healthcheck, sysctls,
    # mounted credentials and other runtime constraints. Publish no host ports.
    gateway.pop('build')
    gateway.pop('ports')
    # Disposable labs never share the VPS journal volume, even when the
    # production project already exists on this Docker daemon.
    if journal_project is None:
        gateway['volumes'] = [m for m in gateway['volumes'] if m['target'] != '/var/log/rogue']
        gateway['tmpfs'] = ['/var/log/rogue:mode=0700,size=4m']
    else:
        volume = journal_project + '_gateway-logs'
        if (production['volumes'] != {'gateway-logs': {'name': volume}}
                or command(['docker', 'volume', 'ls', '-q', '--filter', 'name=^'+volume+'$'])):
            raise ValueError('expected a new, project-scoped journal volume')
    gateway['environment']['ROGUE_LOG_LEVEL'] = 'INFO'
    gateway.update(image=image, pull_policy='never', restart='no')
    addresses = {name: str(network[offset]) for name, offset in
                 [('gateway', 2), ('probe', 3), ('resource', 10), ('trap', 11)]}
    gateway['networks'] = {'underlay': {'ipv4_address': addresses['gateway']}}
    if network != PUBLIC_FIXTURE:
        gateway['environment']['ROGUE_ALLOWED_NETWORK'] = addresses['resource'] + '/32'
    services = {'gateway': gateway}
    for role in ('probe', 'resource', 'trap'):
        environment = {'SERVER': addresses['gateway'], 'PROBE': addresses['probe'],
                       'PYTHONDONTWRITEBYTECODE': '1'}
        entry = {
            'image': probe_image, 'pull_policy': 'never', 'entrypoint': ['python3'],
            'command': ['/fixture.py', 'serve'], 'read_only': True,
            'cap_drop': ['ALL'], 'security_opt': ['no-new-privileges:true'],
            'networks': {'underlay': {'ipv4_address': addresses[role]}},
            'volumes': [str(HERE / 'fixture.py') + ':/fixture.py:ro'],
            'environment': environment,
        }
        if role == 'probe':
            entry.update(cap_add=['NET_ADMIN'], devices=['/dev/net/tun:/dev/net/tun:rw'],
                         sysctls={'net.ipv4.ping_group_range': '0 2147483647'},
                         command=['-c', 'import signal; signal.pause()'])
            entry['volumes'].append(str(saved) + ':/peer:ro')
        services[role] = entry
    doc = {'services': services, 'networks': {'underlay': {
        'internal': True, 'driver_opts': {'com.docker.network.bridge.inhibit_ipv4': 'true'},
        'ipam': {'config': [{'subnet': str(network)}]}}}}
    if journal_project is not None:
        doc['volumes'] = production['volumes']
    return doc, addresses


def local_docker():
    require_local_endpoint(command)



def ensure_subnets(prefix):
    if prefix not in ('10.245', '10.246'):
        raise ValueError('unexpected acceptance network')
    requested=ipaddress.ip_network(prefix+'.0.0/16')
    ids=command(['docker','network','ls','-q']).splitlines()
    rows=json.loads(command(['docker','network','inspect',*ids])) if ids else []
    for row in rows:
        for config in ((row.get('IPAM') or {}).get('Config') or []):
            value=config.get('Subnet')
            if value and ':' not in value and requested.overlaps(ipaddress.ip_network(value,strict=False)):
                raise ValueError('requested prefix overlaps an existing Docker network')


def ensure_no_project_resources(project):
    # Stopped containers also count, both before starting and after cleanup.
    selector = 'label=com.docker.compose.project=' + project
    for kind in ('container', 'network', 'volume'):
        flags = '-aq' if kind == 'container' else '-q'
        if command(['docker', kind, 'ls', flags, '--filter', selector]):
            raise RuntimeError(f'{project} has an existing {kind}')


def ensure_project_unused(project):
    projects = json.loads(command(['docker', 'compose', 'ls', '--all', '--format', 'json']) or '[]')
    if any(x.get('Name') == project for x in projects):
        raise RuntimeError('generated project collision')
    ensure_no_project_resources(project)


def wait_for(predicate,seconds=15):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        if predicate(): return
        time.sleep(.15)
    raise RuntimeError('timed out waiting for expected state')
