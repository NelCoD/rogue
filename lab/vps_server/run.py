#!/usr/bin/env python3
"""Verify the deployable gateway using an isolated Linux Docker network."""
import argparse
from contextlib import ExitStack
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
SERVER_DIR = HERE.parents[1] / 'server'
sys.path.insert(0, str(HERE.parent))
from awg_lab.run import ensure_project_unused, local_docker
from tun_poc.run import wait_for
import gateway_image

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


def run(args, report):
    network = ipaddress.IPv4Network(args.subnet)
    private = ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')
    if (network.prefixlen != 24 or not any(network.subnet_of(ipaddress.IPv4Network(n)) for n in private)
            or network.overlaps(ipaddress.IPv4Network('10.253.240.0/30'))):
        raise ValueError('choose an available RFC1918 /24 outside the tunnel prefix')
    local_docker()
    project = 'rogue-vps-test-' + secrets.token_hex(6)
    ensure_project_unused(project)
    probe_image = args.probe_image or args.image
    for name in {args.image, probe_image}:
        report['images'][name] = command(['docker', 'image', 'inspect', '--format', '{{.Id}}', name])
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='rogue-vps-test-')))
        if getattr(args,'pki_image',None):
            sys.path.insert(0,str(SERVER_DIR.parent/'client/windows/acceptance'))
            from desktop_fixture import credentials
            report['images'][args.pki_image] = command(['docker','image','inspect','--format','{{.Id}}',args.pki_image])
            def issue(at):
                return stack.enter_context(credentials(at,SERVER_DIR/'provision.py',args.pki_image,command))
            directory,saved,change = issue(root)
            _,other,_ = issue(root/'unrelated')
            for suffix in ('.crt','.key'):
                shutil.copyfile(other/('peer'+suffix),saved/('foreign'+suffix))
            readable_in_fixture(saved)
            readable_in_fixture(directory/'runtime')
        else:
            directory, saved = identities(root)
            def change(action):
                command([sys.executable,str(SERVER_DIR/'provision.py'),action,directory])
        native = gateway_image.identify(command,args.image)
        doc, addr = topology(args.image, probe_image, directory, saved, network)
        composefile = root / 'compose.json'
        composefile.write_text(json.dumps(doc))
        compose = ['docker', 'compose', '-p', project, '-f', str(composefile)]

        def logs(role):
            return command([*compose, 'logs', '--no-log-prefix', '--no-color', role])

        def probe(*params):
            output = command([*compose, 'exec', '-T', 'probe', 'python3', '/fixture.py', *params],
                             timeout=60)
            return json.loads(output.splitlines()[-1])

        def wait_listening():
            wait_for(lambda: 'listening' in logs('gateway').splitlines())

        def check_receivers():
            for role in ('resource', 'trap'):
                if 'forbidden payload delivered' in logs(role):
                    raise AssertionError('forbidden datagram reached ' + role)

        def recreate():
            command([*compose, 'up', '-d', '--force-recreate', '--no-deps', '--no-build',
                     '--pull', 'never', 'gateway'], timeout=45)
            wait_listening()

        def start():
            command([*compose, 'up', '-d', '--no-build', '--pull', 'never'], timeout=90)
            wait_listening()
            if native:
                report['running_sha256'] = gateway_image.verify(
                    lambda *args: command([*compose,'exec','-T','gateway',*args]),native,None)
            for role in ('resource', 'trap'):
                wait_for(lambda: 'echo listening' in logs(role))

        def revoke_live():
            # Windows selectors cannot monitor an anonymous subprocess pipe.
            path = root/'hold.log'
            with path.open('w') as log:
                hold = subprocess.Popen([*compose,'exec','-T','probe','python3','/fixture.py','hold'],
                                        stdout=log,stderr=subprocess.STDOUT)
                try:
                    wait_for(lambda: 'active' in path.read_text().splitlines() or hold.poll() is not None)
                    if hold.poll() is not None:
                        raise RuntimeError('failed to establish a live peer for revocation')
                    change('revoke')
                    readable_in_fixture(directory / 'runtime')
                    recreate()
                    if hold.wait(timeout=10):
                        raise RuntimeError('active peer did not observe closure: ' + path.read_text())
                    return json.loads(path.read_text().splitlines()[-1])
                finally:
                    if hold.poll() is None:
                        hold.kill()
                    hold.wait()

        checks = report['checks']
        try:
            start()
            for role in ('resource', 'trap'):
                checks['direct_' + role] = probe('direct', addr[role])
            checks['credentials'] = probe('auth')
            checks['private_exception'] = probe('exercise', addr['resource'], addr['trap'])
            checks['reconnect'] = probe('exercise', addr['resource'], addr['trap'])
            check_receivers()
            checks['active_revocation'] = revoke_live()
            checks['revocation'] = probe('revoked')
            change('rotate')
            copy_peer(directory, saved, 'peer')
            readable_in_fixture(saved)
            readable_in_fixture(directory / 'runtime')
            del doc['services']['gateway']['environment']['ROGUE_ALLOWED_NETWORK']
            composefile.write_text(json.dumps(doc))
            recreate()
            checks['restored_peer_default_policy'] = probe('default-private', addr['resource'], addr['trap'])
            check_receivers()
            command([*compose, 'down', '--timeout', '2'], timeout=45)
            doc, addr = topology(args.image, probe_image, directory, saved, PUBLIC_FIXTURE)
            composefile.write_text(json.dumps(doc))
            start()
            checks['public_controls'] = probe('direct', addr['resource'], addr['trap'])
            checks['public_egress_and_operator_exclusion'] = probe('exercise', addr['resource'], addr['trap'])
            check_receivers()
        except BaseException:
            try:
                report['gateway_logs'] = logs('gateway')[-3000:]
            except RuntimeError:
                pass
            raise
        finally:
            command([*compose, 'down', '--remove-orphans', '--timeout', '2'], timeout=45)
            for resource in ('container', 'volume', 'network'):
                if command(['docker', resource, 'ls', '-aq' if resource == 'container' else '-q',
                            '--filter', 'label=com.docker.compose.project=' + project]):
                    raise RuntimeError('test project did not release its ' + resource)
            report['cleanup_ok'] = True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', required=True, help='locally built VPS gateway image')
    parser.add_argument('--pki-image', help='issue disposable identities on Linux tmpfs (required on Windows)')
    parser.add_argument('--probe-image', help='local Linux image with Python 3 and iproute2 (defaults to --image)')
    parser.add_argument('--subnet', default='10.230.243.0/24', help='unused RFC1918 /24 for the internal test')
    args = parser.parse_args()
    report = {'status': 'fail', 'images': {}, 'checks': {}, 'cleanup_ok': False}
    try:
        run(args, report)
        report['status'] = 'pass'
    except (OSError, ValueError, RuntimeError, AssertionError, subprocess.SubprocessError) as exc:
        report['error'] = str(exc)
    print(json.dumps(report, indent=2))
    return int(report['status'] != 'pass')


if __name__ == '__main__':
    sys.exit(main())
