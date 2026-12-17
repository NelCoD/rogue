#!/usr/bin/env python3
"""Exercise the release Go transport through the supplied gateway and Linux TUN."""
import argparse
from contextlib import ExitStack
import ipaddress
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tests'))
from vps_server import run as lab
import gateway_image


def require_pass(output, test_name):
    # A Go test binary also exits successfully when -test.run matches nothing
    # or the selected test calls t.Skip.
    if not any(line.startswith(f'--- PASS: {test_name} ') for line in output.splitlines()):
        raise ValueError(f'{test_name} did not run to completion')


def verify(image, subnet, pki_image=None, separate_udp=False):
    lab.local_docker()
    if os.name == 'nt':
        from vps_server.desktop_fixture import credentials, gateway_port
        if not pki_image:
            raise ValueError('Windows needs --pki-image with python3 and openssl')
    project = 'rogue-win-transport-' + secrets.token_hex(5)
    lab.ensure_project_unused(project)
    image = lab.command(['docker', 'image', 'inspect', '--format', '{{.Id}}', image])
    native = gateway_image.identify(lab.command, image)
    arch = lab.command(['docker', 'image', 'inspect', '--format', '{{.Architecture}}', image])
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='rogue-client-test-')))
        if os.name == 'nt':
            deployed, peer, change = stack.enter_context(credentials(root, ROOT/'server/provision.py', pki_image, lab.command))
        else:
            deployed, peer = lab.identities(root)
            shutil.copyfile(root/'different-deployment/peer/ca.crt', peer/'foreign-ca.crt')
            def change(action, *args):
                lab.command([sys.executable, str(ROOT/'server/provision.py'), action, deployed, *args])
        lab.readable_in_fixture(peer)
        topology, addr = lab.topology(image, image, deployed, peer, subnet)
        topology['services']['gateway']['environment']['ROGUE_BENCH'] = '1'
        probe = topology['services']['probe']
        if os.name == 'nt':
            win_test = root/'admission-test.exe'
            subprocess.run(['go', 'test', '-c', '-o', str(win_test)], cwd=ROOT/'client/betty/service', check=True)
        # Only the test peer and ordinary socket workload are replaced.
        for args, name in [(['test', '-c'], 'client-test'), (['build'], 'echo-check')]:
            target = '.' if name == 'client-test' else './cmd/echo-check'
            subprocess.run(['go', *args, '-trimpath', '-buildvcs=false', '-o', str(root/name), target],
                           cwd=ROOT/'client/core/bench', check=True,
                           env=dict(os.environ, GOOS='linux', GOARCH=arch, CGO_ENABLED='0'))
            probe['volumes'].append(f'{root/name}:/{name}:ro')
        # Import exactly the profile format betty-profile consumes, including
        # relative PEM paths. The peer directory is private to this fixture.
        for case in ('traffic', 'shutdown', 'wrong-name', 'untrusted', 'unenrolled', 'ip-san', 'revoked'):
            cert = 'old' if case == 'unenrolled' else 'peer'
            profile = dict(endpoint=addr['gateway'], test_subnet=addr['resource']+'/32',
                           dns=addr['resource'], certificate=cert+'.crt', key=cert+'.key',
                           ca='foreign-ca.crt' if case == 'untrusted' else 'ca.crt')
            if case not in ('ip-san', 'revoked'):
                profile['server_name'] = 'incorrect.invalid' if case == 'wrong-name' else 'rogue-server'
            if separate_udp:
                profile['separate_udp'] = True
            (peer/(case+'.json')).write_text(json.dumps(profile))
        probe['environment']['ECHO'] = addr['resource']
        file = root/'compose.json'
        file.write_text(json.dumps(topology))
        compose = ['docker','compose','-p',project,'-f',str(file)]
        wrapper = """import fixture, os, subprocess
with fixture.test_tun(os.environ['ECHO'], os.environ['TRAP']) as fd:
    if fd != 3:
        raise RuntimeError('unexpected TUN descriptor')
    subprocess.run(['/client-test','-test.run=^TestGatewayLinux$', '-test.v'], pass_fds=(fd,), check=True)
"""
        def probe_args(case):
            args = ['exec','-T','-e','ROGUE_TEST_CASE='+case,'-e','TRAP='+addr['trap'],'probe']
            if case in ('traffic', 'shutdown', 'ip-san'):
                # Import the original fixture from its bind mount at /fixture.py.
                args += ['python3','-c',"import sys; sys.path.insert(0,'/')\n"+wrapper]
            else:
                args += ['/client-test','-test.run=^TestGatewayLinux$', '-test.v']
            return [*compose, *args]

        def native_admission(case, profile, state=''):
            with gateway_port(compose, addr['gateway']) as port:
                env = dict(os.environ, ROGUE_FIXTURE_PROFILE=str(profile), ROGUE_FIXTURE_STATE=str(state),
                           ROGUE_FIXTURE_PORT=str(port), ROGUE_TEST_CASE=case)
                result = lab.command([str(win_test), '-test.run=^TestWindowsGatewayAdmission$',
                                      '-test.v'], env=env, timeout=20)
                require_pass(result, 'TestWindowsGatewayAdmission')
                print('windows', case, result, flush=True)

        def test(case):
            result = lab.command(probe_args(case), timeout=45)
            require_pass(result, 'TestGatewayLinux')
            if case in ('traffic','ip-san') and 'dual relay ready' not in result:
                raise ValueError('separate UDP path unused')
            print(case, result, flush=True)
            if os.name != 'nt':
                return
            state = root/'windows-test-state'
            if case == 'traffic' and not state.exists():
                state.mkdir()
                copied = root/'windows-test-import'
                copied.mkdir()
                for name in ('traffic.json','ca.crt','peer.crt','peer.key'):
                    shutil.copyfile(peer/name, copied/name)
                native_admission(case, copied/'traffic.json', state)
                (copied/'peer.key').unlink()
                print('Windows: fresh process, same DPAPI profile, import key removed', flush=True)
                native_admission(case, '', state)
            else:
                native_admission(case, peer/(case+'.json'))

        def stop_live():
            log = root/'shutdown.log'
            with log.open('w') as stream:
                proc = subprocess.Popen(probe_args('shutdown'), stdout=stream, stderr=subprocess.STDOUT)
                try:
                    lab.wait_for(lambda: 'ready for gateway stop' in log.read_text() or proc.poll() is not None)
                    if proc.poll() is not None:
                        raise RuntimeError(log.read_text())
                    lab.command([*compose, 'stop', '-t', '1', 'gateway'])
                    if proc.wait(timeout=15) or 'transport observed gateway stop' not in log.read_text():
                        raise RuntimeError(log.read_text())
                finally:
                    if proc.poll() is None:
                        proc.kill()
                    proc.wait()
            result = log.read_text()
            require_pass(result, 'TestGatewayLinux')
            print(result, flush=True)
            change('renew-server', addr['gateway'])
            lab.readable_in_fixture(deployed/'runtime')
            lab.command([*compose, 'up', '-d', '--wait', 'gateway'], timeout=90)

        try:
            lab.command([*compose,'up','-d','--wait','--wait-timeout','60','--pull','never'],timeout=90)
            actual = gateway_image.verify(
                lambda *args: lab.command([*compose,'exec','-T','gateway',*args]), native)
            print('test gateway Go sha256:', actual, flush=True)
            test('traffic')
            for case in ('wrong-name','untrusted','unenrolled'):
                test(case)
                test('traffic')
            stop_live()
            test('ip-san')
            change('revoke')
            lab.readable_in_fixture(deployed/'runtime')
            lab.command([*compose,'up','-d','--force-recreate','--no-deps','--wait','gateway'],timeout=90)
            test('revoked')
            for suffix in ('.crt', '.key'):
                shutil.copyfile(peer/('peer'+suffix), peer/('old'+suffix))
            change('rotate')
            lab.copy_peer(deployed, peer, 'peer')
            old = json.loads((peer/'ip-san.json').read_text())
            old.update(certificate='old.crt', key='old.key')
            (peer/'unenrolled.json').write_text(json.dumps(old))
            lab.readable_in_fixture(peer)
            lab.readable_in_fixture(deployed/'runtime')
            lab.command([*compose,'up','-d','--force-recreate','--no-deps','--wait','gateway'],timeout=90)
            print('after revoke and rotation: old device then newly issued device', flush=True)
            test('unenrolled')
            test('ip-san')
        finally:
            lab.command([*compose,'down','--timeout','2','--remove-orphans'],timeout=45)
            lab.ensure_no_project_resources(project)
            print('fixture cleanup: no project containers, networks or volumes', flush=True)

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', required=True)
    parser.add_argument('--pki-image', help='local Linux image with Python and OpenSSL CLI for Windows hosts')
    parser.add_argument('--subnet', default='10.230.248.0/24', type=ipaddress.IPv4Network)
    parser.add_argument('--separate-udp', action='store_true', help='test import of a legacy separate_udp profile')
    args = parser.parse_args()
    verify(args.image, args.subnet, args.pki_image, args.separate_udp)
