#!/usr/bin/env python3
"""Exercise the release Go transport through the supplied gateway and Linux TUN."""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'lab'))
from vps_server import run as lab


def verify(image, subnet):
    lab.local_docker()
    project = 'rogue-win-transport-' + secrets.token_hex(5)
    lab.ensure_project_unused(project)
    arch = lab.command(['docker', 'image', 'inspect', '--format', '{{.Architecture}}', image])
    with tempfile.TemporaryDirectory(prefix='rogue-client-test-') as tmp:
        root = Path(tmp)
        deployed, peer = lab.identities(root)
        shutil.copyfile(root/'different-deployment/peer/ca.crt', peer/'foreign-ca.crt')
        lab.readable_in_fixture(peer)
        topology, addr = lab.topology(image, image, deployed, peer, subnet)
        probe = topology['services']['probe']
        # Only the test peer and ordinary socket workload are replaced.
        for args, name in [(['test', '-c'], 'client-test'), (['build'], 'echo-check')]:
            target = '.' if name == 'client-test' else './cmd/echo-check'
            subprocess.run(['go', *args, '-trimpath', '-buildvcs=false', '-o', str(root/name), target],
                           cwd=ROOT/'client/windows', check=True,
                           env=dict(os.environ, GOOS='linux', GOARCH=arch, CGO_ENABLED='0'))
            probe['volumes'].append(f'{root/name}:/{name}:ro')
        # Import exactly the profile format the Windows CLI consumes, including
        # relative PEM paths. The peer directory is private to this fixture.
        for case in ('traffic', 'shutdown', 'wrong-name', 'untrusted', 'unenrolled', 'ip-san', 'revoked'):
            cert = 'old' if case == 'unenrolled' else 'peer'
            profile = dict(endpoint=addr['gateway'], test_subnet=addr['resource']+'/32',
                           dns=addr['resource'], certificate=cert+'.crt', key=cert+'.key',
                           ca='foreign-ca.crt' if case == 'untrusted' else 'ca.crt')
            if case not in ('ip-san', 'revoked'):
                profile['server_name'] = 'incorrect.invalid' if case == 'wrong-name' else 'rogue-server'
            (peer/(case+'.json')).write_text(json.dumps(profile))
        probe['environment']['ECHO'] = addr['resource']
        file = root/'compose.json'
        file.write_text(json.dumps(topology))
        compose = ['docker','compose','-p',project,'-f',str(file)]
        wrapper = """import fixture, os, subprocess
with fixture.test_tun(os.environ['ECHO'], os.environ['TRAP']) as fd:
    assert fd == 3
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

        def test(case):
            print(case, lab.command(probe_args(case), timeout=45), flush=True)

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
            print(log.read_text(), flush=True)
            lab.command([sys.executable, str(ROOT/'server/provision.py'), 'renew-server', deployed, addr['gateway']])
            lab.readable_in_fixture(deployed/'runtime')
            lab.command([*compose, 'up', '-d', '--wait', 'gateway'], timeout=90)

        try:
            lab.command([*compose,'up','-d','--wait','--wait-timeout','60','--pull','never'],timeout=90)
            actual = lab.command([*compose,'exec','-T','gateway','sha256sum','/opt/rogue/gateway.py']).split()[0]
            if actual != hashlib.sha256((ROOT/'server/gateway.py').read_bytes()).hexdigest():
                raise RuntimeError('image gateway.py differs from workspace')
            for case in ('traffic','wrong-name','untrusted','unenrolled'):
                test(case)
            stop_live()
            test('ip-san')
            lab.command([sys.executable,str(ROOT/'server/provision.py'),'revoke',deployed])
            lab.readable_in_fixture(deployed/'runtime')
            lab.command([*compose,'up','-d','--force-recreate','--no-deps','--wait','gateway'],timeout=90)
            test('revoked')
        finally:
            lab.command([*compose,'down','--timeout','2','--remove-orphans'],timeout=45)
            for resource in ('container','network','volume'):
                if lab.command(['docker',resource,'ls','-q','--filter','label=com.docker.compose.project='+project]):
                    raise RuntimeError('fixture cleanup incomplete')

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', required=True)
    parser.add_argument('--subnet', default='10.230.248.0/24', type=ipaddress.IPv4Network)
    args = parser.parse_args()
    verify(args.image, args.subnet)
