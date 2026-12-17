"""Build and verify the Go gateway on the local lab runtime."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import tempfile

ROOT = Path(__file__).resolve().parents[1]
GO = ROOT/'server/go'


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def sources():
    journal = ROOT/'journal'
    paths = [GO/'go.mod', GO/'go.sum', GO/'Dockerfile',
             journal/'go.mod',
             *(f for folder in (GO, GO/"access", journal) for f in folder.glob('*.go') if not f.name.endswith('_test.go'))]
    return {f.relative_to(ROOT).as_posix(): digest(f) for f in sorted(paths)}


def source_id(files):
    return hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()


def identify(cmd, image, *, allow_base=False):
    config = json.loads(cmd(['docker', 'image', 'inspect', '--format', '{{json .Config}}', image]))
    labels = config.get('Labels') or {}
    if labels.get('org.rogue.engine') != 'go':
        if allow_base and 'rogue-go' not in str(config.get('Entrypoint')):
            return None
        raise ValueError('expected a verified Go gateway')
    files = sources()
    binary = labels.get('org.rogue.binary') or ''
    if (config.get('Entrypoint') != ['/usr/local/bin/rogue-go']
            or labels.get('org.rogue.source') != source_id(files)
            or not re.fullmatch('[0-9a-f]{64}', binary)):
        raise ValueError('unexpected gateway entrypoint, digest or outdated Go image')
    return {'binary': binary, 'sources': files}


def verify(execute, native):
    if (execute('cat', '/proc/1/comm') != 'rogue-go'
            or execute('sha256sum', '/proc/1/exe').split()[:1] != [native['binary']]):
        raise ValueError('running gateway does not match Go image')
    return native['binary']


def main():
    from vps_server.run import local_docker
    from vps_server.run import command as cmd
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--base', required=True, help='local Python test image with networking utilities')
    p.add_argument('--tag', required=True)
    args = p.parse_args()
    local_docker()
    base = json.loads(cmd(['docker', 'image', 'inspect', args.base]))[0]
    if base['Os'] != 'linux' or identify(cmd, base['Id'], allow_base=True):
        raise ValueError('expected a Linux test base')
    with tempfile.TemporaryDirectory(prefix='rogue-go-') as directory:
        context = Path(directory)
        binary = context/'rogue-go'
        files = sources()
        env = dict(os.environ, GOOS='linux', GOARCH=base['Architecture'], CGO_ENABLED='0', GOWORK='off')
        cmd(['go', 'build', '-mod=readonly', '-trimpath', '-buildvcs=false', '-o', str(binary), '.'],
            cwd=GO, env=env, timeout=180)
        if files != sources():
            raise ValueError('Go sources changed during build')
        shutil.copyfile(GO/'Dockerfile', context/'Dockerfile')
        cmd(['docker','build','--pull=false','--network','none','--build-arg','BASE_IMAGE='+args.base,
             '--build-arg','BINARY_SHA256='+digest(binary),'--build-arg','SOURCE_SHA256='+source_id(files),
             '-t',args.tag,str(context)], timeout=180)
        result = identify(cmd, args.tag)
        if result['binary'] != digest(binary):
            raise ValueError('built image does not match local executable')
        print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
