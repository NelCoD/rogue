"""Assemble the control service, gateway, SSH key helper and relay. Never package state."""
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
SERVER = HERE.parent
DIST = SERVER.parent / 'dist'
OUTPUT = DIST / 'betty-server-1.1.4-linux-amd64.tar.gz'
BINARIES = {
    'betty-control': HERE,
    'rogue-go': SERVER / 'go',
    'betty-ssh-keys': SERVER / 'go/cmd/betty-ssh-keys',
    'rogue-relay': SERVER / 'go/cmd/rogue-relay',
}


def build():
    DIST.mkdir(exist_ok=True)
    env = dict(os.environ, GOOS='linux', GOARCH='amd64', GOAMD64='v1', CGO_ENABLED='0', GOWORK='off')
    with tempfile.TemporaryDirectory(dir=DIST) as temp:
        stage = Path(temp)
        for cwd in (HERE, SERVER / 'go'):
            subprocess.run(['go', 'mod', 'verify'], env=env, cwd=cwd, check=True)
        for name, cwd in BINARIES.items():
            subprocess.run(['go', 'build', '-trimpath', '-buildvcs=false', '-mod=readonly',
                            '-ldflags=-s -w', '-o', stage/name, '.'], env=env, cwd=cwd, check=True)
            with (stage/name).open('rb') as executable:
                header = executable.read(20)
            if header[:6] != b'\x7fELF\x02\x01' or header[18:20] != b'\x3e\x00':
                raise ValueError('Expected Linux amd64 executable')

        for name in ('README.md', 'routes.example.json', 'betty-control.service', 'Dockerfile.gateway'):
            shutil.copyfile(HERE/name, stage/name)
        # Preserve the final blank line in the published 1.1.4 SSH drop-in.
        policy = '02-betty-tunnel.conf'
        (stage/policy).write_bytes((HERE/policy).read_bytes().rstrip(b'\r\n') + b'\n\n')
        shutil.copyfile(SERVER/'export-logs.sh', stage/'export-logs.sh')
        (stage/'Dockerfile.gateway.dockerignore').write_text('**\n!rogue-go\n!export-logs.sh\n')
        licenses = stage/'licenses'
        licenses.mkdir()
        goroot = subprocess.check_output(['go', 'env', 'GOROOT'], cwd=HERE, env=env, text=True).strip()
        shutil.copyfile(Path(goroot)/'LICENSE', licenses/'Go.txt')
        for module in ('github.com/skip2/go-qrcode', 'golang.org/x/time', 'golang.org/x/sys',
                       'gvisor.dev/gvisor', 'github.com/google/btree', 'golang.org/x/exp'):
            info = subprocess.check_output(['go','list','-m','-json',module],cwd=HERE,env=env,text=True)
            shutil.copyfile(Path(json.loads(info)['Dir'])/'LICENSE',licenses/(module.split('/')[-1]+'.txt'))
        checksums = []
        package = stage/'package.tar.gz'
        with (package.open('wb') as stream,
              gzip.GzipFile(filename='', fileobj=stream, mode='wb', mtime=0) as compressed,
              tarfile.open(fileobj=compressed, mode='w') as archive):
            for path in sorted(stage.rglob('*')):
                if not path.is_file() or path.name == 'package.tar.gz':
                    continue
                name = path.relative_to(stage).as_posix()
                data = path.read_bytes()
                binary = name in BINARIES
                if not binary:
                    data = data.replace(b'\r\n', b'\n')
                checksums.append(f'{hashlib.sha256(data).hexdigest()}  {name}\n')
                entry = tarfile.TarInfo('betty/'+name)
                entry.mode = 0o755 if binary or name.endswith('.sh') else 0o644
                entry.size = len(data)
                archive.addfile(entry, io.BytesIO(data))
            data = ''.join(checksums).encode()
            manifest = tarfile.TarInfo('betty/SHA256SUMS')
            manifest.size = len(data)
            archive.addfile(manifest, io.BytesIO(data))
        with package.open('rb') as stream:
            digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        checksum = stage/(OUTPUT.name + '.sha256')
        checksum.write_bytes(f'{digest}  {OUTPUT.name}\n'.encode('ascii'))
        os.replace(package, OUTPUT)
        os.replace(checksum, DIST/checksum.name)
    print(OUTPUT)
    print(digest)


if __name__ == '__main__':
    build()
