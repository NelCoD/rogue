"""Assemble the two Linux binaries from an explicit list. Never package state."""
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
OUTPUT = DIST / 'betty-server-1.1.2-linux-amd64.tar.gz'


def build():
    DIST.mkdir(exist_ok=True)
    env = dict(os.environ, GOOS='linux', GOARCH='amd64', CGO_ENABLED='0', GOWORK='off')
    with tempfile.TemporaryDirectory(dir=DIST) as temp:
        stage = Path(temp)
        for cwd, name in [(HERE, 'betty-control'), (SERVER/'go', 'rogue-go')]:
            subprocess.run(['go', 'mod', 'verify'], env=env, cwd=cwd, check=True)
            subprocess.run(['go', 'build', '-trimpath', '-buildvcs=false', '-mod=readonly',
                            '-ldflags=-s -w', '-o', stage/name, '.'], env=env, cwd=cwd, check=True)
            header = (stage/name).read_bytes()[:20]
            if header[:6] != b'\x7fELF\x02\x01' or header[18:20] != b'\x3e\x00':
                raise ValueError('Expected Linux amd64 executable')

        for name in ('README.md', 'routes.example.json', 'betty-control.service', 'Dockerfile.gateway'):
            shutil.copyfile(HERE/name, stage/name)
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
        with tarfile.open(stage/'package.tar.gz', 'w:gz') as archive:
            for path in sorted(stage.rglob('*')):
                if not path.is_file() or path.name == 'package.tar.gz':
                    continue
                name = path.relative_to(stage).as_posix()
                data = path.read_bytes()
                binary = name in ('betty-control', 'rogue-go')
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
        os.replace(stage/'package.tar.gz', OUTPUT)
    print(OUTPUT)


if __name__ == '__main__':
    build()
