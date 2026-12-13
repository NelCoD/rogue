"""Build a source bundle for a clean VPS, without runtime files or lab data."""
import argparse
import gzip
import io
from pathlib import Path
import tarfile


ROOT = Path(__file__).resolve().parents[1]
FILES = (
    'server/control/README.md', 'server/control/routes.example.json',
    'server/.env.example', 'server/compose.yaml', 'server/Dockerfile.vps',
    'server/Dockerfile.vps.dockerignore', 'server/export-logs.sh', 'server/README.md',
    'server/provision.py', 'server/go/README.md', 'server/go/go.mod', 'server/go/go.sum',
    'server/relay/rogue-relay.socket', 'server/relay/rogue-relay.service',
    'server/relay/rogue-relay@.socket', 'server/relay/rogue-relay@.service',
    'server/relay/50-bbr.conf', 'server/relay/60-tcp-profile.conf', 'journal/go.mod',
)


def package(output):
    files = [ROOT / name for name in FILES]
    for directory in (ROOT / 'server/go', ROOT / 'server/go/access',
                      ROOT / 'server/go/cmd/rogue-relay', ROOT / 'journal'):
        files.extend(p for p in directory.glob('*.go') if not p.name.endswith('_test.go'))
    bundle = io.BytesIO()
    with gzip.GzipFile(fileobj=bundle, mode='wb', mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode='w') as archive:
            for path in sorted(files):
                if path.is_symlink() or not path.is_file() or path.resolve() != path:
                    raise ValueError(f'expected regular source file: {path}')
                data = path.read_bytes()
                if path.suffix == '.sh':
                    data = data.replace(b'\r\n', b'\n')
                item = tarfile.TarInfo('rogue-vpn-server-go/' + path.relative_to(ROOT).as_posix())
                item.size = len(data)
                item.mode = 0o755 if path.suffix == '.sh' else 0o644
                archive.addfile(item, io.BytesIO(data))
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open('xb') as target:
        target.write(bundle.getbuffer())


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path, help='new .tar.gz file')
    package(parser.parse_args().output)
