"""Build a source bundle for a clean VPS, without runtime files or lab data."""
import argparse
import gzip
import io
from pathlib import Path
import tarfile


ROOT = Path(__file__).resolve().parents[1]
FILES = (
    'server/control/README.md', 'server/control/routes.example.json', 'server/control/02-betty-tunnel.conf',
    'server/.env.example', 'server/compose.yaml', 'server/Dockerfile.vps',
    'server/Dockerfile.vps.dockerignore', 'server/export-logs.sh', 'server/README.md',
    'server/provision.py', 'server/go/README.md', 'server/go/go.mod', 'server/go/go.sum',
    'server/relay/rogue-relay.socket', 'server/relay/rogue-relay.service',
    'server/relay/rogue-relay@.socket', 'server/relay/rogue-relay@.service',
    'server/relay/50-bbr.conf', 'server/relay/60-tcp-profile.conf',
    # Keep local experiments and files added by the operator out of a delivery.
    'server/go/bridge_metrics_linux.go', 'server/go/feedback_linux.go',
    'server/go/http_linux.go', 'server/go/main_linux.go', 'server/go/metrics_linux.go',
    'server/go/platform_linux.go', 'server/go/relay_linux.go', 'server/go/session_log_linux.go',
    'server/go/access/access.go', 'server/go/cmd/rogue-relay/main_linux.go',
    'server/go/cmd/betty-ssh-keys/main.go',
    'journal/go.mod', 'journal/client.go', 'journal/event.go', 'journal/files.go',
    'journal/flow.go', 'journal/gateway.go', 'journal/journal.go', 'journal/timing.go',
)


def package(output):
    bundle = io.BytesIO()
    with gzip.GzipFile(fileobj=bundle, mode='wb', mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode='w') as archive:
            for name in sorted(FILES):
                path = ROOT / name
                if path.is_symlink() or not path.is_file() or path.resolve() != path:
                    raise ValueError(f'expected regular source file: {path}')
                data = path.read_bytes()
                if path.suffix in ('.sh', '.conf'):
                    data = data.replace(b'\r\n', b'\n')
                item = tarfile.TarInfo('rogue-vpn-server-go/' + name)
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
