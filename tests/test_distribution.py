"""Offline distribution checks. No executable, image or installer builds."""
import json
from pathlib import Path
import re
import runpy
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'server'))
import package_vps


class DistributionTests(unittest.TestCase):
    def test_slow_service_overlay_only_changes_ssh_windows(self):
        build = runpy.run_path(str(ROOT / 'client/betty/build_windows.py'))
        source = ROOT / 'client/core/flow.go'
        original = source.read_bytes()
        with tempfile.TemporaryDirectory() as folder:
            overlay = build['slow_overlay'](Path(folder))
            changes = json.loads(overlay.read_text('utf-8'))['Replace']
            self.assertEqual(list(changes), [str(source)])
            variant = Path(changes[str(source)]).read_text('utf-8')
            self.assertIn('sharedStreamWindow = 128 << 10', variant)
            self.assertIn('sharedConnWindow   = 192 << 10', variant)
            restored = variant.replace('sharedStreamWindow = 128', 'sharedStreamWindow = 512')
            restored = restored.replace('sharedConnWindow   = 192', 'sharedConnWindow   = 768')
            self.assertEqual(restored, source.read_text('utf-8'))
        self.assertEqual(original, source.read_bytes())

    def test_source_manifest_tracks_runtime_go_files(self):
        names = package_vps.FILES
        self.assertEqual(len(names), len(set(names)))
        for name in names:
            path = ROOT / name
            self.assertTrue(path.is_file() and path.resolve() == path, name)
        expected = {p.relative_to(ROOT).as_posix()
                    for directory in ('server/go', 'journal')
                    for p in (ROOT / directory).rglob('*.go')
                    if not p.name.endswith('_test.go')}
        self.assertEqual({name for name in names if name.endswith('.go')}, expected)

    def test_source_bundle_is_explicit_reproducible_and_exclusive(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(package_vps, 'ROOT', Path(folder).resolve()):
            root = package_vps.ROOT
            for name in (*package_vps.FILES, 'server/go/private.go', 'server/.env', 'server/go/check_test.go'):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b'fixture\r\n')
            first, second = root / 'a.tar.gz', root / 'b.tar.gz'
            package_vps.package(first)
            package_vps.package(second)
            self.assertEqual(first.read_bytes(), second.read_bytes())
            with self.assertRaises(FileExistsError):
                package_vps.package(first)
            with tarfile.open(first) as archive:
                prefix = 'rogue-vpn-server-go/'
                self.assertEqual(archive.getnames(), [prefix+n for n in sorted(package_vps.FILES)])
                script = archive.getmember(prefix + 'server/export-logs.sh')
                self.assertEqual(script.mode, 0o755)
                self.assertEqual(archive.extractfile(script).read(), b'fixture\n')

    def test_installer_and_gateway_instructions_match_their_packages(self):
        client = ROOT / 'client/betty'
        manifest = (client / 'pubspec.yaml').read_text('utf-8')
        version = re.search(r'^version:\s+(\d+\.\d+\.\d+)', manifest, re.M)[1]
        package = ElementTree.parse(client / 'windows/betty.wxs').find('{*}Package')
        self.assertEqual(package.get('Version'), version)
        control = ROOT / 'server/control'
        release = runpy.run_path(str(control / 'build.py'))
        output = release['OUTPUT']
        version = re.fullmatch(r'betty-server-(.+)-linux-amd64\.tar\.gz', output.name)[1]
        docs = (control / 'README.md').read_text('utf-8')
        self.assertIn(output.name, docs)
        self.assertIn(output.name + '.sha256', docs)
        self.assertEqual(release['BINARIES'], {
            'betty-control': control,
            'rogue-go': ROOT / 'server/go',
            'betty-ssh-keys': ROOT / 'server/go/cmd/betty-ssh-keys',
            'rogue-relay': ROOT / 'server/go/cmd/rogue-relay',
        })
        for binary in release['BINARIES']:
            self.assertIn(f'`{binary}`', docs)
        tags = re.findall(r'betty-gateway:([\d.]+)', docs)
        self.assertGreaterEqual(len(tags), 2)
        self.assertEqual(set(tags), {version})

    def test_ssh_example_matches_the_supplied_server_policy(self):
        control = ROOT / 'server/control'
        routes = json.loads((control / 'routes.example.json').read_text('utf-8'))['routes']
        ssh = [route for route in routes if 'ssh' in route]
        self.assertTrue(ssh)
        self.assertTrue({r['gateway'] for r in ssh}.isdisjoint(r['gateway'] for r in routes if 'ssh' not in r))
        policy = (control / '02-betty-tunnel.conf').read_text('utf-8').splitlines()
        helper = (ROOT / 'server/go/cmd/betty-ssh-keys/main.go').read_text('utf-8')
        contract = (ROOT / 'server/go/access/access.go').read_text('utf-8')
        self.assertIn('access.SSHGatewayPort', helper)
        for route in ssh:
            settings = route['ssh']
            target = f"127.0.0.1:{settings['gateway_port']}"
            self.assertIn('Match User ' + settings['user'], policy)
            self.assertIn('PermitOpen ' + target, [line.strip() for line in policy])
            self.assertRegex(contract, rf'SSHGatewayPort\s*=\s*{settings["gateway_port"]}\b')
            self.assertRegex(contract, rf'SSHUser\s*=\s*"{re.escape(settings["user"])}"')
