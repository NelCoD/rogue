from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import provision


class ProvisionTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix", "requires Unix file locking and OpenSSL")
    def test_issue_renew_rotate_and_revoke(self):
        with tempfile.TemporaryDirectory() as temp:
            pki = Path(temp, 'pki')
            cli = [sys.executable, provision.__file__]

            def invoke(action, *args, check=True):
                return subprocess.run([*cli, action, pki, *args], check=check, capture_output=True)

            invoke('init', '127.0.0.1')
            runtime = pki / 'runtime'
            server_key = (runtime / 'server.key').read_bytes()
            self.assertEqual({p.name for p in runtime.iterdir()},
                             {'server.key', 'server.crt', 'ca.crt', 'peer.sha256'})
            self.assertEqual((runtime / 'server.key').stat().st_mode & 0o077, 0)
            self.assertNotEqual(invoke('init', 'example.test', check=False).returncode, 0)
            self.assertEqual((runtime / 'server.key').read_bytes(), server_key)

            def verify(option, host):
                subprocess.run(['openssl', 'verify', '-purpose', 'sslserver', option, host,
                                '-CAfile', runtime / 'ca.crt', runtime / 'server.crt'],
                               check=True, capture_output=True)

            verify('-verify_ip', '127.0.0.1')
            invoke('renew-server', 'vpn.example.test')
            verify('-verify_hostname', 'vpn.example.test')
            self.assertEqual((runtime / 'server.key').read_bytes(), server_key)

            pin = runtime / 'peer.sha256'
            old = pin.read_text()
            invoke('rotate')
            der = ssl.PEM_cert_to_DER_cert((pki / 'peer' / 'peer.crt').read_text())
            self.assertEqual(pin.read_text().strip(), hashlib.sha256(der).hexdigest())
            self.assertNotEqual(old, pin.read_text())
            invoke('revoke')
            self.assertEqual(pin.read_bytes(), b'')

    def test_reject_invalid_subject_alt_names(self):
        for value in ('999.1.1.1', 'one,two.com', 'one\nkeyUsage=critical', '::1', '-bad'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                provision.server_san(value)


class RotationTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.peer = self.root / "peer"
        self.pin = self.root / "runtime" / "peer.sha256"
        self.pin.parent.mkdir()
        (self.root / "issued").mkdir()

        # Windows runners model the link target in a regular file. Renames,
        # failures and cleanup still exercise the real temporary filesystem.
        if os.name == "nt":
            def symlink(link, target):
                link.write_text(str(target))

            stack.enter_context(patch.object(Path, "symlink_to", symlink))
            stack.enter_context(patch.object(os, "readlink", lambda path: Path(path).read_text()))

        def issue(authority, output, name, usage):
            pem = ssl.DER_cert_to_PEM_cert(self.certificate)
            (output / "peer.crt").write_text(pem)

        stack.enter_context(patch.object(provision, "issue", issue))
        self.certificate = b"old"
        provision.new_peer(self.root)
        self.certificate = b"new"

    def check_rollback(self, failing_path):
        before = set(self.root.rglob("*"))
        target = os.readlink(self.peer) if self.peer.exists() else None
        pin = self.pin.read_bytes()
        replace = os.replace

        def fail(source, destination):
            if destination == failing_path:
                raise OSError("replacement failed")
            replace(source, destination)

        with patch.object(os, "replace", fail), self.assertRaisesRegex(OSError, "replacement failed"):
            provision.new_peer(self.root)
        if target is not None:
            self.assertEqual(os.readlink(self.peer), target)
        self.assertEqual(self.pin.read_bytes(), pin)
        self.assertEqual(set(self.root.rglob("*")), before)

    def test_failed_link_replacement(self):
        self.check_rollback(self.peer)

    def test_failed_pin_replacement_and_retry(self):
        self.check_rollback(self.pin)
        provision.new_peer(self.root)
        digest = hashlib.sha256(self.certificate).hexdigest()
        self.assertEqual(os.readlink(self.peer), str(Path("issued") / digest))
        self.assertEqual(self.pin.read_text(), digest + "\n")

    def test_failed_rotation_keeps_revocation(self):
        provision.set_pin(self.root, "")
        self.check_rollback(self.pin)

    def test_failed_rotation_without_previous_link(self):
        self.peer.unlink()
        self.check_rollback(self.pin)
