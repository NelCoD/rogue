import hashlib
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import unittest

import provision


class ProvisionTests(unittest.TestCase):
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
