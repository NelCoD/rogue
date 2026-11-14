"""Configuration must keep address isolation and dashboard origin checks explicit."""
import os
import subprocess
import sys
import unittest


class ConfigurationTests(unittest.TestCase):
    def run_import(self, **values):
        env = {**os.environ, **values}
        return subprocess.run(
            [sys.executable, '-c', 'import lab; print(lab.addr("143.3"), lab.DASHBOARD_PORT, lab.DEFAULT["blocked"])'],
            env=env, capture_output=True, text=True,
        )

    def test_alternate_private_prefix_and_port(self):
        result = self.run_import(LAB_NET_PREFIX='172.31', LAB_DASHBOARD_PORT='28765')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), '172.31.143.3 28765 172.31.143.3')

    def test_public_or_malformed_prefix_rejected(self):
        for prefix in ('8.8', '172.32', '172.29.1', 'localhost'):
            with self.subTest(prefix=prefix):
                self.assertNotEqual(self.run_import(LAB_NET_PREFIX=prefix).returncode, 0)

    def test_invalid_port_rejected(self):
        self.assertNotEqual(self.run_import(LAB_DASHBOARD_PORT='65536').returncode, 0)


if __name__ == '__main__':
    unittest.main()
