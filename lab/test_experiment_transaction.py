import base64
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import experiment_transaction as transaction


class ExperimentTransactionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.dpi = self.root / 'dpi'
        self.client = self.root / 'client'
        self.dpi.mkdir()
        self.client.mkdir()
        self.tx = transaction.ExperimentTransaction(self.dpi, self.client)
        self.dpi_file = self.dpi / 'config.json'
        self.client_file = self.client / 'config.json'

    def test_restores_exact_bytes_and_modes_on_exception(self):
        self.dpi_file.write_bytes(b'\x00\xff original\n')
        self.dpi_file.chmod(0o640)
        self.client_file.write_bytes(b'{"transport":"h2"}\n')
        self.client_file.chmod(0o600)
        with self.assertRaisesRegex(RuntimeError, 'abort'):
            with self.tx.transaction():
                self.assertEqual(stat.S_IMODE(self.tx.journal.stat().st_mode), 0o600)
                self.dpi_file.write_bytes(b'changed')
                self.dpi_file.chmod(0o777)
                self.client_file.unlink()
                raise RuntimeError('abort')
        self.assertEqual(self.dpi_file.read_bytes(), b'\x00\xff original\n')
        self.assertEqual(stat.S_IMODE(self.dpi_file.stat().st_mode), 0o640)
        self.assertEqual(self.client_file.read_bytes(), b'{"transport":"h2"}\n')
        self.assertEqual(stat.S_IMODE(self.client_file.stat().st_mode), 0o600)
        self.assertFalse(self.tx.journal.exists())
        self.assertFalse(self.tx.recover())

    def test_initially_absent_files_removed(self):
        with self.tx.transaction():
            self.dpi_file.write_text('temporary')
            self.client_file.write_text('temporary')
        self.assertFalse(self.dpi_file.exists())
        self.assertFalse(self.client_file.exists())

    def test_crashed_process_is_recovered_on_next_start(self):
        self.dpi_file.write_bytes(b'before')
        self.dpi_file.chmod(0o640)
        code = '''import os,sys
from pathlib import Path
from experiment_transaction import ExperimentTransaction
tx=ExperimentTransaction(sys.argv[1],sys.argv[2])
context=tx.transaction(); context.__enter__()
(Path(sys.argv[1])/'config.json').write_bytes(b'after')
(Path(sys.argv[2])/'config.json').write_bytes(b'created')
os._exit(0)
'''
        subprocess.run([sys.executable, '-c', code, str(self.dpi), str(self.client)],
                       cwd=Path(transaction.__file__).parent, check=True)
        self.assertTrue(self.tx.journal.exists())
        self.assertEqual(self.dpi_file.read_bytes(), b'after')
        self.assertTrue(self.tx.recover())
        self.assertEqual(self.dpi_file.read_bytes(), b'before')
        self.assertEqual(stat.S_IMODE(self.dpi_file.stat().st_mode), 0o640)
        self.assertFalse(self.client_file.exists())
        self.assertFalse(self.tx.recover())

    def test_partial_recovery_retries_idempotently(self):
        self.dpi_file.write_bytes(b'dpi')
        self.client_file.write_bytes(b'client')
        context = self.tx.transaction()
        context.__enter__()
        self.dpi_file.write_bytes(b'changed1')
        self.client_file.write_bytes(b'changed2')
        real_replace = transaction._replace_durable
        def fail_client(path, data, mode):
            if path == self.client_file:
                raise OSError('simulated failure')
            return real_replace(path, data, mode)
        with patch.object(transaction, '_replace_durable', side_effect=fail_client):
            with self.assertRaises(transaction.RecoveryError):
                context.__exit__(None, None, None)
        self.assertTrue(self.tx.journal.exists())
        self.assertEqual(self.dpi_file.read_bytes(), b'dpi')
        self.assertEqual(self.client_file.read_bytes(), b'changed2')
        self.assertTrue(self.tx.recover())
        self.assertEqual(self.client_file.read_bytes(), b'client')

    def test_invalid_or_corrupted_journal_refuses_changes(self):
        self.dpi_file.write_bytes(b'keep')
        files = {'dpi': {'data': base64.b64encode(b'not keep').decode(), 'mode': 0o600}, 'client': None}
        journal = {'schema': 1, 'files': files, 'sha256': hashlib.sha256(transaction._canonical(files)).hexdigest()}
        for data in (b'{', b'{}', transaction._canonical({**journal, 'sha256': '0' * 64}),
                     transaction._canonical({**journal, 'files': {**files, 'unexpected': None}})):
            with self.subTest(data=data[:30]):
                self.tx.journal.write_bytes(data)
                with self.assertRaises(transaction.RecoveryError): self.tx.recover()
                self.assertEqual(self.dpi_file.read_bytes(), b'keep')
                self.assertTrue(self.tx.journal.exists())
                with self.assertRaises(transaction.RecoveryError):
                    with self.tx.transaction(): self.fail('unfinished transaction was accepted')

    def test_cannot_start_with_oversized_config(self):
        self.dpi_file.write_bytes(b'x' * (transaction.MAX_CONFIG_BYTES + 1))
        with self.assertRaises(transaction.RecoveryError):
            with self.tx.transaction(): self.fail('oversized snapshot accepted')
        self.assertFalse(self.tx.journal.exists())

    def test_snapshot_refuses_symlink(self):
        target = self.root / 'other'
        target.write_bytes(b'keep')
        self.dpi_file.symlink_to(target)
        with self.assertRaises(transaction.RecoveryError):
            with self.tx.transaction(): self.fail('symlink was followed')
        self.assertEqual(target.read_bytes(), b'keep')
        self.assertFalse(self.tx.journal.exists())


if __name__ == '__main__':
    unittest.main()
