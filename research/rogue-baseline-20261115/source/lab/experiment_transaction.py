"""Crash-recoverable snapshots for the two laboratory configuration files.

The caller must serialize the entire transaction, including recovery, within
the app process.  This module is not a cross-process lock: host-side writes and
other processes which bypass the app are outside its guarantees.
"""
import base64
import binascii
import contextlib
import hashlib
import hmac
import json
import os
from pathlib import Path
import stat
import tempfile

MAX_CONFIG_BYTES = 256 * 1024
MAX_JOURNAL_BYTES = 2 * (MAX_CONFIG_BYTES * 4 // 3 + 16) + 4096
JOURNAL_NAME = '.experiment-transaction.json'


class RecoveryError(RuntimeError):
    """Recovery could not be completed safely; keep the journal intact."""


def _fsync_directory(path):
    fd = os.open(path, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _read_regular(path, maximum):
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) |
                     getattr(os, 'O_NONBLOCK', 0))
    except FileNotFoundError:
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > maximum:
            raise RecoveryError('configuration or journal is not a bounded regular file')
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            data = stream.read(maximum + 1)
        if len(data) > maximum:
            raise RecoveryError('configuration or journal exceeds size limit')
        return data, stat.S_IMODE(info.st_mode)
    finally:
        os.close(fd)


def _replace_durable(path, data, mode):
    fd, name = tempfile.mkstemp(prefix='.' + path.name + '.', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as out:
            out.write(data)
            out.flush()
            os.fchmod(out.fileno(), mode)
            os.fsync(out.fileno())
        os.replace(name, path)
        _fsync_directory(path.parent)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(name)


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


class ExperimentTransaction:
    """Save or recover ``config.json`` in two fixed directories.

    Production defaults are the app container mounts. Directory overrides are
    only for isolated tests; journal content never controls filesystem paths.
    Call ``recover()`` before starting app listeners and ``transaction()``
    while holding the same app-wide operation lock.
    """
    def __init__(self, dpi_dir='/dpi', client_dir='/client'):
        self._dpi = Path(dpi_dir)
        self._paths = {'dpi': self._dpi / 'config.json',
                       'client': Path(client_dir) / 'config.json'}
        self.journal = self._dpi / JOURNAL_NAME

    def _snapshot(self):
        result = {}
        for name, path in self._paths.items():
            entry = _read_regular(path, MAX_CONFIG_BYTES)
            result[name] = None if entry is None else {
                'data': base64.b64encode(entry[0]).decode('ascii'), 'mode': entry[1]}
        return result

    def _parse(self, raw):
        try:
            doc = json.loads(raw.decode('utf-8'))
            if (not isinstance(doc, dict) or set(doc) != {'schema', 'files', 'sha256'}
                    or type(doc['schema']) is not int or doc['schema'] != 1):
                raise ValueError('bad journal structure')
            files = doc['files']
            if not isinstance(files, dict) or set(files) != set(self._paths):
                raise ValueError('bad journal file list')
            checksum = doc['sha256']
            if not isinstance(checksum, str) or not hmac.compare_digest(checksum, hashlib.sha256(_canonical(files)).hexdigest()):
                raise ValueError('journal checksum mismatch')
            decoded = {}
            for name, entry in files.items():
                if entry is None:
                    decoded[name] = None
                    continue
                if not isinstance(entry, dict) or set(entry) != {'data', 'mode'}:
                    raise ValueError('bad journal entry')
                mode = entry['mode']
                if type(mode) is not int or not 0 <= mode <= 0o7777 or not isinstance(entry['data'], str):
                    raise ValueError('bad journal metadata')
                data = base64.b64decode(entry['data'], validate=True)
                if len(data) > MAX_CONFIG_BYTES:
                    raise ValueError('snapshot too large')
                decoded[name] = (data, mode)
            return decoded
        except (ValueError, TypeError, UnicodeError, binascii.Error) as exc:
            raise RecoveryError('invalid experiment recovery journal') from exc

    def recover(self):
        """Restore and remove a journal, returning True iff one existed.

        If anything fails, raise RecoveryError and retain the journal so that a
        later startup can retry. Recovery is idempotent even after partial work.
        """
        try:
            entry = _read_regular(self.journal, MAX_JOURNAL_BYTES)
            if entry is None:
                return False
            files = self._parse(entry[0])  # Validate the whole journal first.
            for name, path in self._paths.items():
                item = files[name]
                if item is None:
                    try:
                        path.unlink()
                    except FileNotFoundError:
                        pass
                    else:
                        _fsync_directory(path.parent)
                else:
                    _replace_durable(path, *item)
            self.journal.unlink()
            _fsync_directory(self.journal.parent)
            return True
        except RecoveryError:
            raise
        except OSError as exc:
            raise RecoveryError('failed to recover experiment configuration') from exc

    @contextlib.contextmanager
    def transaction(self):
        """Publish a write-ahead snapshot, then restore on every normal exit."""
        try:
            if _read_regular(self.journal, MAX_JOURNAL_BYTES) is not None:
                raise RecoveryError('unfinished experiment requires recovery')
            files = self._snapshot()
            journal = {'schema': 1, 'files': files,
                       'sha256': hashlib.sha256(_canonical(files)).hexdigest()}
            _replace_durable(self.journal, _canonical(journal), 0o600)
        except RecoveryError:
            raise
        except OSError as exc:
            raise RecoveryError('failed to create experiment journal') from exc
        try:
            yield
        finally:
            self.recover()
