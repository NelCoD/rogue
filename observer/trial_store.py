"""Codex trial history. Keep compact checkpoints, including cancelled/partial tests."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import secrets
import sqlite3
import sys
import time
import zlib
from trial_markdown import HEADER, CALIBRATION_HEADER, VALIDATION_HEADER

RETENTION = 30 * 86400
ROOT = (Path(os.environ.get('LOCALAPPDATA', '.')) / 'RogueObserver' if getattr(sys, 'frozen', False)
        else Path(__file__).resolve().parents[1] / 'state/observer-trials')


class Trials:
    def __init__(self, path=None):
        path = path or ROOT / 'trials.sqlite3'
        path.parent.mkdir(exist_ok=True, parents=True)
        self.report_path = path.with_name('observer-report.md')
        self.calibration_path = path.with_name('observer-calibration.md')
        self.validation_path = path.with_name('observer-validation.md')
        self.db = sqlite3.connect(path)
        self.db.execute('PRAGMA secure_delete=ON')
        self.db.execute('''CREATE TABLE IF NOT EXISTS trials (
            id TEXT PRIMARY KEY, utc REAL, summary TEXT, sample BLOB)''')
        self.db.execute('CREATE INDEX IF NOT EXISTS trials_by_time ON trials(utc)')
        self.db.execute('''CREATE TABLE IF NOT EXISTS browser_controls (
            id TEXT PRIMARY KEY, utc REAL, browser TEXT, profiles TEXT)''')
        self.db.execute('''CREATE TABLE IF NOT EXISTS browser_cycles (
            id TEXT PRIMARY KEY, utc REAL, summary TEXT)''')
        self.db.execute('''CREATE TABLE IF NOT EXISTS browser_prefixes (
            id TEXT PRIMARY KEY, utc REAL, sensor INTEGER, samples TEXT)''')
        with self.db:
            self.prune()

    def prune(self):
        cutoff = (time.time()-RETENTION,)
        deleted = self.db.execute('DELETE FROM trials WHERE utc < ?', cutoff)
        removed = self.db.execute('DELETE FROM browser_controls WHERE utc < ?', cutoff)
        cycles = self.db.execute('DELETE FROM browser_cycles WHERE utc < ?', cutoff)
        prefixes = self.db.execute('DELETE FROM browser_prefixes WHERE utc < ?', cutoff)
        if deleted.rowcount or removed.rowcount or cycles.rowcount or prefixes.rowcount:
            for path, header in ((self.report_path, HEADER), (self.calibration_path, CALIBRATION_HEADER),
                                 (self.validation_path, VALIDATION_HEADER)):
                if path.is_file():
                    with path.open('rb') as f:
                        generated = f.readline(128).strip() == header.encode()
                    if generated:
                        path.unlink()

    def _trial(self, run, summary):
        raw = json.dumps(run, separators=(',', ':'), allow_nan=False).encode()
        self.db.execute('INSERT OR REPLACE INTO trials VALUES (?,?,?,?)',
                        (run['id'], run['utc'], json.dumps(summary, allow_nan=False), zlib.compress(raw, 3)))

    def put(self, run, summary):
        with self.db:
            self._trial(run, summary)
            self.prune()

    def add_controls(self, key, browser, profiles, *, session=None, sensor_version=None):
        with self.db:
            self._controls(key, browser, profiles, session, sensor_version, time.time())
            self.prune()

    def _controls(self, key, browser, profiles, session, sensor_version, utc):
        from dataclasses import asdict
        if browser not in ('chrome', 'edge') or not profiles:
            raise ValueError('Нет контрольных профилей.')
        rows = [asdict(p) for p in profiles]
        if session is not None:
            rows = dict(schema=1, session=session, sensor_version=sensor_version, profiles=rows)
        data = json.dumps(rows, allow_nan=False)
        self.db.execute('INSERT INTO browser_controls VALUES (?,?,?,?)', (key, utc, browser, data))

    def control_records(self):
        from traffic_detection.classify import Profile
        for key, browser, data in self.db.execute('SELECT id,browser,profiles FROM browser_controls ORDER BY utc DESC'):
            record = json.loads(data)
            if isinstance(record, list):  # before session grouping
                record = dict(profiles=record)
            session = record.get('session') if record.get('schema') == 1 else None
            yield key, browser, session, record.get('sensor_version'), [Profile(**r) for r in record['profiles']]

    def controls(self):
        for key, browser, _, _, profiles in self.control_records():
            yield key, browser, profiles

    def save_cycle(self, row, *, samples=None, trial=None, prefixes=None):
        """One commit for the trial, qualified controls and their individual decisions."""
        from sensor import SENSOR_VERSION
        from dataclasses import asdict
        with self.db:
            if trial:
                self._trial(*trial)
            for name, profiles in (samples or {}).items():
                if profiles:
                    self._controls(secrets.token_hex(8), name, profiles, row['id'], SENSOR_VERSION, row['utc'])
            if prefixes is not None and row.get('sites'):
                data = json.dumps(prefixes, default=asdict, allow_nan=False, separators=(',', ':'))
                # Check the on-disk schema before the transaction can commit.
                self._prefixes(data)
                self.db.execute('INSERT INTO browser_prefixes VALUES (?,?,?,?)',
                                (row['id'], row['utc'], SENSOR_VERSION, data))
            self.db.execute('INSERT OR REPLACE INTO browser_cycles VALUES (?,?,?)',
                            (row['id'], row['utc'], json.dumps(row, allow_nan=False)))
            self.prune()

    def cycles(self):
        for data, in self.db.execute('SELECT summary FROM browser_cycles ORDER BY utc DESC'):
            yield json.loads(data)

    @staticmethod
    def _prefixes(data):
        from traffic_detection.calibration import check_prefixes, stored_profile, WIDTHS
        from trial_browser import RESOURCES
        widths = {str(n): n for n in WIDTHS}
        try:
            samples = json.loads(data)
            if not isinstance(samples, list):
                raise ValueError
            seen = set()
            for item in samples:
                if (set(item) != {'browser','resource','connection','shapes'}
                        or item['browser'] not in ('chrome','edge') or type(item['connection']) is not int
                        or item['connection'] <= 0 or item['resource'] not in RESOURCES or not item['shapes']):
                    raise ValueError
                identity = item['resource'], item['connection']
                if identity in seen:
                    raise ValueError
                seen.add(identity)
                item['shapes'] = {widths[n]: stored_profile(shape, widths[n])
                                  for n, shape in item['shapes'].items()}
                check_prefixes(item['shapes'])
        except (TypeError, ValueError, KeyError, AttributeError):
            raise ValueError('Повреждены данные браузерных окон.') from None
        return samples

    def prefix_records(self):
        from sensor import SENSOR_VERSION
        for key, utc, sensor, data in self.db.execute('SELECT * FROM browser_prefixes ORDER BY utc, id'):
            yield key, utc, sensor, self._prefixes(data) if sensor == SENSOR_VERSION else None

    def cycle(self, key=None):
        row = self.db.execute('''SELECT summary FROM browser_cycles WHERE (? IS NULL OR id=?)
                              ORDER BY utc DESC LIMIT 1''', (key, key)).fetchone()
        if not row:
            raise ValueError('Нет такого цикла браузеров за последние 30 дней.')
        return json.loads(row[0])

    def list(self):
        for row, in self.db.execute('SELECT summary FROM trials ORDER BY utc DESC'):
            yield json.loads(row)

    def get(self, key=None):
        row = self.db.execute('''SELECT sample, summary FROM trials WHERE (? IS NULL OR id=?)
                              ORDER BY utc DESC LIMIT 1''', (key, key)).fetchone()
        if not row:
            raise ValueError('Замер не найден за последние 30 дней.')
        return json.loads(zlib.decompress(row[0])), json.loads(row[1])

    def close(self):
        self.db.close()


@contextmanager
def exclusive():
    """OS releases the nonblocking byte-range lock if a process crashes."""
    import msvcrt
    ROOT.mkdir(exist_ok=True, parents=True)
    with (ROOT / 'active.lock').open('a+b') as file:
        file.seek(0)
        try:
            msvcrt.locking(file.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            raise ValueError('На устройстве уже выполняется замер Observer.') from None
        try:
            yield
        finally:
            file.seek(0)
            msvcrt.locking(file.fileno(), msvcrt.LK_UNLCK, 1)
