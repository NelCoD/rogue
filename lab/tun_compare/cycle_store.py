"""Local, owned TUN cycle archives. Never traverse or prune research or loose results."""
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys
from zipfile import BadZipFile, ZipFile, ZIP_DEFLATED
from zlib import error as ZlibError

ROOT = Path(__file__).resolve().parents[2] / 'state' / 'tun-cycles'
SCHEMA = 'rogue-tun-cycle-v1'
ID = re.compile(r'[0-9]{8}T[0-9]{12}Z-[a-f0-9]{12}')
ISSUE = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}')
MEMBER = re.compile(r'[a-z][a-z0-9-]*\.json')


def new_id():
    return datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ-') + secrets.token_hex(6)


def linked(path):
    # Includes Windows junctions on Python 3.11.
    return path.is_symlink() or (path.exists() and
        bool(getattr(path.lstat(), 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT))


@contextmanager
def exclusive(root):
    """Serialize runs and maintenance. An OS lock is released even on process death."""
    if linked(root.parent) or linked(root) or linked(root / '.lock'):
        raise ValueError('unexpected link in cycle storage')
    root.mkdir(parents=True, exist_ok=True)
    with (root / '.lock').open('a+b') as file:
        if os.name == 'nt':
            import msvcrt
            file.seek(0)
            msvcrt.locking(file.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def digest(data):
    return hashlib.sha256(data).hexdigest()


def check_manifest(m, name):
    if (m['schema'] != SCHEMA or m['id'] != name or not ID.fullmatch(name)
            or m['stage'] not in ('quick', 'confirm', 'full')
            or m['profile'] not in (('delay', 'loss', 'clean') if m['stage']=='confirm' else (None,))
            or m['status'] not in ('pass', 'failed')
            or (m['status']=='failed' and not ISSUE.fullmatch(m['issue']))
            or (m['status']=='pass' and (m['issue'] is not None or not m['files']))
            or not isinstance(m['files'], dict) or 'cycle.json' in m['files']
            or any(not MEMBER.fullmatch(k) for k in m['files'])):
        raise ValueError('invalid cycle manifest')


def inspect(folder):
    """Only a complete, unambiguous archive with intact members is eligible."""
    path = folder / 'reports.zip'
    if (not ID.fullmatch(folder.name) or linked(folder) or linked(path)
            or not path.is_file() or linked(folder / 'PIN')
            or any(p.name not in ('reports.zip','PIN') for p in folder.iterdir())):
        raise ValueError('not a managed cycle')
    with ZipFile(path) as z:
        m = json.loads(z.read('cycle.json'))
        check_manifest(m, folder.name)
        if sorted(z.namelist()) != sorted(['cycle.json', *m['files']]):
            raise ValueError('unexpected archive members')
        for filename, expected in m['files'].items():
            if digest(z.read(filename)) != expected:
                raise ValueError('changed cycle evidence')
    return m


def seal(root, meta, files):
    """Publish only after verifying the ZIP. Interrupted writes are never eligible."""
    manifest = dict(meta, schema=SCHEMA, files={k:digest(v) for k,v in files.items()})
    check_manifest(manifest, manifest['id'])
    folder = root / manifest['id']
    folder.mkdir()
    tmp = folder / 'reports.part'
    with ZipFile(tmp, 'x', compression=ZIP_DEFLATED, compresslevel=6) as z:
        for name, data in files.items():
            z.writestr(name, data)
        z.writestr('cycle.json', json.dumps(manifest, allow_nan=False, sort_keys=True))
    with ZipFile(tmp) as z:
        if (json.loads(z.read('cycle.json')) != manifest or
                any(z.read(name) != data for name,data in files.items())):
            raise ValueError('archive verification failed')
    tmp.rename(folder / 'reports.zip')
    return manifest


def inventory(root):
    """Newest first, using the immutable UTC run ID, never directory mtime."""
    if not root.exists():
        return []
    if linked(root.parent) or linked(root):
        raise ValueError('linked storage')
    rows = []
    for folder in sorted(root.iterdir(), key=lambda p:p.name, reverse=True):
        if not ID.fullmatch(folder.name):
            continue
        try:
            m = inspect(folder)
        except (BadZipFile, ZlibError, OSError, KeyError, ValueError, TypeError, RuntimeError, EOFError) as error:
            print('Skipping', folder.name, type(error).__name__, file=sys.stderr)
            continue
        rows.append((m, (folder / 'PIN').exists()))
    return rows


def cleanup(root, *, apply=False, resolve=None):
    """Keep two successes per scenario and one example per open issue, plus pins."""
    counts = Counter()
    victims = []
    for m, pinned in inventory(root):
        if pinned:
            continue
        failed = m['status']=='failed'
        key = ('issue', m['issue']) if failed else (m['stage'], m['profile'])
        counts[key] += 1
        if resolve is not None:
            remove = failed and m['issue']==resolve
        else:
            remove = counts[key] > (1 if failed else 2)
        if remove:
            victims.append(m)
    if apply:
        for m in victims:
            folder = root / m['id']
            if (folder.resolve().parent != root.resolve() or inspect(folder) != m
                    or (folder / 'PIN').exists()):
                raise ValueError('cycle changed during cleanup')
            # No globs, recursive deletion or filenames supplied by a manifest.
            (folder / 'reports.zip').unlink()
            folder.rmdir()
    return [m['id'] for m in victims]
