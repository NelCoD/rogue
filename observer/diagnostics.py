"""Post-hoc correlation only. Read selected exports in memory, never extract files."""
from datetime import datetime
import gzip
import io
import json
from pathlib import Path
import re
import tarfile
import zipfile

LIMIT = 32 * 1024**2
NAMES = re.compile(r'(?:client|gateway)(?:\.[0-9]+)?\.jsonl')
EVENT = re.compile('[a-z_]{1,48}')
SESSION = re.compile('[0-9a-f]{32}')
BUILD = re.compile('[0-9a-f]{64}')


def streams(path):
    if path.stat().st_size > LIMIT:
        raise ValueError('Файл журнала больше 32 МиБ')
    if path.suffix.lower() == '.zip':
        with zipfile.ZipFile(path) as archive:
            for entry in archive.infolist():
                if NAMES.fullmatch(Path(entry.filename).name):
                    with archive.open(entry) as stream:
                        yield stream
    elif path.suffix.lower() in ('.gz', '.tgz'):
        with gzip.open(path) as stream:
            raw = stream.read(LIMIT + 1)
        if len(raw) > LIMIT:
            raise ValueError('Распакованный журнал больше 32 МиБ')
        with tarfile.open(fileobj=io.BytesIO(raw), mode='r:') as archive:
            for entry in archive:
                if entry.isfile() and NAMES.fullmatch(Path(entry.name).name):
                    with archive.extractfile(entry) as stream:
                        yield stream
    else:
        with path.open('rb') as stream:
            yield stream


def parse(raw):
    record = json.loads(raw)
    if not isinstance(record, dict) or record.get('component') not in ('client', 'gateway'):
        return None
    ts = datetime.fromisoformat(record['ts'])
    if ts.tzinfo is None or not EVENT.fullmatch(str(record['event'])):
        return None
    sid, build = record.get('session_id', ''), record.get('build_sha256', '')
    if (sid and not SESSION.fullmatch(sid)) or (build and not BUILD.fullmatch(build)):
        return None
    fields = []
    stats = record.get('client_stats') or record.get('stats') or {}
    for key, title in [('wintun_dropped_packets', 'Wintun, отброшено'),
                       ('main_dropped_batches', 'основной канал, потери групп'),
                       ('udp_dropped_batches', 'UDP, потери групп'),
                       ('downtime_ms', 'простой, мс'), ('reconnects', 'переподключения')]:
        value = stats.get(key) or record.get(key)
        if type(value) is int and value > 0:
            fields.append(f'{title} {value}')
    for lane in ('main', 'parallel', 'udp'):
        values = stats.get(lane, {})
        for key, title, scale in [('rtt_p50_us', 'RTT p50, мс', .001), ('retrans', 'повторы', 1)]:
            v = values.get(key)
            if type(v) is int and v > 0:
                fields.append(f'{lane} {title} {v * scale:g}')
    if record.get('lost'):
        fields.append('есть пропуски журнала')
    interval = stats.get('interval_ms', 0)
    return (ts.timestamp(), record['component'], sid, record['event'], build[:10],
            ' · '.join(fields), interval / 1000 if type(interval) is int and 0 < interval <= 86400000 else 0)


def load(paths):
    rows = set()
    budget = LIMIT
    for path in paths:
        for stream in streams(Path(path)):
            while raw := stream.readline(65537):
                budget -= len(raw)
                if budget < 0 or len(raw) > 65536 or len(rows) >= 100000:
                    raise ValueError('Слишком много данных. Выберите меньший журнал.')
                if raw.strip():
                    entry = parse(raw)
                    if entry:
                        rows.add(entry)
    if not rows:
        raise ValueError('Нет записей Betty или шлюза')
    return sorted(rows)


def match(rows, window):
    start = window['utc']
    end = start + window['seconds']
    seen = [row for row in rows if row[0] >= start and row[0] - row[-1] < end]
    client = {r[2] for r in seen if r[1] == 'client' and r[2]}
    gateway = {r[2] for r in seen if r[1] == 'gateway' and r[2]}
    return seen, client & gateway
