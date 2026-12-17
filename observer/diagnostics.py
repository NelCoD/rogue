"""Post-hoc correlation only. Read selected exports in memory, never extract files."""
from dataclasses import dataclass
from datetime import datetime
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import tarfile
import zipfile

LIMIT = 32 * 1024**2
NAMES = re.compile(r'(?:client|gateway)(?:\.[0-9]+)?\.jsonl')
EVENTS = set("""server_started server_stopped session_started session_ended session_stats session_minute
udp_connected channel_failed tls_failed startup_failed gateway_error connect_requested connect_attempt
connected connect_failed connection_lost reconnecting reconnected network_changed suspend_gap udp_failed
wfp_error adapter_error mode_fallback client_stats client_minute disconnected cleanup_completed retrying
auth_rejected queue_overflow capacity_reached""".split())
REASONS = set("""server_stop invalid_frame peer_closed handshake_failed invalid_proof pin_mismatch
certificate_invalid user_stop interrupt route_changed interface_changed suspend_gap no_uplink policy_mismatch
incompatible_gateway not_admitted gateway_unavailable setup_failed canceled timeout truncated closed
permission_denied not_found connection_refused connection_reset unreachable unknown""".split())
SESSION = re.compile('[0-9a-f]{32}')
BUILD = re.compile('[0-9a-f]{64}')

# Only display known counter names. Never forward a log's free-form fields.
END_LABELS = {
    'completed': 'штатно', 'local_cancel': 'локальная отмена',
    'session_canceled': 'остановка сессии', 'request_canceled': 'отмена запроса',
    'canceled': 'отмена', 'timeout': 'тайм-аут', 'idle_timeout': 'тайм-аут простоя',
    'client_timeout': 'тайм-аут клиента', 'target_timeout': 'тайм-аут ресурса',
    'tunnel_read': 'чтение туннеля', 'local_write': 'запись приложению',
    'local_close_write': 'локальный FIN', 'invalid_end': 'нарушение завершения',
    'oversized_record': 'длина кадра', 'client_read': 'чтение от клиента',
    'client_write': 'запись клиенту', 'header_flush': 'отправка заголовков',
    'target_read': 'чтение от ресурса', 'target_write': 'запись ресурсу',
    'target_close_write': 'FIN ресурсу', 'other': 'прочее',
}


def mapping(value):
    return value if isinstance(value, dict) else {}


LANES = ('main', 'parallel', 'udp')
TIMINGS = dict(headers_to_first_byte='первый байт', dial='dial', header_flush='отправка заголовков',
               lifetime='время жизни', record_wait='ожидание кадра', local_write='запись приложению',
               rate_wait='ожидание лимита скорости', client_write='запись клиенту',
               target_write='запись ресурсу', queue_wait='очередь',
               batch_write='запись группы')


def counters(names):
    return dict.fromkeys(names.split())


HIST = dict(count=None, sum_us=None, buckets=12)
TIMING = dict(count=None, p50_us=None, p95_us=None, p99_us=None, buckets=14)
LINK = counters('samples rtt_p50_us rtt_p95_us rtt_p99_us rtt_skipped retrans')
CHANNEL = dict(counters('active peak open_active open_peak'), **dict.fromkeys(TIMINGS, TIMING))
OPEN = dict(counters('attempts opened canceled_before_response dial_failed header_flush_failed'),
            headers_to_first_byte=HIST, dial=HIST, header_flush=HIST)
OUTCOME = dict(dict.fromkeys(END_LABELS), aborted_reasons=dict.fromkeys(END_LABELS))
DIRECT = counters('sent_bytes received_bytes tcp udp errors')
STATS = dict(counters("""interval_ms end_unix_ms tcp_active tcp_peak tcp_streams parallel_streams
    aborted_streams open_errors connected_ms downtime_ms reconnects sent_bytes received_bytes
    wintun_dropped_packets main_dropped_batches udp_dropped_batches expired_batches cpu_us rss_kib
    process_peak_rss_kib main_max_write_us parallel_max_write_us udp_max_write_us"""),
    **dict.fromkeys(LANES, LINK), channels=dict.fromkeys(LANES, CHANNEL),
    flow_open=dict.fromkeys(LANES[:2], OPEN), flow_end=dict.fromkeys(LANES[:2], OUTCOME),
    timing_precision=counters('upper_absolute_us upper_relative_permille'),
    direct=DIRECT, direct_during_outage=DIRECT, dial_errors=counters('timeout refused unreachable other'),
    open_error_reasons=counters('capacity local_endpoint application_reset open_timeout transport protocol '
                                'http_404 http_502 http_503 http_other'))


def number(v):
    return type(v) is int and 0 <= v < 2**64


def extract(raw, schema, errors):
    """Keep only numeric fields at known paths, including explicit zeros."""
    out = {}
    for k, kind in schema.items():
        if k not in raw:
            continue
        v = raw[k]
        if isinstance(kind, dict) and isinstance(v, dict):
            out[k] = extract(v, kind, errors)
        elif kind is None and number(v):
            out[k] = v
        elif isinstance(kind, int) and isinstance(v, list) and len(v) == kind and all(map(number, v)):
            out[k] = v
        else:
            errors.append(k)
    if 'buckets' in out and sum(out['buckets']) != out.get('count'):
        errors.append('count')
    for prefix in ('', 'rtt_'):
        values = [out[prefix+k] for k in ('p50_us', 'p95_us', 'p99_us') if prefix+k in out]
        if values != sorted(values):
            errors.append('p95')
    return out


@dataclass
class Event:
    end: float
    component: str
    sid: str
    name: str
    build: str
    description: str
    seconds: float
    logged: float
    previous: str
    peer_build: str
    mode: str
    reason: str
    cadence: str
    stats: dict
    meta: dict
    invalid: tuple

    def __getitem__(self, index):
        # Preserve the seven-field interval viewer API.
        return (self.end, self.component, self.sid, self.name, self.build[:10],
                self.description, self.seconds)[index]


class Journal(list):
    skipped = duplicates = 0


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
    try:
        return parse_record(json.loads(raw))
    except (ValueError, KeyError, TypeError, RecursionError, OverflowError, OSError):
        return None


def parse_record(record):
    if not isinstance(record, dict) or record.get('component') not in ('client', 'gateway'):
        return None
    ts = datetime.fromisoformat(record['ts'])
    name, component = record['event'], record['component']
    if ts.tzinfo is None or name not in EVENTS or record.get('v', 1) != 1:
        return None
    def hex_value(key, pattern):
        v = record.get(key, '')
        if not isinstance(v, str) or v and not pattern.fullmatch(v.lower()):
            raise ValueError('Неверный формат идентификатора')
        return v.lower()
    sid, previous = (hex_value(k, SESSION) for k in ('session_id', 'previous_session_id'))
    build, peer = (hex_value(k, BUILD) for k in ('build_sha256', 'peer_build_sha256'))
    mode = record.get('mode', '')
    reason = record.get('reason', '')
    invalid = []
    meta = extract(record, counters('lost attempts count duration_ms downtime_ms gap_ms setup_ms'), invalid)
    for key, choices in [('channel', ('main', 'udp', 'tun', 'parallel')),
                         ('stage', 'configuration firewall conntrack tun listen protocol serve profile wfp adapter '
                          'connect tls pin stream_proof udp_proof requests streams session greeting read write '
                          'feedback shutdown bridge dns routes cleanup policy verify direct status geo watch')]:
        if record.get(key) in (choices.split() if isinstance(choices, str) else choices):
            meta[key] = record[key]
    fields = []
    key = 'client_stats' if component == 'client' else 'stats'
    minute = 'client_minute_stats' if component == 'client' else 'minute_stats'
    cadence = 'minute' if minute in record or name.endswith('_minute') else 'regular'
    if minute in record:
        if key in record:
            invalid.append('series')
        key = minute
    stats = extract(mapping(record.get(key)), STATS, invalid)
    if component == 'client' and 'flow_end' in stats and 'aborted_streams' in stats:
        if sum(sum(lane.get('aborted_reasons', {}).values()) for lane in stats['flow_end'].values()) != stats['aborted_streams']:
            invalid.append('aborted_streams')
    end = stats.get('end_unix_ms')
    # Final summaries may be written after all relay workers have joined.
    if end is not None and not 0 < end < 253402300799000:
        invalid.append('end_unix_ms')
        end = None
    timestamp = end / 1000 if end else ts.timestamp()
    interval = stats.get('interval_ms', 0)
    if 0 < interval <= 86400000:
        fields.append(f'за {interval / 1000:g} с')
    else:
        if key in record or name in ('client_stats', 'session_stats', 'client_minute', 'session_minute'):
            invalid.append('interval_ms')
        interval = 0
    for key, title in [('wintun_dropped_packets', 'Wintun, отброшено'),
                       ('main_dropped_batches', 'основной канал, потери групп'),
                       ('udp_dropped_batches', 'UDP, потери групп'),
                       ('downtime_ms', 'простой, мс'), ('reconnects', 'переподключения'),
                       ('aborted_streams', 'прервано'), ('tcp_active', 'активно TCP')]:
        value = stats.get(key, meta.get(key))
        if type(value) is int and value > 0:
            fields.append(f'{title} {value}')
    for lane in ('main', 'parallel', 'udp'):
        values = mapping(stats.get(lane))
        for key, title, scale in [('rtt_p50_us', 'RTT p50, мс', .001), ('rtt_p95_us', 'RTT p95, мс', .001),
                                  ('rtt_p99_us', 'RTT p99, мс', .001), ('samples', 'замеров RTT', 1),
                                  ('rtt_skipped', 'пропущено RTT', 1), ('retrans', 'повторы', 1)]:
            v = values.get(key)
            if type(v) is int and 0 < v < 2**64:
                fields.append(f'{lane} {title} {v * scale:g}')
        result = mapping(mapping(stats.get('flow_end')).get(lane))
        for group in (result, mapping(result.get('aborted_reasons'))):
            for key, label in END_LABELS.items():
                v = group.get(key)
                if type(v) is int and 0 < v < 2**64:
                    fields.append(f'{lane} {label} {v}')
    if record.get('lost'):
        fields.append('есть пропуски журнала')
    return Event(timestamp, component, sid, name, build, ' · '.join(fields), interval / 1000,
                 ts.timestamp(), previous, peer, mode if mode in ('full', 'ru-direct') else '',
                 reason if reason in REASONS else '', cadence, stats, meta, tuple(sorted(set(invalid))))


def load(paths):
    rows = Journal()
    seen = set()
    budget = LIMIT
    for path in paths:
        for stream in streams(Path(path)):
            while raw := stream.readline(65537):
                budget -= len(raw)
                if budget < 0 or len(raw) > 65536 or len(rows) >= 100000:
                    raise ValueError('Слишком много данных. Выберите меньший журнал.')
                if raw.strip():
                    entry = parse(raw)
                    if not entry:
                        rows.skipped += 1
                        continue
                    canonical = json.dumps(vars(entry), sort_keys=True, separators=(',', ':'))
                    identity = hashlib.sha256(canonical.encode()).digest()
                    if identity in seen:
                        rows.duplicates += 1
                        continue
                    seen.add(identity)
                    rows.append(entry)
    if not rows:
        raise ValueError('Нет записей Betty или шлюза')
    rows.sort(key=lambda e: (e.end, e.component, e.sid, e.name))
    return rows


def match(rows, window, *, client=0, gateway=0):
    """Compatibility view. Require actual overlap, even in a long Observer window."""
    start = window['utc']
    end = start + window['seconds']
    seen, periods, common = [], {}, set()
    for row in rows:
        b = row[0]+(client if row[1]=='client' else gateway)
        a = b-row[-1]
        if a >= end or (b <= start if row[-1] else b < start):
            continue
        seen.append(row)
        if not row[2]:
            continue
        other = 'gateway' if row[1]=='client' else 'client'
        for c,d in periods.get((row[2],other), ()):
            if (a == c or (a < c < b) or (c < a < d)):
                common.add(row[2])
                break
        periods.setdefault((row[2],row[1]),[]).append((a,b))
    return seen, common
