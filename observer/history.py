"""Local measurements and reproducible verdicts. Labels are kept outside the classifier."""
import json
from pathlib import Path
import re
import sqlite3
import time
import zlib

from traffic_detection.endpoints import assess
from traffic_detection.runtime import published_references

RETENTION = 30 * 86400
BUDGET = 256 * 1024**2
LABEL = re.compile(r'[\w +.()\-]{1,32}')
REASONS = {
    'inconclusive': 'Недостаточно данных',
    'review': 'Нужна проверка',
    'high_tunnel_evidence': 'Несколько признаков туннеля',
    'host_sample': 'Несколько признаков, полнота записи неизвестна',
    'partial_or_sliced_observation': 'Неполная запись или превышен лимит',
    'uncorroborated': 'Одиночный признак без подтверждения',
    'mixed_web_evidence': 'Есть также потоки, похожие на веб',
    'also_seen_in_direct_http2': 'Похожий обмен встречается и в обычном HTTP/2',
    'corroborated': 'Есть подтверждающие признаки',
    'no_corroborated_signal': 'Нет подтверждённых признаков',
    'invalid_or_short_window': 'Мало пакетов в одном из направлений',
    'missing_reference_class': 'Нет подходящих эталонов',
    'outside_reference_range': 'Далеко от обоих эталонов',
    'overlapping_reference_classes': 'Эталоны слишком близки',
    'matches_local_reference': 'Сходство с локальным эталоном',
    'linked_handshake': 'Связанная пара сообщений UDP',
    'single_handshake_message': 'Одно сообщение UDP',
    'web_like': 'Веб',
    'possible_tunnel': 'Возможный туннель',
    'protocol_match': 'Совпадение протокола',
    'related_bulk_and_small_exchanges': 'Передача данных и короткие обмены',
    'repeated_tunnel_profile': 'Повторяющийся профиль соединений',
    'linked_udp_and_exchange': 'Рукопожатие и двусторонний обмен UDP',
}


def explain(key):
    return REASONS.get(key, key)


def analyze(data, rules='v2'):
    rows = [assess(peer, rules=rules) for peer in data['peers']]
    return sorted(enumerate(rows, 1),
                  key=lambda p: (p[1]['verdict'] == 'inconclusive', -p[1].get('flows', 0)))


def reviews(rows):
    return sum(result['verdict'] != 'inconclusive' for _, result in rows)


def eligible(data):
    return sum(peer.get('quality') in ('unverified', 'no_known_capture_loss') for peer in data['peers'])


def decode(blob):
    try:
        data = json.loads(zlib.decompress(blob))
    except (TypeError, zlib.error) as exc:
        raise ValueError('Повреждённая запись') from exc
    if not isinstance(data, dict) or data.get('schema') != 'observer-window-v1' or not isinstance(data.get('peers'), list):
        raise ValueError('Неподдерживаемый формат записи')
    return data


class History:
    def __init__(self, path):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path)
        self.db.row_factory = sqlite3.Row
        self.db.execute('PRAGMA secure_delete=ON')
        self.db.execute('''CREATE TABLE IF NOT EXISTS windows (
            id INTEGER PRIMARY KEY, utc REAL, seconds REAL, label TEXT, filtered INTEGER,
            sent INTEGER, received INTEGER, flows INTEGER, resets INTEGER, rtt REAL,
            peers INTEGER, reviews INTEGER, model TEXT, size INTEGER, data BLOB)''')
        self.db.execute('CREATE INDEX IF NOT EXISTS by_time ON windows(utc)')
        # Keep the original table and compressed measurements intact. Older builds
        # can still insert rows. The trigger also covers rollover of old row IDs.
        self.db.execute('''CREATE TABLE IF NOT EXISTS coverage (
            id INTEGER PRIMARY KEY, eligible INTEGER NOT NULL, adapter TEXT NOT NULL,
            purpose TEXT NOT NULL, sensor INTEGER NOT NULL, rules TEXT NOT NULL)''')
        self.db.execute('''CREATE TRIGGER IF NOT EXISTS drop_coverage AFTER DELETE ON windows
                           BEGIN DELETE FROM coverage WHERE id=OLD.id; END''')
        # A separate table keeps INSERTs from the previous portable build working.
        self.db.execute('''CREATE TABLE IF NOT EXISTS tcp_series (
                           id INTEGER PRIMARY KEY, series_count INTEGER NOT NULL)''')
        self.db.execute('''CREATE TRIGGER IF NOT EXISTS drop_tcp_series AFTER DELETE ON windows
                           BEGIN DELETE FROM tcp_series WHERE id=OLD.id; END''')
        self.db.execute('''CREATE TABLE IF NOT EXISTS captures (
            id INTEGER PRIMARY KEY, run TEXT NOT NULL, marks INTEGER NOT NULL)''')
        self.db.execute('''CREATE TRIGGER IF NOT EXISTS drop_capture AFTER DELETE ON windows
                           BEGIN DELETE FROM captures WHERE id=OLD.id; END''')
        with self.db:
            self.prune()
            for key, blob, indexed in self.db.execute('''SELECT windows.id,data,coverage.id FROM windows
                    LEFT JOIN coverage USING(id) LEFT JOIN captures USING(id)
                    WHERE coverage.id IS NULL OR captures.id IS NULL'''):
                try:
                    old = decode(blob)
                except ValueError:
                    # Preserve unreadable rows without counting them as evaluated.
                    old = {'peers': []}
                if indexed is None:
                    self.index_window(key, old)
                else:
                    self.index_run(key, old)

    def index_run(self, key, data):
        # A missing run ID is not a license to link unrelated captures.
        self.db.execute('INSERT OR REPLACE INTO captures VALUES(?,?,?)',
                        (key, data.get('run') or f'legacy-{key}', len(data.get('marks', []))))

    def index_window(self, key, data):
        self.index_run(key, data)
        self.db.execute('INSERT INTO coverage VALUES(?,?,?,?,?,?)',
                        (key, eligible(data), data.get('adapter', 'unknown'), data.get('purpose', 'unknown'),
                         data.get('sensor_version', 1), data.get('rules', 'v2')))
        if data.get('sensor_version', 1) >= 3 and data.get('attempts_checked'):
            self.db.execute('INSERT OR REPLACE INTO tcp_series VALUES(?,?)', (key, len(data['repetitions'])))

    def prune(self):
        self.db.execute('DELETE FROM windows WHERE utc < ?', (time.time() - RETENTION,))
        total = self.db.execute('SELECT coalesce(sum(size),0) FROM windows').fetchone()[0]
        if total > BUDGET:
            self.db.execute('''DELETE FROM windows WHERE id IN
                (SELECT id FROM (SELECT id, sum(size) OVER (ORDER BY utc DESC, id DESC) AS bytes
                FROM windows) WHERE bytes > ?)''', (BUDGET,))

    def add(self, data, label, rows):
        if not LABEL.fullmatch(label):
            raise ValueError('Недопустимая метка версии')
        blob = zlib.compress(json.dumps(data, separators=(',', ':'), allow_nan=False).encode(), 3)
        with self.db:
            cursor = self.db.execute('INSERT INTO windows VALUES(NULL,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                (data['utc'], data['seconds'], label, data['filtered'], data['sent'], data['received'],
                 data['flows'], data['resets'], data['rtt_ms'], len(rows), reviews(rows),
                 published_references()[1], len(blob), blob))
            self.index_window(cursor.lastrowid, data)
            self.prune()
            return cursor.lastrowid

    def list(self, days):
        return self.db.execute('''SELECT id,utc,seconds,label,filtered,sent,received,flows,
            resets,rtt,peers,reviews,model,eligible,peers-eligible AS excluded,adapter,purpose,sensor,rules,
            series_count FROM windows JOIN coverage USING(id) LEFT JOIN tcp_series USING(id)
            WHERE utc >= ? ORDER BY utc DESC,id DESC''',
            (time.time() - days * 86400,)).fetchall()

    def compare(self, days):
        return self.db.execute('''SELECT label,filtered,count(*) AS records, sum(seconds) AS duration,
            sum(received)*8e-6/sum(seconds) AS down, sum(sent)*8e-6/sum(seconds) AS up,
            sum(resets) AS resets, sum(reviews) AS reviews, sum(peers) AS peers, model,
            sum(eligible) AS eligible, sum(peers-eligible) AS excluded,adapter,purpose,sensor,rules,
            sum(series_count > 0) AS repeated, count(series_count) AS inspected
            FROM windows JOIN coverage USING(id) LEFT JOIN tcp_series USING(id) WHERE utc >= ?
            GROUP BY label,filtered,model,adapter,purpose,sensor,rules ORDER BY max(utc) DESC''',
            (time.time() - days * 86400,)).fetchall()

    def runs(self, days):
        return self.db.execute('''SELECT run,label,adapter,purpose,filtered,sensor,model,rules,
            min(utc) AS utc, sum(seconds) AS seconds, count(*) AS windows, sum(marks) AS marks,
            sum(received)*8e-6/sum(seconds) AS down, sum(sent)*8e-6/sum(seconds) AS up
            FROM windows JOIN captures USING(id) JOIN coverage USING(id)
            GROUP BY run,label,adapter,purpose,filtered,sensor,model,rules
            HAVING max(utc) >= ? ORDER BY min(utc) DESC''', (time.time()-days*86400,)).fetchall()

    def windows(self, run):
        for key, blob in self.db.execute('''SELECT id,data FROM windows JOIN captures USING(id)
                JOIN coverage USING(id) WHERE run=:run AND label=:label AND model=:model
                AND adapter=:adapter AND purpose=:purpose AND sensor=:sensor AND rules=:rules
                AND filtered=:filtered ORDER BY utc,id''', dict(run)):
            yield key, decode(blob)

    def replay(self, key):
        stored = self.db.execute('SELECT data FROM windows WHERE id=?', (key,)).fetchone()
        if not stored:
            raise ValueError('Интервал больше не доступен')
        blob, = stored
        return decode(blob)

    def clear(self):
        with self.db:
            self.db.execute('DELETE FROM windows')
        self.db.execute('VACUUM')

    def close(self):
        self.db.close()
