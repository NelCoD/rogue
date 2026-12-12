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
        with self.db:
            self.prune()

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
            self.prune()
            return cursor.lastrowid

    def list(self, days):
        return self.db.execute('''SELECT id,utc,seconds,label,filtered,sent,received,flows,
            resets,rtt,peers,reviews,model FROM windows WHERE utc >= ? ORDER BY utc DESC,id DESC''',
            (time.time() - days * 86400,)).fetchall()

    def compare(self, days):
        return self.db.execute('''SELECT label,filtered,count(*) AS records, sum(seconds) AS duration,
            sum(received)*8e-6/sum(seconds) AS down, sum(sent)*8e-6/sum(seconds) AS up,
            sum(resets) AS resets, sum(reviews) AS reviews, sum(peers) AS peers, model
            FROM windows WHERE utc >= ? GROUP BY label,filtered,model ORDER BY max(utc) DESC''',
            (time.time() - days * 86400,)).fetchall()

    def replay(self, key):
        blob, = self.db.execute('SELECT data FROM windows WHERE id=?', (key,)).fetchone()
        data = json.loads(zlib.decompress(blob))
        if data['schema'] != 'observer-window-v1':
            raise ValueError('Неподдерживаемый формат записи')
        return data

    def clear(self):
        with self.db:
            self.db.execute('DELETE FROM windows')
        self.db.execute('VACUUM')

    def close(self):
        self.db.close()
