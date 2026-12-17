"""Local reports only. No raw lines, paths, session IDs or classifier packets."""
import csv
from datetime import datetime, timedelta, timezone
import json
import math
from pathlib import Path
import re

from correlation import QUALITY
from diagnostics import TIMINGS, END_LABELS
from measurements import rates


def stamp(utc):
    return datetime.fromtimestamp(utc).strftime('%d.%m.%Y %H:%M:%S')


def value(v):
    if v is None or v == '':
        return '—'
    if isinstance(v, float):
        return f'{v:.3f}'.rstrip('0').rstrip('.').replace('.', ',')
    return str(v)


def summary(report):
    m, t, tcp, active, d = (report[k] for k in ('meta', 'totals', 'tcp', 'active', 'diagnostics'))
    def versions(field):
        known = sorted({v[:12] for s in d['sessions'].values() for v in s[field]})
        if known:
            return ', '.join(known)
        return ', '.join(v[:12]+' (без ID)' for v in d['unlinked'].get(field, []))
    rows = {
        'Начало, местное время': stamp(report['windows'][0]['utc']),
        'Замер': m['run'], 'Метка': m['label'], 'Режим Betty': versions('mode'),
        'Сборка Betty': versions('client'), 'Сборка шлюза': versions('gateway'),
        'Адаптер': m['adapter'], 'Цель': m['purpose'], 'Фильтр': {True:'один IP',False:'все',None:'—'}[m['filtered']],
        'Сенсор': m['sensor'] or 'CSV', 'Захват': QUALITY[t['quality']],
        'Окон': len(report['windows']), 'Записано, с': t['seconds'],
        'Без окон, с': t['gap_s'], 'Окон с пропусками': t['incomplete'], 'Пропуски Packet Monitor': t['missed'],
        'Ошибка разбора': t['invalid'], 'Пакеты сверх лимита': t['untracked'], 'Вне сводки TCP': t['excluded'],
        'Пакеты IP': t['packets'], 'IP ↓, Б': t['received'], 'IP ↑, Б': t['sent'],
        'Приём IP, Мбит/с': t['down'], 'Отдача IP, Мбит/с': t['up'], 'Все пакеты RST': t['resets'],
        'Новые SYN': tcp['new'], 'Продолжения в окнах': tcp['continued'], 'Пары SYN': tcp['syn_ack'],
        'ClientHello': tcp['hello'], 'ServerHello': tcp['server_hello'], 'Закрытия TCP': tcp['closed'],
        'Без видимого начала': tcp['unknown'], 'Пакеты после закрытия': tcp['late'],
        'Медиана SYN → SYN-ACK, мс': tcp['syn_ms'], 'Медиана Hello → Hello, мс': tcp['tls_ms'],
        'RTT данные ↑ → ACK, мс': tcp['rtt_ms'], 'Отсчёты RTT': tcp['rtt_n'],
        'Джиттер данные ↑ → ACK, мс': tcp['jitter_ms'], 'Пары RTT': tcp['jitter_n'],
        'Перекрытия TCP ↓, Б': tcp['down_overlap'], 'Перекрытия TCP ↑, Б': tcp['up_overlap'],
        'Макс. пауза ACK ↓, мс': tcp['down_ack_ms'], 'Макс. пауза ACK ↑, мс': tcp['up_ack_ms'],
        'Открыты на последнем снимке': active['connections'],
        'У открытых ACK ↓ макс., мс': active['down_ack_ms'], 'У открытых ACK ↑ макс., мс': active['up_ack_ms'],
        'Метки': len(report['marks']), 'Общие интервалы с ID, с': d['common_s'],
        'Поправка Betty, с': d['clock']['client'], 'Поправка шлюза, с': d['clock']['gateway'],
        'Часы шлюза': d['clock']['source'], 'Строк пропущено': d['skipped'],
        'Отключено вручную': sum(e['inside'] and e['kind']=='ручное отключение' for e in d['events']) or
                              (0 if d['sources']['client']['selected'] else None),
        'Непредвиденные разрывы': sum(e['inside'] and e['kind']=='непредвиденный разрыв' for e in d['events']) or
                                (0 if d['sources']['client']['selected'] else None),
    }
    for source, label in [('client', 'Betty'), ('gateway', 'Шлюз')]:
        s = d['sources'][source]
        rows[label+' · диагностика'] = QUALITY[s['quality']]
        rows[label+' · серия'] = ', '.join(s['series'])
        for key, title in [('coverage_s', 'покрытие, с'), ('used', 'сводок в итогах'),
                           ('partial', 'частичных сводок'), ('lost', 'lost'), ('streams', 'TCP-потоки'),
                           ('tcp_peak', 'пик занятых слотов'), ('cpu_pct', 'CPU, % ядра'),
                           ('rss_mib', 'макс. снимок RSS, МиБ'), ('open_n', 'отсчёты открытия')]:
            rows[label+' · '+title] = s[key] if s['quality'] != 'missing' else None
        rows[label+(' · среднее до ответа, мс' if source == 'client' else ' · среднее dial, мс')] = s['open_ms']
    rows['Betty · прервано'] = d['sources']['client']['aborted']
    rows['Шлюз · TCP_INFO retrans'] = d['sources']['gateway']['retrans']
    rows['Шлюз · пропуски RTT'] = d['sources']['gateway']['rtt_skipped'] if d['sources']['gateway']['selected'] else None
    for source, label in [('client','Betty'), ('gateway','Шлюз')]:
        for lane, data in d['sources'][source]['lanes'].items():
            prefix = label+' · '+lane+' · '
            timings = []
            if lane != 'udp':
                rows[prefix+'пик открытых'] = data['open_peak']
                timings += (['headers_to_first_byte','local_write'] if source=='client'
                            else ['dial','target_write','rate_wait','client_write'])
                rows[prefix+'исходы'] = ', '.join(f'{END_LABELS[k]} {v}' for k,v in data['outcomes'].items())
            if lane != 'parallel':
                timings += ['queue_wait','batch_write']
            if source == 'gateway':
                timings.append('rtt')
            for k in timings:
                rows[prefix+TIMINGS.get(k,'TCP_INFO RTT')+' макс. p95, мс'] = data['max_p95_ms'].get(k)
    rows['Ограничения'] = ' · '.join(report['issues'])
    return rows


def csv_cell(v):
    # Labels can begin with formula characters. Preserve numeric cells.
    if v is None:
        return ''
    if isinstance(v, str) and v.lstrip().startswith(('=', '+', '-', '@')):
        return "'"+v
    return value(v)


def save(path, reports, detail=False):
    if not reports:
        raise ValueError('Сначала выберите замеры.')
    with Path(path).open('w', encoding='utf-8' if detail else 'utf-8-sig', newline='') as stream:
        if detail:
            json.dump(dict(schema='observer-analysis-v1', time='UTC Unix seconds', directions=['up','down'],
                           runs=reports), stream, ensure_ascii=False, allow_nan=False, indent=2)
        else:
            writer = csv.writer(stream, delimiter=';')
            writer.writerow(summary(reports[0]))
            for report in reports:
                writer.writerow(map(csv_cell, summary(report).values()))


def legacy_csv(path):
    """The two historical minute exports have different optional A/B/C columns."""
    path = Path(path)
    name = re.fullmatch(r'observer-(\d{8})-(\d{6})\.csv', path.name, re.I)
    if not name or path.stat().st_size > 8*1024**2:
        raise ValueError('Нужен минутный CSV observer-ГГГГММДД-ЧЧММСС.csv до 8 МиБ.')
    day = datetime.strptime(name[1], '%Y%m%d').replace(tzinfo=timezone(timedelta(hours=3)))
    windows = []
    with path.open(encoding='utf-8-sig', newline='') as stream:
        for row in csv.DictReader(stream, delimiter=';'):
            def count(key):
                v = int(row[key])
                if not 0 <= v < 2**64:
                    raise ValueError('Недопустимый счётчик CSV')
                return v
            at = datetime.strptime(row['Начало МСК'], '%H:%M:%S.%f').time()
            stamp = datetime.combine(day.date(), at, day.tzinfo).timestamp()
            if windows and stamp < windows[-1]['utc']-43200:
                day += timedelta(days=1)
                stamp += 86400
            seconds = float(row['Длительность с'].replace(',', '.'))
            if not math.isfinite(seconds) or not 0 < seconds <= 86400 or (windows and stamp <= windows[-1]['utc']):
                raise ValueError('Нарушена последовательность окон CSV')
            windows.append(dict(id=count('Окно'), utc=stamp, seconds=seconds, received=count('IP вход Б'),
                                sent=count('IP выход Б'), packets=count('Пакеты'), invalid=count('Ошибки разбора'),
                                missed=count('Потери Packet Monitor'), untracked=count('За лимитом пакетов новых потоков'),
                                new=count('Потоки с видимым новым SYN'), resets=count('RST вход')+count('RST выход')))
    if not windows:
        raise ValueError('Нет строк CSV')
    row = dict(label='Архив CSV', run=name[1]+'-'+name[2], utc=windows[0]['utc'], windows=len(windows), marks=0,
               adapter='unknown', purpose='unknown', sensor=0, filtered=None, rules='', model='',
               seconds=sum(w['seconds'] for w in windows))
    row.update(rates(dict(row, sent=sum(w['sent'] for w in windows), received=sum(w['received'] for w in windows))))
    return row, windows
