"""Compact per-run measurements. Never sum cumulative flow snapshots."""
from collections import Counter
from statistics import median

import correlation
from tcp_progress import summarize

MARKS = dict(vpn='Подключение VPN', video_start='Начало видео', video_end='Завершение видео',
             seek='Перемотка видео', speed_start='Начало Speed Test', speed_end='Завершение Speed Test',
             call_start='Начало видеозвонка', call_end='Завершение видеозвонка', lag='Замеченная задержка',
             error='Зависание или ошибка', note='Заметка')


def marker(kind, text, utc):
    text = ' '.join(text.split())
    if kind not in MARKS or (kind == 'note' and not text) or len(text) > 240:
        raise ValueError('Для заметки введите текст. Длина комментария до 240 символов.')
    return dict(utc=utc, kind=kind, text=text)


def closed(row):
    return any(row['resets']) or None not in row['fin_ms']


def compatible(prev, row):
    # v2/3 flow_id is window-local. Never match on it or on list position.
    if closed(prev) or prev['packets'] >= row['packets'] or prev['syns'] > row['syns']:
        return False
    if prev['paired'] and not row['paired']:
        return False
    for side in range(2):
        before = prev['first_ms'][side]
        if before is not None and before != row['first_ms'][side]:
            return False
        if prev['payload'][side] > row['payload'][side]:
            return False
    return True


def legacy_delta(row, prev):
    if row['continued'] and prev is None:
        return None
    directions = []
    for side in range(2):
        d = dict(payload=row['payload'][side] - (prev['payload'][side] if prev else 0))
        cur = row['progress'][side] if row.get('progress') else None
        old = prev['progress'][side] if prev and prev.get('progress') else {}
        if cur and old is not None:
            for k in ('unique', 'overlap', 'confirmed', 'resumed'):
                d[k] = cur[k]-old.get(k, 0)
                if d[k] < 0:
                    return None
            # A cumulative maximum only establishes a new peak when it grows.
            if cur['longest_ms'] > old.get('longest_ms', 0):
                d['ack_ms'] = cur['longest_ms']
        directions.append(d)
    tls, before = row.get('tls') or {}, (prev or {}).get('tls') or {}
    return dict(directions=directions, packets=row['packets']-(prev or {}).get('packets', 0),
                syn_ack=row['paired'] and not (prev or {}).get('paired'),
                hello=tls.get('client') == 'client' and before.get('client') != 'client',
                reply=tls.get('server') in ('server', 'alert') and before.get('server') not in ('server', 'alert'),
                closed=closed(row), after_close=False, late=None)


def transport(data, previous, index):
    valid, excluded = [], 0
    for node, flows in summarize(data).items():
        if data['peers'][node-1]['quality'] == 'incomplete':
            excluded += len(flows)
        else:
            valid.extend((node, fid, r) for fid, r in flows.items())
    candidates = {}
    if previous:
        for i, (_, _, row) in enumerate(valid):
            if row['continued'] and not row.get('interval'):
                candidates[i] = [idx for idx, (_, prev, _) in enumerate(previous) if compatible(prev, row)]
    uses = Counter(j for matches in candidates.values() for j in matches)
    flows, keep = [], []
    for i, (node, fid, row) in enumerate(valid):
        conn = row.get('connection') or f'{index}.{node}.{fid}'
        origin = data['utc'] + row.get('origin_ms', 0)/1000
        delta = row.get('interval')
        if not delta:
            prev = None
            matches = candidates.get(i, [])
            if len(matches) == 1 and uses[matches[0]] == 1:
                conn, prev, origin = previous[matches[0]]
            elif not row['continued']:
                packets = data['peers'][node-1]['packets']
                origin += next((p['capture_elapsed_ns'] for p in packets if p['flow_id'] == fid), 0)/1e9
            delta = legacy_delta(row, prev)
            keep.append((conn, row, origin))
        if not delta:
            excluded += 1
            continue
        tls = row.get('tls') or {}
        # A capture started after admission can still see bidirectional data
        # and advancing ACKs. Never interpret an isolated FIN as an open link.
        midstream = (not row['syns'] and all(row['payload']) and
                     any(s and s['confirmed'] for s in row.get('progress') or ()))
        state = ('late' if delta['after_close'] else
                 'unknown' if not row['syns'] and not midstream else 'closed' if delta['closed'] else
                 'closing' if any(t is not None for t in row['fin_ms']) else
                 'midstream' if midstream else 'open' if row['paired'] else 'pending')
        flows.append(dict(connection=conn, node=node, flow=fid, start=origin, state=state,
                          new=bool(row['syns'] and not row['continued']), continued=row['continued'],
                          estimated=not row.get('interval'), approximate=row['approximate'],
                          syn_ms=row.get('syn_rtt_ms') if delta['syn_ack'] else None,
                          tls_ms=tls.get('delay_ms') if delta['reply'] and tls.get('server') == 'server' else None,
                          server_hello=delta['reply'] and tls.get('server') == 'server',
                          fin_ms=row['fin_ms'], rst_ms=row['rst_ms'], **delta))
    return flows, keep, excluded


def compact(windows):
    """Stream decompressed rows from SQLite. Keep no classifier packets in the analysis."""
    previous = []
    for index, (key, data) in enumerate(windows):
        flows, previous, excluded = transport(data, previous, index)
        window = {k: data[k] for k in ('utc', 'seconds', 'received', 'sent', 'packets', 'invalid', 'untracked',
                  'missed', 'failed', 'unknown_length', 'estimated', 'offloaded', 'resets', 'rtt_ms',
                  'boundary', 'marks', 'series', 'samples', 'flows', 'reset_directions') if k in data}
        yield dict(window, id=key, tcp=flows, excluded=excluded)


def tcp_metrics(flows):
    rows = [f for f in flows if f['state'] not in ('unknown', 'late')]
    output = dict(new=sum(f['new'] for f in rows), continued=sum(f['continued'] for f in rows),
                  syn_ack=sum(f['syn_ack'] for f in rows), hello=sum(f['hello'] for f in rows),
                  server_hello=sum(f['server_hello'] for f in rows), closed=sum(f['closed'] for f in rows),
                  late=sum(f['late'] or 0 for f in flows), unknown=sum(f['state']=='unknown' for f in flows))
    for k in ('syn_ms', 'tls_ms'):
        values = [f[k] for f in rows if f[k] is not None]
        output[k] = median(values) if values else None
    samples = Counter()
    for i, direction in enumerate(('up', 'down')):
        sides = [f['directions'][i] for f in rows]
        for k in ('payload', 'overlap', 'unique', 'confirmed', 'ack_ms'):
            values = [s[k] for s in sides if s.get(k) is not None]
            output[direction+'_'+k] = (max(values) if k == 'ack_ms' else sum(values)) if values else None
        for s in sides:
            samples.update(s.get('data_ack', {}))
    for k, amount, n in [('rtt', 'sum_ns', 'count'), ('jitter', 'variation_ns', 'pairs')]:
        output[k+'_ms'] = samples[amount]/samples[n]/1e6 if samples[n] else None
        output[k+'_n'] = samples[n]
    return output


def rates(window):
    return {k: window[v]*8e-6/window['seconds'] for k, v in [('down', 'received'), ('up', 'sent')]}


def analyze_run(run, windows, logs=(), **options):
    windows = list(windows)
    if not windows:
        raise ValueError('Нет доступных окон. Обновите список.')
    diag = correlation.join(windows, logs, **options)
    meta = {k: run[k] for k in ('label', 'run', 'adapter', 'purpose', 'sensor', 'filtered', 'model', 'rules')}
    filtered = meta['adapter'] == 'physical' and meta['filtered'] and meta['purpose'] == 'gateway'
    all_tcp, final, marks = [], {}, []
    issues = []
    for w in windows:
        for m in w.get('marks', []):
            marks.append(dict(m))
        w.update(rates(w))
        if 'tcp' not in w:
            continue
        for flow in w['tcp']:
            # A temporal association only. Never assign main/parallel by order or size.
            matches = [code for code, s in diag['sessions'].items() if s['start'] is not None and
                       s['start'] <= flow['start'] and (s['end'] is None or flow['start'] < s['end'])]
            flow['session'] = matches[0] if filtered and len(matches) == 1 and flow['state'] != 'unknown' else ''
            final[flow['connection']] = flow
        w['transport'] = tcp_metrics(w['tcp'])
        all_tcp.extend(w['tcp'])
    totals = {k: sum(w.get(k, 0) for w in windows) for k in
              ('seconds', 'received', 'sent', 'packets', 'missed', 'untracked', 'invalid', 'resets', 'excluded')}
    totals.update(rates(totals))
    end = windows[-1]['utc'] + windows[-1]['seconds']
    totals['gap_s'] = max(0, end - windows[0]['utc'] - diag['capture_s'])
    if totals['gap_s'] > .1:
        issues.append('Есть промежутки без окон')
    overlapping = totals['seconds'] > diag['capture_s']+.01
    if overlapping:
        issues.append('Пересечение окон захвата, объём может повторяться')
    if any(totals[k] for k in ('missed', 'invalid', 'untracked', 'excluded')) or any(w.get('failed') for w in windows):
        issues.append('Неполный захват или недоступны приросты TCP')
    if any(w.get('unknown_length') for w in windows):
        issues.append('Есть сегменты без длины IP, объём приблизительный')
    if not filtered:
        issues.append('Нет одновременно физического интерфейса, фильтра и цели «До шлюза»')
    if meta['sensor'] < 4:
        issues.append('Старый формат, связь продолжений оценочная, джиттер недоступен')
    if meta['sensor'] == 1:
        issues.append('Доступна только начальная выборка пакетов')
    if meta['sensor'] == 0:
        issues.append('Минутный CSV без индивидуальных соединений и меток')
    if diag['skipped']:
        issues.append('Пропущены строки импорта')
    if any(s['conflict'] for s in diag['sessions'].values()):
        issues.append('Противоречие версий или режима в одной сессии')
    if any(r['source']=='gateway' for r in diag['events']) and diag['clock']['source'] != 'вручную':
        issues.append('Часы шлюза требуют проверки')
    if any(r['selected'] and not r['session'] for r in diag['events']):
        issues.append('Часть сводок без ID, связь только по времени')
    if not diag['common_s']:
        issues.append('Нет совместного покрытия сводками с общим ID')
    last_seen = {f['connection'] for f in windows[-1].get('tcp', [])}
    current = {key for key, f in final.items() if key in last_seen and f['state'] in ('open','midstream')
               and (not f['session'] or (diag['sessions'][f['session']]['end'] or float('inf')) > end)}
    tcp = tcp_metrics(all_tcp)
    active = tcp_metrics([f for f in all_tcp if f['connection'] in current])
    active['connections'] = len(current)
    if meta['sensor'] < 3:
        tcp['hello'] = tcp['server_hello'] = None
    if meta['sensor'] < 4:
        tcp['late'] = None
    if meta['sensor'] == 0:
        tcp = {k: None for k in tcp}
        tcp['new'] = sum(w['new'] for w in windows)
        active = {k: None for k in active}
    for code, s in diag['sessions'].items():
        s['transport'] = tcp_metrics([f for f in all_tcp if f['session'] == code])
    totals['incomplete'] = sum(bool(w.get('failed') or any(w.get(k) for k in
                               ('missed', 'invalid', 'untracked', 'excluded'))) for w in windows)
    totals['quality'] = ('unreliable' if overlapping or any(w.get('failed') for w in windows) else
                         'missing' if not totals['packets'] else
                         'incomplete' if totals['incomplete'] or totals['gap_s']>.1 or meta['sensor'] < 4
                         or any(w.get('unknown_length') for w in windows) else 'available')
    facts = [r['kind'] + ' ' + r['session'] + ' ' + r['reason'] for r in diag['events']
             if r['inside'] and not r['errors'] and r['name'] in
             (*correlation.STOP, *correlation.START, 'session_ended', 'session_started')]
    signals = []
    if tcp['up_overlap'] or tcp['down_overlap']:
        signals.append('Перекрытия диапазонов TCP возможны при повторе или повторном наблюдении.')
    if tcp['unknown'] or tcp['late']:
        signals.append('Пакеты без видимого начала или после закрытия выделены отдельно.')
    if filtered and any(f['session'] for f in all_tcp):
        signals.append('Принадлежность TCP сессии предполагается по времени начала.')
    associations = []
    for w in windows:
        for mark in w.get('marks', []):
            refs = [i for i,e in enumerate(diag['events'],1)
                    if e['selected'] and e['utc']-e['seconds'] <= mark['utc'] < e['utc']]
            associations.append(dict(window=w['id'], summaries=refs))
            if mark['kind'] not in ('lag','error'):
                continue
            ack = w.get('transport',{}).get('up_ack_ms')
            hints = []
            if ack is not None:
                hints.append(f'максимальная пауза ACK отправки в окне {ack} мс')
            if w['resets']:
                hints.append(f"пакетов RST в окне {w['resets']}")
            for idx in refs:
                e = diag['events'][idx-1]
                if e['errors']:
                    continue
                links = [e['stats'][k]['retrans'] for k in ('main','parallel','udp')
                         if 'retrans' in e['stats'].get(k,{})]
                if links:
                    hints.append(f'повторов шлюза за всю сводку #{idx} — {sum(links)}')
            if hints:
                signals.append(f"Окно {w['id']} с меткой «{MARKS[mark['kind']]}» · "+' · '.join(hints)+
                               '. Порядок событий внутри сводки неизвестен.')
    return dict(meta=meta, totals=totals, tcp=tcp, active=active, diagnostics=diag, marks=marks, windows=windows,
                issues=issues, facts=facts, signals=signals, mark_links=associations,
                hypotheses=['Причина задержек или разрыва не установлена. Повторы TCP не измеряют процент потерь.'])
