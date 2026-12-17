"""Run-level reproducibility of workload measurements. No collection or VPN access."""
from collections import Counter, defaultdict
from datetime import datetime
from statistics import median

from traffic_detection import tspu
from trial_opening import PROTOCOL_LABEL, opening, protocol
from trial_report import history_entries, schedule, trial_mode, under_load, stats

MODES = dict(active='обычный', reconnect='подключение', combined='браузеры')
CAPTURES = dict(local='пакеты', counters='счётчики', partial='частичный', unavailable='недоступен')


def row(run, saved):
    events = run['events']
    timing = schedule(run)
    ok = [e for e in events if e['stage']=='done']
    load = under_load(events, scheduled=int(run['duration']//120))
    time = datetime.fromtimestamp(run['utc']).astimezone()
    reason = run['capture']
    dpi = tspu.inspect(run['windows'], interrupted=bool(reason))
    start = opening(run['reconnect'], dpi) if 'reconnect' in run else None
    quality = 'counters' if reason=='counters_requested' else dpi['quality']
    packet_counts = None
    if quality in ('local','partial'):
        packet_counts = {k:dpi['counts'].get(k,0) for k in ('packets','missed','offloaded','resets','new','midstream')}
    versions = {w.get('sensor_version') for w in run['windows']}

    def middle(x):
        return x['median'] if x else None

    return dict(id=run['id'], time=time.isoformat(timespec='seconds'), profile=run['profile'],
                seconds=run['seconds'], packet_counts=packet_counts,
                version=run['version'], vpn=run['vpn'], label=run['label'], mode=trial_mode(saved),
                opening_protocol=protocol(start),
                capture=quality, sensor_version=next(iter(versions)) if len(versions)==1 else None,
                capture_reason=reason, state=run['state'], stop_reason=run['stop_reason'],
                scheduler=timing['version'], launch_ms=middle(timing['launch_ms']),
                bulk_spacing_ms=middle(timing['bulk_spacing_ms']),
                peak_lag_ms=(timing['loop_peak_ms'] or {}).get('maximum'),
                comparable=run['state']=='complete' and len(events)==run['planned'],
                ok=len(ok), attempted=len(events), planned=run['planned'],
                errors=dict(Counter(e['stage'] for e in events if 'error' in e)),
                ttfb_ms=middle(stats(e.get('ttfb_ms') for e in ok)),
                load_ms=middle(load['delta_ms']), full_wait_ms=middle(load['full_wait_delta_ms']),
                to_headers_ms=middle(load['to_headers']['delta_ms']),
                tls_delta_ms=middle(load['to_headers']['phases']['tls_ms']),
                counted=load['to_headers']['counted'], receiving=load['to_headers']['receiving'],
                waiting=load['to_headers']['waiting'],
                waiting_ttfb_delta_ms=middle(load['to_headers']['waiting_ttfb_delta_ms']),
                receiving_delta_ms=middle(load['to_headers']['receiving_delta_ms']),
                socket_changes=sum(s.get('changed',0) for s in run['samples']))


def distribution(values):
    data = [v for v in values if v is not None]
    return (dict(n=len(data), minimum=min(data), median=round(median(data),2), maximum=max(data))
            if data else None)


def aggregate(rows):
    groups = defaultdict(list)
    keys = ('profile','version','vpn','label','mode','opening_protocol','capture','planned','scheduler')
    fields = ('ttfb_ms','load_ms','full_wait_ms','to_headers_ms','tls_delta_ms','receiving_delta_ms',
              'waiting_ttfb_delta_ms','launch_ms','bulk_spacing_ms','peak_lag_ms')
    for sample in rows:
        groups[tuple(sample[k] for k in keys)].append(sample)
    results = []
    for identity, group in groups.items():
        complete = [r for r in group if r['comparable']]
        totals = Counter()
        for r in complete:
            totals.update(r['errors'])
        results.append(dict(**dict(zip(keys,identity,strict=True)), sessions=len(group), usable=len(complete),
                            days=len({r['time'][:10] for r in complete}),
                            successful=sum(r['ok'] for r in complete), tasks=sum(r['planned'] for r in complete),
                            errors=dict(totals), counted=sum(r['counted'] for r in complete),
                            sensors=sorted({r['sensor_version'] for r in complete if r['sensor_version'] is not None}),
                            receiving=sum(r['receiving'] for r in complete),
                            waiting=sum(r['waiting'] for r in complete),
                            distributions={k:distribution(r[k] for r in complete) for k in fields},
                            ids=[r['id'] for r in group]))
    return results


def repeatability(store, *, entries=None):
    rows = []
    if entries is None:
        entries = history_entries(store)
    for saved, snapshot in entries:
        if not saved['planned'] or saved['state'] not in ('complete','partial','cancelled','failed'):
            continue
        rows.append(row(snapshot or store.get(saved['id'])[0], saved))
    return dict(days_retained=30, sessions=rows, groups=aggregate(rows))


def mode_label(item):
    label = MODES[item['mode']]
    if item['opening_protocol']:
        label += ' · ' + PROTOCOL_LABEL[item['opening_protocol']]
    return label


def view(data):
    from trial_markdown import value, duration, table
    rows = [g for g in data['groups'] if g['sessions']>1]
    if not rows:
        return []
    lines = ['', '## Повторяемость нагрузки за 30 суток', '',
             'Сопоставлены одинаковые профиль, версия плана, планировщик задач, VPN, метка, режим запуска и качество захвата. '
             'При переподключении серии разделены по наблюдаемому внешнему протоколу. '
             'Задачи и задержки учитываются для завершённых запусков с выполненным планом, включая '
             'запуски с сетевыми ошибками. В каждой ячейке времени показаны минимум, медиана и максимум '
             'среди медиан отдельных запусков в миллисекундах. В скобках указано число запусков, '
             'где показатель измерен. Прочерк означает отсутствие измерений. Медиана TTFB учитывает '
             'успешные пробы. Δ относится к малому запросу при большой загрузке. Два последних '
             'столбца учитывают только пробы с чтением большого ответа в соответствующем интервале.',
             *table(['Профиль', 'VPN и метка', 'Режим', 'Захват', 'Завершено', 'Дней', 'Успехи',
                     'TTFB', 'Δ ожидания', 'Δ с подключением', 'Δ ожидания при чтении',
                     'Δ с подключением при чтении'])]
    for g in rows:
        label = g['vpn'] if g['vpn']==g['label'] else g['vpn']+' · '+g['label']
        cells = [f"{duration(g['profile'])} v{g['version']} · планировщик {g['scheduler']}",
                 label, mode_label(g), CAPTURES[g['capture']],
                 f"{g['usable']}/{g['sessions']}", str(g['days']), f"{g['successful']}/{g['tasks']}"]
        for k in ('ttfb_ms','load_ms','to_headers_ms','waiting_ttfb_delta_ms','receiving_delta_ms'):
            d = g['distributions'][k]
            cells.append(' / '.join(value(d[f]) for f in ('minimum','median','maximum'))+f" ({d['n']})" if d else '—')
        lines.append('| '+' | '.join(cells)+' |')
    return lines


def ledger(data):
    """Keep earlier packet evidence accessible when the newest trial used counters."""
    from trial_markdown import value, duration, table
    if not data['sessions']:
        return []
    lines = ['', '## Журнал нагрузочных испытаний за 30 суток', '',
             'Начало по местному времени. Показаны все завершённые и прерванные запуски с нагрузкой. '
             'Ошибки сгруппированы по этапу. Для прерванных записей показана и причина остановки. '
             'Время до заголовков включает подключение. Все задержки приведены в миллисекундах. '
             'В столбце пакетов указаны пакеты в пригодных окнах и зарегистрированные пропуски сенсора. '
             'Без пакетного захвата эти числа неизвестны. По ID можно повторить расчёт командой `replay --id ID`.',
             *table(['ID', 'Начало', 'Профиль', 'Метка', 'Режим', 'Секунд', 'Успехи / план', 'Сбои',
                     'TTFB', 'Δ ожидания', 'Δ до заголовков', 'Смены TCP', 'Захват', 'Пакеты / пропуски'])]
    for r in data['sessions']:
        timing = r['time'][:19].replace('T',' ')
        mode = mode_label(r) + f" · планировщик {r['scheduler']}"
        capture = CAPTURES[r['capture']]
        if r['sensor_version'] is not None:
            capture += f" v{r['sensor_version']}"
        issues = [f"{k} × {v}" for k,v in sorted(r['errors'].items())]
        if not r['comparable']:
            issues.append(r['stop_reason'] or r['state'])
        packets, counts = '—', r['packet_counts']
        if counts is not None:
            packets = f"{counts['packets']} / {counts['missed']}"
        cells = [f"`{r['id']}`",timing,f"{duration(r['profile'])} v{r['version']}",r['label'],mode,
                 value(r['seconds']), f"{r['ok']}/{r['planned']}", ', '.join(issues) or '—',
                 value(r['ttfb_ms']),value(r['load_ms']),value(r['to_headers_ms']),
                 str(r['socket_changes']),capture,packets]
        lines.append('| '+' | '.join(cells)+' |')
    return lines
