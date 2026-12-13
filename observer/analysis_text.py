"""Shared, source-labelled descriptions for replay, session and timeline views."""
from datetime import datetime

from correlation import QUALITY
from diagnostics import END_LABELS, LANES, TIMINGS
from exports import value
from measurements import MARKS

SOURCE = dict(client='Betty', gateway='Шлюз')
SERIES = dict(minute='минутная', regular='штатная')
STATE = dict(late='после закрытия', unknown='начало неизвестно', closed='закрыто',
             closing='виден FIN', open='без FIN/RST', midstream='двусторонний обмен без SYN', pending='ожидание SYN-ACK')


def clock(ts):
    if ts is None:
        return '—'
    return datetime.fromtimestamp(ts).strftime('%d.%m %H:%M:%S.%f')[:-3]


def mark_line(m):
    return clock(m['utc'])+'   ◆   '+MARKS[m['kind']]+('   ·   '+m['text'] if m['text'] else '')


def item(d, k, divisor=1):
    return value(d[k]/divisor) if k in d else '—'


def numbers(counts):
    return ' · '.join(f'{END_LABELS.get(k,k)} {v}' for k,v in counts.items() if isinstance(v,int))


def percentiles(d, prefix=''):
    return ' / '.join(item(d, prefix+k+'_us', 1000) for k in ('p50','p95','p99'))


def event_lines(r, number):
    s, meta = r['stats'], r['meta']
    ref = f"#{number}   {SOURCE[r['source']]}   {r['session'] or 'без ID'}"
    if r['previous']:
        ref += '   ранее '+r['previous']
    label = ' · '.join(filter(None, (r['kind'], r['reason'], r['mode'], meta.get('channel'), meta.get('stage'))))
    lines = [f"{clock(r['utc'])}   {ref}   {label}"]
    if not r['inside']:
        lines.append('    Конец сводки и событие за пределами записи.')
    if meta:
        lines.append('    '+numbers(meta))
    if r['errors']:
        lines.append('    Недостоверные данные · '+', '.join(set(r['errors'])))
    if not r['seconds']:
        return lines
    status = ('дубликат' if r.get('duplicate') else 'другая серия' if not r['selected'] else
              'частично, вне итогов' if r['partial'] else 'в итогах' if r['used'] else 'вне итогов')
    lines.append(f"    {SERIES[r['series']]} · с {clock(r['utc']-r['seconds'])} · пересечение "
                 f"{value(r['overlap_s'])} из {value(r['seconds'])} с · {status}"
                 + (' · конец по ts' if r['estimated_end'] else ''))
    if not r['selected']:
        return lines
    cpu = item(s,'cpu_us',r['seconds']*10000)
    lines += [f"    Процесс · CPU {cpu} % ядра · RSS {item(s,'rss_kib',1024)} МиБ"
              f" · пик за работу {item(s,'process_peak_rss_kib',1024)} МиБ",
              f"    TCP · занято {item(s,'tcp_active')} · пик {item(s,'tcp_peak')}"
              f" · потоков {item(s,'tcp_streams')} · прервано {item(s,'aborted_streams')}"]
    for k in ('open_error_reasons', 'dial_errors'):
        if s.get(k):
            lines.append('    Ошибки открытия · '+numbers(s[k]))
    drops = {k:v for k,v in s.items() if k.endswith(('_batches','_packets')) or k in
             ('open_errors','downtime_ms','reconnects')}
    if drops:
        lines.append('    '+numbers(drops))
    for lane in LANES:
        chan = s.get('channels',{}).get(lane,{})
        link = s.get(lane,{})
        opened = s.get('flow_open',{}).get(lane,{})
        outcome = s.get('flow_end',{}).get(lane,{})
        prefix = '    '+lane+'   ·   '
        if link:
            rank = percentiles(link,'rtt_') if link.get('samples') else '—'
            lines.append(prefix+f"TCP_INFO RTT p50/95/99 {rank} мс · n {item(link,'samples')}"
                         f" · пропущено {link.get('rtt_skipped',0)} · retrans {item(link,'retrans')}")
        if lane+'_max_write_us' in s:
            lines.append(prefix+'макс. запись '+item(s,lane+'_max_write_us',1000)+' мс')
        if chan and lane != 'udp':
            lines.append(prefix+f"занято / пик {item(chan,'active')} / {item(chan,'peak')}"
                         f" · открыто / пик {item(chan,'open_active')} / {item(chan,'open_peak')}")
        if numbers(opened):
            lines.append(prefix+numbers(opened))
        for k, title in TIMINGS.items():
            hist, dist = opened.get(k,{}), chan.get(k,{})
            if hist.get('count'):
                mean = item(hist, 'sum_us', hist['count']*1000)
                slow = sum(hist['buckets'][6:]) if 'buckets' in hist else '—'
                lines.append(prefix+f"{title} · среднее {mean} мс · n {hist['count']} · >500 мс {slow}")
            if dist.get('count'):
                lines.append(prefix+f"{title} · p50/95/99 {percentiles(dist)} мс · n {dist['count']}")
        if outcome:
            reasons = numbers(dict(outcome, **outcome.get('aborted_reasons', {})))
            lines.append(prefix+'исходы · '+reasons)
    if s.get('aborted_streams') and not s.get('flow_end'):
        lines.append('    Причины прерываний не записаны.')
    if not s.get('timing_precision') and not s.get('channels'):
        lines.append('    Нет распределений по каналам.')
    return lines


def tcp_line(t):
    return (f"пары SYN {value(t['syn_ack'])} · ServerHello {value(t['server_hello'])}"
            f" · пауза ACK ↓/↑ {value(t['down_ack_ms'])} / {value(t['up_ack_ms'])} мс"
            f" · перекрытия ↓/↑ {value(t['down_overlap'])} / {value(t['up_overlap'])} Б"
            f" · данные ↑ → ACK, RTT {value(t['rtt_ms'])} мс (n {value(t['rtt_n'])})"
            f" · джиттер {value(t['jitter_ms'])} мс ({value(t['jitter_n'])} пар)")


def overview(d):
    c = d['clock']
    yield (f"Поправки к UTC · Betty {value(c['client'])} с · шлюз {value(c['gateway'])} с"
           f" · {c['source']} · опор {c['anchors']} · разброс {value(c['spread_s'])} с")
    yield (f"Общее покрытие по ID {value(d['common_s'])} с · дубликатов {d['duplicates']}"
           f" · пропущено строк {d['skipped']} · исключено событий других ID шлюза {d['excluded']}")
    for source, s in d['sources'].items():
        yield (f"{SOURCE[source]} · {QUALITY[s['quality']]} · покрытие {value(s['coverage_s'])} с"
               f" · сводок в итогах {s['used']} из {s['selected']} · частичных {s['partial']}"
               f" · lost {s['lost']} · пропусков RTT {s['rtt_skipped']}")
    yield 'Прочерк означает отсутствие оценки. Частичные сводки показаны целиком и исключены из сумм.'


def timeline(report):
    d = report['diagnostics']
    lines = list(overview(d))
    entries = []
    for m, link in zip(report['marks'], report['mark_links']):
        refs = ', '.join('#'+str(i) for i in link['summaries'])
        entries.append((m['utc'], [mark_line(m)+f"   ·   окно {link['window']} · сводки "+(refs or '—')]))
    for p in d['pairs']:
        entries.append((p['spans'][0][0], [f"    {p['session']} · Betty #{p['client']} ↔ шлюз #{p['gateway']}"
                                         f" · совместно {value(p['overlap_s'])} с"]))
    for i, e in enumerate(d['events'], 1):
        entries.append((e['utc'], event_lines(e, i)))
    for w in report['windows']:
        a, b = w['utc'], w['utc']+w['seconds']
        refs = ', '.join('#'+str(i) for i, e in enumerate(d['events'], 1) if e['selected']
                         and e['utc'] > a and e['utc']-e['seconds'] < b)
        parts = [f"{clock(a)}   Окно {w['id']}  ·  {value(w['seconds'])} с  ·  "
                 f"↓ {value(w['down'])}  ↑ {value(w['up'])} Мбит/с  ·  RST {w['resets']}  ·  сводки {refs or '—'}"]
        if 'transport' in w:
            parts.append('    '+tcp_line(w['transport']))
        if w.get('failed') or any(w.get(k) for k in ('missed','invalid','untracked','excluded')):
            parts.append('    Неполные данные захвата')
        entries.append((a, parts))
    for _, parts in sorted(entries, key=lambda x:x[0]):
        lines.extend(['', *parts])
    return lines


def sessions(report):
    d = report['diagnostics']
    lines = ['Подтверждённые события журналов', *(report['facts'] or ['Нет событий подключения или завершения']),
             '', 'Косвенные признаки', *(report['signals'] or ['Нет дополнительных признаков']),
             '', 'Гипотезы', *report['hypotheses'], '', 'Ограничения', *report['issues'],
             'Паузы ACK и джиттер включают задержку подтверждения и особенности захвата.',
             'Сервер измеряет сглаженный RTT TCP_INFO. Процентили относятся к одной сводке.',
             'CPU относится ко всему процессу. Первая штатная сводка Betty может включать CPU до подключения.',
             '', 'Сессии и транспорт']
    for code, s in d['sessions'].items():
        lines.append(f"{code}   {clock(s['start'])} — {clock(s['end'])} · режим {', '.join(s['mode']) or '—'}"
                     f" · покрытие двух сторон {value(s['common_s'])} с")
        for source in SOURCE:
            lines.append(f"    {SOURCE[source]} · {', '.join(s[source]) or '—'}")
        lines.append('    По времени · '+tcp_line(s['transport']))
    lines.extend(['', 'Открытые на последнем снимке · '+tcp_line(report['active']),
             'Если закрытие не видно, соединение всё равно могло завершиться.'])
    for w in report['windows']:
        if not w.get('tcp'):
            continue
        lines.append(f"\nОкно {w['id']}   ·   {clock(w['utc'])}   ·   приросты с начала окна")
        for f in w['tcp']:
            up, down = f['directions']
            lines.append(f"    {f['session'] or '—'} / TCP {f['connection']} · {STATE[f['state']]}"
                         + (' · продолжение' if f['continued'] else ' · новый SYN' if f['new'] else '')
                         + f" · данные ↓/↑ {down['payload']} / {up['payload']} Б"
                         + f" · ACK ↓/↑ {value(down.get('ack_ms'))} / {value(up.get('ack_ms'))} мс"
                         + f" · после закрытия {value(f['late'])}")
    return lines
