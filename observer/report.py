"""Russian presentation of network observations, independent of tunnel scoring."""
from collections import Counter
from statistics import median

from history import eligible, reviews
from repetitions import for_window
from tcp_progress import one_way

ADAPTER = {'physical': 'Физический', 'virtual': 'Виртуальный', 'unknown': 'Неизвестен'}
PURPOSE = {'general': 'Общий', 'gateway': 'До шлюза', 'applications': 'Приложения', 'unknown': '—'}
BOUNDARY = {'live': 'наблюдение продолжается', 'minute': 'граница минуты',
            'stopped': 'наблюдение остановлено', 'failed': 'ошибка захвата'}
ERROR = {
    'short_ipv4': 'короткий IPv4',
    'ipv4_header': 'заголовок IPv4',
    'ipv4_length': 'длина IPv4',
    'tcp_fragment': 'фрагменты TCP',
    'udp_fragment': 'фрагменты UDP',
    'short_tcp': 'короткий TCP',
    'short_udp': 'короткий UDP',
    'tcp_header': 'заголовок TCP',
    'udp_length': 'длина UDP',
}
ARROWS = ('↑', '↓')
EVENTS = {
    'syn_rst': ('RST после SYN', 'входящий RST до SYN-ACK'),
    'syn_wait': ('Ожидание SYN-ACK', 'SYN без пары от 3 с, исход неизвестен'),
    'data_fin': ('FIN ↓ без данных', 'после отправки данных первым виден FIN ↓ без входящих данных'),
    'data_rst': ('RST ↓ без данных', 'после отправки данных первым виден RST ↓ без входящих данных'),
    'data_wait': ('Ожидание данных', 'от 3 с без входящих данных, исход неизвестен'),
    'alert': ('TLS Alert', 'после ClientHello виден входящий TLS Alert'),
}


def context(row):
    kind = {'physical': 'Физ.', 'virtual': 'Вирт.', 'unknown': 'Неизв.'}[row['adapter']]
    return f"v{row['sensor']} · {kind} · {PURPOSE[row['purpose']]}"


def ratio(count, total):
    return f'{count} / {total}' if total else '—'


def first_flag(times):
    return min(((t, side) for side, t in enumerate(times) if t is not None), default=None)


def tcp_stage(row):
    if not row['syns']:
        return 'Начало не видно'
    if not row['paired']:
        return 'SYN без пары'
    up, down = row['payload']
    ssh = row.get('ssh') or {}
    if ssh.get('identified'):
        return 'SSH · KEXINIT в обе стороны' if ssh['kexinit'] else 'SSH · обмен версиями'
    if up and down:
        return 'Данные в обе стороны'
    if up:
        return 'Нет входящих данных'
    if down:
        return 'Только входящие данные'
    return 'Пара SYN без данных'


def priority(flows):
    return sum(one_way(row) for row in flows.values())


def brief(flows, pattern=None):
    if pattern:
        return f"×{pattern['count']}  {EVENTS[pattern['event']][0]}"
    if not flows:
        return '—'
    if all((r.get('interval') or {}).get('after_close') for r in flows.values()):
        return 'После закрытия TCP'
    if all(r['continued'] and not (r.get('interval') or {}).get('reply') for r in flows.values()):
        return f'Продолжения TCP · {len(flows)}'
    clients = [r['tls'] for r in flows.values() if (r.get('tls') or {}).get('client') == 'client']
    if clients:
        replies = Counter(t['server'] for t in clients)
        if replies['alert']:
            return f"TLS Alert · {replies['alert']}/{len(clients)}"
        if replies['empty']:
            return f"ClientHello без данных ↓ · {replies['empty']}/{len(clients)}"
        if not replies['server']:
            return 'Ответ не распознан как TLS'
        return f"ServerHello · {replies['server']}/{len(clients)}"
    stages = Counter(tcp_stage(row) for row in flows.values())
    stage = next((name for name in ('Нет входящих данных', 'SYN без пары') if stages[name]),
                 stages.most_common(1)[0][0])
    return f'{stage} · {stages[stage]}/{len(flows)}'


def tls_lines(tcp):
    # A reply may be first recognized one window after its ClientHello.
    openings = [r['tls'] for r in tcp if r.get('tls') and
                (r.get('interval') or {}).get('syn_ack', not r['continued'])]
    states = Counter(t['client'] for t in openings)
    clients = [r['tls'] for r in tcp if (r.get('tls') or {}).get('client') == 'client'
               and (r.get('interval') or {}).get('hello', not r['continued'])]
    answered = [r['tls'] for r in tcp if (r.get('tls') or {}).get('client') == 'client'
                and (r.get('interval') or {}).get('reply', not r['continued'])]
    replies = Counter(t['server'] for t in answered)
    partial = sum(states[s] for s in ('partial', 'fragment', 'conflict'))
    lines = ['', 'Начало TLS    ·    впервые видно в этом окне',
             f"С парой SYN  {len(openings)}    ·    ClientHello  {len(clients)}    ·    другое начало  {states['other']}"
             f"    ·    неполный заголовок  {partial}    ·    без данных ↑  {states['empty']}"]
    if clients or answered:
        times = [t['delay_ms'] for t in answered if t['server'] == 'server' and t['delay_ms'] is not None]
        extra = f"    ·    медиана до ServerHello  {median(times):.2f} мс" if times else ''
        lines.extend([f"После ClientHello    ·    ServerHello  {replies['server']}    ·    Alert  {replies['alert']}"
                      f"    ·    новых ClientHello без данных ↓  {sum(t['server']=='empty' for t in clients)}",
                      'ServerHello не подтверждает завершение TLS.' + extra])
    return lines


def opening_line(t, client=None, server=None):
    client, server = client or {}, server or {}
    if client.get('state') == 'parsed':
        t = dict(t, client='client', client_ms=t.get('client_ms') if t.get('client_ms') is not None
                 else client.get('at_ms'), server_name_extension=client['sni'])
    if server.get('state') in ('parsed', 'retry'):
        t = dict(t, server='server', reply_ms=t.get('reply_ms') if t.get('reply_ms') is not None
                 else server.get('at_ms'))
    if t['client'] != 'client':
        if t['client'] in ('partial', 'fragment', 'conflict'):
            return 'Начало TLS не определено. Недостаточно согласованных байтов заголовка.'
        return ''
    extension = {True: 'видно', False: 'отсутствует', None: 'неизвестно'}[t['server_name_extension']]
    parts = [f"ClientHello ↑ {t['client_ms']} мс"]
    if t['server'] in ('server', 'alert'):
        name = 'ServerHello' if t['server'] == 'server' else 'TLS Alert'
        if server.get('state') == 'retry':
            name = 'HelloRetryRequest'
        parts.append(f"{name} ↓ {t['reply_ms']} мс")
        if t['delay_ms'] is not None:
            parts.append(f"между ними {t['delay_ms']} мс")
    elif t['server'] == 'empty':
        parts.append('входящих данных не видно')
    elif t['server'] == 'other':
        parts.append('другое начало входящих данных')
    else:
        parts.append('входящий заголовок не разобран')
    parts.append('расширение SNI  ' + extension)
    if client.get('state') == 'parsed':
        parts.append(f"полный ClientHello {client['hello_bytes']} Б")
        if client['offers_h2']:
            parts.append('предложен h2')
        if client['ech_extension']:
            parts.append('видно расширение ECH')
    if server.get('state') == 'parsed' and server.get('version'):
        parts.append(f"сервер выбрал TLS {server['version']}")
    return ' · '.join(parts)


def repetition_lines(data, patterns):
    if not patterns:
        return []
    scope = ('один адрес и порт, до трёх интервалов' if 'repetitions' in data
             else 'только этот интервал и узел, порт неизвестен')
    lines = ['', f"Повторы    ·    {scope}    ·    серий  {len(patterns)}"]
    for p in patterns[:10]:
        hello = f"    ·    с ClientHello  {p['hellos']}" if p['hellos'] else ''
        lines.append(f"Узел {p['node']:03}    ·    {p['count']} из {p['attempts']} попыток    ·    "
                     f"{EVENTS[p['event']][1]}{hello}")
    if len(patterns) > 10:
        lines.append('Остальные серии видны в разборе узлов.')
    return lines


def window_summary(data, rows, nodes, patterns=None):
    count = eligible(data)
    lines = [
        f"Адаптер  {ADAPTER[data.get('adapter', 'unknown')]}    ·    Цель  {PURPOSE[data.get('purpose', 'unknown')]}    "
        f"·    Сенсор v{data.get('sensor_version', 1)}    ·    Запуск  {data.get('run', '—')}",
        f"На проверку  {ratio(reviews(rows), count)}    ·    Вне оценки  {len(rows)-count}",
    ]
    if data.get('errors'):
        lines.append('Разбор пакетов    ·    ' + '    ·    '.join(
            f"{ERROR.get(k, k)} {v}" for k, v in data['errors'].items()))
    elif data['invalid']:
        lines.append('Для этой записи разбивка ошибок по причинам недоступна.')
    if data.get('failed'):
        lines.append('Захват прерван из-за ошибки.')
    elif data.get('boundary') in BOUNDARY:
        lines.append(f"Конец интервала    ·    {BOUNDARY[data['boundary']]}    ·    "
                     f"фильтр IPv4    {'один адрес' if data['filtered'] else 'все адреса'}")
    resets = data.get('reset_directions')
    if resets is None:
        resets = [0, 0]
        for flows in nodes.values():
            for row in flows.values():
                for side in range(2):
                    resets[side] += row['resets'][side]
    lines.append(f"TCP RST    ↑ {resets[0]}    ↓ {resets[1]}    ·    без направления {data['resets']-sum(resets)}")
    if any(p['quality'] == 'incomplete' for p in data['peers']):
        lines.append('Узлы с неполной записью исключены из сводки TCP и оценки сходства.')
    if not data.get('sensor_version'):
        lines.append('Старая запись. Видна только начальная выборка. Прогресс ACK неизвестен.')
    if data.get('sensor_version', 1) < 3:
        lines.append('Начало TLS не измерялось в этой версии сенсора.')
    valid = {n: flows for n, flows in nodes.items() if data['peers'][n-1]['quality'] != 'incomplete'}
    tcp = [r for flows in valid.values() for r in flows.values()]
    if not tcp:
        return lines + ['Для сводки TCP нет пригодных потоков.']
    paired = [r for r in tcp if r['paired'] and (r.get('interval') or {}).get('syn_ack', not r['continued'])]
    lines.extend(repetition_lines(data, for_window(data, nodes) if patterns is None else patterns))
    if data.get('sensor_version', 1) >= 3:
        lines.extend(tls_lines(tcp))
    lines.extend(['', 'Ход TCP    ·    данные с начала наблюдения потока, включая повторы',
                  f"Потоки  {len(tcp)}    ·    новых пар SYN  {len(paired)}    "
                  f"·    SYN без пары  {sum(bool(r['syns']) and not r['paired'] for r in tcp)}    "
                  f"·    без видимого начала  {sum(not r['syns'] for r in tcp)}    "
                  f"·    продолжения  {sum(r['continued'] for r in tcp)}",
                  f"С парой SYN / SYN-ACK    ·    в обе стороны  {sum(all(r['payload']) for r in paired)}"
                  f"    ·    только ↑  {sum(map(one_way, paired))}"
                  f"    ·    только ↓  {sum(not r['payload'][0] and bool(r['payload'][1]) for r in paired)}"
                  f"    ·    без данных  {sum(not any(r['payload']) for r in paired)}"])
    pauses = [[s for s in r['progress'] or [] if s and s['longest_ms'] >= 1000] for r in tcp
              if r['syns'] and not (r.get('interval') or {}).get('after_close')]
    paused = [sides for sides in pauses if sides]
    if paused:
        resumed = sum(any(s['resumed'] for s in sides) for sides in paused)
        lines.append(f"Потоки с паузой ACK от 1 с    ·    хотя бы одно возобновление  {resumed} / {len(paused)}")
    focus = sorted(((priority(f), n) for n, f in valid.items() if priority(f)), key=lambda item: -item[0])
    for count, n in focus[:10]:
        attempts = [r for r in valid[n].values() if one_way(r)]
        fins = Counter(flag[1] for r in attempts if (flag := first_flag(r['fin_ms'])))
        resets = Counter(flag[1] for r in attempts if (flag := first_flag(r['rst_ms'])))
        pending = sum(not any(r['resets']) and first_flag(r['fin_ms']) is None for r in attempts)
        lines.append(f"Узел {n:03}    ·    без входящих данных {count}    ·    с FIN {fins.total()} "
                     f"(первый ↑ {fins[0]} ↓ {fins[1]})    ·    с RST {resets.total()} "
                     f"(первый ↑ {resets[0]} ↓ {resets[1]})    ·    без FIN/RST {pending}")
    if len(focus) > 10:
        lines.append(f'Ещё {len(focus) - 10} узлов в разборе ниже.')
    lines.append('ACK без данных не считается ответом приложения. Пауза и RST не устанавливают причину сбоя.')
    return lines


def flow_lines(fid, r):
    hints = [tcp_stage(r)]
    if r['continued']:
        hints.append('продолжение, итоги с начала наблюдения потока')
    part = r.get('interval')
    if part and part['after_close']:
        return [f"    #{fid}   После закрытия TCP · пакетов {part['late']} · вне активного обмена"]
    if r['syns'] > 1:
        hints.append(f"SYN × {r['syns']}")
    if r['limited']:
        hints.append('лимит образцов' if r['legacy'] else 'сводка за пределами выборки')
    if r['approximate']:
        hints.append('объём приблизительный')
    if not r['syns']:
        hints.append('вне сводки задержек, принадлежность туннелю неизвестна')
    lines = [f"    #{fid}   " + ' · '.join(hints) + f"    ↑ {r['payload'][0]} Б    ↓ {r['payload'][1]} Б"
             f"    ·    {r['packets']} пак."]
    if part:
        up, down = part['directions']
        lines.append(f"        Соединение {r['connection']} · в этом окне ↑ {up['payload']} Б ↓ {down['payload']} Б"
                     f" · пакетов после закрытия {part['late']}")
        probe = up.get('data_ack', {})
        if probe.get('count'):
            jitter = f"{probe['variation_ns']/probe['pairs']/1e6:.2f} мс" if probe['pairs'] else '—'
            lines.append(f"        Данные ↑ → ACK · RTT {probe['sum_ns']/probe['count']/1e6:.2f} мс"
                         f" · n {probe['count']} · джиттер {jitter} · пар {probe['pairs']}")
    if ssh := r.get('ssh'):
        for key, label in (('client', 'клиент'), ('server', 'сервер')):
            end = ssh[key]
            if end.get('version'):
                lines.append(f"        SSH {end['version']} · {label} · строка {end['identification_bytes']} Б"
                             f" · заголовок KEXINIT от SYN, мс {end.get('kexinit_ms', '—')}")
    elif r.get('tls') and (line := opening_line(r['tls'], r.get('hello_features'), r.get('server_features'))):
        lines.append('        ' + line)
    flags = []
    for name in ('fin', 'rst'):
        for side, at in enumerate(r[name + '_ms']):
            if at is not None:
                flags.append((at, f'{name.upper()} {ARROWS[side]} {at/1000:.2f} с'))
    if flags:
        lines.append('        ' + ' · '.join(value for _, value in sorted(flags))
                     + (f" · RST после FIN {sum(r['after_fin'])}" if any(r['after_fin']) else ''))
    else:
        lines.append('        FIN/RST не видны. Исход неизвестен.')
    for side, size in enumerate(r['payload']):
        if not size:
            continue
        parts = [f"        {ARROWS[side]} первые / последние данные {r['first_ms'][side]/1000:.3f}"
                 f" / {r['last_ms'][side]/1000:.3f} с"]
        progress = r['progress'][side] if r['progress'] else None
        if progress is not None:
            parts.extend([f"уникально {progress['unique']} Б", f"перекрытие {progress['overlap']} Б",
                          f"подтверждено {progress['confirmed']} Б"])
            lines.append(' · '.join(parts))
            parts = [f"        {ARROWS[side]} макс. пауза ACK {progress['longest_ms']} мс"]
            if progress['resumed']:
                parts.append(f"возобновлений ACK после паузы от 1 с  {progress['resumed']}")
            if progress['wait_ms'] and not any(r['resets']) and None in r['fin_ms']:
                parts.append(f"без продвижения ACK {progress['wait_ms']} мс")
            active = progress['active_seconds']
            if active > 1:
                parts.append(f"за {active} активных с  {progress['unique'] * 8e-6 / active:.3f} Мбит/с")
        elif not r['legacy']:
            parts.append('оценка ACK недоступна')
        lines.append(' · '.join(parts))
    if r['zero'] and any(r['zero']):
        lines.append(f"        Объявления нулевого окна    ↑ {r['zero'][0]}    ↓ {r['zero'][1]}")
    return lines
