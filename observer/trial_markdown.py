"""A local, regenerable reading view over the last finished run of each profile."""
from collections import Counter
from datetime import datetime

from trial_report import summarize, compare, history_entries, previous_for, trial_mode, worker_lost
from trial_opening import certificate_note, sni_text, protocol, PROTOCOL_LABEL, ROLE, REASON
from trial_store import HEADER

PROFILES = {'connect': 'Подключение', 'short': '2 мин', 'extended': '10 мин', 'max': '30 мин'}
STAGES = {'dns': 'DNS', 'tls': 'TLS', 'quic': 'QUIC', 'tcp': 'TCP', 'body': 'приём данных',
          'headers': 'ожидание ответа', 'upload': 'отправка', 'idle': 'пауза'}


def value(n):
    return '—' if n is None else str(n).replace('.', ',')


def mib(n):
    return value(round(n / 2**20, 2)) if n is not None else '—'


def duration(name):
    return PROFILES.get(name, name)


def title(r):
    base = duration(r['profile'])
    if r.get('capture')=='counters_requested':
        base += ' · счётчики'
    if trial_mode(r)=='combined':
        base = 'Браузеры + подключение'
    elif 'opening' in r and r['profile'] != 'connect':
        base = 'Подключение + ' + base
    if 'opening' in r:
        base += ' · ' + PROTOCOL_LABEL[protocol(r['opening'])]
    return base if r['state'] == 'complete' else base + ' (не завершён)'


def table(headers):
    return ['', '| ' + ' | '.join(headers) + ' |', '| ' + ' | '.join('---' for _ in headers) + ' |']


def policies(model):
    """Translate conditional policies without presenting triggers as actual blocks."""
    counts = Counter(model['counts'])
    lines = ['', '### Если бы к шлюзу применялись отдельные правила фильтрации',
             '', 'Каждая строка описывает самостоятельный сценарий. Складывать их эффекты нельзя.',
             *table(['Условие', 'Что можно проверить на внешнем канале'])]
    if not counts['new']:
        lines += ['| Запрет IP с первого SYN, имя в SNI, ECH или серия ClientHello | '
                  'Новые подключения не попали в наблюдение. Списки оператора неизвестны. |',
                  '| Остановка передачи после первого сегмента | Первый сегмент не виден. |']
    else:
        lines.append(f"| IP или имя в списке | Новых TCP {counts['new']}, видимых имён в полных ClientHello "
                     f"{counts['parsed_sni']}. Совпадение со списками неизвестно. |")
        if counts['parsed']:
            lines.append(f"| Реакция на расширение ECH | Совпадений {counts['ech_extension']} из "
                         f"{counts['parsed']}. Возможен GREASE. |")
        if counts['grouped']:
            lines.append(f"| Серии ClientHello к одному имени | При интервалах до 350 / 400 мс "
                         f"совпадений {counts['burst_350']} / {counts['burst_400']}. "
                         f"Четвёртых и последующих попыток в течение минуты {counts['four_per_minute']}. |")
        if counts['after_first']:
            lines.append(f"| Остановка после первого сегмента | Проверено {counts['after_first']}, ACK ушли "
                         f"дальше в {counts['ack_beyond_first']}. Ожидание на границе {counts['ack_stuck_first']}. |")
    if counts['udp_windows']:
        note = (' Частичный охват, отсутствие совпадений оценить нельзя.'
                if counts['partial_udp'] or counts['sampled_udp_windows'] else '')
        lines.append(f"| QUIC v1 или связанная пара VPN по UDP | Видимых Initial v1 "
                     f"{model['udp'].get('quic_v1', 0)}, окон потока с парой {counts['linked_udp_windows']}.{note} |")
    else:
        lines.append('| QUIC или протокол VPN по UDP | Нет внешней выборки UDP. HTTP/3 внутри VPN не учитывается. |')
    if counts['cap_measured']:
        lines.append(f"| Предел 16 КиБ на приём | С начала наблюдалось соединений {counts['cap_measured']}, "
                     f"сверх предела получено {mib(counts['above_16k'])} МиБ. |")
    elif counts['past_16k']:
        lines.append(f"| Предел 16 КиБ на весь поток | Порог превышен даже без начала, "
                     f"число таких соединений — {counts['past_16k']}. |")
    for rate in ('130', '150'):
        if counts['down_rate_measured'] and counts['up_rate_measured']:
            lines.append(f"| Условное ограничение {rate} кбит/с | Сверх бюджета "
                         f"↑ {mib(counts['up_above_' + rate])} и ↓ {mib(counts['down_above_' + rate])} МиБ. |")
    lines += ['', 'Расчёт использует исходные времена и не учитывает реакцию отправителя. '
              'Сверхбюджетные байты не означают реальную потерю данных.']
    return lines


def reference_table(ref):
    labels = dict(possible_tunnel='туннель?', inconclusive='неопределённо', web_like='HTTPS?')
    features = {side+str(i): f'{i}-й {title}' for side, title in [('up', 'исх.'), ('down', 'вх.')]
                for i in range(1, 5)}
    features.update(up_median='медиана ↑', down_median='медиана ↓', count='число пакетов',
                    share='доля ↑', turns='смена направления', span='длительность', gap='интервал')
    cal = ref['calibration']
    lines = ['', '### Первые 32 пакета от SYN', '',
             f"Изначально образцов туннеля и HTTPS — {cal['all']['tunnel']} и {cal['all']['web']}. "
             f"По 32 пакета — {cal['full']['tunnel']} и {cal['full']['web']}. "
             f"В {cal['oversized']} полных эталонах видны размеры свыше 1500 Б. "
             "Условия захвата старых эталонов могут отличаться. "
             "Устойчивое решение должно сохраниться в обеих базах и при удалении любого одного образца. "
             "Эта проверка не устанавливает протокол и не участвует в модели ТСПУ.",
             *table(['TCP', 'Старая база', 'Только 32', 'Смен решения при исключении, старая / полная',
                     'Устойчивый итог'])]
    for f in ref['flows'][:32]:
        a, b = f['legacy'], f['full']
        edits = ' и '.join(f"{len(x['changed'])} из {x['exclusions']}" for x in (a, b))
        lines.append(f"| {f['connection']} | {labels[a['verdict']]} | {labels[b['verdict']]} | {edits} | "
                     f"{labels[f['robust']]} |")
    lines += ['', 'Контрольные записи прямого HTTPS не использовались как новые эталоны.',
              *table(['Правило', 'Ложный туннель', 'HTTPS', 'Неопределённо'])]
    for key, name in [('legacy', 'Старая база'), ('full', 'Только 32'), ('robust', 'Устойчивый итог')]:
        v = Counter(ref['https'][key])
        lines.append(f"| {name} | {v['possible_tunnel']} | {v['web_like']} | {v['inconclusive']} |")
    lines += ['', '#### Вклад признаков в старое решение', '',
              'Меньше расстояние — ближе образец. Положительный вклад означает сходство с туннелем, '
              'отрицательный — с HTTPS. Сумма вкладов равна разности расстояний до HTTPS и до туннеля. '
              'Для метки требуется расстояние до лучшего образца ≤ 0,18 и не более ⅔ расстояния до другого.',
              *table(['TCP', 'До туннеля', 'До HTTPS', 'Размеры', 'Направления и число', 'Время'])]
    def signed(x):
        return f'{x:+.5f}'.replace('.', ',')
    for f in ref['flows'][:32]:
        a = f['legacy']
        g = a['groups']
        lines.append(f"| {f['connection']} | {value(a['tunnel'])} | {value(a['web'])} | "
                     f"{signed(g['packet_sizes'])} | {signed(g['directions_and_count'])} | {signed(g['timing'])} |")
    lines += ['', 'Три наибольших по модулю вклада для каждого соединения. Размеры указаны в байтах IP, '
              'время в миллисекундах. Все признаки доступны в JSON.',
              *table(['TCP', 'Признак', 'Замер', 'Туннель', 'HTTPS', 'Вклад'])]
    for f in ref['flows'][:32]:
        a = f['legacy']
        for k, score in sorted(a['contributions'].items(), key=lambda p: -abs(p[1]))[:3]:
            cells = [value(m.get(k)) for m in (f['measured'], a['nearest']['tunnel'], a['nearest']['web'])]
            lines.append(f"| {f['connection']} | {features[k]} | " + ' | '.join(cells) + f' | {signed(score)} |')
    return lines


def service_table(o):
    lines = []
    d = o.get('diagnostics', {})
    if d.get('state') == 'available':
        lines += ['', '### Назначение каналов по данным Betty', '',
                  'Служба отмечает успешное открытие TCP до обмена TLS или SSH. Сопоставление требует совпадения порта '
                  'и времени. Прочерк означает, что однозначной пары нет.',
                  *table(['TCP', 'Канал', 'Причина', 'Попытка', 'Начало, мс', 'Открытие TCP, мс'])]
        for e in d['events']:
            role = ROLE[e['role']]
            lines.append(f"| {value(e['connection'])} | {role} | {REASON[e['reason']]} | {e['attempt']} | "
                         f"{value(e['at_ms'])} | {value(e['tcp_ms'])} |")
    return lines


def opening_table(o):
    def yn(flag):
        return {True: 'да', False: 'нет', None: '—'}[flag]

    lines = ['', '### Подключение Betty на внешнем интерфейсе', '',
             'Время отсчитывается от отправки команды подключения. '
             'Готовность фиксируется при первом ответе службы со статусом «включено». '
             'Время включает опрос службы и не измеряет длительность потери интернета.',
             *table(['Событие', 'Время, мс'])]
    for label, key in [('Первый исходящий SYN', 'first_syn_ms'), ('Betty готова', 'ready_ms'),
                       ('Новый маршрут проверен', 'verified_ms')]:
        lines.append(f'| {label} | {value(o.get(key))} |')
    if not o['connections']:
        return lines + service_table(o)
    lines += ['', 'SYN отсчитывается от команды подключения. Остальные времена в строке указаны '
              'от SYN соответствующего соединения. Для Hello взято время первого байта. '
              'Номер рядом с SNI обозначает одно и то же видимое имя только в пределах этого запуска.',
              *table(['TCP', 'Начало', 'SYN, мс', 'SYN → SYN-ACK, мс', 'ClientHello, мс',
                      'Ответ TLS, мс', 'Разница, мс', 'Исход'])]
    for f in o['connections'][:32]:
        phase = ('до готовности' if f['before_ready'] else
                 'позже' if o.get('restored') else 'без подтверждения')
        lines.append(f"| {f['connection']} | {phase} | {value(f['syn_ms'])} | {value(f['syn_rtt_ms'])} | "
                     f"{value(f['client_ms'])} | {value(f['reply_ms'])} | {value(f['delay_ms'])} | "
                     f"{f['stage']} |")
    ssh_rows = [f for f in o['connections'][:32] if f.get('ssh')]
    if ssh_rows:
        lines += ['', '### Внешнее рукопожатие SSH', '',
                  'Время от SYN до получения полной строки версии и первых шести байтов первого '
                  'пакета KEXINIT. Длина строки включает перевод строки. Прочерк означает, что '
                  'соответствующий признак не подтверждён.',
                  *table(['TCP', 'Сторона', 'Версия SSH', 'Строка, Б', 'Строка, мс',
                          'Заголовок KEXINIT, мс', 'Заявлено в пакете, Б'])]
        for f in ssh_rows:
            for key, name in (('client', 'Клиент'), ('server', 'Сервер')):
                end = f['ssh'][key]
                cells = [value(end.get(k)) for k in ('identification_bytes', 'identification_ms',
                                                     'kexinit_ms', 'packet_bytes')]
                lines.append(f"| {f['connection']} | {name} | {end.get('version', '—')} | " +
                             ' | '.join(cells) + ' |')
    tls_rows = [f for f in o['connections'][:32] if f.get('protocol') != 'ssh']
    if tls_rows:
        lines += table(['TCP', 'ClientHello, Б', 'SNI', 'ECH', 'Предложен h2', 'Предложен TLS 1.3',
                        'ServerHello, Б', 'TLS сервера', 'Шифр'])
    for f in tls_rows:
        lines.append(f"| {f['connection']} | {value(f['client_bytes'])} | {sni_text(f)} | "
                     f"{yn(f['ech_extension'])} | {yn(f['offers_h2'])} | {yn(f['offers_tls13'])} | "
                     f"{value(f['server_bytes'])} | {f['selected_tls'] or '—'} | "
                     f"{'0x'+f['cipher_suite'] if f['cipher_suite'] else '—'} |")
    if len(o['connections']) > 32:
        lines += ['', 'Показаны первые 32 соединения. Все доступны через replay --json.']
    if tls_rows:
        lines += ['', certificate_note()]
    lines += service_table(o)
    roles = {e['connection']: ROLE[e['role']] for e in o.get('diagnostics', {}).get('events', [])
             if e['connection'] is not None}
    if ref := o.get('reference'):
        lines += reference_table(ref)
    if (later := o.get('continuation')) and later['flows']:
        lines += ['', '### Обмен после первого окна', '',
                  f"За {value(later['seconds'])} с учтены уникальные байты TCP, включая фоновые приложения. "
                  'Первое окно захвата целиком исключено.',
                  *table(['TCP', 'Канал', 'Отправлено, Б', 'Получено, Б', 'Активных интервалов', 'Доля, %'])]
        for f in later['flows'][:32]:
            lines.append(f"| {f['connection']} | {roles.get(f['connection'], '—')} | {f['up']} | "
                         f"{f['down']} | {f['bins']} | {value(f['share_pct'])} |")
    return lines


def section(report):
    r = report
    when = datetime.fromtimestamp(r['utc']).astimezone().strftime('%d.%m.%Y %H:%M:%S %z')
    model = r['dpi']
    cnt = Counter(model['counts'])
    lines = ['', f"## {title(r)} · {r['label']} · {when}", '',
             f"Запуск `{r['id']}` • сценарий v{r['version']} • модель v{model['model']} • "
             f"{value(r['seconds'])} с • завершено запросов {r['completed']}.", '']
    lines.extend('- ' + x for x in r['conclusions'] if not x.startswith('Один маршрут'))
    if 'opening' in r:
        lines += opening_table(r['opening'])
    if any(r['latency'].values()):
        lines += ['', '### Запросы внутри VPN',
                  *table(['Этап', 'Выборка', 'Медиана, мс', 'p95, мс', 'Максимум, мс'])]
    for k, label in (('dns_ms', 'DNS'), ('tcp_ms', 'TCP внутри VPN'), ('tls_ms', 'TLS'),
                     ('quic_ms', 'QUIC'), ('ttfb_ms', 'До заголовков HTTP'),
                     ('interactive_ms', 'Ответы длительной сессии HTTP/2')):
        s = r['latency'][k]
        if s:
            lines.append(f"| {label} | {s['n']} | {value(s['median'])} | {value(s['p95'])} | {value(s['maximum'])} |")
    protocols = dict(dns='DNS/UDP', dns_tcp='DNS/TCP', h2='HTTP/2', h3='HTTP/3', http1='HTTP/1.1')
    if r['protocols']:
        lines += ['', 'Успешные задачи по протоколам — ' +
                  ', '.join(f"{protocols.get(k, k)} {v[0]}/{v[1]}" for k, v in r['protocols'].items()) + '.']
    timing = r.get('schedule', {})
    if timing.get('launch_ms'):
        lines += ['', f"### Синхронизация задач · планировщик {timing['version']}", '',
                  'Опоздание старта считается от расписания до начала пробы. Оно не входит в её сетевые '
                  'задержки, но меняет взаимное положение проб. Между стартами большой загрузки и '
                  'малого запроса по плану 200 мс. Задержка таймера измеряется локально раз в 100 мс, '
                  'в статистике остаётся максимум каждой секунды с измерениями.',
                  *table(['Время', 'Выборка', 'Медиана, мс', 'p95, мс', 'Максимум, мс'])]
        for field, label in [('launch_ms', 'Опоздание старта'), ('even_ms', 'В целые чётные секунды'),
                             ('other_ms', 'В остальное время'), ('bulk_spacing_ms', 'Между стартами'),
                             ('poll_ms', 'Проверка интерфейсов'), ('loop_peak_ms', 'Опоздание таймера')]:
            if metric := timing[field]:
                values = [value(metric[k]) for k in ('n','median','p95','maximum')]
                lines.append(f"| {label} | "+' | '.join(values)+' |')
    if r['capture']:
        reason = dict(uac_declined='Windows не выдала права на захват',
                      needs_admin='запуск без запроса UAC', counters_requested='выбраны счётчики',
                      stream_lost='потерян канал связи с сенсором', sensor_timeout='сенсор перестал отвечать',
                      unknown_gateway='шлюз не установлен однозначно').get(r['capture'], r['capture'])
        lines += ['', f'Ограничение внешнего наблюдения — {reason}.']
    if r['incidents']:
        lines += ['', '### Сбои', '']
        for e in r['incidents'][:24]:
            line = (f"- На {value(e['at'])} с, задача `{e['name']}`, этап {STAGES.get(e['stage'], e['stage'])}, "
                    f"`{e['error']}` за {value(e['ms'])} мс.")
            if e.get('http_status'):
                line += f" Код HTTP {e['http_status']}."
            if e.get('next_ok_at') is not None:
                line += f" Следующая успешная однотипная проба стартовала на {value(e['next_ok_at'])} с."
            if 'outer' in e:
                a = e['outer']
                line += f" Внутри интервала сбоя за {a['seconds']} с со шлюзом ↑ {a['sent']} Б и ↓ {a['received']} Б."
            lines.append(line)
        if len(r['incidents']) > 24:
            lines.append('- Остальные события доступны через команду `replay --details`.')
    lines += table(['Объём', 'Отправлено, МиБ', 'Получено, МиБ'])
    if r['planned']:
        lines.append(f"| Тела запросов и ответов | {mib(r['sent'])} | {mib(r['received'])} |")
    for kind, label in (('vpn', 'Весь виртуальный адаптер'), ('nic', 'Весь физический адаптер')):
        if kind in r['counter_delta']:
            a, b = r['counter_delta'][kind]
            lines.append(f"| {label} | {mib(a)} | {mib(b)} |")
    if model['quality'] != 'unavailable':
        lines.append(f"| IP до шлюза в пригодных окнах | {mib(cnt['sent'])} | {mib(cnt['received'])} |")
        lines.extend(['', '### Внешний канал и применимость модели', '',
                      f"- Пакетов {cnt['packets']}, пропусков Packet Monitor {cnt['missed']}, "
                      f"исключённых окон {cnt['excluded']}, сбросов TCP {cnt['resets']}.",
                      f"- TCP-соединений {cnt['connections']}, новых {cnt['new']}, "
                      f"с паузой ACK от секунды при отправке {cnt['up_stalls']}."])
        ack = model['ack']
        if ack['count']:
            lines.append(f"- Данные ↑ → ACK в среднем {value(ack['mean_ms'])} мс (n={ack['count']}). "
                         f"Джиттер {value(ack['jitter_ms'])} мс, наибольшая пауза {value(model['max_up_ack_ms'])} мс.")
        if a := model['activity']:
            lines.append(f"- Несколько TCP-соединений передавали данные в {a['simultaneous_bins']} из "
                         f"{a['active_bins']} активных секундных интервалов. Доля крупнейшего соединения "
                         f"по уникальным байтам {value(a['largest_share_pct'])}%.")
        if cnt['new']:
            lines.append(f"- Полных разборов ClientHello {cnt['parsed']}, видимых заголовков SNI {cnt['sni']}, "
                         f"расширений ECH {cnt['ech_extension']}.")
        if model['udp']:
            lines.append('- Внешний UDP — ' + ', '.join(f"{k} × {v}" for k, v in model['udp'].items()) + '.')
        lines += policies(model)
    if r['goodput']:
        lines += ['', '### Передача синтетических данных', '',
                  'Объём тела делится на время от отправки запроса до конца ответа. '
                  'В измерение входит ожидание сервера. Это скорость отдельной операции.',
                  *table(['Направление', 'Тело, КиБ', 'Проб', 'Медиана, Мбит/с'])]
        for g in r['goodput']:
            label = 'Отправка' if g['name'] == 'upload' else 'Приём'
            lines.append(f"| {label} | {g['bytes']//1024} | {g['mbps']['n']} | {value(g['mbps']['median'])} |")
    if r['load'].get('considered') or r['load']['cycles']:
        usable = (r['load']['delta_ms'] or {}).get('n', 0)
        total = r['load'].get('considered', len(r['load']['cycles']))
        lines += ['', '### Запросы 4 КиБ и большая загрузка',
                  '', f'Из {total} циклов в медиану Δ вошло {usable}. '
                  'Δ показывает разницу между TTFB при загрузке и средним двух контрольных значений. '
                  'Для HTTP/2 сравниваем интервал от отправки группы запросов до последнего ответа. '
                  'В старых записях может быть доступно только пересечение задач, включая DNS и TLS.']
        for item in r['load'].get('excluded', []):
            desc = ', '.join(f"{n} ({STAGES.get(s, 'нет результата')})" for n,s in item['stages'].items())
            lines.append(f"- Цикл {item['cycle']} пропущен — {desc or 'условия не совпали'}.")
    if r['load']['cycles']:
        lines += table(['Цикл', 'Загрузка, КиБ', 'До, мс', 'При загрузке, мс', 'После, мс', 'Δ, мс',
                        'Пересечение', 'Общее время, мс', 'Доля ожидания, %'])
        for row in r['load']['cycles']:
            kind = {'body': 'приём тела', 'task': 'только задачи', 'none': 'нет'}[row['overlap']]
            if row['group'] == 'with_parallel':
                kind += f" + группа HTTP/2 ({value(row.get('parallel_ms'))} мс)"
            elif row['group'] == 'task_parallel':
                kind += ' + группа HTTP/2, время запроса неизвестно'
            elif row['group'] == 'unconfirmed':
                kind += ' · пересечение с группой HTTP/2 не подтверждено'
            delta = value(row['delta_ms']) if row['overlap'] != 'none' else '—'
            lines.append(f"| {row['cycle']} | {row['bulk_bytes']//1024} | {value(row['before_ms'])} | "
                         f"{value(row['during_ms'])} | "
                         f"{value(row['after_ms'])} | {delta} | {kind} | {value(row['overlap_ms'])} | "
                         f"{value(row.get('wait_overlap_pct'))} |")
        full = [(row['cycle'], row['to_headers']) for row in r['load']['cycles'] if row.get('to_headers')]
        if full:
            lines += ['', '### От начала пробы 4 КиБ до заголовков ответа', '',
                      'Время в миллисекундах включает DNS, TCP и TLS. Достаточно пересечения на любом из '
                      'этих этапов с интервалом большого ответа. Для каждой пробы контроль — среднее двух '
                      'измерений без большой загрузки. В двух последних столбцах показано, сколько байтов '
                      'большого ответа прочитала программа до отправки малого запроса и после его отправки '
                      'до ответа. Это чтение приложением, сетевые буферы могут вносить задержку. '
                      'Прочерк означает отсутствие измерения.',
                      *table(['Цикл', 'Контроль', 'При загрузке', 'Δ всего', 'Δ DNS', 'Δ TCP', 'Δ TLS',
                              'Δ TTFB', 'До запроса, Б', 'В ожидании, Б'])]
            for cycle, header in full:
                reads = header['bytes_read'] or {}
                cells = [cycle, header['control_ms'], header['loaded_ms'], header['delta_ms'],
                         *[header['phases'].get(k) for k in ('dns_ms','tcp_ms','tls_ms','ttfb_ms')],
                         reads.get('setup'), reads.get('waiting')]
                lines.append('| '+' | '.join(map(value, cells))+' |')
        controls = r['load'].get('controls', {})
        if any(controls.values()):
            lines += ['', '### Зависимость от выбора контроля', '',
                      'Для тех же циклов отдельно вычитаем пробу до и после загрузки. '
                      'Последний столбец показывает изменение самих контрольных проб. '
                      'В каждой ячейке приведена медиана разностей в миллисекундах.',
                      *table(['Время', 'Циклов', 'Относительно первой', 'Относительно последней',
                              'Последняя минус первая'])]
            for key, name in [('ttfb','TTFB'),('to_headers','С DNS, TCP и TLS')]:
                if item := controls.get(key):
                    cells = [value(item[k]) for k in ('n','vs_before_ms','vs_after_ms','control_shift_ms')]
                    lines.append(f"| {name} | "+' | '.join(cells)+' |')
        background = r['load'].get('background')
        if background:
            lines += ['', '### Другие запросы во время трёх проб 4 КиБ', '',
                      'В ячейке указано, сколько раз другой запрос пересекался с подключением малой пробы '
                      'и сколько раз с ожиданием её заголовков. Обе фазы могут попасть в один цикл. '
                      'В скобках указано число циклов с известными границами и число циклов без них. '
                      'Учитываем только записанные дополнительные задачи и полные тройки проб. '
                      'Для HTTP/2 исключаем простой между запросами. Для отправки 64 КиБ учитываем время '
                      'от отправки запроса до конца ответа. Фактические моменты передачи байтов на линии неизвестны. '
                      'По совпадению во времени нельзя выделить вклад каждой задачи в задержку.',
                      *table(['Дополнительная задача','До загрузки','При загрузке','После загрузки'])]
            names = dict(duplex='Отправка 64 КиБ', interactive='Длительная сессия HTTP/2',
                         parallel_loaded='Группа из четырёх запросов HTTP/2')
            for name, slots in background.items():
                cells = [names[name]]
                for key in ('small','loaded','recover'):
                    d = slots[key]
                    counts = f"{d['setup']} / {d['waiting']}" if d['known'] else '—'
                    cells.append(f"{counts} ({d['known']} + {d['unknown']})")
                lines.append('| '+' | '.join(cells)+' |')
    return lines


def cycle_table(cycle):
    from trial_selection import REASONS
    title = 'Совмещённый цикл' if cycle.get('combined') else 'Браузерный контроль'
    lines = ['', f"## {title} · `{cycle['id']}`", '',
             'Номера TCP локальны для каждого ресурса и захвата Betty. Прочерк в графе TCP означает, '
             'что сокет или событие службы не удалось связать с захватом.',
             *table(['Сценарий', 'Браузер', 'Сокеты', 'Принято', 'Причина сбоя визита'])]
    for site in cycle['sites']:
        for v in site['visits']:
            lines.append(f"| {site['resource']} | {v['browser']} | {v['owned']} | {v['accepted']} | "
                         f"{REASONS.get(v['reason'], '—')} |")
    lines += table(['Сценарий', 'TCP', 'Источник', 'Пакетов в выборке', 'Решение'])
    groups = [(s['resource'], s['tcp']) for s in cycle['sites']]
    if cycle.get('opening'):
        groups.append(('Betty', cycle['opening']['tcp']))
    for label, rows in groups:
        for item in rows:
            origin = item.get('browser') or ROLE.get(item.get('role'), '—')
            why = 'принято' if item['accepted'] else ', '.join(REASONS[r] for r in item['reasons'])
            lines.append(f"| {label} | {value(item['connection'])} | {origin} | {item['sampled']} | {why} |")
    return lines


def markdown(reports, comparisons=None, browsers=None, cycle=None, repetitions=None):
    lines = [HEADER, '# Observer · последние замеры VPN', '',
             'Показаны последние завершённые запуски за 30 суток отдельно по условиям старта. '
             'Прогоны только со счётчиками не заменяют последний прогон с пакетным сенсором. '
             'Если более свежая запись прервалась, последняя такая попытка также показана. '
             'Итоги пересчитаны по текущим правилам. Длительности и нагрузка различаются.',
             *table(['Профиль', 'ID', 'Успехи / задачи', 'Ошибки', 'Внешний захват', 'Медиана TTFB, мс', 'p95, мс'])]
    for r in reports:
        t = r['latency']['ttfb_ms'] or {}
        q = dict(local='локальный', partial='частичный', unavailable='нет данных')[r['dpi']['quality']]
        if r['capture']=='counters_requested':
            q = 'отключён'
        if r.get('sensor_version') is not None:
            q += f" v{r['sensor_version']}"
        jobs = f"{r['ok']}/{r['planned']}" if r['planned'] else 'без нагрузки'
        lines.append(f"| {title(r)} | `{r['id']}` | {jobs} | {len(r['incidents']) if r['planned'] else '—'} | "
                     f"{q} | {value(t.get('median'))} | {value(t.get('p95'))} |")
    lines += ['', 'TTFB здесь означает время от запроса до заголовков первого ответа, без DNS и подключения. '
              'Процентили рассчитаны по успешным задачам. При малой выборке p95 близок к максимуму. '
              'Счётчики интерфейсов включают фоновые приложения. Условные ограничения в модели не меняют сеть. '
              'Один маршрут не устанавливает причину ограничений или вероятность распознавания VPN оператором.']
    if repetitions:
        from trial_series import view
        lines += view(repetitions)
    if browsers:
        lines += ['', '## Прямой HTTPS и исторические эталоны', '',
                  'Прямой HTTPS за 30 суток. Эти профили не добавляются во встроенную базу эталонов. '
                  'В последних трёх столбцах показано число ложных совпадений с туннелем.',
                  *table(['Браузер', 'Сеансы', 'TCP', 'Старая база', 'Только 32', 'Устойчивые'])]
        for browser, summary in sorted(browsers.items()):
            checks = summary['checks']
            counts = [str(checks[k].get('possible_tunnel', 0)) for k in ('legacy', 'full', 'robust')]
            lines.append(f"| {browser} | {summary['sessions']} | {summary['n']} | " + ' | '.join(counts) + ' |')
    if cycle:
        lines.extend(cycle_table(cycle))
    for r in reports:
        lines.extend(section(r))
        if pair := (comparisons or {}).get(r['id']):
            target = 'подключения' if 'opening' in r else 'замера'
            different = pair.get('different_context', [])
            context = (' Отличается VPN или метка маршрута.' if {'vpn','label'}.intersection(different) else '')
            if 'scheduler' in different:
                context += ' Изменилось время опроса Windows. Сравните фактический интервал между пробами.'
            if 'opening_protocol' in different:
                context += ' Внешний протокол различается или не подтверждён в одном из замеров.'
            if 'capture' in pair.get('outer_reasons', []):
                context += ' Хотя бы один внешний захват неполон или отсутствует.'
            if 'segmentation' in pair.get('outer_reasons', []):
                context += ' Сегментация на сетевом адаптере ограничивает сравнение пакетов.'
            if 'sensor_version' in pair.get('outer_reasons', []) and 'capture' not in pair['outer_reasons']:
                old, new = map(value, pair['sensor_versions'])
                context += f' Версии сенсора ({old} и {new}) не позволяют сопоставить внешний канал.'
            lines += ['', '### Изменения относительно предыдущего '+target, '',
                      f"Оба запуска пересчитаны по одним правилам. Слева — `{pair['previous']}`, "
                      f"справа — `{pair['current']}`. Условия сети могли измениться.{context}",
                      *table(['Показатель', 'Ранее', 'Сейчас'])]
            if n := pair['tasks_planned']:
                lines.append(f"| Успешные задачи | {pair['tasks_ok'][0]}/{n} | {pair['tasks_ok'][1]}/{n} |")
                for k, name in [('scheduler_versions', 'Планировщик'), ('launch_ms','Опоздание старта, мс'),
                                ('bulk_spacing_ms','Между стартами проб нагрузки, мс')]:
                    if k in pair:
                        left, right = map(value, pair[k])
                        lines.append(f"| {name} | {left} | {right} |")
                times = [f"{value(ms)} (n={count})" for ms, count in zip(pair['ttfb_ms'], pair['ttfb_n'])]
                lines.append(f"| Медиана TTFB успешных проб, мс | {times[0]} | {times[1]} |")
                lines.append(f"| Изменение TTFB при загрузке, мс | {value(pair['load_ms'][0])} | "
                             f"{value(pair['load_ms'][1])} |")
                if 'to_headers_ms' in pair:
                    prior, latest = map(value, pair['to_headers_ms'])
                    lines.append(f"| Изменение времени до заголовков с DNS, TCP и TLS, мс | {prior} | {latest} |")
            for k, label in [('opening_tcp', 'Новые TCP'), ('later_largest_pct', 'Доля крупнейшего TCP после старта, %')]:
                if k in pair:
                    lines.append(f"| {label} | {value(pair[k][0])} | {value(pair[k][1])} |")
            if s := pair.get('shapes'):
                for k, label in [('possible_tunnel', 'Старая база'), ('aligned_tunnel', 'Только 32'),
                                 ('robust_tunnel', 'Устойчивые совпадения с туннелем')]:
                    lines.append(f"| {label} | {s[k][0]}/{s['n'][0]} | {s[k][1]}/{s['n'][1]} |")
            for k, label in [('ready_delta_ms', 'Готовность'), ('hello_delay_delta_ms', 'Ответ TLS'),
                             ('ssh_kexinit_delta_ms', 'Оба заголовка KEXINIT от команды подключения'),
                             ('load_delta_ms', 'Дополнительная задержка под нагрузкой')]:
                if pair.get(k) is not None:
                    lines.append(f"\n{label}, изменение в мс — {value(pair[k])}.")
    if repetitions:
        from trial_series import ledger
        lines += ledger(repetitions)
    return '\n'.join(lines) + '\n'


def publish(store, *, calibration_ready=None, worker_idle=False):
    from trial_browser import audit
    chosen = {}
    partial = {}
    entries = list(history_entries(store, worker_lost if worker_idle else None))
    history = [item for item, _ in entries]
    checkpoints = {item['id']:item for item, sample in entries if sample is not None}
    for item in history:
        key = (item['profile'], trial_mode(item), item.get('capture')=='counters_requested',
               protocol(item.get('opening')))
        if item['state'] == 'complete':
            chosen.setdefault(key, item['id'])
        elif item['state'] in ('partial','cancelled','failed') and key not in chosen:
            partial.setdefault(key, item['id'])
    if not chosen and not partial:
        raise ValueError('Нет завершённых запусков за последние 30 дней.')
    def order(key):
        profile, mode, counters, kind = key
        return (('combined', 'reconnect', 'active').index(mode),
                tuple(PROFILES).index(profile), counters, kind or '')

    ids = list(partial.values()) + [chosen[key] for key in sorted(chosen, key=order)]
    reports = [checkpoints.get(i) or summarize(store.get(i)[0]) for i in ids]
    comparisons = {}
    for r in reports:
        if r['state'] != 'complete':
            continue
        previous = previous_for(r, history)
        if previous:
            pair = compare(r, summarize(store.get(previous['id'])[0]))
            if pair['comparable'] and ('opening_tcp' in pair or r['planned']):
                comparisons[r['id']] = pair
    cycle = next((c for c in store.cycles() if c.get('sites')), None)
    from trial_series import repeatability
    text = markdown(reports, comparisons, audit(store), cycle, repeatability(store,entries=entries))
    if calibration_ready is None:
        try:
            from trial_calibration import publish as calibrate
            calibrate(store)
            calibration_ready = True
        except (OSError, ValueError, ImportError, EOFError):
            calibration_ready = False
    if calibration_ready:
        text += '\n[Калибровка Observer и ошибки правил](observer-calibration.md)\n'
    else:
        text += '\nНе удалось обновить калибровку. Для диагностики выполните `calibrate`.\n'
    try:
        from trial_validation import publish as validate
        validate(store)
        text += '\n[Проверка длины окна и журнал объединённых циклов](observer-validation.md)\n'
    except (OSError, ValueError, ImportError, EOFError):
        text += '\nНе удалось обновить сравнение длины окон. Для диагностики выполните `validate`.\n'
    return store.publish_report(store.report_path, HEADER, text)
