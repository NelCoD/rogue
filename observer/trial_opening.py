"""Join passive observations to the *local* connect command, never to the inner probes."""
from collections import Counter

from trial_selection import version_conflict


ROLE = {'main': 'основной', 'udp': 'для UDP', 'parallel': 'параллельный TCP', 'ssh': 'SSH'}
REASON = {'session': 'начало сеанса', 'udp_demand': 'запрос канала UDP',
          'primary_busy': 'основной занят потоком TCP', 'recovery': 'восстановление',
          'redial': 'повторное открытие канала'}
PROTOCOL_LABEL = {'tls': 'TLS', 'ssh': 'SSH', 'mixed': 'TLS и SSH', 'unknown': 'протокол не подтверждён'}


def protocol(opening):
    """Classify only handshakes observed before service readiness, never the port or label."""
    if opening is None:
        return None  # The trial did not include a reconnect.
    if opening.get('coverage') != 'observed':
        return 'unknown'
    if opening.get('ssh_observed'):
        return 'mixed' if opening.get('tls_observed') else 'ssh'
    # Before SSH support only complete TLS Hello pairs contributed to observed.
    return 'tls' if opening.get('tls_observed', opening.get('observed')) else 'unknown'


def continuation(windows, dpi):
    """Whole per-flow bins after the opening window, excluding repeated TCP bytes."""
    if dpi['quality'] != 'local' or not windows or windows[0].get('boundary') != 'opening':
        return None
    later = windows[1:]
    if not later or any(w.get('unknown_length') for w in later):
        return None
    rows = {}
    for w in later:
        for peer in w['peers']:
            for f in peer['flows']:
                tcp = f.get('tcp_progress')
                if not tcp or not all(tcp['progress']):
                    continue
                key = tcp['connection']
                for _, up, down in f.get('activity', []):
                    rows.setdefault(key, Counter()).update(up=up, down=down, bins=1)
    total = sum(v['up']+v['down'] for v in rows.values())
    return dict(seconds=round(sum(w['seconds'] for w in later), 2), unique=total,
                flows=[dict(connection=k, **v, share_pct=round(100*(v['up']+v['down'])/total, 2))
                       for k, v in sorted(rows.items())] if total else [])


def opening(record, dpi):
    """Only a parsed ClientHello can establish presence or absence of a host_name.

    The service's 'on' transition is a separate observation. In particular,
    a ServerHello or encrypted records alone cannot prove TLS Finished.
    """
    result = dict(record)
    result.setdefault('diagnostics', dict(state='not_recorded', events=[]))
    rows = result['connections'] = []
    start = record.get('connect_utc')
    ready = record.get('ready_ms')
    for flow in sorted(dpi['tcp'], key=lambda x: x['origin_utc']):
        if start is None or not flow['syns'] or flow['origin_utc'] < start:
            continue
        at = round((flow['origin_utc']-start)*1000, 2)
        ch, sh, tls = flow['hello'] or {}, flow['server_hello'] or {}, flow['tls'] or {}
        parsed = ch.get('state') == 'parsed'
        client = ch.get('at_ms', tls.get('client_ms'))
        reply = sh.get('at_ms', tls.get('reply_ms'))
        delay = None
        if client is not None and reply is not None and reply >= client:
            delay = round(reply-client, 2)
        conflict = version_conflict(ch, sh)
        complete = (flow['paired'] and parsed and sh.get('state') == 'parsed' and not conflict
                    and delay is not None and sh.get('version') is not None)
        # "complete" remains a TLS-only admission check for the reference sets.
        ssh = flow.get('ssh')
        identified = bool(flow['paired'] and ssh and ssh['identified'])
        ssh_complete = identified and ssh['kexinit']
        times = [ssh[k]['kexinit_ms'] for k in ('client', 'server')] if ssh_complete else []
        ssh_ms = max(times) if times and None not in times else None
        rows.append(dict(connection=flow['connection'], before_ready=ready is not None and at <= ready,
                         protocol='ssh' if identified else 'tls' if parsed else None,
                         ssh=ssh, ssh_complete=ssh_complete, ssh_ms=ssh_ms,
                         syn_ms=at, syns=flow['syns'], syn_rtt_ms=flow['syn_rtt_ms'], stage=flow['stage'],
                         client_ms=client, reply_ms=reply, delay_ms=delay, complete=complete,
                         version_conflict=conflict,
                         client_state=ch.get('state'), server_state=sh.get('state'),
                         client_bytes=ch.get('hello_bytes'), server_bytes=sh.get('hello_bytes'),
                         sni=ch.get('sni') if parsed else None, sni_group=ch.get('sni_group'),
                         sni_bytes=ch.get('sni_bytes'), offers_h2=ch.get('offers_h2'),
                         offers_tls13=ch.get('offers_tls13'), ech_extension=ch.get('ech_extension'),
                         selected_tls=sh.get('version') if sh.get('state') == 'parsed' else None,
                         cipher_suite=sh.get('cipher_suite')))
    initial = [f for f in rows if f['before_ready']]
    tls_seen = sum(f['complete'] and f['syn_ms'] + f['reply_ms'] <= ready for f in initial)
    ssh_seen = sum(f['ssh_ms'] is not None and f['syn_ms'] + f['ssh_ms'] <= ready for f in initial)
    result.update(initial=len(initial), observed=tls_seen+ssh_seen,
                  tls_observed=tls_seen, ssh_observed=ssh_seen,
                  first_syn_ms=rows[0]['syn_ms'] if rows else None,
                  sni_visible=sum(f['sni'] is True for f in rows),
                  sni_absent=sum(f['sni'] is False for f in rows),
                  sni_na=sum(f['protocol'] == 'ssh' for f in rows),
                  sni_unknown=sum(f['sni'] is None and f['protocol'] != 'ssh' for f in rows))
    if ready is not None:
        result['cycle_ms'] = round(record['stop_ms'] + ready, 2)
    if len(rows) >= 2 and all(f['complete'] for f in rows):
        comparison = ('client_bytes', 'server_bytes', 'offers_h2', 'offers_tls13',
                      'selected_tls', 'cipher_suite', 'ech_extension', 'sni')
        result['same_opening_fields'] = len({tuple(f[k] for k in comparison) for f in rows}) == 1
        result['syn_span_ms'] = round(rows[-1]['syn_ms'] - rows[0]['syn_ms'], 2)
    if result['observed'] and dpi['quality'] == 'local':
        result['coverage'] = 'observed'
    else:
        result['coverage'] = 'partial' if rows else 'unavailable'
    return result


def conclusions(o):
    def ms(x):
        return str(x).replace('.', ',')

    if o.get('restored'):
        yield (f"Служба Betty подтвердила подключение через {ms(o['ready_ms'])} мс после команды connect. "
               f"От начала отключения до подтверждения прошло {ms(o['cycle_ms'])} мс.")
    elif o.get('disconnect_utc'):
        yield 'Готовность Betty не подтверждена. Проверьте состояние VPN.'
    if o.get('attempts', 0) > 1:
        yield 'Понадобилась повторная команда подключения. Время указано от первой попытки.'
    if o['coverage'] == 'pending':
        yield 'Ожидаем первое закрытое окно захвата подключения.'
    elif o['coverage'] == 'observed':
        yield (f"До готовности Betty началось TCP-соединений — {o['initial']}. "
               f"С парой SYN и SYN-ACK и полными ClientHello и ServerHello — {o['tls_observed']}, "
               f"с обменом версиями SSH и двумя заголовками KEXINIT — {o['ssh_observed']}.")
    elif o.get('connect_utc'):
        yield ('Для начального подключения недостаточно данных о полном обмене Hello TLS '
               'или о версиях SSH и обоих заголовках KEXINIT до готовности службы.')
    if any(f.get('ssh') for f in o['connections']):
        yield ('Признаки SSH получены из начала TCP независимо от роли канала по данным Betty. '
               'Заголовки KEXINIT не подтверждают завершение обмена ключами или аутентификацию.')
    if o['connections']:
        n = len(o['connections'])
        conflicts = sum(bool(f.get('version_conflict')) for f in o['connections'])
        if conflicts:
            yield (f"Выбор TLS 1.3 без соответствующего предложения клиента — {conflicts}. "
                   "Такие пары Hello исключены из подтверждённых открытий.")
        if o['sni_absent'] == n:
            yield f"Во всех полных ClientHello ({n}) отсутствует расширение SNI."
        elif o['sni_na'] < n:
            yield (f"Среди новых соединений к шлюзу SNI видно в {o['sni_visible']}, "
                   f"отсутствует в {o['sni_absent']}, неизвестно в {o['sni_unknown']}.")
        if o['sni_na']:
            yield (f"Для SSH ({o['sni_na']} TCP) SNI, предложение h2 и выбранная версия TLS неприменимы. "
                   "Эти соединения исключены из сравнения с эталонами TLS.")
    if o.get('same_opening_fields'):
        yield (f"Между первым и последним SYN прошло {ms(o['syn_span_ms'])} мс. "
               "В этих соединениях совпали длины обоих Hello, признаки SNI, ECH, h2 и TLS 1.3, "
               "выбранные версия и шифр. Совпадение этих полей не идентифицирует приложение.")
    d = o.get('diagnostics', {})
    if d.get('state') == 'available':
        matched = sum(e['connection'] is not None for e in d['events'])
        yield (f"Служба Betty сообщила об открытии TCP-соединений — {len(d['events'])}. "
               f"Однозначно сопоставлено с захватом — {matched}. Пропущено службой — {d['omitted']}.")
    elif o.get('restored'):
        yield 'Данные службы о назначении каналов недоступны. Определять роли по порядку SYN нельзя.'
    if ref := o.get('reference'):
        yield (f"По первым {ref['packets']} пакетам срабатываний старого правила — "
               f"{ref['possible_tunnel']}/{ref['n']}, при равной длине выборок — "
               f"{ref['aligned_tunnel']}/{ref['n']}. Устойчивых совпадений с туннелем — "
               f"{ref['robust_tunnel']}/{ref['n']}.")
        n = ref['https_n']
        yield (f"Ложные срабатывания на контрольном HTTPS — {ref['https_possible_tunnel']}/{n} "
               f"и {ref['https']['full'].get('possible_tunnel', 0)}/{n} соответственно. "
               f"После проверки устойчивости неопределённых результатов на HTTPS — "
               f"{ref['https']['robust'].get('inconclusive', 0)}/{n}. "
               "Эта выборка не позволяет оценить вероятность распознавания оператором.")
    elif o['coverage'] == 'observed' and o['tls_observed'] and 'reference' in o:
        yield 'Нет сопоставимых полных окон из 32 пакетов или недоступна база образцов.'


def certificate_note():
    return ('В TLS 1.3 после ServerHello сообщения зашифрованы. Проверку сертификатов, '
            'согласованный ALPN и Finished захват не подтверждает. Готовность сообщает служба Betty.')


def sni_text(row):
    if row.get('protocol') == 'ssh':
        return 'неприменимо'
    if row['sni'] is None:
        return 'неизвестно'
    if not row['sni']:
        return 'нет'
    group = f" №{row['sni_group']}" if row['sni_group'] else ''
    return f"да{group}, {row['sni_bytes']} Б"
