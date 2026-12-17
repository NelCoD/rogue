"""Read-only sample reconstruction for the independent window-length report."""
from collections import Counter, defaultdict
from datetime import datetime
from functools import lru_cache
import math
from statistics import median

from sensor import SENSOR_VERSION, SAMPLES
from traffic_detection.calibration import TUNNEL, WEB, WIDTHS, qualified, signature
from traffic_detection.classify import WINDOW, DIRECTIONS
from traffic_detection.validation import (Observation, report_split, admission, leave_session_out, unseen_domains,
                                          feature_sensitivity, validate)
from trial_calibration import BENCHMARK, DIGEST, benchmark_data, decode_flow, evaluate, held_out, tunnel_samples

UNCONFIRMED = frozenset(('no_owner','no_link','ambiguous','reused','missing_tcp','capture','control_aborted'))


def lab_rows():
    result = defaultdict(list)
    for c in benchmark_data(BENCHMARK)['captures']:
        scenario, label = c['scenario'], c['label']
        for flow in c['flows']:
            packets = decode_flow(flow)
            shapes = {n: shape for n in WIDTHS if (shape := qualified(packets, n)[0]) is not None}
            result[c['split']].append(Observation(c['day']+'-'+scenario, scenario.split('-')[0],
                                                  label, scenario, TUNNEL if label == 'rogue' else WEB, shapes))
    return result


@lru_cache(maxsize=1)
def laboratory():
    rows = lab_rows()
    return dict(sha256=DIGEST, admission={key: admission(group) for key, group in rows.items()},
                repeat=report_split(rows['train'], rows['repeat']),
                apps=report_split(rows['train'], rows['apps']))


def inbound_prefix(window, number):
    """A lower bound from sampled packets only. Never infer a packet count from bytes."""
    from traffic_detection.tspu import in_scope
    absent = dict(count=None, limited=None)
    if (not window or not in_scope(window) or window.get('sensor_version')!=SENSOR_VERSION
            or window.get('boundary')!='opening'
            or any(window.get(k) for k in ('failed','missed','invalid','untracked','offloaded','unknown_length'))):
        return dict(**absent, reason='window')
    matches = [(peer, flow) for peer in window['peers'] for flow in peer['flows']
               if flow['transport']=='tcp' and (flow.get('tcp_progress') or {}).get('connection')==number]
    if len(matches) != 1:
        return dict(**absent, reason='ambiguous')
    peer, flow = matches[0]
    tcp = flow['tcp_progress']
    if (peer['quality']=='incomplete' or not tcp.get('paired') or tcp.get('continued')
            or tcp.get('approximate') or (tcp.get('interval') or {}).get('late')):
        return dict(**absent, reason='incomplete')
    down = (tcp.get('progress') or (None,None))[1]
    if not down or down.get('overlap') != 0:
        return dict(**absent, reason='overlap_or_unknown')
    packets = [p for p in peer['packets'] if p['transport']=='tcp' and p['flow_id']==flow['flow_id']]
    if (not 2 <= len(packets) <= min(SAMPLES,tcp['packets']) or not packets[0]['tcp_flags']['syn']
            or packets[0]['tcp_flags']['ack'] or packets[0]['direction']!=DIRECTIONS[0]):
        return dict(**absent, reason='prefix')
    received = 0
    count = 0
    for p in packets:
        length = p.get('tcp_payload_bytes')
        if type(length) is not int or not 0 <= length <= p['ip_bytes']-40 or p['ip_bytes']>1500:
            return dict(**absent, reason='length')
        if p['direction']!=DIRECTIONS[1]:
            continue
        received += length
        if length and not p['tcp_flags']['syn'] and not p['tcp_flags']['rst']:
            count += 1
    limited = bool(tcp.get('limited') or len(packets)<tcp['packets'])
    if received > down['unique'] or (not limited and received != down['unique']):
        return dict(**absent, reason='length')
    return dict(count=count, limited=limited, reason=None)


def segment_totals(links):
    counters = [f['inbound'] for f in links]
    measured = [d for d in counters if d['count'] is not None]
    return dict(eligible=len(measured), limited=sum(d['limited'] for d in measured),
                excluded=dict(Counter(d['reason'] for d in counters if d['count'] is None)),
                above={str(n):sum(d['count']>n for d in measured) for n in (8,25)})


def cycle_summary(cycle, opening, trace, first_window):
    """Public fields only. Link via local cycle ID without socket identifiers."""
    events = defaultdict(list)
    for row in trace:
        if row.get('connection') is not None:
            events[row['connection']].append(row)
    reason_counts = Counter()
    sites = {}
    visits = failed = 0
    for site in cycle['sites']:
        sites[site['resource']] = {v['browser']: [v['accepted'], v['owned']] for v in site['visits']}
        visits += len(site['visits'])
        failed += sum(bool(v['reason']) for v in site['visits'])
        reason_counts.update(reason for row in site['tcp'] for reason in row['reasons'])
    links = []
    for f in opening.get('connections', []):
        rows = events[f['connection']]
        role = (rows[0].get('role') if len(rows)==1 and
                opening.get('diagnostics', {}).get('state')=='available' else None)
        inbound = dict(count=None, limited=None, reason='unverified')
        if role and f['complete'] and not set(rows[0]['reasons'])-{'short','slow_window'}:
            inbound = inbound_prefix(first_window, f['connection'])
        links.append(dict(role=role, inbound=inbound,
                          **{k: f.get(k) for k in ('connection', 'syn_ms', 'before_ready', 'client_state',
                                                    'complete', 'version_conflict', 'protocol',
                                                    'server_state', 'offers_h2', 'sni', 'selected_tls')}))
    timing = {k: cycle.get(k) for k in ('id', 'state', 'restored', 'route_verified', 'pause_ms', 'ready_ms',
                                        'verified_ms', 'guard', 'capture')}
    return dict(**timing, time=datetime.fromtimestamp(cycle['utc']).astimezone().isoformat(timespec='seconds'),
                coverage=opening.get('coverage'), first_syn_ms=opening.get('first_syn_ms'),
                observed_before_ready=opening.get('tls_observed', opening.get('observed', 0)),
                ssh_before_ready=opening.get('ssh_observed', 0),
                visits=visits, failed_visits=failed, opening_capture=(cycle.get('opening') or {}).get('capture'),
                hash_test=held_out('browser-'+cycle['id']), sites=sites, links=links,
                web_reasons=dict(reason_counts),
                tunnel_reasons=dict(Counter(reason for x in trace for reason in x['reasons'])))


def combined_rows(store, audit=None):
    """Use only the cohort with the same collection protocol. Never impute old profiles."""
    cycles = {c['id']: c for c in store.cycles() if c.get('combined') and c.get('disconnect_attempted')}
    original = defaultdict(Counter)
    for _, name, session, version, profiles in store.control_records():
        if session in cycles and version == SENSOR_VERSION:
            original[session].update((name, signature(p)) for p in profiles)
    included = []
    skipped = Counter()
    rows = []
    for key, utc, sensor, observations in store.prefix_records():
        if key not in cycles:
            continue
        cycle = cycles.pop(key)
        if sensor != SENSOR_VERSION:
            skipped['sensor'] += 1
            continue
        try:
            run, _ = store.get(key)
        except ValueError:
            skipped['missing_trial'] += 1
            continue
        if (run['id'] != key or utc != cycle['utc'] or not run.get('reconnect', {}).get('browser_cycle')
                or run['vpn'] != 'betty'):
            skipped['different_trial'] += 1
            continue
        project = 'browser-'+key
        included.append((project, utc))
        saved = {(o['resource'], o['browser'], o['connection']): o['shapes'] for o in observations}
        if len(saved) != len(observations):
            raise ValueError('Повторы одного браузерного TCP в базе.')
        full = Counter()
        for site in cycle['sites']:
            for item in site['tcp']:
                name, number = item['browser'], item['connection']
                if name is None or number is None or UNCONFIRMED.intersection(item['reasons']):
                    skipped['unknown_browser_tcp'] += 1
                    continue
                shapes = saved.pop((site['resource'], name, number), {})
                if (sorted(shapes) != item['widths'] or item['accepted'] != (WINDOW in shapes)
                        or any(n > item['sampled'] for n in shapes)):
                    raise ValueError('Не совпали длины контрольных окон.')
                if WINDOW in shapes:
                    full[name, signature(shapes[WINDOW])] += 1
                rows.append(Observation(project, project, name, site['resource'], WEB, shapes))
        if saved:
            raise ValueError('Браузерный TCP без решения об отборе.')
        if full != original[key]:
            raise ValueError('Не совпали признаки 32 пакетов в двух записях контроля.')
        verified, trace = [], []
        tunnel_samples(run, Counter(), trace, prefixes=verified)
        if audit is not None:
            from trial_opening import opening
            from traffic_detection import tspu
            dpi = tspu.inspect(run['windows'], interrupted=bool(run.get('capture')))
            audit.append(cycle_summary(cycle, opening(run['reconnect'], dpi), trace,
                                       run['windows'][0] if run['windows'] else None))
        rows.extend(Observation(project, project, role, 'betty', TUNNEL, shapes) for role, shapes in verified)
    if cycles:
        if any('widths' in item for c in cycles.values() for site in c.get('sites', [])
               for item in site['tcp']):
            raise ValueError('Не найдены сохранённые признаки браузерного цикла.')
        skipped['no_prefix_history'] += len(cycles)
    return rows, included, dict(skipped)


def evidence(w):
    """Observable facts only. No validation score is an operator decision."""
    series = w['series']
    routes = [r for r in series if r['restored'] and r['route_verified'] and r['guard']=='closed']
    openings = [r for r in routes if r['coverage']=='observed' and not r['capture'] and not r['opening_capture']]
    totals = [r['pause_ms']+r['verified_ms'] for r in routes if None not in (r['pause_ms'], r['verified_ms'])]
    links = [f for r in openings for f in r['links']]
    parsed = [f for f in links if f['client_state']==f['server_state']=='parsed']
    eligible = {n: d['web'] for n,d in w['admission']['widths'].items()}
    return dict(cycles=len(series), restored=len(routes), observed=len(openings),
                visits=sum(r['visits'] for r in series), failed_visits=sum(r['failed_visits'] for r in series),
                verified_total_ms=(dict(minimum=round(min(totals),2), median=round(median(totals),2),
                                        maximum=round(max(totals),2)) if totals else None),
                tcp=len(links), parsed_hello_pairs=len(parsed), hello_pairs=sum(bool(f['complete']) for f in links),
                matched=sum(bool(f['role']) for f in links),
                inbound_segments=segment_totals(links),
                observed_before_ready=sum(r['observed_before_ready'] for r in openings),
                ssh_before_ready=sum(r.get('ssh_before_ready', 0) for r in openings),
                version_conflicts=sum(bool(f['version_conflict']) for f in links),
                later=sum(f['before_ready'] is False for f in links),
                sni_absent=sum(f['sni'] is False for f in links),
                sni_present=sum(f['sni'] is True for f in links),
                sni_unknown=sum(f['sni'] is None and f.get('protocol') != 'ssh' for f in links),
                h2_offered=sum(f['offers_h2'] is True for f in links),
                tls13=sum(f['selected_tls']=='1.3' for f in links),
                web=w['admission']['total']['web'], accepted_web=eligible,
                holdout_cycles=sum(r['hash_test'] for r in series),
                future_cycles=sum(bool(r.get('future')) for r in series),
                shared_cycles=sum(bool(r.get('future')) and r['hash_test'] for r in series),
                operator_ground_truth=False, experimental=True)


def browser_alerts(rows):
    """Keep the per-site denominator and joint browser visit within the same cycle."""
    from trial_shapes import decisions
    data = defaultdict(list)
    for r in rows:
        if r.truth == WEB:
            data[r.resource].append(r)
    result = {}
    for site, samples in sorted(data.items()):
        checks = [(r,decisions(r.shapes[WINDOW])[0]) for r in samples if WINDOW in r.shapes]
        alerts = [(r,old) for r,old in checks if old['verdict']==TUNNEL]
        browsers = {}
        for name in ('chrome','edge'):
            browsers[name] = dict(eligible=sum(r.source==name for r,_ in checks),
                                  fp=sum(r.source==name for r,_ in alerts))

        def paired(items):
            by_browser = [{r.project for r,_ in items if r.source==key} for key in browsers]
            return len(by_browser[0] & by_browser[1])

        result[site] = dict(total=len(samples),eligible=len(checks),fp=len(alerts),
                            unstable=sum(old.get('stable_verdict')!=TUNNEL for _,old in alerts),
                            sessions=len({r.project for r,_ in checks}),
                            alerted=len({r.project for r,_ in alerts}),
                            paired=paired(checks),both_alerted=paired(alerts),browsers=browsers)
    return result


def local(store):
    audit = []
    rows, included, skipped = combined_rows(store, audit)
    times = [t for _, t in included]
    test_ids = {k for k, _ in included if held_out(k)}
    legacy = evaluate([r.example(WINDOW) for r in rows if WINDOW in r.shapes], strata=lambda r:r.source)
    legacy['browser_alerts'] = browser_alerts(rows)
    result = dict(admission=admission(rows), excluded=skipped, cycles=len(included), series=audit,
                  historical=legacy,
                  leave_session_out={str(n):leave_session_out(rows,n) for n in WIDTHS},
                  days=len({datetime.fromtimestamp(t).date() for t in times}),
                  span_seconds=round(max(times)-min(times), 1) if times else None,
                  by_resource={res: admission([r for r in rows if r.resource == res])
                               for res in sorted({r.resource for r in rows})},
                  by_source={s: admission([r for r in rows if r.source == s])
                             for s in sorted({r.source for r in rows})},
                  holdout=report_split([r for r in rows if r.project not in test_ids],
                                       [r for r in rows if r.project in test_ids]),
                  temporal=None, transfer=None)
    if len(included) >= 6:
        cutoff = included[-math.ceil(len(included)/3)][1]
        last = {key for key, utc in included if utc >= cutoff}
        for item in audit:
            item['future'] = 'browser-'+item['id'] in last
        past = [r for r in rows if r.project not in last]
        future = [r for r in rows if r.project in last]
        result['temporal'] = report_split(past, future)
        bank = lab_rows()['train']
        result['transfer'] = dict(unseen=unseen_domains(past, future), sensitivity=feature_sensitivity(past, future),
                                  linux={str(n): validate(bank, future, n, strata=False) for n in WIDTHS})
    result['evidence'] = evidence(result)
    return result


def view_split(title, split, *, common=False):
    from trial_markdown import table, value
    from trial_calibration import interval
    train, test = split['training'], split['testing']
    lines = ['', '### '+title, '',
             f"Групп настройки — {train['groups']}, проверочных — {test['groups']}. "
             f"До отбора в проверке VPN — {test['tunnel']}, HTTPS — {test['web']}."]
    data = split['common' if common else 'all']
    if not any(d['rules'] for d in data.values()):
        return lines + ['', 'Есть пересечение данных. Оценка остановлена.' if any(d['status']=='overlap'
                        for d in data.values()) else 'Пока недостаточно групп для раздельной проверки.']
    lines += table(['Пакетов', 'TP', 'FN', '? VPN', 'TN', 'FP', '? HTTPS',
                    'Решений, %', 'Верных на всех TCP, %', 'Неустойчивых решений'])
    for n, d in data.items():
        if d['rules'] is None:
            lines.append(f"| {n} | — | — | — | — | — | — | — | — | {d['status']} |")
            continue
        row = d['rules']['candidate']
        denom = d['test']['n'] if common else test['n']
        correct = round(100*(row['tp']+row['tn'])/denom, 2)
        nums = [value(row[k]) for k in ('tp','fn','uncertain_tunnel','tn','fp','uncertain_web','coverage_pct')]
        lines.append(f"| {n} | "+' | '.join(nums)+f" | {value(correct)} | {d['unstable']} |")
    if not common:
        lines += table(['Пакетов', 'Группы с ложной тревогой HTTPS', 'Группы без обнаружения VPN',
                        'Пропуск VPN, %', 'Верно распознано HTTPS, %'])
        for n, d in data.items():
            if d['rules'] is None:
                continue
            row = d['including_excluded']
            correct = round(100*row['tn']/row['web'], 2)
            lines.append(f"| {n} | {interval(row['web_projects_alerted'])} | "
                         f"{interval(row['tunnel_projects_missed'])} | {value(row['missed_tunnel_pct'])} | "
                         f"{value(correct)} |")
        lines += ['', 'Сравнение правил на допущенных TCP одной базы. Каждая ячейка показывает '
                  'верные ответы, ошибки и отказы от решения. Устойчивое правило снимает решение, '
                  'если его меняет удаление целой группы настройки.',
                  *table(['Пакетов', 'Предел расстояния', 'Отношение', 'Прежние пороги',
                          'Подобранные пороги', 'Только устойчивые'])]
        for n, d in data.items():
            if not d['rules']:
                continue
            config = d['config']
            cells = []
            for name in ('fixed', 'candidate', 'stable'):
                r = d['rules'][name]
                cells.append(f"{r['tp']+r['tn']} / {r['fp']+r['fn']} / "
                             f"{r['uncertain_tunnel']+r['uncertain_web']}")
            lines.append(f"| {n} | {value(config['limit'])} | {value(round(config['margin'], 4))} | "
                         + ' | '.join(cells)+' |')
    return lines


def view_transfer(result):
    from trial_markdown import table
    lines = ['', '### Проверка на источнике, которого не было при настройке', '',
             'В каждой строке проверяется только указанный источник на последней трети сеансов. '
             'При построении базы и подборе порогов он удалён из более ранних сеансов. '
             'В ячейках в порядке следования указано число верных ответов, ошибок, отказов от решения '
             'и недопущенных TCP. Результаты для сайта и браузера пересекаются.',
             *table(['Исключено из обучения', *map(str, WIDTHS)])]
    for key, items in result['unseen'].items():
        for name, widths in items.items():
            label = 'ресурс ' if key=='resource' else 'источник '
            cells = []
            for d in widths.values():
                if d['status'] == 'experimental':
                    cells.append(' / '.join(str(d[k]) for k in ('correct','errors','uncertain','excluded')))
                else:
                    cells.append('пересечение' if d['status']=='overlap' else 'мало данных')
            lines.append(f"| {label}{name} | "+' | '.join(cells)+' |')
    lines += ['', '### Настройка на Linux и проверка на Windows', '',
              'Только примеры лабораторной настройки. Проверка на последней трети сеансов Windows. '
              'Эта проверка показывает чувствительность к смене среды наблюдения.',
              *table(['Пакетов', 'TP', 'FN', '? VPN', 'TN', 'FP', '? HTTPS', 'Исключено'])]
    for n, d in result['linux'].items():
        if not d['rules']:
            lines.append(f"| {n} | — | — | — | — | — | — | {d['status']} |")
            continue
        m = d['rules']['candidate']
        nums = [m[k] for k in ('tp','fn','uncertain_tunnel','tn','fp','uncertain_web')]
        total = d['including_excluded']
        excluded = total['web']+total['tunnel']-sum(nums)
        lines.append(f"| {n} | "+' | '.join(map(str, nums+[excluded]))+' |')
    lines += ['', '### Зависимость от набора признаков', '',
              'В этом сравнении нужны четыре исходящие и четыре входящие длины в выбранном окне. '
              'Проверяем последнюю треть сеансов. Повторы — число проверочных TCP, для которых все признаки '
              'выбранного варианта уже встречались в настройке. Отдельно считаем совпадающие наборы признаков '
              'между группами настройки. У каждого повтора проверяем, где встречался такой набор. '
              'Три числа в столбце классов относятся к своему классу, другому классу и обоим сразу. '
              'При любом совпадении оценка точности варианта снята. '
              'Эта проверка не заменяет односторонний захват.',
              *table(['Окно', 'Признаки', 'TCP', 'Повторы', 'Классы', 'Совпадения в настройке', 'Верно', 'Ошибки', 'Без ответа'])]
    labels = dict(all='Все', up_first4='Первые 4 длины ↑', down_first4='Первые 4 длины ↓',
                  time_only='Только время', no_time='Без времени')
    for n, result_row in result['sensitivity'].items():
        for label, item in result_row['variants'].items():
            if item['status'] == 'experimental':
                cells = [item['tp']+item['tn'], item['fp']+item['fn'],
                         item['uncertain_tunnel']+item['uncertain_web']]
            else:
                cells = ['—']*3
            membership = ' / '.join(str(item['membership'][k]) for k in ('same_only','other_only','both'))
            lines.append(f"| {n} | {labels[label]} | {result_row['testing']['n']} | {item['repeated']} | {membership} | "
                         f"{item['training_collisions']} | "+' | '.join(map(str,cells))+' |')
    return lines


def view_series(w):
    from trial_markdown import value, table
    from trial_selection import REASONS
    lines = ['', '### Журнал объединённых циклов', '',
             'Пауза отсчитывается до команды включения Betty. Время первого SYN, готовности службы и '
             'проверки нового маршрута отсчитывается от этой команды. Время указано в миллисекундах. '
             'Группа в таблице относится только к разделению по хешу.',
             *table(['ID', 'Начало', 'Группа', 'Пауза', 'SYN', 'Готовность', 'Маршрут', 'Восстановление', 'Захват'])]
    for r in w['series']:
        times = ' | '.join(value(r[k]) for k in ('pause_ms','first_syn_ms','ready_ms','verified_ms'))
        group = 'проверка' if r['hash_test'] else 'настройка'
        ok = 'да' if r['restored'] and r['route_verified'] and r['guard']=='closed' else 'не подтверждено'
        lines.append(f"| `{r['id']}` | {r['time']} | {group} | {times} | {ok} | "
                     f"{r['capture'] or r['coverage'] or '—'} |")
    resources = sorted({key for r in w['series'] for key in r['sites']})
    lines += ['', 'Для каждого ресурса показано число TCP, прошедших отбор на 32 пакета, '
              'и число сокетов с установленным процессом. Отдельно учтены все причины исключений, '
              'включая TCP без подтверждённого владельца. Одно соединение может иметь несколько причин.',
              *table(['ID', *[s+' · Chrome / Edge' for s in resources], 'Причины HTTPS', 'Причины Betty'])]
    for r in w['series']:
        cells = []
        for resource in resources:
            visits = r['sites'].get(resource, {})
            cells.append(' · '.join('/'.join(map(str, visits[b])) if b in visits else '—'
                                    for b in ('chrome','edge')))
        for key in ('web_reasons','tunnel_reasons'):
            cells.append(', '.join(f"{REASONS.get(k, k)} × {v}" for k,v in r[key].items()) or '—')
        lines.append(f"| `{r['id']}` | "+' | '.join(cells)+' |')
    lines += ['', 'Номера TCP действуют только внутри своего цикла. Роли получены по событиям службы. '
              'Для SNI и предложения h2 прочерк означает отсутствие данных. Видимые ClientHello и '
              'ServerHello не подтверждают зашифрованный Finished или выбор h2 сервером. '
              'Столбец «Пара» требует также пару SYN и SYN-ACK, согласованную хронологию '
              'и известную версию без обнаруженного противоречия. '
              'В последнем столбце показана нижняя граница числа входящих сегментов с данными '
              'в начальной выборке. Прочерк означает, что измерение исключено.',
              *table(['ID', 'TCP', 'Роль', 'SYN, мс', 'После готовности', 'ClientHello', 'ServerHello',
                      'Пара', 'SNI', 'h2', 'TLS', 'Сегменты ↓'])]
    def yn(flag):
        return '—' if flag is None else 'да' if flag else 'нет'
    for r in w['series']:
        for f in r['links']:
            later = None if f['before_ready'] is None else not f['before_ready']
            lines.append(f"| `{r['id']}` | {f['connection']} | {f['role'] or '—'} | {value(f['syn_ms'])} | "
                         f"{yn(later)} | {f['client_state'] or '—'} | {f['server_state'] or '—'} | "
                         f"{yn(f['complete'])} | {yn(f['sni'])} | {yn(f['offers_h2'])} | {f['selected_tls'] or '—'} | "
                         f"{value(f['inbound']['count'])} |")
    return lines


def view_historical(history):
    from trial_calibration import RULES, interval, rule_table
    from trial_markdown import table
    if not history['counts']['n']:
        return []
    lines = ['', '### Исторические правила на тех же циклах Windows', '',
             'Здесь участвуют все пригодные 32-пакетные окна новой серии, включая сеансы настройки. '
             'Встроенные эталоны не дообучаются. «Только 32» исключает короткие эталоны. '
             '«Устойчивое» требует согласия двух баз и сохранения решения после удаления любого одного '
             'эталона. FPR и FNR считаются среди принятых решений по каждому классу. '
             'В таблице источников три числа означают ответы VPN, ответы HTTPS и отказы от решения. '
             'Для браузера срабатывание на VPN является ложной тревогой.',
             *rule_table(history),
             *table(['Правило', 'Сеансы хотя бы с одной ложной тревогой по HTTPS',
                     'Сеансы без обнаружения Betty'])]
    for name, result in history['rules'].items():
        lines.append(f"| {RULES[name]} | {interval(result['web_projects_alerted'])} | "
                     f"{interval(result['tunnel_projects_missed'])} |")
    lines += table(['Источник', 'TCP', 'Старая база', 'Только 32', 'Устойчивое'])
    for source, rules in history['strata'].items():
        cells = []
        total = rules['legacy']['web'] + rules['legacy']['tunnel']
        for rule in ('legacy','full','robust'):
            m = rules[rule]
            cells.append(f"{m['tp']+m['fp']} / {m['tn']+m['fn']} / "
                         f"{m['uncertain_tunnel']+m['uncertain_web']}")
        lines.append(f"| {source} | {total} | "+' | '.join(cells)+' |')
    if sites := history.get('browser_alerts'):
        def ratio(a,b):
            return f'{a}/{b}' if b else '—'

        lines += ['', '#### Ложные тревоги старого правила по ресурсам', '',
                  'Для браузера показаны ложные тревоги среди пригодных TCP с 32 пакетами. '
                  'В столбце сеансов одна или несколько тревог на этом ресурсе считаются один раз. '
                  'Для столбца обоих браузеров нужны пригодные TCP каждого браузера в том же сеансе. '
                  'Неустойчивая тревога меняется при исключении одного эталона из старой базы. '
                  'Ресурсы проверялись в одних сеансах. Числа сеансов по строкам не суммируются.',
                  *table(['Ресурс','Пригодно / всего','Chrome','Edge','Все тревоги / TCP','Неустойчивые тревоги',
                          'Сеансы с тревогой','Сеансы с тревогой в обоих браузерах'])]
        for site,d in sites.items():
            cells = [site,ratio(d['eligible'],d['total'])]
            cells.extend(ratio(b['fp'],b['eligible']) for b in d['browsers'].values())
            cells.extend([ratio(d['fp'],d['eligible']),ratio(d['unstable'],d['fp']),
                          ratio(d['alerted'],d['sessions']),ratio(d['both_alerted'],d['paired'])])
            lines.append('| '+' | '.join(cells)+' |')
    return lines


def view_session_checks(checks):
    from trial_markdown import table
    if not any(d['eligible']['groups'] >= 4 for d in checks.values()):
        return ['', 'Проверка с исключением целых сеансов требует хотя бы четырёх сеансов каждого класса.']
    lines = ['', '### Windows · проверка каждого сеанса по остальным', '',
             'Дополнительная ретроспективная проверка экспериментального правила Windows. '
             'Убираем весь цикл, включая оба браузера и Betty. '
             'В остальных сеансах заново подбираем пороги, каждый раз исключая ещё один цикл. '
             'Каждый допущенный TCP проверяется один раз. В таблице приведены количества. '
             'Знак вопроса означает отказ от решения среди допущенных. Короткие записи показаны отдельно. '
             'В последних двух столбцах знаменатель включает все размеченные TCP. Для устойчивого ответа '
             'удаление любого ещё одного сеанса при фиксированных порогах не должно менять решение.',
             *table(['Окно','Сеансы','Допущено','Без окна','TP','TN','FP','FN','? VPN','? HTTPS',
                     'Верно / все','Устойчиво верно / все'])]
    blocked = []
    for n,d in checks.items():
        if not d['rules']:
            why = 'повтор полных признаков' if d['status']=='overlap' else 'мало сеансов каждого класса'
            blocked.append(f'Для {n} пакетов оценка недоступна, причина — {why}.')
            continue
        m = d['rules']['candidate']
        cells = [n,str(len(d['folds'])),str(d['eligible']['n']),str(d['excluded'])]
        cells.extend(str(m[k]) for k in ('tp','tn','fp','fn','uncertain_tunnel','uncertain_web'))
        for rule in ('candidate','stable'):
            result = d['rules'][rule]
            cells.append(f"{result['tp']+result['tn']}/{d['total']}")
        lines.append('| '+' | '.join(cells)+' |')
    if blocked:
        lines += ['', ' '.join(blocked)]
    lines += ['', 'В настройку могут попадать более поздние сеансы. Проверки используют общие данные, '
              'поэтому не складываем их с проверкой по времени или по хешу. Результат показывает '
              'чувствительность к составу выборки. Он не даёт независимой проверки на новом маршруте.',
              '', '#### Можно ли разделить сеансы без повторов первых четырёх исходящих длин?', '',
              'Для каждого TCP сравниваем четыре исходящие длины IP с другими сеансами, пригодными '
              'для той же длины окна. Набор может стать новым при исключении коротких TCP. '
              'Повторы внутри одного сеанса не учитываются. Соединяем сеансы, у которых есть общий набор '
              'длин, включая цепочки таких связей. Столбец «Групп» показывает, сколько частей можно получить '
              'без разделения сеансов и без общих наборов между частями. Учитываем только TCP с четырьмя '
              'исходящими длинами. Длины обратного направления здесь не требуются.',
              *table(['Окно','Сеансы','Групп','Крупнейшая группа','Разных наборов','Только тот же класс',
                      'Только другой','Оба класса','Новые','Меньше 4 длин'])]
    for n,d in checks.items():
        r = d['outgoing']
        cells = [n,*[str(r[k]) for k in ('groups','components','largest','distinct')]]
        cells.extend(str(r['membership'][k]) for k in ('same_only','other_only','both','unseen','incomplete'))
        lines.append('| '+' | '.join(cells)+' |')
    if all(d['outgoing']['components']==1 and d['outgoing']['groups']>1 for d in checks.values()):
        lines += ['', '**Ни при одной длине окна всю выборку нельзя разделить по обоим критериям.** '
                  'Совпадение четырёх длин не означает совпадения полного вектора признаков. '
                  'Данные допускают проверку на другом сеансе знакомой среды. Для проверки переноса '
                  'на новые сочетания программ, серверов и сетей этих наблюдений недостаточно.']
    return lines


def view_evidence(w):
    from trial_markdown import value
    e = w['evidence']
    if not e['cycles']:
        return ['', 'Нет новых объединённых циклов с отдельной записью всех длин окна.']
    lines = ['', f"**Маршрут подтверждён в {e['restored']} из {e['cycles']} циклов.** "
             f"Захват начала подключения подтверждён в {e['observed']}. "
             f"Запланировано браузерных визитов — {e['visits']}, проблемных — {e['failed_visits']}. "
             "Успех визита означает запуск браузера и наблюдение его сокета. HTTP-код страницы неизвестен. "
             f"В проверке по хешу осталось циклов — {e['holdout_cycles']}.",
             '', f"В наблюдаемых открытиях видно TCP — {e['tcp']}, из них после готовности — {e['later']}. "
             f"Оба Hello разобраны в {e['parsed_hello_pairs']}, условиям проверки пары соответствуют {e['hello_pairs']}. "
             f"До готовности службы видны SYN и начало ServerHello в "
             f"{e['observed_before_ready']}. До готовности видны оба заголовка KEXINIT SSH "
             f"в {e['ssh_before_ready']}. Сопоставлено ролей — {e['matched']}. "
             f"SNI видно в {e['sni_present']}, отсутствует в {e['sni_absent']}, неизвестно в {e['sni_unknown']}. "
             f"Предложение h2 видно в {e['h2_offered']}, выбор TLS 1.3 в {e['tls13']}. "
             f"Противоречий в версиях TLS — {e['version_conflicts']}."]
    if timing := e['verified_total_ms']:
        lines += ['', f"От начала паузы до подтверждения маршрута прошло от {value(timing['minimum'])} "
                  f"до {value(timing['maximum'])} мс. Медиана — {value(timing['median'])} мс."]
    segments = e['inbound_segments']
    if segments['eligible']:
        lines += ['', f"**Гипотеза о числе сегментов.** Измерено {segments['eligible']} из {e['tcp']} TCP. "
                  f"Больше 8 входящих сегментов с данными видно в {segments['above']['8']}, "
                  f"больше 25 — в {segments['above']['25']}. В {segments['limited']} TCP выборка пакетов "
                  "ограничена. Считаем только первую выборку от SYN, без повторов входящих байтов. "
                  "Превышение противоречит безусловному пределу в таком подсчёте на данном соединении. "
                  "Короткий обмен не подтверждает ограничение. Сегментация на линии может отличаться."]
    old = w['historical']['rules']['legacy']
    if old['tunnel'] and old['web']:
        lines += ['', '**Действующая историческая проверка 32 пакетов.** '
                  f"Срабатываний на Betty — {old['tp']}/{old['tunnel']}, "
                  f"ложных тревог у браузеров — {old['fp']}/{old['web']}. "
                  f"Без решения остались каналы Betty ({old['uncertain_tunnel']}) и браузерные "
                  f"соединения ({old['uncertain_web']}). Отсутствие решения не подтверждает сходство с HTTPS."]
        sites = w['historical']['browser_alerts']
        flagged = [site for site,d in sites.items() if d['fp']]
        if len(flagged)==1 and len(sites)>1:
            name, d = flagged[0], sites[flagged[0]]
            lines += ['', f"Все ложные тревоги старой базы в этой серии пришлись на ресурс `{name}` "
                      f"({d['fp']}/{d['eligible']} TCP). Это наблюдение по данной выборке. "
                      "Причина совпадения неизвестна."]
    if e['future_cycles']:
        lines += ['', f"На дополнительную проверку по времени отложено сеансов — {e['future_cycles']}. "
                  f"Общих с проверкой по хешу — {e['shared_cycles']}. Суммировать проверки нельзя."]
    first = w['leave_session_out'][str(WIDTHS[0])]
    patterns = first['outgoing']
    if first['rules'] and patterns['membership']['same_only']==first['eligible']['n']:
        m = first['rules']['candidate']
        lines += ['', f"**Что ограничивает проверку на {WIDTHS[0]} пакетах.** При поочерёдном исключении "
                  f"каждого сеанса экспериментальное правило верно определило {m['tp']+m['tn']} "
                  f"из {first['eligible']['n']} допущенных TCP. Разных наборов первых четырёх исходящих "
                  f"длин — {patterns['distinct']}. Для каждого такого TCP нашлось совпадение в другом "
                  "сеансе только в том же классе. Проверка не показывает, как правило справится с новыми наборами."]
    if w['transfer']:
        transfer = w['transfer']
        windows = [d for d in transfer['linux'].values() if d['rules']]
        if len(windows)==len(WIDTHS) and all(d['rules']['candidate']['coverage_pct']==0 for d in windows):
            lines += ['', '**Перенос между средами не подтверждён.** Правило с лабораторной базой Linux '
                      'воздержалось на всех допущенных TCP последней трети Windows при каждой длине окна.']
        repeated = [d['variants']['up_first4']['repeated'] for d in transfer['sensitivity'].values()]
        totals = [d['testing']['n'] for d in transfer['sensitivity'].values()]
        if repeated==totals and all(totals):
            lines += ['', 'Первые четыре исходящие длины каждого проверочного TCP уже встречались в настройке '
                      'на каждом из четырёх окон с полным набором длин. Перенос на незнакомые сочетания '
                      'этих длин не проверен.']
            if all(d['variants']['up_first4']['membership']['same_only']==d['testing']['n']
                   for d in transfer['sensitivity'].values()):
                lines[-1] += (' Во всех случаях совпадения были только с тем же классом. '
                             'Проверка не отделяет распознавание знакомых программ и серверов '
                             'от распознавания туннеля в других условиях.')
    return lines


def markdown(data):
    from trial_markdown import table, value
    from trial_store import VALIDATION_HEADER
    w = data['windows']
    a = w['admission']
    lines = [VALIDATION_HEADER, '# Observer · проверка длины окна', '',
             'Срез на '+data['generated']+'. Рабочее правило остаётся прежним. '
             'Здесь проверяется классификация записей Observer. Действия оператора неизвестны.',
             '', 'В разделе Windows этого отчёта только объединённые циклы с отдельными записями коротких окон. '
             'В общей калибровке `calibrate` учитываются также более ранние замеры '
             'и раздельные сеансы с пригодной записью 32 пакетов. Знаменатели могут отличаться.',
             *view_evidence(w),
             '', '## На этом устройстве', '',
             f"Объединённых циклов с отдельными окнами — {w['cycles']}. "
             f"Дней наблюдения — {w['days']}. Размах по времени, с — {value(w['span_seconds'])}. "
             f"Ранних циклов без этих признаков — {w['excluded'].get('no_prefix_history', 0)}. "
             f"Не удалось связать браузер с TCP — {w['excluded'].get('unknown_browser_tcp', 0)}. "
             f"Циклов с несовместимым сенсором или отсутствующим замером — "
             f"{sum(w['excluded'].get(k, 0) for k in ('sensor','different_trial','missing_trial'))}.",
             '', '### Сколько TCP пригодно для измерения',
             *table(['Источник', 'Всего', '8', '16', '24', '32', 'Во всех окнах'])]
    for name, group in [('Всего', a), *w['by_source'].items(), *[(name, g) for name, g in w['by_resource'].items()
                                                               if name != 'betty']]:
        ns = [group['total']['n'], *[d['n'] for d in group['widths'].values()], group['common']['n']]
        lines.append(f"| {name} | "+' | '.join(map(str, ns))+' |')
    lines += ['', 'Строки по браузерам и ресурсам описывают одни и те же соединения. '
              'Основной канал — main, канал для UDP — udp, дополнительный TCP — parallel. '
              'Для браузеров считаются TCP с подтверждённым процессом. Для Betty нужна связь с событием службы. '
              'Отбор выполняется после захвата. Длина окна означает число пакетов в признаках, '
              'а время, когда в реальной сети стало бы возможно решение, здесь не измеряется.',
              '', '## Чтение проверочных таблиц', '',
              'TP и TN — верный ответ для VPN и HTTPS. FN — VPN с ошибочной меткой HTTPS. '
              'FP — ложная тревога по HTTPS. Вопросительный знак означает отказ от решения. '
              'Матрица и доля решений относятся к подобранным порогам на допущенных TCP. В столбце верных на всех TCP '
              'знаменатель включает короткие и исключённые записи соответствующей проверки. '
              'Неустойчивые решения изменились при удалении одной из групп настройки.',
              '', 'В таблице групп указаны доли с примерными интервалами Уилсона 95 %. '
              'Пропуск включает все VPN без срабатывания. Один маршрут и один день могут давать зависимые результаты. '
              'Сравнение на общих TCP оставляет только записи, пригодные сразу для всех четырёх длин '
              'и при настройке, и при проверке.',
              *view_historical(w['historical']),
              *view_split('Windows · отложенные сеансы', w['holdout']),
              *view_split('Windows · те же сеансы, общие TCP', w['holdout'], common=True)]
    if w['temporal']:
        lines += view_split('Windows · последняя треть сеансов', w['temporal'])
        lines += view_split('Windows · последняя треть, общие TCP', w['temporal'], common=True)
        lines += view_transfer(w['transfer'])
    else:
        lines += ['', 'Проверка по времени появится при шести объединённых циклах с отдельными окнами.']
    lines += view_session_checks(w['leave_session_out'])
    lines += ['', '## Стенд Linux', '', 'Стенд не участвует в подборе для Windows. '
              'Одни и те же результаты разных длин не суммируются.']
    for name, label in [('repeat','Повтор сценариев'), ('apps','Другие приложения, curl и pip')]:
        lines += view_split(label, data['lab'][name])
        lines += view_split(label+' · общие TCP', data['lab'][name], common=True)
    if w['series']:
        lines += ['', '## Приложение · Windows', *view_series(w)]
    return '\n'.join(lines)+'\n'


def publish(store):
    from trial_store import VALIDATION_HEADER
    result = dict(version=1, generated=datetime.now().astimezone().strftime('%d.%m.%Y %H:%M:%S %z'),
                  windows=local(store), lab=laboratory())
    store.publish_report(store.validation_path, VALIDATION_HEADER, markdown(result))
    return result


def brief(data):
    """Bounded CLI output for Codex. Full breakdowns remain in the report."""
    def matrix(d):
        if not d['rules']:
            return dict(status=d['status'])
        candidate = d['rules']['candidate']
        overall = d.get('including_excluded', candidate)
        return dict(**{k:candidate[k] for k in ('tp','tn','fp','fn','uncertain_web','uncertain_tunnel')},
                    unstable=d['unstable'], coverage_all_pct=overall['coverage_pct'],
                    alarm_groups=interval_counts(overall['web_projects_alerted']),
                    missed_groups=interval_counts(overall['tunnel_projects_missed']))

    def interval_counts(rate):
        return dict(count=rate['count'], n=rate['n'], wilson95_pct=rate['wilson95_pct'])

    def domain(d):
        if d['status'] != 'experimental':
            return dict(status=d['status'])
        return {key:d[key] for key in ('errors','uncertain','total','excluded')}

    def split_summary(split):
        if not split:
            return None
        return dict(training=split['training']['groups'], testing=split['testing']['groups'],
                    tunnel=split['testing']['tunnel'], web=split['testing']['web'],
                    all={k:matrix(d) for k,d in split['all'].items()},
                    common={k:matrix(d) for k,d in split['common'].items()})

    w = data['windows']
    historical = {name:{k:m[k] for k in ('tp','tn','fp','fn','uncertain_web','uncertain_tunnel')}
                  for name,m in w['historical']['rules'].items()}
    for name, m in w['historical']['rules'].items():
        historical[name].update(alarm_groups=interval_counts(m['web_projects_alerted']),
                                missed_groups=interval_counts(m['tunnel_projects_missed']))
    out = dict(version=data['version'], generated=data['generated'], days=w['days'], span_seconds=w['span_seconds'],
               evidence=w['evidence'], excluded=w['excluded'], historical=historical,
               browser_alerts={site:{k:d[k] for k in ('eligible','fp','unstable','alerted','sessions')}
                               for site,d in w['historical']['browser_alerts'].items()},
               leave_session_out={},
               holdout=split_summary(w['holdout']),
               temporal=split_summary(w['temporal']), transfer=None)
    for n,d in w['leave_session_out'].items():
        r = d['outgoing']
        s = dict(status=d['status'], groups=d['eligible']['groups'], eligible=d['eligible']['n'],
                 excluded=d['excluded'], components=r['components'], distinct=r['distinct'],
                 same_only=r['membership']['same_only'], unseen=r['membership']['unseen'],
                 incomplete=r['membership']['incomplete'])
        if d['rules']:
            m = d['rules']['candidate']
            s.update(correct=m['tp']+m['tn'], fp=m['fp'], fn=m['fn'], unstable=d['unstable'],
                     uncertain=m['uncertain_tunnel']+m['uncertain_web'])
        out['leave_session_out'][n] = s
    if w['transfer']:
        t = w['transfer']
        unseen = {}
        for key, sources in t['unseen'].items():
            unseen[key] = {s: {n: domain(d) for n,d in widths.items()} for s,widths in sources.items()}
        out['transfer'] = dict(linux={n:matrix(d) for n,d in t['linux'].items()}, unseen=unseen)
        out['transfer']['outgoing_membership'] = {
            n: d['variants']['up_first4']['membership'] for n,d in t['sensitivity'].items()}
        out['transfer']['repeat_counts'] = {
            n: dict(total=d['testing']['n'], **{key:r['repeated'] for key,r in d['variants'].items()})
            for n,d in t['sensitivity'].items()}
    return out


def check_lab(baseline):
    """Cross-check two implementations of the locked 32-packet benchmark."""
    study = laboratory()
    for split in ('repeat','apps'):
        for width, item in study[split]['all'].items():
            if item['status'] != 'experimental':
                raise ValueError(f'Нет раздельной проверки стенда для {width} пакетов.')
        matched = study[split]['all'][str(WINDOW)]
        if matched['config'] != baseline['config']:
            raise ValueError('Не совпала настройка на стенде.')
        for name, old in (('candidate','candidate'), ('fixed','matched')):
            for k, v in baseline[split]['rules'][old].items():
                if matched['rules'][name][k] != v:
                    raise ValueError('Не совпали результаты двух проверок 32 пакетов.')
    return dict(widths=list(WIDTHS), matched_32=True,
                samples=sum(group['total']['n'] for group in study['admission'].values()))
