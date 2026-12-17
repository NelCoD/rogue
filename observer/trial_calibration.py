"""Offline calibration. Never mix Linux fixtures and local Windows sessions."""
from collections import Counter, defaultdict
from functools import lru_cache
import gzip
import hashlib
import json
from pathlib import Path

from sensor import SENSOR_VERSION
from traffic_detection import tspu
from traffic_detection.calibration import (Example, TUNNEL, WEB, classify, ensure_disjoint, fit, metrics,
                                           qualified, scores, signature)
from traffic_detection.classify import DIRECTIONS, decision
from traffic_detection.runtime import published_references
from trial_markdown import value, table
from trial_store import CALIBRATION_HEADER
from trial_opening import ROLE, opening
from trial_shapes import decisions

BENCHMARK = Path(__file__).parent / 'traffic_detection/calibration.json.gz'
DIGEST = '7b2565e4d6a00d84871e7b46973fedcdeedbdadd281d328ba75aed5e273bb372'
RULES = dict(legacy='Старая база', full='Только 32', robust='Устойчивое',
             matched='Новая база', candidate='Новая база и пороги')


def counts(rows):
    return dict(n=len(rows), groups=len({r.project for r in rows}),
                tunnel_groups=len({r.project for r in rows if r.truth == TUNNEL}),
                web_groups=len({r.project for r in rows if r.truth == WEB}),
                sources=dict(Counter(r.source for r in rows)))


def evaluate(rows, bank=None, config=None, *, strata=None):
    """Report each decision on precisely the same eligible data."""
    if config:
        ensure_disjoint(bank, rows)
    checks = {name: [] for name in RULES if config or name not in ('matched', 'candidate')}
    reasons = {TUNNEL: Counter(), WEB: Counter()}
    for r in rows:
        old, aligned, robust = decisions(r.shape)
        checks['legacy'].append((r, old['verdict']))
        checks['full'].append((r, aligned['verdict']))
        checks['robust'].append((r, robust))
        if config:
            pair = scores(r.shape, bank)
            checks['matched'].append((r, decision(*pair)[0]))
            prediction, why = classify(pair, config['limit'], config['margin'])
            checks['candidate'].append((r, prediction))
            if why:
                reasons[r.truth][why] += 1
    out = dict(counts=counts(rows), rules={k: metrics(v) for k, v in checks.items()})
    if config:
        out['candidate_abstentions'] = {k: dict(v) for k, v in reasons.items()}
    if strata:
        out['strata'] = {name: {k: metrics([(r, p) for r, p in v if strata(r) == name])
                                for k, v in checks.items()} for name in sorted({strata(r) for r in rows})}
    return out


def benchmark_data(path):
    raw = gzip.decompress(path.read_bytes())
    if hashlib.sha256(raw).hexdigest() != DIGEST:
        raise ValueError('Не совпала контрольная сумма данных калибровки.')
    return json.loads(raw)


def decode_flow(flow):
    return [dict(direction=DIRECTIONS[size < 0], ip_bytes=abs(size),
                 capture_elapsed_ns=t, tcp_flags=dict(syn=bool(f&1), ack=bool(f&2)))
            for t, size, f in flow]


def load_benchmark(path):
    data = benchmark_data(path)
    groups = defaultdict(list)
    excluded = defaultdict(Counter)
    for c in data['captures']:
        split, label, scenario = c['split'], c['label'], c['scenario']
        for flow in c['flows']:
            shape, why = qualified(decode_flow(flow))
            if why:
                excluded[split][why] += 1
                continue
            groups[split].append(Example(c['day']+'-'+scenario, scenario.split('-')[0], label,
                                         TUNNEL if label == 'rogue' else WEB, shape))
    metadata = dict(sha256=DIGEST, commit=data['commit'], archives=data['archives'],
                    captures=len(data['captures']), excluded={k: dict(v) for k, v in excluded.items()})
    return groups, metadata


@lru_cache(maxsize=1)
def lab():
    groups, metadata = load_benchmark(BENCHMARK)
    train, repeat, apps = (groups[k] for k in ('train', 'repeat', 'apps'))
    ensure_disjoint(train, repeat+apps)
    ensure_disjoint(repeat, apps)
    refs, digest = published_references()
    if {signature(x.profile) for x in refs if x.transport == 'tcp'} & {signature(x.shape) for x in repeat+apps}:
        raise ValueError('Контрольный образец уже есть в базе эталонов.')
    config = fit(train)
    if not config:
        raise ValueError('Недостаточно лабораторных данных.')
    return dict(data=metadata, references_sha256=digest, train=counts(train), config=config,
                repeat=evaluate(repeat, train, config, strata=lambda r: r.source),
                apps=evaluate(apps, train, config, strata=lambda r: r.fold))


def tunnel_samples(run, skipped, trace=None, *, prefixes=None):
    """Apply one admission policy to replay, calibration and per-TCP reporting."""
    from trial_selection import candidates, decision
    record = run['reconnect']
    diag = record.get('diagnostics', {})
    w = run['windows'][0] if run['windows'] else None
    invalid = None
    if (run['state'] != 'complete' or not record.get('restored') or record.get('verified_ms') is None
            or run.get('capture') or not w or record.get('opening_armed') is False):
        invalid = 'capture'
    elif diag.get('state') != 'available' or diag.get('omitted') != 0:
        invalid = 'diagnostics'
    elif (w.get('sensor_version') != SENSOR_VERSION or w.get('boundary') != 'opening'
          or w.get('adapter') != 'physical' or not w.get('filtered') or w.get('purpose') != 'gateway'
          or any(w.get(k) for k in ('offloaded', 'failed', 'invalid', 'untracked', 'missed'))):
        invalid = 'sensor'
    if invalid is None:
        obs = opening(record, tspu.inspect(run['windows']))
        if obs['coverage'] != 'observed':
            invalid = 'capture'
    complete = {f['connection'] for f in obs['connections'] if f['complete']} if not invalid else set()
    events = defaultdict(list)
    for e in diag.get('events', []):
        events[e.get('connection')].append(e)
    flows = list(candidates(run['windows'])) if w else []
    first = {f['tcp_progress']['connection'] for p in (w['peers'] if w else [])
             for f in p['flows'] if f.get('tcp_progress')}
    nums = Counter(c.number for c in flows)
    # All observations from a single pause belong to the same fold, including
    # when only one side of that cycle passed the quality checks.
    project = ('browser-' if record.get('browser_cycle') else 'trial-') + run['id']
    samples = []
    for c in flows:
        number = c.number
        match = events.get(number, [])
        role = (match[0].get('role') if type(number) is int and nums[number] == len(match) == 1 else None)
        if role not in ROLE:
            role = None
        row = decision(c, invalid, 'outside_opening' if number not in first else None,
                       'ssh' if role == 'ssh' else None,
                       'unmatched' if not role else None,
                       'no_opening' if not invalid and number not in complete else None, role=role)
        if trace is not None:
            trace.append(row)
        if prefixes is not None and role and role != 'ssh' and number in first:
            prefixes.append((role, {n: c.windows[n][0] for n in row['widths']}))
        if row['accepted']:
            samples.append(Example(project, project, role, TUNNEL, c.shape))
        elif not invalid:
            skipped[row['reasons'][0]] += max(1, len(match)) if nums[number] == 1 else 1
    for number, matches in events.items():
        if number not in nums:
            for _ in matches:
                if trace is not None:
                    trace.append(decision(None, invalid, 'unmatched', role=None))
                if not invalid:
                    skipped['unmatched'] += 1
    return samples, invalid or (None if samples else 'no_eligible_tcp')


def held_out(project):
    """Partition by immutable session ID, stable when old rows expire."""
    return hashlib.sha256(project.encode()).digest()[0] < 64


def local_fit(rows):
    train, test = [], []
    for r in rows:
        (test if held_out(r.project) else train).append(r)
    result = dict(status='insufficient', train=counts(train), test=counts(test), config=None,
                  validation=None)
    if any(result['train'][k] < 3 or result['test'][k] < 1 for k in ('tunnel_groups', 'web_groups')):
        return result
    try:
        ensure_disjoint(train, test)
        config = fit(train)
    except ValueError:
        result['status'] = 'overlap'
        return result
    if config:
        result.update(status='experimental', config=config,
                      validation=evaluate(test, train, config, strata=lambda r: r.source))
    return result


def windows(store):
    rows = []
    excluded, skipped = Counter(), Counter()
    for item in store.list():
        if 'opening' not in item or item.get('vpn') != 'betty':
            continue
        samples, reason = tunnel_samples(store.get(item['id'])[0], skipped)
        if reason:
            excluded[reason] += 1
        rows.extend(samples)
    for _, browser, session, version, profiles in store.control_records():
        if not session or version != SENSOR_VERSION:
            skipped['unversioned_browser'] += len(profiles)
            continue
        project = 'browser-'+session
        rows.extend(Example(project, project, browser, WEB, p) for p in profiles)
    rejected = Counter()
    sites = defaultdict(Counter)
    for cycle in store.cycles():
        for site in cycle.get('sites', []):
            bucket = sites[site['resource']]
            bucket['visits'] += len(site['visits'])
            for item in site['tcp']:
                bucket['accepted' if item['accepted'] else 'rejected'] += 1
                rejected.update(item['reasons'])
    return dict(sensor_version=SENSOR_VERSION, excluded_trials=dict(excluded), excluded_tcp=dict(skipped),
                resources={k: dict(v) for k, v in sites.items()}, browser_reasons=dict(rejected),
                fixed=evaluate(rows, strata=lambda r: r.source), experiment=local_fit(rows))


def publish(store):
    report = dict(version=1, lab=lab(), windows=windows(store))
    store.publish_report(store.calibration_path, CALIBRATION_HEADER, markdown(report))
    return report


def rule_table(result):
    lines = table(['Правило', 'TP', 'FN', '? VPN', 'TN', 'FP', '? HTTPS',
                   'Охват, %', 'FPR по решениям, %', 'FNR по решениям, %', 'FP среди допущенных HTTPS, %',
                   'Не обнаружено VPN, %'])
    for name, m in result['rules'].items():
        cells = [value(m[k]) for k in ('tp', 'fn', 'uncertain_tunnel', 'tn', 'fp', 'uncertain_web',
                                      'coverage_pct', 'fpr_decided_pct', 'fnr_decided_pct',
                                      'alert_web_pct', 'missed_tunnel_pct')]
        lines.append('| ' + ' | '.join([RULES[name], *cells]) + ' |')
    return lines


def interval(rate):
    if not rate['n']:
        return '—'
    low, high = map(value, rate['wilson95_pct'])
    return f"{rate['count']}/{rate['n']} ({low}–{high} %)"


def uncertainty(result):
    m = result['rules']['candidate']
    reasons = result['candidate_abstentions']
    notes = []
    for kind, title in [('outside_reference_range', 'За пределом расстояния'),
                        ('overlapping_reference_classes', 'Классы слишком близки')]:
        web, vpn = (reasons[k].get(kind, 0) for k in (WEB, TUNNEL))
        if web+vpn:
            notes.append(f"{title} — HTTPS {web}, VPN {vpn}.")
    return (f"\nНовая база и пороги. {' '.join(notes)} Группы HTTPS хотя бы с одной ложной тревогой — "
            f"{interval(m['web_projects_alerted'])}. Группы VPN без единого обнаружения — "
            f"{interval(m['tunnel_projects_missed'])}.")


def model_text(cfg):
    return (f"Для настройки взято {cfg['train']} TCP. При поочерёдном исключении групп "
            f"({cfg['folds']}) проверено {cfg['candidates']} сочетаний. Предел расстояния — "
            f"{value(cfg['limit'])}, предел отношения расстояний — {value(round(cfg['margin'], 4))}.")


def markdown(report):
    bench, local = report['lab'], report['windows']
    fixed, exp = local['fixed'], local['experiment']
    counts = fixed['counts']
    src = counts['sources']
    status = dict(insufficient='Недостаточно сеансов для локальной калибровки.',
                  overlap='Обнаружено пересечение данных. Локальная проверка отменена.',
                  experimental='Пороги рассчитаны. Локальное правило остаётся экспериментальным.')
    lines = [CALIBRATION_HEADER, '# Observer · калибровка первых 32 пакетов', '',
             '**'+status[exp['status']]+'** Лабораторные пороги не применяются к Windows. '
             'Результаты характеризуют правила Observer. Вероятность распознавания оператором неизвестна.',
             '', 'Здесь все пригодные 32-пакетные записи за 30 суток, включая раздельные сеансы. '
             'Для сопоставления окон 8, 16, 24 и 32 пакета на одних и тех же объединённых циклах '
             'используйте команду `validate`. Для неё состав записей может быть уже.',
             '', '## На этом устройстве за 30 суток', '',
             f"Сенсор v{local['sensor_version']}. Сеансов Betty — {counts['tunnel_groups']}, "
             f"прямых браузерных сеансов — {counts['web_groups']}. Пригодных соединений — {counts['n']}. "
             f"Chrome — {src.get('chrome', 0)}, Edge — {src.get('edge', 0)}. "
             f"Каналы Betty по данным службы — основной {src.get('main', 0)}, "
             f"для UDP {src.get('udp', 0)}, параллельный TCP {src.get('parallel', 0)}.",
             '', 'Для каждого класса нужно хотя бы три сеанса настройки и один отложенный. '
             'Это минимум для расчёта, точность при таком объёме остаётся неизвестной.',
             *table(['Класс', 'Настройка', 'Отложенная проверка'])]
    for label, key in [('Betty', 'tunnel_groups'), ('Прямой HTTPS', 'web_groups')]:
        lines.append(f"| {label} | {exp['train'][key]} | {exp['test'][key]} |")
    from trial_selection import REASONS as reasons
    for key, label in [('excluded_trials', 'Исключено запусков Betty'), ('excluded_tcp', 'Исключено образцов')]:
        if local[key]:
            lines += ['', label+' — '+', '.join(f"{reasons[k]} ({v})" for k, v in local[key].items())+'.']
    if local['resources']:
        lines += ['', '### Отбор браузерных образцов', '',
                  'Только циклы с подробной диагностикой. У одного TCP может быть несколько причин исключения. '
                  'Неподтверждённые сокеты тоже показаны среди исключений.',
                  *table(['Сценарий', 'Запланировано визитов', 'Принято', 'Исключено'])]
        for name, stats in sorted(local['resources'].items()):
            lines.append(f"| {name} | {stats['visits']} | {stats.get('accepted', 0)} | {stats.get('rejected', 0)} |")
        if local['browser_reasons']:
            lines += ['', 'Причины исключения — '+', '.join(f"{reasons[k]} ({n})"
                      for k, n in local['browser_reasons'].items())+'.']
    lines += ['', '## Как читать таблицы', '',
              'Для VPN правильное решение обозначено TP, ошибочная метка HTTPS — FN. '
              'Для HTTPS правильное решение обозначено TN, ложная тревога — FP. '
              'Знак вопроса означает, что правило воздержалось. Охват — доля TCP с решением. '
              'FPR и FNR рассчитаны среди решений в соответствующем классе. '
              'В доле тревог среди допущенных HTTPS знаменатель включает и отказы от решения. '
              'В последний столбец входят и FN, и все VPN без решения. Прочерк означает отсутствие знаменателя.',
              '', '«Новая база» использует примеры из своей группы настройки со старыми порогами. '
              '«Новая база и пороги» показывает результат подбора на тех же примерах. Обе проверки экспериментальные.',
              '', 'В скобках после доли групп указан ориентировочный 95%-й интервал Уилсона. '
              'Единица подсчёта — проект стенда или сеанс Windows. Условия разных групп могут зависеть друг от друга.']
    if counts['n']:
        lines += ['', '### Действующие проверки на всех пригодных записях Windows', *rule_table(fixed)]
    if exp['validation']:
        lines += ['', '### Отложенные сеансы Windows', '', model_text(exp['config']),
                  *rule_table(exp['validation']), uncertainty(exp['validation'])]
    data = bench['data']
    total = sum(v['n'] for v in (bench['train'], bench['repeat']['counts'], bench['apps']['counts']))
    rejected = sum((Counter(v) for v in data['excluded'].values()), Counter())
    repeat, apps = bench['repeat'], bench['apps']
    lines += ['', '## Отдельная проверка на стенде Linux', '',
              f"Из {total+rejected.total()} TCP пригодны {total}. Менее 32 пакетов — {rejected['short']}, "
              f"дольше пяти секунд — {rejected['slow_window']}. У всех принятых образцов видны SYN и SYN-ACK. "
              'Метки заданы маршрутом стенда. Для подбора взяты только парные опыты 7 декабря 2026 года. '
              + model_text(bench['config']),
              '', '### Повтор сценариев 12 декабря', '',
              'Ранее в проверке HTTPS был 31 полный образец. Два не уложились в пять секунд. '
              'Оставшиеся 29 входят в эту таблицу один раз.',
              *rule_table(repeat), uncertainty(repeat),
              '', '### Другие приложения на стенде, curl и pip', *rule_table(apps), uncertainty(apps)]
    for key, name in [('curl', 'curl'), ('pip', 'pip')]:
        m = apps['strata'][key]['candidate']
        lines += ['', f"{name}. Эксперимент обнаружил VPN в {m['tp']} из {m['tunnel']} случаев. "
                  f"Решений по прямому HTTPS — {m['tn']+m['fp']} из {m['web']}."]
    lines += ['', 'При низком охвате отсутствие ложных тревог мало говорит о качестве правила. '
              'Проверка на других приложениях ограничивает перенос выводов со знакомых сценариев.',
              '', f"Версия калибровки — {report['version']}. SHA-256 выборки — `{data['sha256']}`."]
    return '\n'.join(lines)+'\n'
