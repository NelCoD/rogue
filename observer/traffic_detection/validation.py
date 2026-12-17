"""Paired, grouped evaluation of fixed packet counts. No runtime decisions here."""
from collections import Counter, defaultdict
from dataclasses import dataclass
from statistics import mean
import math

from traffic_detection.calibration import (Example, TUNNEL, WEB, UNKNOWN, WIDTHS, ensure_disjoint,
                                           fit, fit_pairs, metrics, predict, rate, signature)
from traffic_detection.classify import MAX_DISTANCE, MARGIN_RATIO, WEIGHTS, distance


@dataclass(frozen=True)
class Observation:
    project: str
    fold: str
    source: str
    resource: str
    truth: str
    shapes: dict

    def example(self, width):
        return Example(self.project, self.fold, self.source, self.truth, self.shapes[width])


def support(rows):
    out = {'groups': len({x.project for x in rows}), 'n': len(rows)}
    for label, key in [(TUNNEL, 'tunnel'), (WEB, 'web')]:
        group = [x for x in rows if x.truth == label]
        out[key] = len(group)
        out[key+'_groups'] = len({x.project for x in group})
    return out


def available(rows, width, common=False):
    return [x for x in rows if width in x.shapes and (not common or all(n in x.shapes for n in WIDTHS))]


def neighbour_options(shape, bank, *, measure=distance):
    """Minimum distances with and without each entire group, including mixed groups."""
    groups = defaultdict(lambda: [math.inf, math.inf])
    for ref in bank:
        ix = int(ref.truth == WEB)
        pair = groups[ref.project]
        pair[ix] = min(pair[ix], measure(shape, ref.shape)[0])
    # Removing a non-winning group cannot change either minimum. If both
    # minima come from one group, both change on exclusion of that group.
    ranked = [sorted((p[i], group) for group, p in groups.items()) for i in range(2)]
    wins = [r[0] for r in ranked]
    minimum = tuple(v for v, _ in wins)
    alternate = {group:tuple(r[0][0] if r[0][1] != group else r[1][0] if len(r) > 1 else math.inf
                             for r in ranked) for group in sorted({g for _, g in wins})}
    return minimum, alternate


def nearest_by_group(shape, bank, *, measure=distance):
    nearest, dropped = neighbour_options(shape, bank, measure=measure)
    return nearest, list(dropped.values())


def predictions(row, bank, cfg, *, measure=distance):
    nearest, dropped = nearest_by_group(row.shape, bank, measure=measure)
    choice = predict(nearest, cfg['limit'], cfg['margin'])
    stable = all(predict(x, cfg['limit'], cfg['margin']) == choice for x in dropped)
    return dict(fixed=predict(nearest, MAX_DISTANCE, MARGIN_RATIO), candidate=choice,
                stable=choice if stable else UNKNOWN)


def score(results):
    """Summarize correlations at the project level and class-balanced coverage."""
    out = metrics(results)
    means = defaultdict(list)
    for r, prediction in results:
        means[r.truth, r.project].append(0 if prediction == UNKNOWN else 1 if prediction == r.truth else -1)
    values = {}
    for key, label in [('web', WEB), ('tunnel', TUNNEL)]:
        part = [mean(v) for (truth, _), v in means.items() if truth == label]
        values[key] = round(mean(part), 5) if part else None
    out['balanced_utility'] = (round(mean(values.values()), 5) if None not in values.values() else None)
    return out


def validate(train, test, width, *, common=False, strata=True, single_class=False, measure=distance):
    """Do not optimize on test data. Report what selection and abstention cost."""
    if width not in WIDTHS:
        raise ValueError('Недопустимая длина окна.')
    if {r.project for r in train} & {r.project for r in test}:
        raise ValueError('Повтор группы настройки при проверке.')
    training = available(train, width, common)
    eligible = available(test, width, common)
    info = dict(width=width, common=common, train=support(training), test=support(eligible),
                status='insufficient', config=None, rules=None)
    if not eligible or any(info['train'][k] < 3 or (not single_class and info['test'][k] < 1)
                           for k in ('web_groups', 'tunnel_groups')):
        return info
    bank = [row.example(width) for row in training]
    examples = [row.example(width) for row in eligible]
    try:
        ensure_disjoint(bank, examples)
        config = fit(bank, measure=measure)
    except ValueError:
        info['status'] = 'overlap'
        return info
    if not config:
        return info
    checks = [(row, predictions(x, bank, config, measure=measure)) for row,x in zip(eligible, examples, strict=True)]
    rules = {key: score([(row, p[key]) for row, p in checks]) for key in ('fixed', 'candidate', 'stable')}
    info.update(status='experimental', config=config, rules=rules,
                unstable=sum(p['candidate'] != p['stable'] for _, p in checks))
    if not common:
        # Keep unavailable flows out of the conditional metrics above. The
        # complete denominator below includes them as undetected/undecided.
        overall = [(row, p['candidate']) for row, p in checks]
        overall.extend((row, UNKNOWN) for row in test if width not in row.shapes)
        info['including_excluded'] = score(overall)
    if strata:
        for key in ('source', 'resource'):
            info['by_'+key] = {
                name: score([(r, p['candidate']) for r, p in checks if getattr(r, key) == name])
                for name in sorted({getattr(r, key) for r in eligible})
            }
    return info


def report_split(train, test):
    return dict(training=support(train), testing=support(test),
                all={str(n): validate(train, test, n) for n in WIDTHS},
                common={str(n): validate(train, test, n, common=True, strata=False) for n in WIDTHS})


def admission(rows):
    total = support(rows)
    matrix = {}
    for width in WIDTHS:
        part = support(available(rows, width))
        for key in ('web', 'tunnel'):
            part[key+'_pct'] = rate(part[key], total[key])
        matrix[str(width)] = part
    return dict(total=total, widths=matrix, common=support(available(rows, WIDTHS[-1], common=True)))


def outgoing_repeats(eligible, width):
    """Count shared prefixes between sessions without disclosing any lengths."""
    groups = defaultdict(set)
    labels = defaultdict(lambda: defaultdict(set))
    for r in eligible:
        key = tuple(r.shapes[width].sizes[0][0])
        if len(key) == 4:
            groups[key].add(r.project)
            labels[key][r.truth].add(r.project)

    # A split that forbids both shared sessions and shared four-length
    # sequences can cut only between connected components of this graph.
    graph = defaultdict(set)
    for sessions in groups.values():
        pivot = min(sessions)
        for project in sessions:
            graph[pivot].add(project)
            graph[project].add(pivot)
    unseen = set(graph)
    sizes = []
    while unseen:
        stack = [unseen.pop()]
        size = 0
        while stack:
            project = stack.pop()
            size += 1
            for other in graph[project]:
                if other in unseen:
                    unseen.remove(other)
                    stack.append(other)
        sizes.append(size)

    def membership(row):
        key = tuple(row.shapes[width].sizes[0][0])
        if len(key) != 4:
            return 'incomplete'
        classes = {label for label, sessions in labels[key].items()
                   if len(sessions)>1 or row.project not in sessions}
        if not classes:
            return 'unseen'
        if len(classes)>1:
            return 'both'
        return 'same_only' if row.truth in classes else 'other_only'

    def counts(rows):
        n = Counter(membership(r) for r in rows)
        return {key:n[key] for key in ('unseen','same_only','other_only','both','incomplete')}

    return dict(groups=len(graph), components=len(sizes), largest=max(sizes,default=0),
                distinct=len(groups), membership=counts(eligible),
                by_source={key:counts(r for r in eligible if r.source==key)
                           for key in sorted({r.source for r in eligible})})


def cross_matrix(pairs):
    """Descriptive counts only. The training sets of these folds overlap."""
    out = metrics(pairs)
    for key in ('web_projects_alerted','tunnel_projects_missed'):
        out[key].pop('wilson95_pct')
    return out


def leave_session_out(rows, width):
    """Nested validation for Windows. Each held-out session is absent from both fit levels."""
    if width not in WIDTHS or any(r.fold != r.project for r in rows):
        raise ValueError('Нужны целые сеансы Windows и известная длина окна.')
    cases = sorted(available(rows,width), key=lambda r:r.project)
    counts = support(cases)
    result = dict(status='insufficient', total=len(rows), eligible=counts,
                  excluded=len(rows)-len(cases), outgoing=outgoing_repeats(cases,width),
                  folds={}, rules=None)
    # Every class must still have three training groups after losing one.
    if min(counts['web_groups'],counts['tunnel_groups']) < 4:
        return result
    seen = {}
    bank = [r.example(width) for r in cases]
    for ref in bank:
        if seen.setdefault(signature(ref.shape),ref.project) != ref.project:
            result['status'] = 'overlap'
            return result
    # For each inner test case, first exclude its own group. Dropping the
    # outer test session can change only the two winning group distances.
    distances = [(r, *neighbour_options(r.shape, (q for q in bank if q.project!=r.project)))
                 for r in bank]
    decisions, stable = [], []
    for project in sorted({r.project for r in cases}):
        train = [(r, alternatives.get(project,nearest)) for r,nearest,alternatives in distances
                 if r.project!=project]
        config = fit_pairs(train)
        if config is None:
            raise ValueError('Недостаточно сеансов внутренней проверки.')
        opts = config['limit'],config['margin']
        held = []
        for r,nearest,alternatives in distances:
            if r.project==project:
                choice = predict(nearest,*opts)
                held.append((r,choice))
                robust = all(predict(d,*opts)==choice for d in alternatives.values())
                stable.append((r,choice if robust else UNKNOWN))
        decisions.extend(held)
        result['folds'][project] = dict(config=config, candidate=cross_matrix(held))
    overall = decisions + [(r,UNKNOWN) for r in rows if width not in r.shapes]
    result.update(status='experimental',
                  rules=dict(candidate=cross_matrix(decisions),stable=cross_matrix(stable)),
                  including_excluded=cross_matrix(overall),
                  unstable=sum(a!=b for (_,a),(_,b) in zip(decisions,stable,strict=True)))
    return result


def single_domain(train, test, width):
    """The test domain can have only one class. Fit after its removal."""
    d = validate(train, test, width, strata=False, single_class=True)
    info = {k: d[k] for k in ('status', 'train', 'test', 'config')}
    info.update(total=len(test), excluded=len(test)-d['test']['n'])
    if d['rules']:
        m = d['rules']['candidate']
        info.update(correct=m['tp']+m['tn'], errors=m['fp']+m['fn'],
                    uncertain=m['uncertain_tunnel']+m['uncertain_web'], unstable=d['unstable'])
    return info


def unseen_domains(train, test):
    """Each TCP is evaluated only against earlier runs without that source."""
    result = {}
    for key in ('source', 'resource'):
        entries = sorted({getattr(r, key) for r in test if key == 'source' or r.truth == WEB})
        result[key] = {}
        for name in entries:
            base = [r for r in train if getattr(r, key) != name]
            unseen = [r for r in test if getattr(r, key) == name]
            result[key][name] = {str(n): single_domain(base, unseen, n) for n in WIDTHS}
    return result


def sizes_only(side):
    """Compare four ordered IP lengths, omitting the bidirectional window median."""
    def measure(a, b):
        left, right = a.sizes[side][0], b.sizes[side][0]
        if len(left) != 4 or len(right) != 4:
            raise ValueError('Недостаточно начальных длин для сравнения.')
        return sum(min(1, abs(x-y)/3) for x,y in zip(left, right))/4, {}
    return measure


def time_only(a, b):
    return sum(min(1, abs(x-y)/12) for x,y in zip(a.times, b.times, strict=True))/2, {}


def without_time(a, b):
    parts = distance(a,b)[1]
    keys = ('packet_sizes','directions_and_count')
    return sum(WEIGHTS[k]*parts[k] for k in keys)/sum(WEIGHTS[k] for k in keys), {}


def overlap_classes(base, check, n, key):
    """Characterize exact repeats without evaluating any classifier on them."""
    known = defaultdict(set)
    labels = defaultdict(set)
    for r in base:
        feature = key(r.shapes[n])
        known[feature].add(r.fold)
        labels[feature].add(r.truth)
    counts = dict(same_only=0, other_only=0, both=0, unseen=0)
    for r in check:
        classes = labels.get(key(r.shapes[n]))
        group = ('unseen' if not classes else 'both' if len(classes)>1
                 else 'same_only' if r.truth in classes else 'other_only')
        counts[group] += 1
    return dict(repeated=len(check)-counts['unseen'], membership=counts,
                training_collisions=sum(len(folds)>1 for folds in known.values()))


def feature_sensitivity(train, test):
    """Exploratory paired ablations. No metric is selected from these scores."""
    measures = {
        'all': (distance, signature),
        'up_first4': (sizes_only(0), lambda s: tuple(s.sizes[0][0])),
        'down_first4': (sizes_only(1), lambda s: tuple(s.sizes[1][0])),
        'time_only': (time_only, lambda s: tuple(s.times)),
        'no_time': (without_time, lambda s: signature(s)[:2]),
    }
    out = {}
    for n in WIDTHS:
        def subset(rows):
            return [r for r in rows if n in r.shapes and all(len(first)==4 for first, _ in r.shapes[n].sizes)]
        base, check = subset(train), subset(test)
        variants = {}
        for name, (measure, key) in measures.items():
            overlap = overlap_classes(base, check, n, key)
            if overlap['repeated'] or overlap['training_collisions']:
                variants[name] = dict(status='overlap', **overlap, config=None)
                continue
            d = validate(base, check, n, strata=False, measure=measure)
            row = dict(status=d['status'], **overlap, config=d['config'])
            if d['rules']:
                score = d['rules']['candidate']
                row.update(unstable=d['unstable'], **{k:score[k] for k in
                           ('tp','tn','fp','fn','uncertain_web','uncertain_tunnel','coverage_pct')})
            variants[name] = row
        out[str(n)] = dict(training=support(base), testing=support(check), variants=variants)
    return out
