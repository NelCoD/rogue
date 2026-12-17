"""Grouped calibration of an offline nearest-reference rule with abstention.

Only the existing numerical Profile is passed to the distance function.
Labels, run IDs and application names are solely for splitting and scoring.
"""
from collections import Counter, defaultdict
from dataclasses import dataclass
from statistics import mean, median
import math

from traffic_detection.classify import WINDOW, DIRECTIONS, Profile, distance, profile

TUNNEL, WEB, UNKNOWN = 'possible_tunnel', 'web_like', 'inconclusive'
LIMITS = (.03, .06, .09, .12, .15, .18)
MARGINS = (.5, .6, 2/3, .75, .8, .9)
WIDTHS = (8, 16, 24, 32)


@dataclass(frozen=True)
class Example:
    project: str
    fold: str
    source: str
    truth: str
    shape: Profile


def qualified(packets, width=WINDOW):
    """Uniform retrospective screen, starting at an outgoing SYN."""
    if type(width) is not int or width not in WIDTHS:
        raise ValueError('Недопустимая длина окна.')
    if len(packets) < width:
        return None, 'short'
    packets = packets[:width]
    first, reply = packets[:2]
    a, b = first.get('tcp_flags') or {}, reply.get('tcp_flags') or {}
    if (first.get('direction') != DIRECTIONS[0] or not a.get('syn') or a.get('ack')
            or reply.get('direction') != DIRECTIONS[1] or not (b.get('syn') and b.get('ack'))):
        return None, 'opening'
    p = profile(packets)
    if p is None:
        return None, 'invalid'
    if any(p['ip_bytes'] > 1500 for p in packets):
        return None, 'oversize'
    if packets[-1]['capture_elapsed_ns'] - first['capture_elapsed_ns'] > 5_000_000_000:
        return None, 'slow_window'
    return p, None


def signature(p):
    """Compare the exact features used by the rule, including reloaded JSON lists."""
    return tuple((tuple(first), median) for first, median in p.sizes), tuple(p.directions), tuple(p.times)


def stored_profile(data, width):
    """Reject malformed feature vectors rather than zip/truncate or score NaNs."""
    def number(x, low, high):
        return type(x) in (int, float) and low <= x <= high

    try:
        shape = Profile(**data)
        share, turns, fraction = shape.directions
        gap, span = shape.times
        if not (type(width) is int and width in WIDTHS and number(fraction, 0, 1)
                and fraction == width/WINDOW
                and number(share, 2/width, (width-2)/width)
                and number(turns, 1/(width-1), 1)
                and number(span, 0, math.log2(5001)) and number(gap, 0, span)
                and len(shape.sizes) == 2):
            raise ValueError
        outgoing = round(share*width)
        if share != outgoing/width or turns != round(turns*(width-1))/(width-1):
            raise ValueError
        # All windows have an odd number of gaps. At least width/2 of them
        # must be no shorter than their median. Allow for log2 round-off.
        if (2**gap-1)*(width//2) > 2**span-1+1e-8:
            raise ValueError
        for (first, m), count in zip(shape.sizes, (outgoing, width-outgoing), strict=True):
            if len(first) != min(4, count) or not all(number(v, math.log2(20), math.log2(1500))
                                                       for v in [*first, m]):
                raise ValueError
            if count <= 4 and median(first) != m:
                raise ValueError
    except (TypeError, ValueError, OverflowError):
        raise ValueError('Некорректный числовой профиль TCP.') from None
    return shape


def check_prefixes(shapes):
    """Reject windows that cannot be nested prefixes of a single SYN-led TCP."""
    previous = None
    counts = (1, 1)  # SYN and SYN-ACK are the first two packets by construction.
    turns = 1
    for width, current in sorted(shapes.items()):
        up = round(current.directions[0]*width)
        total = (up, width-up)
        switches = round(current.directions[1]*(width-1))
        extra = switches-turns
        delta = (total[0]-counts[0], total[1]-counts[1])
        # The prior final direction follows from the parity of all turns.
        # Each new turn consumes at least one packet of its destination.
        same, other = (delta[turns%2], delta[1-turns%2])
        if extra < 0 or same < extra//2 or other < (extra+1)//2 or (not extra and other):
            raise ValueError('Несовместимые направления пакетов TCP.')
        if previous is not None:
            if width != last_width+8 or current.times[1] < previous.times[1]:
                raise ValueError('Несовместимые границы окон TCP.')
            for i, (first, m) in enumerate(previous.sizes):
                longer, updated = current.sizes[i]
                if tuple(longer[:len(first)]) != tuple(first) or (not delta[i] and updated != m):
                    raise ValueError('Несовместимые начальные длины пакетов TCP.')
        previous, last_width, counts, turns = current, width, total, switches


def ensure_disjoint(train, test):
    if ({x.project for x in train} & {x.project for x in test}
            or {signature(x.shape) for x in train} & {signature(x.shape) for x in test}):
        raise ValueError('Пересечение проектов или признаков настройки и проверки.')


def scores(p, bank, *, measure=distance):
    best = {TUNNEL: math.inf, WEB: math.inf}
    for item in bank:
        best[item.truth] = min(best[item.truth], measure(p, item.shape)[0])
    return best[TUNNEL], best[WEB]


def classify(pair, limit, margin):
    t, w = pair
    if not math.isfinite(t+w):
        return UNKNOWN, 'missing_reference_class'
    if min(t, w) > limit:
        return UNKNOWN, 'outside_reference_range'
    if t == w or min(t, w) > max(t, w)*margin:
        return UNKNOWN, 'overlapping_reference_classes'
    return (TUNNEL if t < w else WEB), None


def predict(pair, limit, margin):
    return classify(pair, limit, margin)[0]


def fit(train, *, measure=distance):
    """Leave a whole scenario family out, never a single related TCP flow."""
    folds = sorted({x.fold for x in train})
    if any(len({x.fold for x in train if x.truth == truth}) < 3 for truth in (TUNNEL, WEB)):
        return None
    pairs = []
    for fold in folds:
        base = [x for x in train if x.fold != fold]
        check = [x for x in train if x.fold == fold]
        ensure_disjoint(base, check)
        pairs.extend((x, scores(x.shape, base, measure=measure)) for x in check)
    return fit_pairs(pairs)


def fit_pairs(pairs):
    """Same grid for ordinary fitting and precomputed out-of-group distances."""
    folds = {x.fold for x, _ in pairs}
    if any(len({x.fold for x, _ in pairs if x.truth == truth}) < 3 for truth in (TUNNEL, WEB)):
        return None
    # Equal weight per class, then per family. A large capture cannot
    # dominate the objective. Break ties in favour of stricter cutoffs.
    def utility(limit, margin):
        groups = defaultdict(list)
        for x, pair in pairs:
            label = predict(pair, limit, margin)
            groups[x.truth, x.fold].append(0 if label == UNKNOWN else 1 if label == x.truth else -1)
        by_class = [mean(mean(v) for (truth, _), v in groups.items() if truth == key)
                    for key in (TUNNEL, WEB)]
        return mean(by_class)
    choices = [(limit, margin) for limit in LIMITS for margin in MARGINS]
    limit, margin = max(choices, key=lambda x: utility(*x))
    return dict(limit=limit, margin=margin, folds=len(folds), candidates=len(choices),
                train=len(pairs), score=round(utility(limit, margin), 6))


def rate(n, total):
    return round(100*n/total, 2) if total else None


def grouped_rate(n, total):
    """Wilson interval for projects, not for individual dependent packets/flows."""
    interval = None
    if total:
        z = 1.959963984540054
        p = n/total
        m = p + z*z/(2*total)
        width = z*math.sqrt((p*(1-p)+z*z/(4*total))/total)
        interval = [round(100*max(0, min(1, (m+offset)/(1+z*z/total))), 2)
                    for offset in (-width, width)]
    return dict(count=n, n=total, percent=rate(n, total), wilson95_pct=interval)


def metrics(results):
    """A silent rule has zero coverage, not perfect specificity or accuracy."""
    matrix = {key: Counter() for key in (TUNNEL, WEB)}
    by_project = {key: defaultdict(set) for key in matrix}
    for x, prediction in results:
        if prediction not in (TUNNEL, WEB, UNKNOWN):
            raise ValueError('Нет обеих групп эталонов.')
        matrix[x.truth][prediction] += 1
        by_project[x.truth][x.project].add(prediction)
    t, w = matrix[TUNNEL], matrix[WEB]
    tp, fn, ut = t[TUNNEL], t[WEB], t[UNKNOWN]
    tn, fp, uw = w[WEB], w[TUNNEL], w[UNKNOWN]
    nt, nw = t.total(), w.total()
    positives, negatives = by_project[TUNNEL], by_project[WEB]
    return dict(tunnel=nt, web=nw, tp=tp, fp=fp, tn=tn, fn=fn, uncertain_tunnel=ut, uncertain_web=uw,
                coverage_pct=rate(tp+fp+tn+fn, nt+nw), coverage_tunnel_pct=rate(tp+fn, nt),
                coverage_web_pct=rate(tn+fp, nw), accuracy_decided_pct=rate(tp+tn, tp+fp+tn+fn),
                precision_pct=rate(tp, tp+fp), fpr_decided_pct=rate(fp, fp+tn),
                fnr_decided_pct=rate(fn, fn+tp), alert_web_pct=rate(fp, nw),
                detected_tunnel_pct=rate(tp, nt), missed_tunnel_pct=rate(fn+ut, nt),
                web_projects_alerted=grouped_rate(sum(TUNNEL in v for v in negatives.values()), len(negatives)),
                tunnel_projects_missed=grouped_rate(sum(TUNNEL not in v for v in positives.values()), len(positives)))
