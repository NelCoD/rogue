"""Recalculate the extended SSH experiment locally. No VM or network required."""
from pathlib import Path
import json
from math import ceil
from statistics import mean, median
import sys


def measure(sessions):
    for index, session in enumerate(sessions, 1):
        for number, batch in enumerate(session['Batches'], 1):
            files = batch['Files']
            valid = [f for f in files if f['Hash'] and f['N'] == 4385532 and not f['Failure']]
            speed = payload = None
            if len(valid) == len(files) == 2:
                kbit = sum(f['N'] for f in files) * .008
                span = max(f['LastMS'] for f in files) - min(f['FirstMS'] for f in files)
                speed = kbit / batch['BulkMS']
                payload = kbit / span if span > 0 else None
            rtt = sorted(batch['RTT'] or [])
            readings = batch['Counters']
            series = readings[0] if isinstance(readings, list) and readings else []
            retr = None
            if len(series) > 1 and series[-1][1] > series[0][1] >= 0:
                retr = series[-1][3] - series[0][3]
            yield dict(session=index, mode=session['Mode'], order=number, echo=batch['Echo'],
                       verified=len(valid), elapsed=batch['BulkMS'], mbps=speed, payload=payload,
                       first=min(f['FirstMS'] for f in files), gap=batch['Wire']['GapMS'],
                       retx=retr, sent=batch['Sent'], replies=len(rtt),
                       p95=rtt[ceil(.95 * len(rtt)) - 1] / 1000 if rtt else None)


def estimate(point):
    # MSS in bytes, congestion window in segments, smoothed RTT in ms.
    return .008 * point[5] * point[11] / point[4]


def acknowledged(left, right):
    return .008 * (right[12] - left[12]) / (right[0] - left[0])


def detail(samples):
    # Post-hoc common interval for the two slow second windows.
    selected = [s for s in samples if 2600 <= s[0] <= 5400]
    if len(selected) < 2:
        return
    print('ms', selected[0][0], selected[-1][0], 'ack Mbps',
          round(acknowledged(selected[0], selected[-1]), 3), 'window estimate',
          round(mean(map(estimate, selected)), 3), 'unacked=cwnd',
          sum(s[7] == s[5] for s in selected), '/', len(selected),
          'min unsent', min(s[14] for s in selected))


def figure(data, output):
    """Write a static figure for the two specific cases discussed in the report."""
    if data['id'] != '551b2c50b66c4d7c92d1d45e7ab93524':
        raise ValueError('This figure is specific to the December 17 experiment.')
    svg = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 920 660" width="920" height="660">',
           '<title>Скорость основного SSH и оценка по окну TCP на двух медленных загрузках</title>',
           '<rect width="920" height="660" fill="#ffffff"/>',
           '<g font-family="Segoe UI, Arial, sans-serif" fill="#182c40" font-size="15">']

    def label(x, y, message, attrs=''):
        svg.append(f'<text x="{x}" y="{y}" {attrs}>{message}</text>')

    def line(x1, y1, x2, y2, color='#d7e0e5', width=1, dash=''):
        svg.append(f'<path d="M{x1} {y1} L{x2} {y2}" fill="none" stroke="{color}" stroke-width="{width}" {dash}/>')

    blue, orange = '#00569b', '#a84308'
    dashed = 'stroke-dasharray="7 4"'
    label(32, 36, 'Скорость основного SSH при уменьшении окна TCP', 'font-size="24" font-weight="600"')
    line(32, 67, 74, 67, blue, 3)
    label(83, 72, 'По подтверждённым байтам')
    line(342, 67, 384, 67, orange, 3, dashed)
    label(393, 72, 'Оценка по окну и RTT')
    svg.append('<rect x="626" y="58" width="32" height="16" fill="#e1f1eb"/>')
    label(668, 72, 'Интервал сравнения')
    for row, index in enumerate((2, 11)):
        b = data['sessions'][index-1]['Batches'][1]
        samples = b['Counters'][0]
        samples = [s for s in samples[:max(i for i,s in enumerate(samples) if s[14] > 0) + 2] if s[0] <= 9000]
        top = 128 + row * 254
        x = lambda ms: 70 + 90 * ms / 1000
        y = lambda rate: top + 180 - 10 * rate
        cond = 'с UDP-эхом' if b['Echo'] else 'без UDP-эха'
        label(32, top-15, f'№ {index}  ·  Вторая пара загрузок {cond}', 'font-size="18" font-weight="600"')
        label(880, top-15, 'Мбит/с', 'text-anchor="end"')
        svg.append(f'<rect x="{x(2600)}" y="{top}" width="{x(5400)-x(2600)}" height="180" fill="#e1f1eb"/>')
        for rate in range(0, 19, 3):
            line(70, y(rate), 880, y(rate))
            label(56, y(rate)+5, rate, 'text-anchor="end"')
        for sec in range(10):
            label(x(sec*1000), top+202, sec, 'text-anchor="middle"')
        for series, color, dash in ((0, blue, ''), (1, orange, dashed)):
            points = []
            for left,right in zip(samples,samples[1:]):
                rate = estimate(right) if series else acknowledged(left,right)
                points.append(f'{x(right[0]):.1f},{y(rate):.1f}')
            svg.append(f'<polyline points="{" ".join(points)}" fill="none" stroke="{color}" stroke-width="2.8" {dash}/>')
    label(475, 598, 'Секунды от начала наблюдения на VPS', 'text-anchor="middle"')
    label(32, 632, 'В № 11 сервер продолжал отправку после тайм-аута клиента. Показаны счётчики TCP на VPS.')
    svg.append('</g></svg>')
    output.write_text('\n'.join(svg)+'\n', encoding='utf-8')


def main(path):
    data = json.loads(path.read_text(encoding="utf-8"))
    rows = list(measure(data['sessions']))

    def fmt(x):
        return '-' if x is None else f'{x:.2f}' if isinstance(x, float) else str(x)
    if not rows:
        raise ValueError("No measured windows")
    print(*rows[0].keys())
    for row in rows:
        print(*map(fmt, row.values()))
    for mode in ('shared', 'split'):
        group = [r for r in rows if r['mode'] == mode]
        for label, key, value in (('echo','echo',True), ('quiet','echo',False),
                                  ('first','order',1), ('second','order',2)):
            part = [r for r in group if r[key] == value]
            good = [r['mbps'] for r in part if r['mbps'] is not None]
            print(mode, label, len(good), '/', len(part), 'median Mbps',
                  fmt(median(good) if good else None))
        deltas = []
        for number in sorted({r['session'] for r in group}):
            pairs = {r['echo']:r['mbps'] for r in group if r['session'] == number}
            if pairs.get(True) and pairs.get(False):
                deltas.append(pairs[True] - pairs[False])
        print(mode, 'paired differences (echo minus quiet), Mbps', *map(fmt,deltas))
    for session in data['sessions']:
        for b in session['Batches']:
            if b['BulkMS'] >= 5500 and isinstance(b['Counters'], list) and b['Counters']:
                print('Session', b['ID'], 'echo', b['Echo'])
                detail(b['Counters'][0])
    if '--figure' in sys.argv:
        figure(data, path.with_name('edis-ssh-window.svg'))


if __name__ == '__main__':
    args = [v for v in sys.argv[1:] if v != '--figure']
    main(Path(args[0]) if args else Path(__file__).with_name('edis-ssh-extended.json'))
