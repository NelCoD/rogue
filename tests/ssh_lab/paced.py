"""Reproduce the paced SSH tables from local numeric measurements."""
from pathlib import Path
import json
from math import log10
from statistics import median, mean
import sys
from paired import measure, estimate, acknowledged


def metrics(data):
    sessions = data['sessions']
    for row in measure(sessions):
        b = sessions[row['session']-1]['Batches'][row['order']-1]
        if row['session'] != b['ID'] or not b['Echo'] or b['CapMbps'] not in (0, 50):
            raise ValueError('inconsistent session ID, UDP echo or rate in the paced comparison')
        row['cap'] = b['CapMbps']
        row['warm'] = (len(b['Warm']) == 2 and
                       all(f['N'] == 262144 and f['Hash'] and not f['Failure'] for f in b['Warm']))
        row['rest'] = b['RestUS'] / 1000
        row['dip'] = row['mbps'] is None or row['mbps'] < 30
        row['low'] = bool(row['sent'] and row['replies'] == row['sent'] and row['p95'] <= 100)
        t = b['Counters']
        if isinstance(t, list) and t and t[0]:
            src = t[0]
            row['cwnd0'] = src[0][5]
            row['cwnd1'] = src[-1][5]
            row['unsent'] = max(r[14] for r in src)
            row['window'] = [r for r in src if 1000 <= r[0] <= 4500]
        else:
            row.update(cwnd0=None,cwnd1=None,unsent=None)
        yield row


def show(rows):
    def fmt(x):
        return '-' if x is None else f'{x:.2f}' if isinstance(x,float) else str(x)
    keys = ('session','mode','order','cap','warm','rest','verified','elapsed','mbps',
            'payload','sent','replies','p95','cwnd0','cwnd1','retx','unsent','dip','low')
    print(*keys)
    for r in rows:
        print(*(fmt(r[k]) for k in keys))
    for mode in ('shared','split'):
        tests = [r for r in rows if r['mode']==mode]
        for cap in (0,50):
            g = [r for r in tests if r['cap']==cap]
            if not g:
                continue
            def values(k):
                return [r[k] for r in g if r[k] is not None]
            print(mode,cap,'attempts',len(g),'files',sum(values('verified')),
                  'dips',sum(values('dip')),'low latency',sum(values('low')),
                  'both',sum(not r['dip'] and r['low'] for r in g),
                  'echo',sum(values('replies')),'/',sum(values('sent')))
            for k in ('mbps','payload','p95','cwnd0','cwnd1','retx','unsent'):
                v = values(k)
                if v:
                    print(' ',k,'min/median/max',*map(fmt,(min(v),median(v),max(v))))
        for k in ('mbps','p95','retx'):
            diff = []
            for index in sorted({r['session'] for r in tests}):
                pair = {r['cap']:r[k] for r in tests if r['session']==index}
                if pair.get(50) is not None and pair.get(0) is not None:
                    diff.append(pair[50]-pair[0])
            if diff:
                print(mode,k,'paired differences (limited - uncapped)',*map(fmt,diff),'median',fmt(median(diff)))
    for r in rows:
        window = r.get('window', [])
        if r['dip'] and len(window)>1 and all(p[4]>0 and p[11]>0 for p in window):
            print('dip', r['session'], 'cap', r['cap'], 'ms', window[0][0], window[-1][0],
                  'cwnd matches', sum(p[5]==p[7] for p in window), '/', len(window),
                  'min queued', min(p[14] for p in window),
                  'estimate', fmt(mean(map(estimate,window))), 'ack', fmt(acknowledged(window[0],window[-1])))


def chart(rows, target):
    """Paired measurements for the fixed, completed paced trial."""
    plot = ['<svg xmlns="http://www.w3.org/2000/svg" width="1020" height="712" viewBox="0 0 1020 712">',
            '<title>Скорость и p95 UDP в 12 подключениях с лимитом и без него</title>',
            '<rect width="1020" height="712" fill="white"/>',
            '<g font-family="Segoe UI,Arial,sans-serif" fill="#162e46" font-size="15">']
    def label(x,y,msg,attrs=''):
        plot.append(f'<text x="{x}" y="{y}" {attrs}>{msg}</text>')
    def line(x1,y1,x2,y2,c='#dbe4ea',w=1):
        plot.append(f'<path d="M{x1} {y1} L{x2} {y2}" stroke="{c}" stroke-width="{w}"/>')
    def mark(x,y,cap):
        if cap:
            plot.append(f'<rect x="{x-5}" y="{y-5}" width="10" height="10" fill="#005ca6"/>')
        else:
            plot.append(f'<circle cx="{x}" cy="{y}" r="6" fill="white" stroke="#ad481d" stroke-width="2.5"/>')
    label(30,37,'Как изменились скорость и задержка на одном подключении', 'font-size="24" font-weight="600"')
    mark(40,70,0)
    label(56,75,'Без лимита')
    mark(202,70,50)
    label(219,75,'Лимит 50 Мбит/с')
    plot.append('<rect x="406" y="61" width="26" height="17" fill="#daf1ea"/>')
    label(442,75,'Целевой диапазон для каждого показателя')
    label(135,116,'Скорость пары, Мбит/с', 'font-size="18" font-weight="600"')
    label(590,116,'p95 UDP, мс · логарифмическая шкала', 'font-size="18" font-weight="600"')
    for which in range(2):
        if which == 0:
            ticks = [0,15,30,50,70,90,110,120]
            scale = lambda v:135+v*3.25
            left,right=scale(30),scale(120)
            key='mbps'
        else:
            ticks = [50,75,100,150,250,400,600,1000]
            scale = lambda v:590+380*log10(v/50)/log10(20)
            left,right=scale(50),scale(100)
            key='p95'
        plot.append(f'<rect x="{left}" y="157" width="{right-left}" height="494" fill="#daf1ea"/>')
        for n in ticks:
            x=scale(n)
            label(x,145,n,'text-anchor="middle"')
            line(x,157,x,651,'#cad9df')
        for group,mode in enumerate(('shared','split')):
            ids=sorted({r['session'] for r in rows if r['mode']==mode})
            if not which:
                label(30,179+250*group,'Один SSH' if not group else 'Два SSH','font-size="17" font-weight="600"')
            for idx,number in enumerate(ids):
                samples={r['cap']:r[key] for r in rows if r['session']==number}
                y=204+idx*36+group*250
                if not which:
                    label(45,y+5,f'№ {number}')
                x0,x1=scale(samples[0]),scale(samples[50])
                line(x0,y-3,x1,y+3,'#7a8c9b',2)
                mark(x0,y-3,0)
                mark(x1,y+3,50)
    line(30,406,982,406,'#93a9b5')
    label(30,686,'Цели опыта — не менее 30 Мбит/с и p95 не выше 100 мс. Все 576 UDP-проб получили ответ.')
    plot.append('</g></svg>')
    target.write_text('\n'.join(plot)+'\n',encoding='utf-8')


if __name__ == '__main__':
    args = [v for v in sys.argv[1:] if v != '--figure']
    source = Path(args[0]) if args else Path(__file__).with_name('edis-ssh-paced.json')
    data=json.loads(source.read_text('utf-8'))
    rows=list(metrics(data))
    show(rows)
    if '--figure' in sys.argv:
        if data['id'] != '241e15e04ef640ddb5c428a1c45fd1a3':
            raise ValueError('This chart is for the completed paced trial.')
        chart(rows,source.with_name('edis-ssh-paced.svg'))
