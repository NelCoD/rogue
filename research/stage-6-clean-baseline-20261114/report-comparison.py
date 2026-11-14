"""Render measured local results; ten sessions per row are insufficient for p95."""
from collections import Counter
import json
from pathlib import Path
import statistics
import sys

root = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parent
data = {}
for seed in (20261114, 8675309):
    original = json.loads((root / f'full-{seed}.json').read_text())
    for row in original['sessions']:
        group = {'vpn/baseline':'TLS', 'vpn/h2':'CONNECT', 'vpn/paced':'paced',
                 'https/baseline':'HTTPS/1.1', 'https_h2/baseline':'HTTPS/2',
                 'https_no_alpn/baseline':'HTTPS без ALPN'}[row['kind']+'/'+row['variant']]
        data.setdefault((group,row['load']),[]).append(row)
    xray = json.loads((root / f'xray-{seed}.json').read_text())
    for row in xray['sessions']:
        data.setdefault(('Xray',row['load']),[]).append(row)
groups = ('TLS','CONNECT','paced','Xray','HTTPS/1.1','HTTPS/2','HTTPS без ALPN')
loads = ('short','large','sequential','long')
rules = ('alpn_no_http11','hello_over_1024','duration_ge_1000ms','up_ge_4096')
def median(values):
    values=[v for v in values if v is not None]
    return f'{statistics.median(values):.2f} ({len(values)})' if values else 'нет данных (0)'
def fmt_outcome(rows):
    counts=Counter(row['outcome'] for row in rows)
    return f"{counts['success']}/{counts['blocked']}/{counts['error']}"
print('# Локальные измерения: два seed\n')
print('Каждая строка: 10 независимых сессий (5 на seed). Успех/блок/ошибка; p50 и объём выборки, p95: нет данных (n < 20 независимых сессий). Скорость — сумма полезных байтов успешных сессий / сумма их длительностей. У HTTPS/2 исходящий полезный объём логический до сжатия. Для Xray не установлено, что ответ SOCKS подтверждает завершение удалённой TLS/VLESS-сессии, поэтому это время не следует напрямую сравнивать с CONNECT.\n')
print('| Группа / нагрузка | Сессии успех/блок/ошибка (n) | Запросы успех/блок/ошибка (начато/план) | Установление p50 мс (n) | Запрос p50 мс (n) | Сессия p50 мс (n) | Полезно ↑/↓ Б; скорость ↑/↓ Б/с | DPI ↑/↓ Б (n) |')
print('|---|---:|---:|---:|---:|---:|---:|---:|')
for load in loads:
    for group in groups:
        rows=data[(group,load)]; attempts=[a for row in rows for a in row['attempts']]
        successes=[r for r in rows if r['outcome']=='success']
        observed=[r['observer'] for r in rows if 'observer' in r]
        elapsed=sum(r['latency_ms'] for r in successes)/1000
        up=sum(r['useful_up'] for r in successes); down=sum(r['useful_down'] for r in successes)
        plan=len(rows)*{'short':1,'large':1,'sequential':3,'long':2}[load]
        useful=f'{up}/{down}; {round(up/elapsed)}/{round(down/elapsed)}' if elapsed else 'нет данных'
        dpi=f"{sum(o['up_bytes'] for o in observed)}/{sum(o['down_bytes'] for o in observed)} ({len(observed)})" if observed else 'нет данных (0)'
        print(f"| {group} / {load} | {fmt_outcome(rows)} ({len(rows)}) | {fmt_outcome(attempts)} ({len(attempts)}/{plan}) | {median([r.get('connect_ms') for r in rows])} | {median([a.get('latency_ms') for a in attempts])} | {median([r.get('session_duration_ms') for r in rows])} | {useful} | {dpi} |")
print('\nПомечено / все сессии; в скобках неизвестные / отсутствующие наблюдения. Для трёх групп HTTPS это ложные срабатывания.\n')
print('| Правило / нагрузка | '+' | '.join(groups)+' |')
print('|---|'+'---:|'*len(groups))
for rule in rules:
    for load in loads:
        cells=[]
        for group in groups:
            rows=data[(group,load)]; observed=[r['observer'] for r in rows if 'observer' in r]
            matched=sum(o.get('rules',{}).get(rule) is True for o in observed)
            unknown=sum(o.get('rules',{}).get(rule) is None for o in observed)
            cells.append(f'{matched}/{len(rows)} ({unknown}/{len(rows)-len(observed)})')
        print(f'| {rule} / {load} | '+' | '.join(cells)+' |')
print('\nDPI считает TCP-байты потока без заголовков и повторов IP/TCP; размеры чтений не являются размерами пакетов. Тайм-аут не измеряет потери. IP-потери: нет данных.')
