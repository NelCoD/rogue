"""Render synthetic session results without traffic bodies."""
from collections import Counter
from pathlib import Path
import json, math, statistics

root=Path(__file__).resolve().parent
groups=('TLS','CONNECT','paced','Xray','HTTPS/1.1','HTTPS/2','HTTPS без ALPN')
loads=('short','large','sequential','long')
rules=('alpn_no_http11','hello_over_1024','duration_ge_1000ms','up_ge_4096')
rows={}
for seed in (20261114,8675309):
 for row in json.loads((root/f'route-full-{seed}.json').read_text())['sessions']:
  g={'vpn/baseline':'TLS','vpn/h2':'CONNECT','vpn/paced':'paced','https/baseline':'HTTPS/1.1','https_h2/baseline':'HTTPS/2','https_no_alpn/baseline':'HTTPS без ALPN'}[row['kind']+'/'+row['variant']]
  rows.setdefault((g,row['load']),[]).append(row)
 for row in json.loads((root/f'xray-{seed}.json').read_text())['sessions']:
  rows.setdefault(('Xray',row['load']),[]).append(row)
def pct(values):
 v=sorted(x for x in values if x is not None)
 return f'{statistics.median(v):.2f}/{v[math.ceil(.95*len(v))-1]:.2f} ({len(v)})' if len(v)>=20 else (f'{statistics.median(v):.2f}/нет данных ({len(v)})' if v else 'нет данных (0)')
def counts(xs):
 c=Counter(x['outcome'] for x in xs);return f"{c['success']}/{c['blocked']}/{c['error']}"
lines=['# Измерения: две серии seed 20261114 и 8675309','',
'На строку 20 независимых сессий, 10 на seed. p50/p95: медиана и ближайший ранг 95% среди независимых сессий; время до первого проверенного ответа приближено суммой отдельно округлённых времени SOCKS и первого запроса. Это не точная непрерывная отметка. Последующие запросы внутри соединения не независимы. SOCKS Xray вернул успех при остановленном удалённом сервере и не подтверждает установленное удалённое соединение. Скорость — сумма полезных байтов успешных сессий / сумма их длительностей; для HTTPS/2 исходящие байты логические.','',
'| Группа / нагрузка | Сессии успех/блок/ошибка | Запросы успех/блок/ошибка (начато/план) | Установление p50/p95, мс (n) | Первый ответ p50/p95, мс (n) | Сессия p50/p95, мс (n) | Полезно ↑/↓ Б; скорость ↑/↓ Б/с | TCP DPI ↑/↓ Б (n) |',
'|---|---:|---:|---:|---:|---:|---:|---:|']
for load in loads:
 for g in groups:
  rs=rows[g,load]; attempts=[a for r in rs for a in r['attempts']]; ok=[r for r in rs if r['outcome']=='success']; obs=[r['observer'] for r in rs if 'observer' in r]
  elapsed=sum(r['latency_ms'] for r in ok)/1000; up=sum(r['useful_up'] for r in ok);down=sum(r['useful_down'] for r in ok)
  first=[round(r['connect_ms']+r['attempts'][0]['latency_ms'],2) for r in rs if r.get('connect_ms') is not None and r['attempts'] and r['attempts'][0].get('latency_ms') is not None]
  useful=f'{up}/{down}; {round(up/elapsed)}/{round(down/elapsed)}' if elapsed else 'нет данных'
  tcp=f"{sum(o['up_bytes'] for o in obs)}/{sum(o['down_bytes'] for o in obs)} ({len(obs)})" if obs else 'нет данных (0)'
  plan=len(rs)*{'short':1,'large':1,'sequential':3,'long':2}[load]
  lines.append(f"| {g} / {load} | {counts(rs)} ({len(rs)}) | {counts(attempts)} ({len(attempts)}/{plan}) | {pct([r.get('connect_ms') for r in rs])} | {pct(first)} | {pct([r.get('session_duration_ms') for r in rs])} | {useful} | {tcp} |")
lines += ['', '## Правила', '', 'Помечено / все независимые сессии (неизвестно / отсутствует); у HTTPS-контролей это ложные срабатывания. Режим наблюдения не означает блокировку.', '', '| Правило / нагрузка | '+' | '.join(groups)+' |', '|---|'+'---:|'*len(groups)]
for rule in rules:
 for load in loads:
  cells=[]
  for g in groups:
   rs=rows[g,load]; obs=[r['observer'] for r in rs if 'observer' in r]
   cells.append(f"{sum(o.get('rules',{}).get(rule) is True for o in obs)}/{len(rs)} ({sum(o.get('rules',{}).get(rule) is None for o in obs)}/{len(rs)-len(obs)})")
  lines.append('| '+rule+' / '+load+' | '+' | '.join(cells)+' |')
lines += ['', 'TCP-байты: без IP/TCP-заголовков и повторов; размеры чтения не являются размерами пакетов. IP-потери: нет данных.']
(root/'measurements.md').write_text('\n'.join(lines)+'\n')
print('Wrote measurements.md')
