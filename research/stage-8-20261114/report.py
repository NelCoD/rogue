"""Render from session records; never infer first-response time by adding rounded values."""
from collections import Counter
from pathlib import Path
import json,math,statistics
root=Path(__file__).resolve().parent
rows=[]
for seed in (20261114,8675309): rows += json.loads((root/f'mixed-{seed}.json').read_text())['sessions']
groups=('tls','h2','xray','https','https_h2','https_no_alpn'); loads=('short','large','sequential','long')
rules=('alpn_no_http11','hello_over_1024','duration_ge_1000ms','up_ge_4096')
def pct(v):
 v=sorted(x for x in v if x is not None)
 if not v:return 'нет данных (0)'
 return f'{statistics.median(v):.2f}/'+(f'{v[math.ceil(.95*len(v))-1]:.2f}' if len(v)>=20 else 'нет данных')+f' ({len(v)})'
def counts(rs):
 c=Counter(x['outcome'] for x in rs);return f"{c['success']}/{c['blocked']}/{c['error']}"
lines=['# Смешанные измерения: два seed','', 'p50/p95 (n): медиана и ближайший ранг; p95 только при n≥20, в том числе n=20 даёт грубую оценку хвоста. Первый ответ измерен непрерывно до проверки тела. Запросы внутри сессии зависимы; p95 их задержек не является оценкой на независимых сессиях. Объёмы и скорость — по успешным сессиям, сумма полезных байтов / сумма длительностей сессий, включая паузы. Для HTTPS/2 исходящий объём — логический размер заголовков.','', '| Группа / нагрузка | Сессии успех/блок/ошибка | Запросы успех/блок/ошибка (начато/план) | Первый проверенный ответ, мс | SOCKS или TLS, мс | Запрос, мс | Сессия, мс | Полезно ↑/↓ Б; скорость ↑/↓ Б/с | TCP ↑/↓ Б (n) |','|---|---:|---:|---:|---:|---:|---:|---:|---:|']
for load in loads:
 for group in groups:
  rs=[x for x in rows if x['group']==group and x['load']==load]; attempts=[a for r in rs for a in r['attempts']]; ok=[r for r in rs if r['outcome']=='success']; obs=[r['observer'] for r in rs if 'observer' in r]
  elapsed=sum(r['session_duration_ms'] for r in ok)/1000; up=sum(r['useful_up'] for r in ok); down=sum(r['useful_down'] for r in ok); plan=len(rs)*{'short':1,'large':1,'sequential':3,'long':2}[load]
  useful=f'{up}/{down}; {round(up/elapsed)}/{round(down/elapsed)}' if elapsed else 'нет данных'; tcp=f"{sum(o['up_bytes'] for o in obs)}/{sum(o['down_bytes'] for o in obs)} ({len(obs)})" if obs else 'нет данных (0)'
  lines.append(f"| {group} / {load} | {counts(rs)} ({len(rs)}) | {counts(attempts)} ({len(attempts)}/{plan}) | {pct([r.get('first_verified_ms') for r in rs])} | {pct([r.get('connect_ms') for r in rs])} | {pct([a.get('latency_ms') for a in attempts])} | {pct([r.get('session_duration_ms') for r in rs])} | {useful} | {tcp} |")
lines+=['','## Правила','','Помечено / все независимые сессии (неизвестно / отсутствует); для HTTPS это ложные срабатывания.','','| Правило / нагрузка | '+' | '.join(groups)+' |','|---|'+'---:|'*len(groups)]
for rule in rules:
 for load in loads:
  cells=[]
  for group in groups:
   rs=[r for r in rows if r['group']==group and r['load']==load]; obs=[r['observer'] for r in rs if 'observer' in r]
   cells.append(f"{sum(o.get('rules',{}).get(rule) is True for o in obs)}/{len(rs)} ({sum(o.get('rules',{}).get(rule) is None for o in obs)}/{len(rs)-len(obs)})")
  lines.append('| '+rule+' / '+load+' | '+' | '.join(cells)+' |')
lines += ['', 'SOCKS для Xray не подтверждает удалённое соединение; для нашего h2 ответ SOCKS следует за проверенным CONNECT. У HTTPS в той же колонке время TLS-рукопожатия. TCP — байты полезной нагрузки сокета без заголовков и повторов, не IP-пакеты; потери IP не измерялись.']
(root/'measurements.md').write_text('\n'.join(lines)+'\n')
