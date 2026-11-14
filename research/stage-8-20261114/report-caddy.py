import collections,json,math,statistics
from pathlib import Path
root=Path(__file__).resolve().parent
data=json.loads((root/'caddy.json').read_text()); lines=['# Дополнительный HTTPS-контроль на Go TLS','','Отдельная серия: Caddy 2.11.9 / Go 1.27.3, обратный прокси на внутренней сети; 20 отдельных upstream TLS-соединений на нагрузку. Приложение делает локальный HTTP-запрос к Caddy, Caddy устанавливает HTTPS через client → DPI → relay → локальный HTTPS-сервер, проверяет CA и имя. Повторное использование upstream отключено, повтор маршрутизатора явно не включён; сравнение времени включает дополнительный локальный узел. Это отдельная серия после общих seed, не участник общего перемешивания. Скорость — полезные байты / сумма длительностей сеансов; исходящий полезный объём недоступен.','','| Нагрузка | Успех/блок/ошибка, n | Первый проверенный ответ p50/p95, мс (n) | Сессия p50/p95, мс (n) | Полезно ↓ Б; скорость ↓ Б/с | TCP ↑/↓ Б (n) |','|---|---:|---:|---:|---:|---:|']
def pct(v):
 v=sorted(x for x in v if x is not None)
 if not v:return 'нет данных (0)'
 return f'{statistics.median(v):.2f}/'+(f'{v[math.ceil(.95*len(v))-1]:.2f}' if len(v)>=20 else 'нет данных')+f' ({len(v)})'
for load in ('short','large'):
 rs=[r for r in data['sessions'] if r['load']==load]; ok=[r for r in rs if r['outcome']=='success']; obs=[r['observer'] for r in rs if 'observer' in r]; c=collections.Counter(r['outcome'] for r in rs); sec=sum(r['session_duration_ms'] for r in ok)/1000; down=sum(r['useful_down'] for r in ok)
 lines.append(f"| {load} | {c['success']}/{c['blocked']}/{c['error']} ({len(rs)}) | {pct([r['first_verified_ms'] for r in rs])} | {pct([r['session_duration_ms'] for r in rs])} | {down}; {round(down/sec) if sec else 'нет данных'} | {sum(o['up_bytes'] for o in obs)}/{sum(o['down_bytes'] for o in obs)} ({len(obs)}) |")
lines+=['','## Ложные срабатывания','','| Правило | short: помечено / все (неизвестно / нет наблюдения) | large: то же |','|---|---:|---:|']
for rule in ('alpn_no_http11','hello_over_1024','duration_ge_1000ms','up_ge_4096'):
 cells=[]
 for load in ('short','large'):
  rs=[r for r in data['sessions'] if r['load']==load]; obs=[r['observer'] for r in rs if 'observer' in r]
  cells.append(f"{sum(o.get('rules',{}).get(rule) is True for o in obs)}/{len(rs)} ({sum(o.get('rules',{}).get(rule) is None for o in obs)}/{len(rs)-len(obs)})")
 lines.append('| '+rule+' | '+' | '.join(cells)+' |')
lines += ['', 'Задержка отдельного запроса совпадает с измерением первого ответа: на каждый сеанс приходится ровно один запрос. SOCKS и отдельное время TLS здесь не измеряются; sequential и long не проводились. n=20 даёт грубую оценку p95.']
(root/'caddy-measurements.md').write_text('\n'.join(lines)+'\n')
