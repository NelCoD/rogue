"""Aggregate matching workloads from the two fixed-seed comparison reports."""
import json, sys
from pathlib import Path
from collections import Counter
files=[Path(x) for x in sys.argv[1:]]
reports=[json.loads(p.read_text()) for p in files]
identity=lambda r:(r['code_sha256'],r['h2_tunnel_sha256'],r['h2_control_sha256'],r['requirements_sha256'],r['rule_version'],r.get('workload_spec_sha256'))
if len(reports)<2 or len({identity(r) for r in reports})!=1: raise SystemExit('Reports have different code/rules or insufficient seeds')
rows=[s for report in reports for s in report['sessions']]
groups=[('vpn','baseline'),('vpn','h2'),('vpn','paced'),('https','baseline'),('https_h2','baseline'),('https_no_alpn','baseline')]
loads=['short','large','sequential','long']
def q(vals,p):
    if len(vals)<(20 if p==.95 else 2): return 'нет данных'
    vals=sorted(vals); return f'{vals[min(len(vals)-1,int((len(vals)-1)*p+.5))]:.2f}'
def row(group,load): return [r for r in rows if (r['kind'],r['variant'],r['load'])==(*group,load)]
def sumout(items):
    c=Counter(x['outcome'] for x in items); return f"{c['success']}/{c['blocked']}/{c['error']}"
def obs(r): return [x['observer'] for x in r if 'observer' in x]
def output():
    print('# HTTP/2: сравнительный локальный отчёт\n')
    print('Источники: '+', '.join(str(p) for p in files)+'.')
    print('Seed: '+', '.join(str(r['seed']) for r in reports)+'. Режим: fingerprint_observe. Правила: '+reports[0]['rule_version']+'. Код lab.py: `'+reports[0]['code_sha256']+'`.')
    print('Одна сессия — одно TCP/TLS-соединение через DPI; у CONNECT — один поток HTTP/2, внутри которого проходят последовательные HTTP/1.1-запросы. У HTTPS/2 каждый запрос — отдельный последовательный поток в одном соединении. Запросы одной сессии зависимы. Нагрузка long включает паузу 1 с. Seed меняет только порядок. p95 приводится при n≥20, p50 при n≥2. Пустые данные обозначены «нет данных».\n')
    print('Установление: от начала подключения приложения до SOCKS-ответа для прокси (включая CONNECT для HTTP/2), либо до завершения TLS для HTTPS. Оно не является отдельно измеренным TLS-handshake. Запрос: от отправки до полной проверки ответа; сессия включает все паузы. Скорости — сумма полезных байтов успешных сессий / сумма их длительностей. Вверх для HTTP/1.1 — байты HTTP-запросов; для HTTPS/2 — логический размер полей заголовков до сжатия, поэтому сравнение входящего полезного объёма приближённое. Вниз — проверенные тела. TCP-байты DPI включают TLS/HTTP/2 накладные данные, но не IP/TCP-заголовки и повторы. Разница TCP и полезных байтов — приблизительная, не размер конкретного заголовка. Для входящего HTTPS/2 её не рассчитываем из-за сжатия.\n')
    print('| Группа / нагрузка | Сессии успех/блок/ошибка (n) | Запросы успех/блок/ошибка (начато/план) | Установление p50/p95 мс (n) | Запрос p50/p95 мс (n) | Сессия p50/p95 мс (n) | Полезно ↑/↓ Б; скорость ↑/↓ Б/с | DPI ↑/↓ Б (n); разница ↑/↓ Б |')
    print('|---|---:|---:|---:|---:|---:|---:|---:|')
    for g in groups:
      for load in loads:
        r=row(g,load); a=[x for s in r for x in s['attempts']]; success=[x for x in r if x['outcome']=='success']; o=obs(r)
        cn=[x['connect_ms'] for x in r if x.get('connect_ms') is not None]; lat=[x['latency_ms'] for x in a if x.get('latency_ms') is not None]; ses=[x['session_duration_ms'] for x in r if x.get('session_duration_ms') is not None]
        elapsed=sum(x['latency_ms'] for x in success)/1000; up=sum(x['useful_up'] for x in success) if success else None; down=sum(x['useful_down'] for x in success) if success else None
        up_rate=round(up/elapsed) if elapsed else 'нет данных'; down_rate=round(down/elapsed) if elapsed else 'нет данных'
        du=sum(x['up_bytes'] for x in o) if o else None; dd=sum(x['down_bytes'] for x in o) if o else None; comparable=len(o)==len(success)==len(r)
        diffup=du-up if comparable and g[0]!='https_h2' else 'нет данных'; diffdown=dd-down if comparable else 'нет данных'
        plan=len(r)*reports[0]['loads'][load]['requests']
        print(f'| {g[0]}/{g[1]} / {load} | {sumout(r)} ({len(r)}) | {sumout(a)} ({len(a)}/{plan}) | {q(cn,.5)}/{q(cn,.95)} ({len(cn)}) | {q(lat,.5)}/{q(lat,.95)} ({len(lat)}) | {q(ses,.5)}/{q(ses,.95)} ({len(ses)}) | {up if up is not None else 'нет данных'}/{down if down is not None else 'нет данных'}; {up_rate}/{down_rate} | {du if du is not None else 'нет данных'}/{dd if dd is not None else 'нет данных'} ({len(o)}); {diffup}/{diffdown} |')
    print('\nПомечено правилом / все сессии; для HTTPS это ложные срабатывания. В каждой ячейке после числа показаны неизвестные и отсутствующие наблюдения (н/о).\n')
    print('| Правило / нагрузка | TLS | CONNECT h2 | TLS paced | HTTPS/1.1 ALPN | HTTPS/2 | HTTPS без ALPN |')
    print('|---|---:|---:|---:|---:|---:|---:|')
    for rule in reports[0]['rule_parameters']:
      for load in loads:
        cells=[]
        for g in groups:
            r=row(g,load); o=obs(r); matched=sum(x.get('rules',{}).get(rule) is True for x in o); unknown=sum(x.get('rules',{}).get(rule) is None for x in o)
            cells.append(f'{matched}/{len(r)} ({unknown}/{len(r)-len(o)})')
        print('| '+rule+' / '+load+' | '+' | '.join(cells)+' |')
    print('\nТайм-ауты не измеряют IP-потерю; размеры TCP-чтений не являются размерами IP-пакетов. IP-потеря: нет данных.\n')
if __name__=='__main__': output()
