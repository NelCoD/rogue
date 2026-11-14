import json, os, time, urllib.error, urllib.request

roles=('app','client','dpi','relay','relay_backup','exit','control','https','dashboard')
deadline=time.monotonic()+20; missing=list(roles)
while time.monotonic()<deadline:
    try:
        with urllib.request.urlopen('http://127.0.0.1:'+os.environ.get('LAB_DASHBOARD_PORT','8765')+'/api',timeout=1) as response: health=json.load(response)['health']
        missing=[role for role in roles if health.get(role,{}).get('status')!='слушает локальный порт']
        if not missing:
            print('Все компоненты открыли локальные слушающие сокеты. Сквозная готовность проверяется пробой.'); break
    except (OSError,ValueError,KeyError): pass
    time.sleep(.25)
else:
    raise SystemExit('Нет данных о готовности локальных слушателей: '+', '.join(missing)+'. Проверьте docker compose ps и logs соответствующих сервисов.')
