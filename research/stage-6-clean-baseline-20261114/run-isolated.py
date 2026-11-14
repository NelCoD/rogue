"""Run in the address-remapped copy and save outputs, without touching the original state."""
from pathlib import Path
import json
import shutil
import subprocess
import sys

target = Path(sys.argv[1]).resolve()
out = Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else Path(__file__).resolve().parent
out.mkdir(parents=True, exist_ok=True)
commands = [
    ('unit', ['./lab.sh', 'test']),
    ('verify', ['./lab.sh', 'verify']),
    ('security', ['python3', 'lab/verify_security.py']),
    ('destinations', ['python3', 'lab/check_path_destinations.py']),
    ('smoke-42', ['./lab.sh', 'smoke', '42']),
    ('full-20261114', ['./lab.sh', 'full', '20261114']),
    ('full-8675309', ['./lab.sh', 'full', '8675309']),
    ('failover', ['./lab.sh', 'failover', '1']),
]
if (out / 'command-results.json').exists() or any((out / f'{name}.txt').exists() for name, _ in commands):
    raise SystemExit('Output files already exist; choose a fresh output directory')
statuses = {}
for name, command in commands:
    print('START', name, flush=True)
    result = subprocess.run(command, cwd=target, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    (out / f'{name}.txt').write_text(result.stdout)
    statuses[name] = {'command': command, 'exit_code': result.returncode}
    if name.startswith(('smoke-', 'full-')) and (target / 'state/results/latest.json').exists():
        shutil.copy2(target / 'state/results/latest.json', out / f'{name}.json')
    if name == 'failover':
        reports = sorted((target / 'state/results').glob('stage5-run.*.json'))
        if reports:
            shutil.copy2(reports[-1], out / 'failover.json')
    (out / 'command-results.json').write_text(json.dumps(statuses, indent=2) + '\n')
    print('END', name, result.returncode, flush=True)
if any(item['exit_code'] for item in statuses.values()):
    raise SystemExit(1)
