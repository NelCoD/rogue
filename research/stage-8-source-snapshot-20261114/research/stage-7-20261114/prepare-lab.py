"""Create a fresh isolated copy without copying keys, state, or prior results."""
import ipaddress
from pathlib import Path
import re
import shutil
import sys

if len(sys.argv)!=5: raise SystemExit('Usage: prepare-lab.py TARGET PREFIX PORT PROJECT')
target=Path(sys.argv[1]).resolve(); prefix=sys.argv[2]; port=int(sys.argv[3]); project=sys.argv[4]
try:
 net=ipaddress.ip_network(prefix+'.0.0/16')
 assert any(net.subnet_of(ipaddress.ip_network(x)) for x in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'))
 assert 1024<=port<=65535 and re.fullmatch(r'[a-z0-9][a-z0-9_-]*',project)
 assert project not in ('rogue-vpn-lab','rogue-vpn-stage6-isolated')
except (ValueError,AssertionError): raise SystemExit('Invalid private /16 prefix, local port, or project name')
root=Path(__file__).resolve().parents[2]; target.mkdir(mode=0o700,parents=True,exist_ok=False)
for name in ('Dockerfile','requirements.txt','compose.yaml','lab.sh','.dockerignore'): shutil.copy2(root/name,target/name)
shutil.copytree(root/'lab',target/'lab',ignore=shutil.ignore_patterns('__pycache__','*.pyc'))
for name in ('health','dpi','client','results'):(target/'state'/name).mkdir(mode=0o700,parents=True)
(target/'.env').write_text(f'COMPOSE_PROJECT_NAME={project}\nLAB_NET_PREFIX={prefix}\nLAB_DASHBOARD_PORT={port}\n')
services=('app','client','dpi','relay','relay_backup','exit','control','https','dashboard')
(target/'image.yaml').write_text('services:\n'+''.join(f'  {x}:\n    image: rogue-vpn-stage7:routes-20261114\n' for x in services))
print(target)
