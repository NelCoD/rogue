"""Prepare local-only Xray experiment. Credentials stay under the private temp directory."""
import json
import os
from pathlib import Path
import sys
import uuid

base = Path(sys.argv[1]).resolve()
runtime = base / 'xray-runtime'
runtime.mkdir(mode=0o700, exist_ok=False)
(base / 'state/dpi-xray').mkdir(mode=0o700)
identifier = str(uuid.uuid4())
server = {
    'log': {'loglevel': 'none'},
    'inbounds': [{'listen': '0.0.0.0', 'port': 9000, 'protocol': 'vless',
                  'settings': {'clients': [{'id': identifier}], 'decryption': 'none'},
                  'streamSettings': {'network': 'tcp', 'security': 'tls', 'tlsSettings': {
                      'minVersion': '1.2', 'certificates': [{'certificateFile': '/certs/server.crt', 'keyFile': '/certs/server.key'}]}}}],
    'outbounds': [{'tag': 'deny', 'protocol': 'blackhole'}, {'tag': 'allowed', 'protocol': 'freedom', 'settings': {
        'finalRules': [{'action': 'allow', 'network': 'tcp', 'ip': ['172.30.145.3/32'], 'port': '11000'},
                       {'action': 'block', 'ip': ['0.0.0.0/0', '::/0']}]}}],
    'routing': {'rules': [{'type': 'field', 'network': 'tcp', 'ip': ['172.30.145.3/32'], 'port': '11000', 'outboundTag': 'allowed'}]}}
client = {
    'log': {'loglevel': 'none'},
    'inbounds': [{'listen': '0.0.0.0', 'port': 1080, 'protocol': 'socks', 'settings': {'auth': 'noauth', 'udp': False}}],
    'outbounds': [{'protocol': 'vless', 'settings': {'vnext': [{'address': '172.30.142.4', 'port': 8000,
                   'users': [{'id': identifier, 'encryption': 'none'}]}]},
                   'streamSettings': {'network': 'tcp', 'security': 'tls', 'tlsSettings': {'serverName': 'localhost',
                   'allowInsecure': False, 'disableSystemRoot': True,
                   'certificates': [{'usage': 'verify', 'certificateFile': '/certs/ca.crt'}]}}}]}
for name, data in [('server.json', server), ('client.json', client)]:
    path = runtime / name
    path.write_text(json.dumps(data))
    path.chmod(0o600)

original = (base / 'lab/lab.py').read_text()
old = "target='172.30.146.3' if port==8002 else '172.30.143.3'; upstream_port=9001 if port==8001 else 9000"
new = "target='172.30.143.5'; upstream_port=9000"
if original.count(old) != 1:
    raise SystemExit('unexpected DPI routing source')
(runtime / 'lab.py').write_text(original.replace(old, new))
(runtime / 'Dockerfile').write_text('FROM rogue-vpn-stage6-isolated:20261114\nCOPY lab.py /lab/lab.py\n')
(runtime / '.dockerignore').write_text('*\n!Dockerfile\n!lab.py\n')
(base / 'xray-services.yaml').write_text('''services:
  dpi_xray:
    image: rogue-vpn-stage6-dpi-xray:20261114
    command: ["python", "lab.py", "dpi"]
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    networks:
      entry: {ipv4_address: 172.30.142.4}
      transit: {ipv4_address: 172.30.143.4}
    volumes: ["./state/dpi-xray:/dpi", "./state/health:/health"]
  xray_client:
    image: ghcr.io/xtls/xray-core@sha256:45338c4df61fda061c47ce62aafda6c5d7d59cbdefc33f2e335d8b0c748b748a
    command: ["run", "-config", "/config/client.json"]
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    networks:
      appnet: {ipv4_address: 172.30.141.4}
      entry: {ipv4_address: 172.30.142.5}
    volumes: ["./xray-runtime/client.json:/config/client.json:ro", "./secrets/client/ca.crt:/certs/ca.crt:ro"]
  xray_server:
    image: ghcr.io/xtls/xray-core@sha256:45338c4df61fda061c47ce62aafda6c5d7d59cbdefc33f2e335d8b0c748b748a
    command: ["run", "-config", "/config/server.json"]
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    networks:
      transit: {ipv4_address: 172.30.143.5}
      resource: {ipv4_address: 172.30.145.5}
    volumes: ["./xray-runtime/server.json:/config/server.json:ro", "./secrets/server:/certs:ro"]
''')
print('Prepared private runtime and isolated service configuration')
