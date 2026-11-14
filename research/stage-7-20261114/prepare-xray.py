"""Prepare local Xray configs in a new private directory. Never print credentials."""
import json
from pathlib import Path
import sys
import uuid

base = Path(sys.argv[1]).resolve()
runtime = base / 'xray-stage7'
runtime.mkdir(mode=0o700, exist_ok=False)
for name in ('dpi-xray7', 'health-xray7'):
    (base / 'state' / name).mkdir(mode=0o700, exist_ok=False)
identifier = str(uuid.uuid4())
server = {
    'log': {'loglevel': 'none'},
    'inbounds': [{'listen':'0.0.0.0', 'port':10000, 'protocol':'vless',
      'settings':{'clients':[{'id':identifier}], 'decryption':'none'},
      'streamSettings':{'network':'tcp','security':'tls','tlsSettings':{'minVersion':'1.2',
        'certificates':[{'certificateFile':'/certs/server.crt','keyFile':'/certs/server.key'}]}}}],
    'outbounds':[{'tag':'deny','protocol':'blackhole'},{'tag':'allowed','protocol':'freedom','settings':{
      'finalRules':[{'action':'allow','network':'tcp','ip':['172.31.145.3/32'],'port':'11000'},
                    {'action':'block','ip':['0.0.0.0/0','::/0']}]}}],
    'routing':{'rules':[{'type':'field','network':'tcp','ip':['172.31.145.3/32'],
                         'port':'11000','outboundTag':'allowed'}]}}
client = {'log':{'loglevel':'none'}, 'inbounds':[{'listen':'0.0.0.0','port':1080,'protocol':'socks',
      'settings':{'auth':'noauth','udp':False}}],
    'outbounds':[{'protocol':'vless','settings':{'vnext':[{'address':'172.31.142.4','port':8000,
      'users':[{'id':identifier,'encryption':'none'}]}]},'streamSettings':{'network':'tcp','security':'tls',
      'tlsSettings':{'serverName':'localhost','allowInsecure':False,'disableSystemRoot':True,
      'certificates':[{'usage':'verify','certificateFile':'/certs/ca.crt'}]}}}]}
for name, value in [('server.json',server),('client.json',client)]:
    p=runtime/name; p.write_text(json.dumps(value)); p.chmod(0o600)
(base/'xray7.yaml').write_text('''services:
  dpi_xray7:
    image: rogue-vpn-stage7:routes-20261114
    command: ["python", "lab.py", "dpi"]
    environment: {LAB_NET_PREFIX: "172.31", LAB_PRIMARY_RELAY_HOST: "4"}
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    networks:
      entry: {ipv4_address: 172.31.142.4}
      transit: {ipv4_address: 172.31.143.5}
    volumes: ["./state/dpi-xray7:/dpi", "./state/health-xray7:/health"]
  relay_xray7:
    image: rogue-vpn-stage7:routes-20261114
    command: ["python", "lab.py", "relay"]
    environment: {LAB_NET_PREFIX: "172.31", LAB_PRIMARY_EXIT_HOST: "5"}
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    networks:
      transit: {ipv4_address: 172.31.143.4}
      exitnet: {ipv4_address: 172.31.144.6}
    volumes: ["./state/health-xray7:/health"]
  xray_client7:
    image: ghcr.io/xtls/xray-core@sha256:247ca182b0ccd17c0fc053615729ac6e4cdae908a71caac7e6ad01efadcb5b75
    command: ["run", "-config", "/config/client.json"]
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    networks:
      appnet: {ipv4_address: 172.31.141.4}
      entry: {ipv4_address: 172.31.142.5}
    volumes: ["./xray-stage7/client.json:/config/client.json:ro", "./secrets/client/ca.crt:/certs/ca.crt:ro"]
  xray_server7:
    image: ghcr.io/xtls/xray-core@sha256:247ca182b0ccd17c0fc053615729ac6e4cdae908a71caac7e6ad01efadcb5b75
    command: ["run", "-config", "/config/server.json"]
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    networks:
      exitnet: {ipv4_address: 172.31.144.5}
      resource: {ipv4_address: 172.31.145.5}
    volumes: ["./xray-stage7/server.json:/config/server.json:ro", "./secrets/server:/certs:ro"]
''')
print('Prepared private test configuration and local Compose overlay')
