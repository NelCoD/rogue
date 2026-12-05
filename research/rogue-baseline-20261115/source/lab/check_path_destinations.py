"""Reject an external CONNECT over either authenticated laboratory route."""
import json, subprocess

script=r'''import json,socket,ssl
import h2.config,h2.connection,h2_tunnel
result={}
for port in (8000,8002):
    def attempt(authority):
        ctx=ssl.create_default_context(cafile='/certs/ca.crt')
        ctx.load_cert_chain('/certs/client.crt','/certs/client.key'); ctx.set_alpn_protocols(['h2'])
        with ctx.wrap_socket(socket.create_connection(((__import__('os').environ.get('LAB_NET_PREFIX','172.29')+'.142.3'),port),timeout=3),server_hostname='localhost') as s:
            c=h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=True,header_encoding='utf-8')); c.initiate_connection()
            c.send_headers(1,[(':method','CONNECT'),(':authority',authority)]); s.sendall(c.data_to_send())
            h2_tunnel.wait_headers(s,c,True)
    try:
        attempt('control:11000')
        try: attempt('example.com:443'); result[str(port)]='external accepted'
        except (OSError,EOFError,ValueError,ssl.SSLError): result[str(port)]='external rejected; control accepted'
    except (OSError,EOFError,ValueError,ssl.SSLError): result[str(port)]='control unavailable'
print(json.dumps(result))'''
p=subprocess.run(['docker','compose','exec','-T','client','python','-c',script],check=True,capture_output=True,text=True,timeout=25)
result=json.loads(p.stdout); print(json.dumps(result))
expected='external rejected; control accepted'
if result!={'8000':expected,'8002':expected}: raise SystemExit(1)
