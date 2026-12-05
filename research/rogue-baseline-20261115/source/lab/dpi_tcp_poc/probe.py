#!/usr/bin/env python3
"""TLS positive and negative control over the same observer and server."""
import json
import socket
import ssl
import sys

name = sys.argv[1]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
ctx.load_verify_locations('/certs/ca.crt')
ctx.load_cert_chain('/certs/client.crt', '/certs/client.key')
result = {'sni': name, 'outcome': 'error'}
try:
    with socket.create_connection(('server', 4433), timeout=5) as raw:
        with ctx.wrap_socket(raw, server_hostname=name) as tls:
            tls.settimeout(5)
            banner = b''
            while len(banner) < 12:
                part = tls.recv(12 - len(banner))
                if not part:
                    break
                banner += part
            if banner == b'ROGUE-TUN-1\n':
                result['outcome'] = 'success'
except (OSError, ssl.SSLError) as exc:
    result['error_type'] = type(exc).__name__
    if isinstance(exc, ssl.SSLCertVerificationError):
        result['verify_code'] = exc.verify_code
        result['verify_message'] = exc.verify_message
print(json.dumps(result))
