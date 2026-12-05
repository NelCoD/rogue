#!/usr/bin/env python3
"""Check HTTPS with certificate and complete response validation."""
import http.client
import json
import socket
import ssl
import sys

result = {'outcome': 'error'}
ctx = ssl.create_default_context(cafile='/certs/ca.crt')
try:
    with socket.create_connection((sys.argv[1] if len(sys.argv)>1 else 'server', 4433), timeout=5) as raw:
        with ctx.wrap_socket(raw, server_hostname='web.local') as tls:
            tls.sendall(b'GET / HTTP/1.1\r\nHost: web.local\r\nConnection: close\r\n\r\n')
            response = http.client.HTTPResponse(tls)
            response.begin()
            body = response.read()
            if response.status == 200 and body == b'local HTTPS control\n':
                result['outcome'] = 'success'
except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
    result['error_type'] = type(exc).__name__
    if isinstance(exc, ssl.SSLCertVerificationError):
        result['verify_code'] = exc.verify_code
        result['verify_message'] = exc.verify_message
print(json.dumps(result))
