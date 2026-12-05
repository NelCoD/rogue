#!/usr/bin/env python3
"""Small local HTTPS control; no network access outside the lab."""
import http.server
import json
import ssl


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'local HTTPS control\n'
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


server = http.server.HTTPServer(('0.0.0.0', 4433), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain('/certs/server.crt', '/certs/server.key')
server.socket = context.wrap_socket(server.socket, server_side=True)
print(json.dumps({'event': 'listening'}), flush=True)
server.serve_forever()
