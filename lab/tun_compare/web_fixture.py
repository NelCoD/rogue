"""OpenSSL-based HTTPS control, isolated on the TUN test link."""
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import socket
import ssl
import sys

PAYLOAD = b'x' * 262144


class Response(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def do_GET(self):
        if self.path != '/data' or self.headers.get('Host') != 'rogue-server:4433':
            self.send_error(400)
            return
        self.send_response(200)
        self.send_header('Content-Type', 'application/octet-stream')
        self.send_header('Content-Length', str(len(PAYLOAD)))
        self.end_headers()
        self.wfile.write(PAYLOAD)

    def log_message(self, *args):
        pass


def serve():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain('/certs/server.crt', '/certs/server.key')
    ctx.set_alpn_protocols(['http/1.1'])
    with HTTPServer(('0.0.0.0', 4433), Response) as server:
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        print('https ready', flush=True)
        server.serve_forever()


def fetch(address):
    ctx = ssl.create_default_context(cafile='/ca.crt')
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(['http/1.1'])
    conn = http.client.HTTPSConnection('rogue-server', port=4433, context=ctx, timeout=10)
    conn._create_connection = lambda _, timeout, source: socket.create_connection((address, 4433), timeout)
    try:
        conn.request('GET', '/data', headers={'Connection': 'close'})
        result = conn.getresponse()
        if result.status != 200 or result.version != 11 or result.read(len(PAYLOAD)+1) != PAYLOAD:
            raise ValueError('incorrect HTTPS response')
        print('HTTP/1.1', len(PAYLOAD))
    finally:
        conn.close()


if __name__ == '__main__':
    serve() if sys.argv[1] == 'serve' else fetch(sys.argv[1])
