"""Local HTTPS origin for real application tests. Only the fixed test files exist."""
import hashlib
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import ssl
import sys
import threading

from workload import RIGHT, SERVER

WHEELS = ('h2-4.4.1-py3-none-any.whl', 'hpack-4.2.0-py3-none-any.whl',
          'hyperframe-6.1.0-py3-none-any.whl')
SIZE = 16384


def item(index):
    return hashlib.shake_256(f'lab-download-{index}'.encode()).digest(SIZE)


class Origin(ThreadingHTTPServer):
    request_queue_size = 256


def serve(role, parallel):
    expected = {'direct':RIGHT, 'tun':SERVER}[role]
    barrier = threading.Barrier(parallel, timeout=20) if parallel else None
    output = threading.Lock()
    files = {f'/item/{i}': item(i) for i in range(1,parallel+1)}
    if not parallel:
        files = {'/'+name:(Path('/wheels')/name).read_bytes() for name in WHEELS}
        files['/'] = ''.join(f'<a href="/{name}">{name}</a>\n' for name in WHEELS).encode()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def do_GET(self):
            if (self.client_address[0]!=expected or self.headers.get('Host')!='rogue-server:4433'
                    or self.path not in files):
                self.send_error(403)
                return
            if barrier:
                # Each outstanding request occupies a separate HTTP/1.1 socket.
                # Fail instead of claiming a peak from a concurrency limit alone.
                try:
                    barrier.wait()
                except threading.BrokenBarrierError:
                    self.send_error(503)
                    return
            body = files[self.path]
            self.send_response(200)
            self.send_header('Content-Type','text/html' if self.path=='/' else 'application/octet-stream')
            self.send_header('Content-Length',str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            with output:
                print(json.dumps(dict(path=self.path,bytes=len(body),route=role)),flush=True)

        def log_message(self,*args):
            pass

    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain('/certs/server.crt','/certs/server.key')
    ctx.set_alpn_protocols(['http/1.1'])
    with Origin(('0.0.0.0',4433),Handler) as srv:
        srv.socket=ctx.wrap_socket(srv.socket,server_side=True,do_handshake_on_connect=False)
        print('application origin ready',flush=True)
        srv.serve_forever()


if __name__=='__main__':
    serve(sys.argv[1],int(sys.argv[2]))
