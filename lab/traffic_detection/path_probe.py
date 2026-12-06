"""Controlled HTTPS path diagnostics. Run only on the disposable Docker bridge."""
import http.client
import json
import socket
import socketserver
import ssl
import sys
import time

BODY = bytes(range(256)) * 1024
# The peer under test sees only an ordinary GET. Faults are injected server-side.
FAULTS = ('before_tls', 'before_headers', 'stall_16384', 'stall_32768', 'short_eof')
PLAN = ('pass', *(case for fault in FAULTS for case in (fault, 'pass')))
TIMEOUT = 1.0
PORT = 4433


def serve():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain('/cert/server.crt', '/cert/server.key')

    class Server(socketserver.ThreadingTCPServer):
        daemon_threads = True
        plan = iter(PLAN)

        def process_request(self, request, client_address):
            # Assign in accept order, before dispatching to a worker.
            super().process_request(request, next(self.plan))

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            case = self.client_address
            self.request.settimeout(4)
            if case == 'before_tls':
                time.sleep(2 * TIMEOUT)
                return
            with ctx.wrap_socket(self.request, server_side=True) as conn:
                with conn.makefile('rb') as stream:
                    if stream.readline(256) != b'GET /sample HTTP/1.1\r\n':
                        raise ValueError('unexpected request')
                    if stream.readline(256) != b'Host: rogue-server\r\n' or stream.readline(4) != b'\r\n':
                        raise ValueError('unexpected headers')
                if case == 'before_headers':
                    time.sleep(2 * TIMEOUT)
                    return
                conn.sendall(f'HTTP/1.1 200 OK\r\nContent-Length: {len(BODY)}\r\nConnection: close\r\n\r\n'.encode())
                if case == 'short_eof':
                    conn.sendall(BODY[:8192])
                elif case.startswith('stall_'):
                    conn.sendall(BODY[:int(case.split('_')[1])])
                    time.sleep(2 * TIMEOUT)
                else:
                    conn.sendall(BODY)

    with Server(('', PORT), Handler) as server:
        print('https ready', flush=True)
        server.serve_forever()


def measure(address, ctx):
    """Keep application bytes distinct from TLS bytes and observed IP lengths."""
    stage = 'connect'
    count = 0
    start = time.monotonic_ns()
    try:
        with socket.create_connection((address, PORT), timeout=TIMEOUT) as raw:
            stage = 'tls'
            with ctx.wrap_socket(raw, server_hostname='rogue-server') as conn:
                stage = 'request'
                conn.sendall(b'GET /sample HTTP/1.1\r\nHost: rogue-server\r\n\r\n')
                stage = 'headers'
                with http.client.HTTPResponse(conn) as response:
                    response.begin()
                    if response.status != 200 or response.length != len(BODY):
                        raise ValueError('unexpected control response')
                    stage = 'body'
                    while count < len(BODY):
                        chunk = response.read1(16384)
                        if not chunk:
                            raise EOFError
                        if chunk != BODY[count:count+len(chunk)]:
                            raise ValueError('corrupt control body')
                        count += len(chunk)
        outcome = 'complete'
    except TimeoutError:
        outcome = 'timeout'
    except (EOFError, http.client.IncompleteRead, http.client.RemoteDisconnected):
        outcome = 'early_eof'
    except (ssl.SSLError, OSError, http.client.HTTPException) as exc:
        outcome = type(exc).__name__
    return dict(stage=stage, outcome=outcome, verified_bytes=count, start_ns=start, end_ns=time.monotonic_ns())


def diagnose(row, before, after):
    """Report the observed failure stage, never a cause or VPN label."""
    if row['outcome'] == 'complete' and row['verified_bytes'] == len(BODY):
        return 'delivered'
    if not all(c and c['outcome'] == 'complete' and c['verified_bytes'] == len(BODY) for c in (before, after)):
        return 'inconclusive'
    if row['outcome'] == 'timeout':
        return {'connect': 'connect_timeout', 'tls': 'tls_timeout', 'request': 'request_timeout',
                'headers': 'headers_timeout', 'body': 'body_stall'}[row['stage']]
    if row['outcome'] == 'early_eof':
        return 'early_eof'
    return 'other_failure'


def check(rows):
    if len(rows) != len(PLAN):
        raise ValueError('missing HTTPS trials')
    expected = {'pass': ('delivered', len(BODY)), 'before_tls': ('tls_timeout', 0),
                'before_headers': ('headers_timeout', 0), 'stall_16384': ('body_stall', 16384),
                'stall_32768': ('body_stall', 32768), 'short_eof': ('early_eof', 8192)}
    for i, (case, row) in enumerate(zip(PLAN, rows)):
        label = diagnose(row, rows[i-1] if i else None, rows[i+1] if i+1 < len(rows) else None)
        if (label, row['verified_bytes']) != expected[case]:
            raise ValueError(f'HTTPS trial {i} ({case}) failed: {row}, {label}')
        row.update(injected=case, diagnosis=label)


if __name__ == '__main__':
    if sys.argv[1] == 'serve':
        serve()
    else:
        context = ssl.create_default_context(cafile='/peer/ca.crt')
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        print(json.dumps([measure(sys.argv[1], context) for _ in PLAN]))
