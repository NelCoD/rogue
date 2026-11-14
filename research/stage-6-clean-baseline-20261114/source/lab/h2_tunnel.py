"""One authenticated, fixed-destination CONNECT stream per TLS connection."""
import contextlib, select, socket, ssl, time
import h2.config, h2.connection, h2.events, h2.exceptions

AUTHORITY = 'control:11000'

def flush(sock, conn):
    data = conn.data_to_send()
    if data:
        sock.sendall(data)

def setup(sock, client):
    if sock.selected_alpn_protocol() != 'h2':
        raise ValueError('HTTP/2 ALPN was not negotiated')
    conn = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=client, header_encoding='utf-8'))
    conn.initiate_connection()
    if client:
        conn.send_headers(1, [(':method', 'CONNECT'), (':authority', AUTHORITY)], end_stream=False)
    flush(sock, conn)
    return conn

def wait_headers(sock, conn, client, deadline=None):
    while True:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0: raise TimeoutError('CONNECT deadline')
            sock.settimeout(remaining)
        data = sock.recv(65536)
        if not data: raise EOFError('HTTP/2 headers missing')
        events = conn.receive_data(data)
        accepted = False
        for event in events:
            if client and isinstance(event, h2.events.ResponseReceived):
                if accepted or event.stream_id != 1 or dict(event.headers).get(':status') != '200': raise ValueError('CONNECT refused')
                accepted = True
            if not client and isinstance(event, h2.events.RequestReceived):
                headers = dict(event.headers)
                if accepted or event.stream_id != 1 or headers.get(':method') != 'CONNECT' or headers.get(':authority') != AUTHORITY:
                    raise ValueError('destination forbidden')
                accepted = True
            # Do not silently discard data, a reset, or a second stream that
            # arrived in the same read as CONNECT headers.
            if isinstance(event, (h2.events.DataReceived, h2.events.StreamEnded,
                                  h2.events.StreamReset, h2.events.ConnectionTerminated)):
                raise ValueError('unexpected event during CONNECT')
            if client and isinstance(event, h2.events.RequestReceived):
                raise ValueError('unexpected request during CONNECT')
        if accepted:
            if not client: conn.send_headers(1, [(':status', '200')], end_stream=False)
            flush(sock, conn)
            return
        flush(sock, conn)

def bridge(sock, local, conn, diagnostics=None):
    local_open = True
    remote_open = True
    sock.settimeout(5); local.settimeout(5)
    last = time.monotonic()
    while local_open or remote_open:
        if time.monotonic()-last > 5: raise TimeoutError('HTTP/2 idle')
        readable = [sock]
        blocked = local_open and conn.local_flow_control_window(1) <= 0
        if local_open and not blocked: readable.append(local)
        wait_start = time.monotonic_ns() if diagnostics is not None and blocked else None
        ready,_,_ = select.select(readable, [], [], .25)
        if wait_start is not None:
            diagnostics['flow_blocked_select_ns'] += time.monotonic_ns() - wait_start
            diagnostics['flow_blocked_selects'] += 1
        if sock.pending() and sock not in ready: ready.append(sock)
        if local in ready:
            amount = min(16384, conn.max_outbound_frame_size, conn.local_flow_control_window(1))
            data = local.recv(amount)
            if data:
                conn.send_data(1, data)
                if diagnostics is not None: diagnostics['local_data_bytes'] += len(data)
            else:
                local_open = False
                conn.end_stream(1)
            flush(sock, conn); last = time.monotonic()
        if sock in ready:
            try: data = sock.recv(65536)
            except ssl.SSLWantReadError: continue
            if not data: break
            for event in conn.receive_data(data):
                if isinstance(event, h2.events.DataReceived):
                    if event.stream_id != 1: raise ValueError('unexpected stream')
                    local.sendall(event.data)
                    if diagnostics is not None: diagnostics['remote_data_bytes'] += len(event.data)
                    conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                elif isinstance(event, h2.events.StreamEnded):
                    if event.stream_id != 1: raise ValueError('unexpected stream')
                    remote_open = False
                    with contextlib.suppress(OSError): local.shutdown(socket.SHUT_WR)
                elif isinstance(event, (h2.events.StreamReset, h2.events.ConnectionTerminated)):
                    raise ConnectionError('HTTP/2 stream reset')
                elif isinstance(event, h2.events.RequestReceived):
                    raise ValueError('additional streams not supported')
            flush(sock, conn); last = time.monotonic()
