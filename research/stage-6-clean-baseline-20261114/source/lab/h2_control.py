"""Sequential HTTP/2 GETs for the local HTTPS control, using hyper-h2."""
import h2.config, h2.connection, h2.events
from h2_tunnel import flush

def client(sock):
    if sock.selected_alpn_protocol() != 'h2': raise ValueError('h2 not negotiated')
    conn=h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=True,header_encoding='utf-8'))
    conn.initiate_connection(); flush(sock,conn); return conn

def get(sock,conn,path):
    stream=conn.get_next_available_stream_id()
    headers=[(':method','GET'),(':scheme','https'),(':authority','localhost'),(':path',path)]
    conn.send_headers(stream,headers,end_stream=True); flush(sock,conn)
    body=bytearray(); status=None; done=False
    while not done:
        data=sock.recv(65536)
        if not data: raise EOFError('incomplete HTTP/2 response')
        for event in conn.receive_data(data):
            if isinstance(event,h2.events.ResponseReceived) and event.stream_id==stream: status=dict(event.headers).get(':status')
            elif isinstance(event,h2.events.DataReceived):
                if event.stream_id!=stream: raise ValueError('unexpected stream')
                body.extend(event.data)
                if len(body)>800000: raise ValueError('response too large')
                conn.acknowledge_received_data(event.flow_controlled_length,stream)
            elif isinstance(event,h2.events.StreamEnded) and event.stream_id==stream: done=True
            elif isinstance(event,(h2.events.StreamReset,h2.events.ConnectionTerminated)): raise ValueError('HTTP/2 reset')
        flush(sock,conn)
    if status!='200': raise ValueError('bad status')
    return bytes(body),sum(len(k)+len(v) for k,v in headers)

def serve(sock,bodies):
    conn=h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=False,header_encoding='utf-8'))
    conn.initiate_connection(); flush(sock,conn)
    pending=None
    while True:
        if pending:
            stream,body,offset=pending
            window=conn.local_flow_control_window(stream)
            while offset<len(body) and window>0:
                amount=min(window,conn.max_outbound_frame_size,len(body)-offset)
                end=offset+amount
                conn.send_data(stream,body[offset:end],end_stream=end==len(body)); offset=end
                window=conn.local_flow_control_window(stream) if offset<len(body) else 0
            flush(sock,conn)
            pending=(stream,body,offset) if offset<len(body) else None
        data=sock.recv(65536)
        if not data: return
        for event in conn.receive_data(data):
            if isinstance(event,h2.events.RequestReceived):
                headers=dict(event.headers)
                if pending or headers.get(':method')!='GET' or headers.get(':path') not in bodies: raise ValueError('invalid local control request')
                body=bodies[headers[':path']]
                conn.send_headers(event.stream_id,[(':status','200'),('content-length',str(len(body)))])
                pending=(event.stream_id,body,0)
            elif isinstance(event,(h2.events.StreamReset,h2.events.ConnectionTerminated)): return
        flush(sock,conn)
