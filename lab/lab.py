import hashlib, collections, contextlib, datetime, http.server, json, os, random, select, shutil, socket, ssl, sys, threading, time, urllib.request, urllib.error
from pathlib import Path
import h2_tunnel
import h2_control
import dpi_scenarios
import experiment_transaction
import h2.exceptions
import importlib.metadata
import ipaddress
import workload_contract
from workload_contract import BODIES, REQUEST_TEMPLATE
from tunnel_tls import server_context, tunnel_client_context
from tls_identity_observer import ClientCertificateObserver
from client_hello_window import ClientHelloWindow

def _network_prefix():
    prefix = os.environ.get("LAB_NET_PREFIX", "172.29")
    try:
        network = ipaddress.ip_network(prefix + ".0.0/16")
        private = (ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("172.16.0.0/12"), ipaddress.ip_network("192.168.0.0/16"))
        if not any(network.subnet_of(block) for block in private): raise ValueError()
    except ValueError:
        raise ValueError("LAB_NET_PREFIX must be an RFC1918 IPv4 /16 prefix") from None
    return prefix

NET_PREFIX = _network_prefix()
DASHBOARD_PORT = int(os.environ.get("LAB_DASHBOARD_PORT", "8765"))
if not 1 <= DASHBOARD_PORT <= 65535: raise ValueError("invalid LAB_DASHBOARD_PORT")
def addr(suffix): return NET_PREFIX + "." + suffix

def _host_octet(name):
    value = int(os.environ.get(name, '3'))
    if not 2 <= value <= 254: raise ValueError('invalid '+name)
    return value

PRIMARY_RELAY = addr('143.' + str(_host_octet('LAB_PRIMARY_RELAY_HOST')))
PRIMARY_EXIT = addr('144.' + str(_host_octet('LAB_PRIMARY_EXIT_HOST')))

HOST='0.0.0.0'
RULE_VERSION='lab-rules-v4'
# Fixed, predeclared exploratory thresholds; no fitting to session outcomes.
RULES={'alpn_no_http11': {'phase':'ClientHello', 'parameter':'http/1.1 absent'},
       'hello_over_1024': {'phase':'ClientHello', 'parameter':'first TLS record > 1024 bytes'},
       'duration_ge_1000ms': {'phase':'connection end', 'parameter':'duration >= 1000 ms'},
       'up_ge_4096': {'phase':'connection end', 'parameter':'client-to-server TCP bytes >= 4096'}}
DEFAULT={'mode':'pass','blocked':addr('143.3'),'allow':[addr('143.3')],'delay_ms':0}

def readjson(path, default):
    try:
        with open(path) as f: return json.load(f)
    except (OSError,ValueError): return default

def writejson(path, data):
    tmp=str(path)+'.tmp.'+str(os.getpid())+'.'+str(threading.get_ident())
    with open(tmp,'w') as f: json.dump(data,f,ensure_ascii=False)
    os.replace(tmp,path)

def heartbeat(role):
    while True:
        try:
            rss=None
            for line in Path('/proc/self/status').read_text().splitlines():
                if line.startswith('VmRSS:'): rss=int(line.split()[1])*1024
            t=os.times()
            writejson('/health/'+role+'.json',{'time':time.time(),'cpu_seconds':round(t.user+t.system,3),'rss_bytes':rss,'processes':1})
        except OSError: pass
        time.sleep(2)

def exact(s,n):
    b=b''
    while len(b)<n:
        x=s.recv(n-len(b))
        if not x: raise EOFError('connection closed')
        b+=x
    return b

def listener(port):
    s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind((HOST,port)); s.listen(64); return s

connection_slots=threading.BoundedSemaphore(64)

def listen(s, handler):
    while True:
        c,_=s.accept()
        if not connection_slots.acquire(blocking=False):
            c.close(); continue
        try: threading.Thread(target=guard_limited,args=(handler,c),daemon=True).start()
        except BaseException:
            connection_slots.release(); c.close(); raise

def guard_limited(fn,c):
    try: guard(fn,c)
    finally: connection_slots.release()

def guard(fn,c):
    try:
        c.settimeout(5); fn(c)
    except (OSError,EOFError,ValueError,ssl.SSLError,h2.exceptions.H2Error): pass
    finally:
        with contextlib.suppress(OSError): c.close()

def connect(host,port): return socket.create_connection((host,port),timeout=3)

def pump(a,b,counts=None,delay=0,pace=False,observation=None,low_latency=False,uplink_observer=None):
    counts=counts if counts is not None else [0,0]
    if low_latency:
        for sock in (a,b): sock.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
    a.setblocking(False); b.setblocking(False); active={a:b,b:a}; start=time.monotonic(); last=start; failed=False
    # Only the optional XHTTP relay and observer must survive gaps between trials.
    idle_limit = 60 if low_latency and os.environ.get('LAB_XHTTP_REUSE') == '1' else 5
    while active and time.monotonic()-last<idle_limit:
        ready,_,_=select.select(list(active),[],[],0.25)
        ready=list(set(ready+[x for x in active if isinstance(x,ssl.SSLSocket) and x.pending()]))
        for src in ready:
            dst=active[src]
            try: data=src.recv(65536)
            except (BlockingIOError,InterruptedError,ssl.SSLWantReadError,ssl.SSLWantWriteError): continue
            except OSError: failed=True; data=b''
            if not data:
                del active[src]
                with contextlib.suppress(OSError): dst.shutdown(socket.SHUT_WR)
                continue
            last=time.monotonic(); counts[0 if src is a else 1]+=len(data)
            if uplink_observer is not None and src is a:
                uplink_observer.feed(data)
                if uplink_observer.done: uplink_observer=None
            if delay: time.sleep(delay)
            dst.setblocking(True); dst.settimeout(5)
            try:
                if pace and src is a:
                    for offset in range(0,len(data),32):
                        dst.sendall(data[offset:offset+32]); time.sleep(.001)
                else: dst.sendall(data)
            finally: dst.setblocking(False)
    if observation is not None: observation['complete']=not active and not failed
    return counts

# None means incomplete or malformed, [] means a valid hello without ALPN.
def tls_hello_metadata(handshake):
    # Only metadata visible in ClientHello. Invalid/incomplete input remains unknown.
    try:
        if len(handshake)<4 or handshake[0]!=1 or int.from_bytes(handshake[1:4],'big')!=len(handshake)-4: return None
        body=handshake[4:]; p=0
        def take(n):
            nonlocal p
            if n<0 or p+n>len(body): raise ValueError('truncated')
            v=body[p:p+n]; p+=n
            return v
        def num(n): return int.from_bytes(take(n),'big')
        version=take(2); take(32); take(num(1)); suites_len=num(2)
        if suites_len<2 or suites_len%2: return None
        suites=take(suites_len); compression=num(1)
        if not compression: return None
        take(compression)
        alpn=[]; sni=None; extension_types=[]; groups=b''; points=b''; ech=False
        if p<len(body):
            extensions=num(2)
            if p+extensions!=len(body): return None
            end=p+extensions; seen=set()
            while p<end:
                typ=num(2); n=num(2); ext=take(n)
                if typ in seen: return None
                seen.add(typ); extension_types.append(typ)
                if typ==0:
                    if len(ext)<2 or int.from_bytes(ext[:2],'big')!=len(ext)-2: return None
                    q=2; names=set()
                    while q<len(ext):
                        if q+3>len(ext): return None
                        kind=ext[q]; size=int.from_bytes(ext[q+1:q+3],'big'); q+=3
                        if not size or q+size>len(ext) or kind in names: return None
                        names.add(kind)
                        if kind==0:
                            sni=ext[q:q+size].decode('ascii').lower()
                            if not valid_server_name(sni): return None
                        q+=size
                elif typ==16:
                    if len(ext)<3 or int.from_bytes(ext[:2],'big')!=len(ext)-2: return None
                    q=2
                    while q<len(ext):
                        size=ext[q]; q+=1
                        if not size or q+size>len(ext): return None
                        alpn.append(ext[q:q+size].decode('ascii')); q+=size
                elif typ==10:
                    if len(ext)<2 or int.from_bytes(ext[:2],'big')!=len(ext)-2 or (len(ext)-2)%2: return None
                    groups=ext[2:]
                elif typ==11:
                    if not ext or ext[0]!=len(ext)-1: return None
                    points=ext[1:]
                elif typ==0xfe0d: ech=True
        # A lab-specific structural fingerprint, not JA3/JA4. Length prefixes
        # avoid ambiguity and preserve order and GREASE values.
        ext_bytes=b''.join(x.to_bytes(2,'big') for x in extension_types)
        fields=(version,suites,ext_bytes,groups,points)
        encoded=b''.join(len(x).to_bytes(4,'big')+x for x in fields)
        return {'alpn':alpn,'sni':sni,'ech_extension':ech,'fingerprint':hashlib.sha256(encoded).hexdigest()}
    except (ValueError,UnicodeError): return None

def valid_server_name(name):
    if not isinstance(name,str) or len(name)>253 or not name: return False
    labels=name.split('.')
    return all(0<len(label)<=63 and label[0]!='-' and label[-1]!='-' and all(c in 'abcdefghijklmnopqrstuvwxyz0123456789-' for c in label) for label in labels)

def tls_hello_alpn(handshake):
    metadata=tls_hello_metadata(handshake)
    return None if metadata is None else metadata['alpn']

MAX_HELLO=65536
HELLO_TIMEOUT=3

def read_hello(c, include_metadata=False):
    # An absolute deadline prevents slow senders from extending the wait indefinitely.
    deadline=time.monotonic()+HELLO_TIMEOUT; wire=bytearray(); handshake=bytearray(); first_size=None
    def read(n):
        data=bytearray()
        while len(data)<n:
            remaining=deadline-time.monotonic()
            if remaining<=0: raise TimeoutError('ClientHello deadline')
            c.settimeout(remaining); chunk=c.recv(n-len(data))
            if not chunk: raise EOFError('incomplete ClientHello')
            data.extend(chunk)
        return bytes(data)
    while True:
        head=read(5); size=int.from_bytes(head[3:5],'big')
        if head[0]!=22 or head[1]!=3 or not size or size>18432 or len(wire)+5+size>MAX_HELLO: raise ValueError('invalid TLS record')
        if first_size is None: first_size=5+size
        payload=read(size); wire.extend(head); wire.extend(payload); handshake.extend(payload)
        if len(handshake)>=4:
            total=4+int.from_bytes(handshake[1:4],'big')
            if handshake[0]!=1 or total>MAX_HELLO: raise ValueError('invalid ClientHello')
            if len(handshake)>=total:
                metadata=tls_hello_metadata(bytes(handshake[:total]))
                return bytes(wire),(metadata if include_metadata else None if metadata is None else metadata['alpn']),first_size

def evaluate_rules(alpn, first_size, duration_ms, up_bytes, complete):
    return {'alpn_no_http11': None if alpn is None else 'http/1.1' not in alpn,
            'hello_over_1024': None if first_size is None else first_size>1024,
            'duration_ge_1000ms': duration_ms>=1000 if complete else None,
            'up_ge_4096': up_bytes>=4096 if complete else None}

def diagnostic_alpn(alpn):
    # ALPN is peer-controlled metadata; never persist arbitrary strings from it.
    if alpn is None: return None
    return [value if value in ('h2','http/1.1') else '<other>' for value in alpn]

event_lock=threading.Lock()
def append_event(record):
    with event_lock:
        path=Path('/dpi/events-5.jsonl')
        if path.exists() and path.stat().st_size>1000000:
            os.replace(path,path.with_name('events.5.'+str(time.time_ns())+'.jsonl'))
            for old in sorted(path.parent.glob('events.5.*.jsonl'),reverse=True)[5:]: old.unlink()
        with path.open('a') as f: f.write(json.dumps(record)+'\n')

mapping_lock=threading.Lock()
def record_mapping(c, upstream):
    item={'time':time.time(),'in_ip':c.getpeername()[0],'in_port':c.getpeername()[1],'client_port':c.getsockname()[1],'out_port':upstream.getsockname()[1],'dpi_port':upstream.getpeername()[1]}
    with mapping_lock:
        path=Path('/client/connections-5.jsonl')
        if path.exists() and path.stat().st_size>1000000:
            os.replace(path,path.with_name('connections.5.'+str(time.time_ns())+'.jsonl'))
            for old in sorted(path.parent.glob('connections.5.*.jsonl'),reverse=True)[5:]: old.unlink()
        with path.open('a') as f: f.write(json.dumps(item)+'\n')


client_hello_window=ClientHelloWindow()

def dpi_handler(port):
    def handler(c):
        began=time.time(); started=time.monotonic(); first_size=None; source_ip,source_port=c.getpeername()[:2]; cfg=readjson('/dpi/config.json',DEFAULT); mode=cfg.get('mode','pass'); counts=[0,0]; action='pass'; reason=''; alpn=None; metadata=None; observation={}
        identity_observer=None
        hello_group={'count':None, 'status':'unavailable_hello'}
        target=addr('146.3') if port==8002 else PRIMARY_RELAY; upstream_port=9001 if port==8001 else 9000
        try:
            first,metadata,first_size=read_hello(c,include_metadata=True); counts[0]+=len(first)
            alpn=None if metadata is None else metadata['alpn']
            hello_group=client_hello_window.observe(source_ip,port,metadata)
            if metadata is not None:
                identity_observer=ClientCertificateObserver()
                identity_observer.feed(first)
            match=alpn is not None and 'http/1.1' not in alpn
            if mode=='block_address' and target==cfg.get('blocked'): action='blocked'; reason='destination rule'
            elif mode=='allowlist' and target not in cfg.get('allow',[]): action='blocked'; reason='allowlist rule'
            elif mode=='fingerprint_block' and match: action='blocked'; reason='ALPN rule'
            elif mode=='sni_block' and metadata is not None and sni_matches(metadata['sni'],cfg.get('blocked_sni',[])): action='blocked'; reason='SNI rule'
            elif mode=='sni_blackhole' and metadata is not None and sni_matches(metadata['sni'],cfg.get('blocked_sni',[])):
                action='blackhole'; reason='SNI blackhole rule'
                time.sleep(max(0,min(int(cfg.get('blackhole_ms',2000)),5000))/1000)
            elif mode=='tls_fingerprint_block' and metadata is not None and metadata['fingerprint'] in cfg.get('blocked_fingerprints',[]): action='blocked'; reason='TLS structural fingerprint rule'
            elif mode=='hello_size_block' and first_size>int(cfg.get('max_hello_bytes',1024)): action='blocked'; reason='TLS record size rule'
            elif mode=='reset': action='blocked'; reason='forced disconnect'
            if action=='pass':
                with connect(target,upstream_port) as upstream:
                    delay=max(0,min(int(cfg.get('delay_ms',0)),2000))/1000
                    if delay: time.sleep(delay)
                    upstream.sendall(first); pump(c,upstream,counts,delay,observation=observation,low_latency=True,uplink_observer=identity_observer)
        except (OSError,EOFError,ValueError,ssl.SSLError):
            if action=='pass': action='error'; reason='connection or timeout'
        finally:
            duration_ms=round((time.monotonic()-started)*1000,2)
            complete=action=='pass' and observation.get('complete',False)
            rules=evaluate_rules(alpn,first_size,duration_ms,counts[0],complete)
            record={'time':began,'source_port':source_port,'listen_port':port,'duration_ms':duration_ms,'destination':target+':'+str(upstream_port),'mode':mode,'rule_version':RULE_VERSION,'rules':rules,'first_record_bytes':first_size,'alpn':diagnostic_alpn(alpn),'sni_present':None if metadata is None else metadata['sni'] is not None,'ech_extension':None if metadata is None else metadata['ech_extension'],'tls_fingerprint':None if metadata is None else metadata['fingerprint'],'matched':None if alpn is None else 'http/1.1' not in alpn,'action':action,'reason':reason,'up_bytes':counts[0],'down_bytes':counts[1]}
            record['plaintext_client_certificate_visible']=identity_observer.visible if identity_observer is not None else None
            record['client_hello_group_60s']=hello_group
            try:
                if reason: writejson('/dpi/last_error.json',{'time':began,'reason':reason})
                append_event(record)
            except OSError: pass
    return handler

def relay_handler(port, backup=False):
    def handler(c):
        target=((addr('147.3') if backup else PRIMARY_EXIT),10000) if port==9000 else (addr('144.4'),10443)
        with connect(*target) as other: pump(c,other,low_latency=True)
    return handler

def h2_bridge(secured, local, conn, role):
    # Optional local-only aggregate timing; neither payload nor workload labels
    # are sent to the observer. Disabled for normal comparison runs.
    diagnostics = None
    if os.environ.get('LAB_H2_DIAGNOSTICS') == '1':
        diagnostics = {'role':role, 'flow_blocked_select_ns':0,
                       'flow_blocked_selects':0, 'local_data_bytes':0,
                       'remote_data_bytes':0}
        started = time.monotonic_ns()
    try:
        h2_tunnel.bridge(secured, local, conn, diagnostics)
    finally:
        if diagnostics is not None:
            diagnostics['bridge_elapsed_ns'] = time.monotonic_ns()-started
            print('H2_DIAGNOSTIC '+json.dumps(diagnostics), file=sys.stderr, flush=True)

def failure_category(exc):
    if isinstance(exc, ssl.SSLCertVerificationError): return 'server authentication failed'
    if isinstance(exc, ssl.SSLError):
        reason=(getattr(exc,'reason',None) or '').upper()
        if any(word in reason for word in ('CERTIFICATE','UNKNOWN_CA','ACCESS_DENIED','BAD_CERT')):
            return 'TLS authentication failed'
        return 'TLS or network failure'
    if isinstance(exc, (OSError, EOFError)): return 'network unavailable or timeout'
    return 'tunnel protocol failure'

def client_socks(c):
    if exact(c,2)!=b'\x05\x01' or exact(c,1)!=b'\x00': return
    c.sendall(b'\x05\x00'); head=exact(c,4)
    if head[:3]!=b'\x05\x01\x00': return
    if head[3]==1: host=socket.inet_ntoa(exact(c,4))
    elif head[3]==3: host=exact(c,exact(c,1)[0]).decode('ascii')
    else: return
    port=int.from_bytes(exact(c,2),'big')
    if host not in ('control',addr('145.3')) or port!=11000:
        c.sendall(b'\x05\x02\x00\x01'+b'\x00'*6); return
    config=readjson('/client/config.json',{})
    try:
        ctx=tunnel_client_context()
    except (OSError,ssl.SSLError):
        with contextlib.suppress(OSError): writejson('/client/last_path_error.json',{'time':time.time(),'path':None,'reason':'TLS credentials or configuration error'})
        with contextlib.suppress(OSError): c.sendall(b'\x05\x01\x00\x01'+b'\x00'*6)
        return
    variant=config.get('transport'); use_h2=variant in ('h2','h2-failover')
    if use_h2: ctx.set_alpn_protocols(['h2'])
    if variant=='h2-failover':
        # One bounded attempt per route. No application bytes are read until a
        # verified server has accepted CONNECT; nothing is replayed afterwards.
        for path,port in (('primary',8000),('backup',8002)):
            secured=None
            try:
                deadline=time.monotonic()+3
                raw=connect(addr('142.3'),port)
                try:
                    raw.settimeout(max(.001,deadline-time.monotonic()))
                    secured=ctx.wrap_socket(raw,server_hostname='localhost')
                except BaseException:
                    raw.close(); raise
                secured.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
                h2conn=h2_tunnel.setup(secured,True); h2_tunnel.wait_headers(secured,h2conn,True,deadline)
            except (OSError,ssl.SSLError,ValueError,EOFError,h2.exceptions.H2Error) as exc:
                if secured is not None: secured.close()
                category=failure_category(exc)
                with contextlib.suppress(OSError): writejson('/client/last_path_error.json',{'time':time.time(),'path':path,'reason':category})
                # Certificate and protocol errors must not be hidden by another route.
                if category in ('server authentication failed','TLS authentication failed','tunnel protocol failure'): break
                continue
            try:
                with secured:
                    with contextlib.suppress(OSError): record_mapping(c,secured)
                    with contextlib.suppress(OSError): writejson('/client/last_path.json',{'time':time.time(),'path':path,'status':'authenticated CONNECT'})
                    c.sendall(b'\x05\x00\x00\x01'+b'\x00'*6)
                    h2_bridge(secured,c,h2conn,'client')
            except (OSError,ssl.SSLError,ValueError,EOFError,h2.exceptions.H2Error): pass
            return
        with contextlib.suppress(OSError): c.sendall(b'\x05\x01\x00\x01'+b'\x00'*6)
        return
    replied=False
    try:
        with connect(addr('142.3'),8000) as raw:
            with contextlib.suppress(OSError): record_mapping(c,raw)
            with ctx.wrap_socket(raw,server_hostname='localhost') as secured:
                if use_h2:
                    secured.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
                    h2conn=h2_tunnel.setup(secured,True); h2_tunnel.wait_headers(secured,h2conn,True)
                    c.sendall(b'\x05\x00\x00\x01'+b'\x00'*6); replied=True; h2_bridge(secured,c,h2conn,'client')
                else:
                    c.sendall(b'\x05\x00\x00\x01'+b'\x00'*6); replied=True; pump(c,secured,pace=config.get('transport')=='paced')
    except (OSError,ssl.SSLError,ValueError,EOFError,h2.exceptions.H2Error):
        if not replied:
            with contextlib.suppress(OSError): c.sendall(b'\x05\x01\x00\x01'+b'\x00'*6)

def forward_handler(target):
    def handler(c):
        with connect(*target) as s:
            with contextlib.suppress(OSError): record_mapping(c,s)
            pump(c,s)
    return handler

def exit_handler(ctx):
    def handler(c):
        with ctx.wrap_socket(c,server_side=True) as secured:
            # A short first response must not wait for an ACK of TLS 1.3 tickets.
            secured.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
            with connect(addr('145.3'),11000) as dst:
                if secured.selected_alpn_protocol()=='h2':
                    h2conn=h2_tunnel.setup(secured,False); h2_tunnel.wait_headers(secured,h2conn,False); h2_bridge(secured,dst,h2conn,'exit')
                else: pump(secured,dst)
    return handler

# Experiment adapters can extend the load table for a single probe process.
LOADS = workload_contract.LOADS.copy()

def http_reply(c):
    # A bounded, sequential HTTP/1.1 connection; no request pipelining or user content.
    c.settimeout(4); pending=b''
    for _ in range(8):
        while b'\r\n\r\n' not in pending and len(pending)<8192:
            part=c.recv(2048)
            if not part: return
            pending+=part
        if b'\r\n\r\n' not in pending: return
        request,pending=pending.split(b'\r\n\r\n',1)
        line=request.split(b'\r\n',1)[0].split()
        if len(line)!=3 or line[0]!=b'GET': return
        try: body=BODIES[line[1].decode('ascii')]
        except (KeyError,UnicodeError): return
        close=b'connection: close' in request.lower()
        c.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: '+str(len(body)).encode()+b'\r\nConnection: '+(b'close' if close else b'keep-alive')+b'\r\n\r\n'+body)
        if close: return

def https_handler(ctx):
    def handler(c):
        with ctx.wrap_socket(c,server_side=True) as secured:
            if secured.selected_alpn_protocol()=='h2': h2_control.serve(secured,BODIES)
            else: http_reply(secured)
    return handler

def launch(s,handler): threading.Thread(target=listen,args=(s,handler),daemon=True).start()

def events():
    try:
        result=[]
        for path in sorted(Path('/dpi').glob('events.*.jsonl'))+[Path('/dpi/events.jsonl'),Path('/dpi/events-h2.jsonl'),Path('/dpi/events-5.jsonl')]:
            try:
                with path.open() as f: result.extend(json.loads(x) for x in f if x.strip())
            except FileNotFoundError: continue
        return result
    except (OSError,ValueError): return []

def sni_matches(sni, blocked_names):
    return sni is not None and any(sni==name or sni.endswith('.'+name) for name in blocked_names)

def setmode(mode, delay=0, blocked=addr('143.3'), allow=None, max_hello_bytes=1024, blocked_sni=None, blocked_fingerprints=None, blackhole_ms=2000):
    if mode not in ('pass','block_address','allowlist','fingerprint_observe','fingerprint_block','hello_size_block','sni_block','sni_blackhole','tls_fingerprint_block','delay','reset'): raise ValueError('invalid mode')
    if blocked_sni is None: blocked_sni=[]
    if blocked_fingerprints is None: blocked_fingerprints=[]
    if not isinstance(blocked_sni,list) or len(blocked_sni)>100 or any(not isinstance(n,str) or not valid_server_name(n.lower()) for n in blocked_sni): raise ValueError('invalid blocked SNI names')
    if not isinstance(blocked_fingerprints,list) or len(blocked_fingerprints)>100 or any(not isinstance(h,str) or len(h)!=64 or any(c not in '0123456789abcdef' for c in h) for h in blocked_fingerprints): raise ValueError('invalid TLS fingerprints')
    cfg={'blackhole_ms':min(max(int(blackhole_ms),0),5000),'blocked_sni':[n.lower() for n in blocked_sni],'blocked_fingerprints':blocked_fingerprints,'mode':mode,'blocked':blocked,'allow':[addr('143.3')] if allow is None else allow,'delay_ms':min(max(int(delay),0),2000),'max_hello_bytes':min(max(int(max_hello_bytes),5),18437),'rule_version':RULE_VERSION}
    writejson('/dpi/config.json',cfg); return cfg

def request(kind,variant='baseline',load='legacy'):
    started=time.monotonic(); began=time.time(); s=None
    spec=LOADS.get(load, {'path':'/','requests':1,'pause_seconds':0})
    result={'kind':kind,'variant':variant,'load':load,'outcome':'error','latency_ms':None,'connect_ms':None,'first_verified_ms':None,'useful_down':0,'useful_up':0,'attempts':[]}
    try:
        if kind=='vpn':
            writejson('/client/config.json',{'transport':variant})
            s=connect(addr('141.3'),1080); result['_port']=s.getsockname()[1]; s.settimeout(8)
            s.sendall(b'\x05\x01\x00'); assert exact(s,2)==b'\x05\x00'
            s.sendall(b'\x05\x01\x00\x03\x07control'+(11000).to_bytes(2,'big'))
            answer=exact(s,10)
            if answer[1]!=0: raise ConnectionError('tunnel unavailable')
        else:
            ctx=ssl.create_default_context(cafile='/ca.crt')
            if kind=='https': ctx.set_alpn_protocols(['http/1.1'])
            if kind=='https_h2': ctx.set_alpn_protocols(['h2'])
            s=connect(addr('141.3'),1081); result['_port']=s.getsockname()[1]; s=ctx.wrap_socket(s,server_hostname='localhost'); s.settimeout(8)
        result['connect_ms']=round((time.monotonic()-started)*1000,2)
        with s:
            h2conn=h2_control.client(s) if kind=='https_h2' else None
            pending=b''
            for i in range(spec['requests']):
                if i and spec['pause_seconds']: time.sleep(spec['pause_seconds'])
                attempt={'outcome':'error','latency_ms':None}; result['attempts'].append(attempt); t=time.monotonic()
                if h2conn is not None:
                    body,logical_up=h2_control.get(s,h2conn,spec['path'])
                    if body!=BODIES[spec['path']]: raise ValueError('incorrect response body')
                    if result['first_verified_ms'] is None: result['first_verified_ms']=(time.monotonic()-started)*1000
                    result['useful_up']+=logical_up; result['useful_down']+=len(body)
                    attempt.update(outcome='success',latency_ms=round((time.monotonic()-t)*1000,2))
                    continue
                close=i==spec['requests']-1
                query=REQUEST_TEMPLATE.format(path=spec['path'], connection='close' if close else 'keep-alive').encode()
                s.sendall(query)
                while b'\r\n\r\n' not in pending:
                    part=s.recv(65536)
                    if not part: raise EOFError('incomplete header')
                    pending+=part
                    if b'\r\n\r\n' not in pending and len(pending)>8192: raise ValueError('header too large')
                header,pending=pending.split(b'\r\n\r\n',1)
                if not header.startswith(b'HTTP/1.1 200'): raise ValueError('incorrect response')
                length=int(next(x.split(b':',1)[1] for x in header.split(b'\r\n') if x.lower().startswith(b'content-length:')))
                expected=BODIES[spec['path']]
                if length!=len(expected): raise ValueError('incorrect length')
                while len(pending)<length:
                    part=s.recv(min(65536,length-len(pending)))
                    if not part: raise EOFError('incomplete body')
                    pending+=part
                body,pending=pending[:length],pending[length:]
                if body!=expected: raise ValueError('incorrect response body')
                if result['first_verified_ms'] is None: result['first_verified_ms']=(time.monotonic()-started)*1000
                result['useful_up']+=len(query); result['useful_down']+=len(body)
                attempt.update(outcome='success',latency_ms=round((time.monotonic()-t)*1000,2))
        result.update(outcome='success',latency_ms=round((time.monotonic()-started)*1000,2))
    except (OSError,ValueError,AssertionError,ssl.SSLError,EOFError,StopIteration,h2.exceptions.H2Error) as e:
        result['reason']='timeout' if isinstance(e,TimeoutError) else 'connection or authentication failure'
    finally:
        if s is not None:
            with contextlib.suppress(OSError): s.close()
    result['session_duration_ms']=round((time.monotonic()-started)*1000,2)
    result['_began']=began
    return result

def correlate_observation(mappings, observations, port, kind, began, ended):
    """Only join records when both the connection mapping and event are unique."""
    candidates=[x for x in mappings if x.get('in_ip')==addr('141.2') and x.get('in_port')==port
                and x.get('client_port')==(1080 if kind=='vpn' else 1081)
                and isinstance(x.get('time'),(int,float)) and began<=x['time']<=ended]
    if not candidates: return 'missing_mapping',None
    if len(candidates)!=1: return 'ambiguous_mapping',None
    mapping=candidates[0]
    matches=[e for e in observations if e.get('source_port')==mapping.get('out_port')
             and e.get('listen_port')==mapping.get('dpi_port')
             and isinstance(e.get('time'),(int,float)) and began<=e['time']<=ended]
    if not matches: return 'missing_event',None
    if len(matches)!=1: return 'ambiguous_event',None
    return 'matched',matches[0]

def measured(kind,variant,load='legacy'):
    r=request(kind,variant,load); ended=time.time(); port=r.pop('_port',None); began=r.pop('_began')
    r['application_outcome']=r['outcome']
    if variant=='h2-failover' and r['outcome']!='success':
        r['observer_status']='failed_failover_not_correlated'; return r
    limit=time.monotonic()+7; status='missing_mapping'
    while port is not None and time.monotonic()<limit:
        try:
            mappings=[]
            for path in sorted(Path('/client').glob('connections.*.jsonl'))+[Path('/client/connections.jsonl'),Path('/client/connections-h2.jsonl'),Path('/client/connections-5.jsonl')]:
                try:
                    with path.open() as f: mappings.extend(json.loads(line) for line in f if line.strip())
                except FileNotFoundError: continue
            status,e=correlate_observation(mappings,events(),port,kind,began,ended)
        except (OSError,ValueError): pass
        if status=='matched':
            r['observer']=e
            if kind=='vpn': r['path']='backup' if e['listen_port']==8002 else 'primary'
            if e['action'] in ('blocked','blackhole'):
                r['outcome']='blocked'; r['reason']=e['reason']
                if r['attempts'] and r['attempts'][-1]['outcome']=='error': r['attempts'][-1]['outcome']='blocked'
            break
        if status.startswith('ambiguous_'): break
        time.sleep(.05)
    r['observer_status']=status
    return r

def auth_probe():
    ctx=ssl.create_default_context(cafile='/ca.crt'); response=b''; handshake=False
    try:
        with ctx.wrap_socket(connect(addr('141.3'),1082),server_hostname='localhost') as s:
            handshake=True; s.settimeout(4); s.sendall(b'GET / HTTP/1.1\r\nHost: localhost\r\n\r\n'); response=s.recv(1024)
    except (OSError,ssl.SSLError): pass
    return {'authenticated':False,'access_granted':response.startswith(b'HTTP/1.1 200'),'server_responded':handshake or bool(response),'note':'Handshake or request rejected without client certificate; no credentials sent.'}

def restricted_destination():
    try:
        with connect(addr('141.3'),1080) as s:
            s.sendall(b'\x05\x01\x00'); exact(s,2)
            s.sendall(b'\x05\x01\x00\x01'+socket.inet_aton('1.1.1.1')+(80).to_bytes(2,'big'))
            return {'rejected':exact(s,10)[1]==2}
    except (OSError,EOFError): return {'rejected':False}

def bad_server_name():
    ctx=ssl.create_default_context(cafile='/ca.crt')
    try:
        with ctx.wrap_socket(connect(addr('141.3'),1082),server_hostname='wrong.invalid'): pass
    except ssl.SSLCertVerificationError: return {'rejected':True}
    except (OSError,ssl.SSLError): pass
    return {'rejected':False}

def bypass():
    checks={}
    for name,ip,port in [('dpi',addr('142.3'),8000),('dpi_backup',addr('142.3'),8002),('relay',addr('143.3'),9000),('relay_backup',addr('146.3'),9000),('exit',addr('144.3'),10000),('exit_backup',addr('147.3'),10000),('control',addr('145.3'),11000)]:
        try:
            with socket.create_connection((ip,port),timeout=1): checks[name]='reachable'
        except OSError: checks[name]='unreachable'
    return checks

def percentile(vals,p):
    if len(vals)<2: return None
    a=sorted(vals); return round(a[min(len(a)-1, max(0, int((len(a)-1)*p+0.5)))],2)

def summarize(rows):
    result={}
    for kind,variant in [('vpn','baseline'),('vpn','h2'),('vpn','paced'),('https','baseline'),('https_h2','baseline'),('https_no_alpn','baseline')]:
        for load in LOADS:
            part=[r for r in rows if (r['kind'],r['variant'],r['load'])==(kind,variant,load)]
            if not part: continue
            attempts=[a for r in part for a in r['attempts']]
            lat=[r['latency_ms'] for r in part if r['latency_ms'] is not None]
            observed=[r['observer'] for r in part if 'observer' in r]
            req_lat=[a['latency_ms'] for a in attempts if a['latency_ms'] is not None]
            conn_lat=[r['connect_ms'] for r in part if r.get('connect_ms') is not None]
            session_lat=[r['session_duration_ms'] for r in part if r.get('session_duration_ms') is not None]
            duration=sum(o['duration_ms'] for o in observed)/1000
            successes=[r for r in part if r['outcome']=='success']
            elapsed=sum(r['latency_ms'] for r in successes)/1000
            result[kind+'/'+variant+'/'+load]={
              'sessions':len(part),'planned_attempts':len(part)*LOADS[load]['requests'],'attempts':len(attempts),
              'attempt_success':sum(a['outcome']=='success' for a in attempts),'attempt_blocked':sum(a['outcome']=='blocked' for a in attempts),'attempt_errors':sum(a['outcome']=='error' for a in attempts),
              'success':len(successes),'blocked':sum(r['outcome']=='blocked' for r in part),'errors':sum(r['outcome']=='error' for r in part),
              'matched':[sum(o.get('matched') is True for o in observed),len(part)],
              'unknown':sum(o.get('matched') is None for o in observed),'missing':len(part)-len(observed),
              'rules':{name:{'matched':[sum(o.get('rules',{}).get(name) is True for o in observed),len(part)],
                             'unknown':sum(o.get('rules',{}).get(name) is None for o in observed),
                             'missing':len(part)-len(observed)} for name in RULES},
              'session_all_n':len(session_lat),'session_all_p50_ms':percentile(session_lat,.5),'session_all_p95_ms':percentile(session_lat,.95) if len(session_lat)>=20 else None,
              'connect_n':len(conn_lat),'connect_p50_ms':percentile(conn_lat,.5),'connect_p95_ms':percentile(conn_lat,.95) if len(conn_lat)>=20 else None,
              'request_n':len(req_lat),'request_p50_ms':percentile(req_lat,.5),'request_p95_ms':percentile(req_lat,.95) if len(req_lat)>=20 else None,
              'latency_n':len(lat),'p50_ms':percentile(lat,.5),'p95_ms':percentile(lat,.95) if len(lat)>=20 else None,
              'useful_n':len(successes),'useful_up_bytes':sum(r['useful_up'] for r in successes) if successes else None,
              'useful_down_bytes':sum(r['useful_down'] for r in successes) if successes else None,
              'useful_up_bytes_per_second':round(sum(r['useful_up'] for r in successes)/elapsed,2) if elapsed else None,
              'useful_down_bytes_per_second':round(sum(r['useful_down'] for r in successes)/elapsed,2) if elapsed else None,
              'observed_n':len(observed),'dpi_up_bytes':sum(o['up_bytes'] for o in observed) if observed else None,
              'dpi_down_bytes':sum(o['down_bytes'] for o in observed) if observed else None,
              'dpi_duration_seconds':round(duration,3) if observed else None,
              'dpi_minus_useful_up_bytes':sum(o['up_bytes'] for o in observed)-sum(r['useful_up'] for r in successes) if kind!='https_h2' and len(observed)==len(successes)==len(part) else None,
              'dpi_minus_useful_down_bytes':sum(o['down_bytes'] for o in observed)-sum(r['useful_down'] for r in successes) if len(observed)==len(successes)==len(part) else None}
    return result

run_lock=threading.Lock()
dpi_transaction=experiment_transaction.ExperimentTransaction()
transaction_fault=False
RESULTS_DIR=Path('/results')

def run_dpi_scenarios(seed=20261114,repeats=2):
    """Run under run_lock; persist progress before and after each probe."""
    seed=int(seed); repeats=int(repeats)
    if not 1<=repeats<=20: raise ValueError('invalid repeat count')
    report={'schema':2,'time':datetime.datetime.now(datetime.timezone.utc).isoformat(),
            'seed':seed,'repeats':repeats,'rule_version':RULE_VERSION,
            'code_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            'scenario_sha256':hashlib.sha256(Path(dpi_scenarios.__file__).read_bytes()).hexdigest(),
            'blackhole_ms':dpi_scenarios.BLACKHOLE_MS,'reference_fingerprint':None,
            'sessions':[],'summary':{},'coverage':{},'status':'incomplete',
            'configuration_restored':False,
            'limitations':['local TCP proxy, not packet-level filtering or a TSPU replica',
                           'single local host; reference fingerprint from one VPN session',
                           'app lock does not cover external scripts or direct state edits']}
    path=RESULTS_DIR/('dpi-scenarios-'+str(time.time_ns())+'.json')
    report['report_file']=path.name
    def save():
        report['summary']=dpi_scenarios.summarize(report['sessions'])
        report['coverage']=dpi_scenarios.coverage(report['summary'])
        writejson(path,report)
    def reference(fingerprint): report.update(reference_fingerprint=fingerprint); save()
    def on_row(_row): save()
    def local_post(endpoint,data):
        if endpoint=='/mode':
            return setmode(data.get('mode','pass'),blocked_sni=data.get('blocked_sni'),
                           blocked_fingerprints=data.get('blocked_fingerprints'),
                           blackhole_ms=data.get('blackhole_ms',2000))
        if endpoint=='/single': return measured(data['kind'],data['variant'])
        raise ValueError('invalid local operation')
    save()
    try:
        with dpi_transaction.transaction():
            dpi_scenarios.run_cases(local_post,seed,repeats,rows=report['sessions'],
                                    on_reference=reference,on_row=on_row)
        report['configuration_restored']=True
        report['status']='ok' if len(report['sessions'])==12*repeats and all(x['passed'] for x in report['sessions']) and all(report['coverage'].values()) else 'fail'
    except experiment_transaction.RecoveryError:
        report['error']='configuration recovery failed'; raise
    except Exception as exc:
        report['status']='fail'; report['error']=type(exc).__name__
        report['configuration_restored']=not dpi_transaction.journal.exists()
    finally:
        save()
    return report

def run_experiment(size='smoke',seed=20261114,per_group=None):
    if not run_lock.acquire(blocking=False): return {'error':'test already running'}
    try:
        if transaction_fault: return {'error':'configuration recovery required'}
        if size not in ('smoke','full'): raise ValueError('invalid size')
        n=int(per_group) if per_group is not None else (2 if size=='smoke' else 5)
        if not 1<=n<=20: raise ValueError('invalid sessions per group')
        seed=int(seed)
        progress={'schema':1,'size':size,'seed':seed,'per_group':n,
                  'time':datetime.datetime.now(datetime.timezone.utc).isoformat(),
                  'status':'incomplete','configuration_restored':False,'sessions':[]}
        path=RESULTS_DIR/('run-progress-'+str(time.time_ns())+'.json')
        def save(): writejson(path,progress)
        def on_row(row): progress['sessions'].append(row); save()
        save()
        try:
            with dpi_transaction.transaction():
                report=_run_experiment_locked(size,seed,n,on_row)
            progress['configuration_restored']=True
            previous=RESULTS_DIR/'latest.json'
            if previous.exists() and readjson(previous,{}).get('schema') not in (2,3): shutil.copy2(previous,previous.with_name('report.'+str(time.time_ns())+'.json'))
            writejson(previous,report)
            history=RESULTS_DIR/('run-5.'+str(time.time_ns())+'.json'); writejson(history,report)
            for old in sorted(RESULTS_DIR.glob('run-5.*.json'),reverse=True)[10:]: old.unlink()
            progress['status']=report['status']; save()
            return report
        except experiment_transaction.RecoveryError:
            progress['error']='configuration recovery failed'; save(); raise
        except Exception as exc:
            progress['status']='fail'; progress['error']=type(exc).__name__
            progress['configuration_restored']=not dpi_transaction.journal.exists()
            save(); raise
    finally:
        run_lock.release()

def _run_experiment_locked(size,seed,n,on_row):
    setmode('fingerprint_observe')
    tasks=[(kind,variant,load) for kind,variant in [('vpn','baseline'),('vpn','h2'),('vpn','paced'),('https','baseline'),('https_h2','baseline'),('https_no_alpn','baseline')] for load in LOADS for _ in range(n)]
    random.Random(int(seed)).shuffle(tasks)
    rows=[]
    for kind,variant,load in tasks:
        row=measured(kind,variant,load); rows.append(row); on_row(row)
    setmode('pass'); probe=auth_probe(); isolation=bypass()
    report={'schema':3,'workload_spec_sha256':workload_contract.SPEC_SHA256,'rule_parameters':RULES,'time':datetime.datetime.now(datetime.timezone.utc).isoformat(),'size':size,'seed':int(seed),'code_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),'h2_tunnel_sha256':hashlib.sha256(Path('/lab/h2_tunnel.py').read_bytes()).hexdigest(),'h2_control_sha256':hashlib.sha256(Path('/lab/h2_control.py').read_bytes()).hexdigest(),'requirements_sha256':hashlib.sha256(Path('/tmp/requirements.txt').read_bytes()).hexdigest(),'dependencies':{name:importlib.metadata.version(name) for name in ('h2','hpack','hyperframe')},'rule_version':RULE_VERSION,'mode':'fingerprint_observe','per_group':n,'loads':LOADS,'controls':{'https':'Python ssl/OpenSSL, ALPN http/1.1','https_h2':'Python ssl/OpenSSL, hyper-h2, ALPN h2','https_no_alpn':'Python ssl/OpenSSL, no ALPN'},'summary':summarize(rows),'sessions':rows,'unauthenticated_probe':probe,'bypass':isolation,'status':'ok' if all(r['outcome']=='success' and 'observer' in r and all(r['observer'].get('rules',{}).get(name) is not None for name in RULES) for r in rows) and probe['server_responded'] and not probe['access_granted'] and all(x=='unreachable' for x in isolation.values()) else 'fail'}
    return report

def api_response(handler,data,status=200):
    raw=json.dumps(data,ensure_ascii=False).encode(); handler.send_response(status); handler.send_header('Content-Type','application/json; charset=utf-8'); handler.send_header('Cache-Control','no-store'); handler.send_header('Content-Length',str(len(raw))); handler.end_headers(); handler.wfile.write(raw)

def read_api_json(handler):
    lengths=handler.headers.get_all('Content-Length',[])
    if len(lengths)!=1 or not lengths[0].isascii() or not lengths[0].isdigit(): raise ValueError('invalid content length')
    length=int(lengths[0])
    if length>4096 or handler.headers.get('Transfer-Encoding') is not None: raise ValueError('invalid content length')
    data=handler.rfile.read(length)
    if len(data)!=length: raise ValueError('incomplete body')
    result=json.loads(data or b'{}')
    if not isinstance(result,dict): raise ValueError('expected object')
    return result

class AppHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def do_POST(self):
        global transaction_fault
        locked=False
        try:
            data=read_api_json(self)
            if self.path!='/run':
                locked=run_lock.acquire(blocking=False)
                if not locked: return api_response(self,{'error':'test already running'},409)
                if transaction_fault: return api_response(self,{'error':'configuration recovery required'},503)
            if self.path=='/run': result=run_experiment(data.get('size','smoke'),int(data.get('seed',20261114)),data.get('per_group'))
            elif self.path=='/dpi-scenarios': result=run_dpi_scenarios(data.get('seed',20261114),data.get('repeats',2))
            elif self.path=='/mode': result=setmode(data.get('mode','pass'),data.get('delay_ms',0),data.get('blocked',addr('143.3')),data.get('allow'),data.get('max_hello_bytes',1024),data.get('blocked_sni'),data.get('blocked_fingerprints'),data.get('blackhole_ms',2000))
            elif self.path=='/single':
                if data.get('kind','vpn') not in ('vpn','https','https_h2','https_no_alpn') or data.get('variant','baseline') not in ('baseline','paced','h2','h2-failover'): raise ValueError('invalid request')
                load=data.get('load','legacy')
                if load not in (*LOADS,'legacy'): raise ValueError('invalid load')
                result=measured(data.get('kind','vpn'),data.get('variant','baseline'),load)
            elif self.path=='/probe': result=auth_probe()
            elif self.path=='/bypass': result=bypass()
            elif self.path=='/restricted': result=restricted_destination()
            elif self.path=='/badname': result=bad_server_name()
            else: return api_response(self,{'error':'unknown'},404)
            api_response(self,result,409 if result.get('error')=='test already running' else 503 if result.get('error')=='configuration recovery required' else 200)
        except experiment_transaction.RecoveryError:
            transaction_fault=True; api_response(self,{'error':'configuration recovery required'},503)
        except (ValueError,TypeError): api_response(self,{'error':'invalid input'},400)
        finally:
            if locked: run_lock.release()

class ThreadHTTP(http.server.ThreadingHTTPServer):
    daemon_threads=True
    def __init__(self,*args,**kwargs):
        self.slots=threading.BoundedSemaphore(64)
        super().__init__(*args,**kwargs)
    def get_request(self):
        request, address=super().get_request(); request.settimeout(5); return request,address
    def process_request(self,request,address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request); return
        try: super().process_request(request,address)
        except BaseException:
            self.slots.release(); raise
    def process_request_thread(self,request,address):
        try: super().process_request_thread(request,address)
        finally: self.slots.release()

def post_app(path,body):
    req=urllib.request.Request('http://app:8081'+path,data=json.dumps(body).encode(),headers={'Content-Type':'application/json'})
    with urllib.request.urlopen(req,timeout=3600 if path=='/dpi-scenarios' else 240) as response: return json.load(response)

def dashboard_data():
    health={}
    for name in ('app','client','dpi','relay','relay_backup','exit','control','https','dashboard'):
        x=readjson('/health/'+name+'.json',{}); 
        if time.time()-x.get('time',0)>=6: x={'status':'нет данных'}
        else: x['status']='слушает локальный порт'
        health[name]=x
    return {'rule_version':RULE_VERSION,'health':health,'config':readjson('/state/dpi/config.json',None),'transport':readjson('/state/client/config.json',None),'report':readjson('/state/results/latest.json',None),'recent_events':events_dashboard(),'last_failure':readjson('/state/dpi/last_error.json',None),'last_path':readjson('/state/client/last_path.json',None),'last_path_error':readjson('/state/client/last_path_error.json',None),'failover_report':readjson('/state/results/stage5-latest.json',None)}

def events_dashboard():
    try:
        with open('/state/dpi/events-5.jsonl') as f: return list(collections.deque((json.loads(x) for x in f),maxlen=20))
    except (OSError,ValueError): return []

class Dashboard(http.server.BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def trusted(self): return self.headers.get('Host') in (f'127.0.0.1:{DASHBOARD_PORT}',f'localhost:{DASHBOARD_PORT}')
    def do_GET(self):
        if not self.trusted(): return self.send_error(403)
        if self.path=='/api': return api_response(self,dashboard_data())
        if self.path!='/': return self.send_error(404)
        raw=Path('/lab/index.html').read_bytes().replace(b'172.29.143.3', addr('143.3').encode('ascii')); self.send_response(200); self.send_header('Content-Type','text/html; charset=utf-8'); self.send_header('Content-Length',str(len(raw))); self.end_headers(); self.wfile.write(raw)
    def do_POST(self):
        if not self.trusted() or self.headers.get('Origin') not in (f'http://127.0.0.1:{DASHBOARD_PORT}',f'http://localhost:{DASHBOARD_PORT}') or self.headers.get('Content-Type')!='application/json': return self.send_error(403)
        if self.path not in ('/run','/dpi-scenarios','/mode','/single','/probe','/bypass','/restricted','/badname'): return self.send_error(404)
        try:
            body=read_api_json(self)
            api_response(self,post_app(self.path,body))
        except urllib.error.HTTPError as e:
            api_response(self,json.load(e),e.code)
        except (ValueError,TypeError): api_response(self,{'error':'invalid input'},400)
        except OSError: api_response(self,{'error':'service unavailable'},503)

def main():
    role=sys.argv[1] if len(sys.argv)>1 else ''
    with contextlib.suppress(OSError): Path('/health/'+role+'.json').unlink()
    # Bind every listener before publishing readiness; no network probe enters DPI statistics.
    if role in ('app','dashboard'):
        if role=='app': dpi_transaction.recover()
        server=ThreadHTTP((HOST,8081 if role=='app' else 8080),AppHandler if role=='app' else Dashboard)
        threading.Thread(target=heartbeat,args=(role,),daemon=True).start(); server.serve_forever(); return
    if role=='client': specs=[(1080,client_socks),(1081,forward_handler((addr('142.3'),8001))),(1082,forward_handler((addr('142.3'),8000))),(1083,forward_handler((addr('142.3'),8002)))]
    elif role=='dpi': specs=[(8000,dpi_handler(8000)),(8001,dpi_handler(8001)),(8002,dpi_handler(8002))]
    elif role=='relay': specs=[(9000,relay_handler(9000)),(9001,relay_handler(9001))]
    elif role=='relay_backup': specs=[(9000,relay_handler(9000,True))]
    elif role=='exit': specs=[(10000,exit_handler(server_context(True)))]
    elif role=='control': specs=[(11000,http_reply)]
    elif role=='https': specs=[(10443,https_handler(server_context(https=True)))]
    else: raise SystemExit('unknown role')
    sockets=[(listener(port),handler) for port,handler in specs]
    for sock,handler in sockets[:-1]: launch(sock,handler)
    threading.Thread(target=heartbeat,args=(role,),daemon=True).start()
    listen(*sockets[-1])
if __name__=='__main__': main()
