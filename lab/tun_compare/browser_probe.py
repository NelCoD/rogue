"""Private DNS/STUN fixtures, HTTPS page and an independent IPv6 canary."""
import ipaddress
import json
import socket
import struct
import sys
import threading
from workload import CLIENT, SERVER, RESOURCE, LEFT, RIGHT, UDP
from site_probe import event

V6_CLIENT = 'fd42:246:1::2'
V6_ROUTER = 'fd42:246:1::fe'
NAME = b'\x0arogue-site\x04test\0'
PAGE = b"""<!DOCTYPE html><meta charset=utf-8><script>
(async () => {
  const out = {zone:Intl.DateTimeFormat().resolvedOptions().timeZone,
    offset_min:-new Date().getTimezoneOffset(), candidates:[], samples_ms:[]};
  try {
    const pc = new RTCPeerConnection({iceServers:[{urls:'stun:HOST:12000'}]});
    pc.createDataChannel('probe');
    const done = new Promise(resolve => {
      pc.onicecandidate = ({candidate:c}) => {
        if(!c) return resolve('complete');
        out.candidates.push({kind:c.type, address:c.address, related:c.relatedAddress});
      };
      setTimeout(()=>resolve('timeout'),6000);
    });
    await pc.setLocalDescription(await pc.createOffer());
    out.ice=await done;
    pc.close();
    for (let i=0;i<11;i++) {
      const t=performance.now();
      const r=await fetch('/echo?i='+i,{cache:'no-store'});
      if ((await r.text())!==String(i)) throw Error('echo');
      if(i) out.samples_ms.push(performance.now()-t);
    }
  } catch (e) {out.error=e.name;}
  await fetch('/result',{method:'POST',body:JSON.stringify(out)});
})();
</script>"""


def http(sock, magic, peer):
    with sock.makefile('rb') as f:
        while magic:
            line = magic + f.readline(2048)
            method, path, _ = line.split()
            length = 0
            for _ in range(80):
                header = f.readline(4096)
                if header == b'\r\n':
                    break
                if header.lower().startswith(b'content-length:'):
                    length = int(header.split(b':')[1])
            else:
                raise ValueError('invalid headers')
            if not 0<=length<=16384:
                raise ValueError('unexpected body')
            data = f.read(length)
            body = b''
            if method==b'GET' and path==b'/':
                host = LEFT if peer in (CLIENT,RIGHT) else RESOURCE
                body = PAGE.replace(b'HOST',host.encode())
            elif method==b'GET' and path.startswith(b'/echo?i='):
                body = str(int(path.split(b'=')[1])).encode()
            elif method==b'POST' and path==b'/result':
                event(kind='browser',peer=peer,report=json.loads(data))
            sock.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nCache-Control: no-store\r\nContent-Length: '
                         +str(len(body)).encode()+b'\r\n\r\n'+body)
            magic = f.read(4)


def dns(raw, address):
    if len(raw)<12 or raw[4:6]!=b'\0\1':
        return None, None
    end = 12+len(NAME)
    if raw[12:end].lower()!=NAME or len(raw)<end+4:
        return None, None
    question = raw[12:end+4]
    qtype, qclass = struct.unpack('!HH',question[-4:])
    answer = b''
    if qtype==qclass==1:
        answer = b'\xc0\x0c'+struct.pack('!HHIH',1,1,15,4)+socket.inet_aton(address)
    reply = raw[:2]+struct.pack('!HHHHH',0x8180,1,int(bool(answer)),0,0)+question+answer
    return reply,qtype


def stun(raw, addr):
    if len(raw)<20 or raw[:2]!=b'\0\1' or raw[4:8]!=b'\x21\x12\xa4\x42':
        return None
    if struct.unpack('!H',raw[2:4])[0]!=len(raw)-20:
        return None
    mapped = int(ipaddress.IPv4Address(addr[0])) ^ 0x2112A442
    return b'\x01\x01\0\x0c'+raw[4:20]+struct.pack('!HHHHI',0x20,8,1,addr[1]^0x2112,mapped)


def udp(sock, address):
    while True:
        packet, addr = sock.recvfrom(2048)
        if addr[0] not in (SERVER,CLIENT,RIGHT):
            continue
        if sock.getsockname()[1]==53:
            response, qtype = dns(packet,address)
            kind = 'dns'
        else:
            response, qtype = stun(packet,addr), None
            kind = 'stun'
        if response:
            event(kind=kind,peer=addr[0],qtype=qtype)
            sock.sendto(response,addr)


def services(mode):
    address = LEFT if mode in ('direct','nat') else RESOURCE
    for port in (53,UDP):
        sock = socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
        sock.bind((LEFT if mode=='direct' else RESOURCE,port))
        threading.Thread(target=udp,args=(sock,address),daemon=True).start()
    print('dns and stun ready',flush=True)
    threading.Event().wait()


def ipv6(role):
    with socket.socket(socket.AF_INET6,socket.SOCK_DGRAM) as sock:
        if role=='router':
            sock.bind((V6_ROUTER,12222))
            print('ipv6 ready',flush=True)
            while True:
                msg, peer = sock.recvfrom(64)
                if peer[0]==V6_CLIENT:
                    sock.sendto(msg,peer)
        elif role=='client':
            import secrets
            sock.settimeout(1)
            token = secrets.token_bytes(16)
            sock.connect((V6_ROUTER,12222))
            sock.send(token)
            try:
                echo = sock.recv(64)==token
            except TimeoutError:
                echo = False
            print(json.dumps(dict(source=sock.getsockname()[0],echo=echo)))


if __name__=='__main__':
    if sys.argv[1]=='serve':
        services(sys.argv[2])
    elif sys.argv[1]=='ipv6':
        ipv6(sys.argv[2])
