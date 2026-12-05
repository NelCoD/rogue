"""Fixed local TCP/UDP services for the TUN experiment."""
import socket
import threading
import workload_contract
from peer import SERVER, TRAP


def recv_exact(conn,n):
    buf=bytearray()
    while len(buf)<n:
        chunk=conn.recv(min(n-len(buf),65536))
        if not chunk: raise EOFError()
        buf.extend(chunk)
    return bytes(buf)


def tcp_connection(conn):
    with conn:
        conn.settimeout(10)
        try:
            initial=recv_exact(conn,4)
            if initial==b'ECHO':
                payload=recv_exact(conn,262144); conn.sendall(payload); return
            pending=initial
            for _ in range(8):
                while b'\r\n\r\n' not in pending and len(pending)<8192:
                    chunk=conn.recv(2048)
                    if not chunk: return
                    pending+=chunk
                header,pending=pending.split(b'\r\n\r\n',1)
                path=header.split(b'\r\n',1)[0].split()[1].decode('ascii')
                body=workload_contract.BODIES[path]
                close=b'connection: close' in header.lower()
                conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: '+str(len(body)).encode()+b'\r\nConnection: '+(b'close' if close else b'keep-alive')+b'\r\n\r\n'+body)
                if close: return
        except (OSError,EOFError,ValueError,KeyError,IndexError,UnicodeError): return


def tcp():
    with socket.socket() as server:
        server.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); server.bind((SERVER,11000)); server.listen(16)
        while True:
            conn,_=server.accept(); threading.Thread(target=tcp_connection,args=(conn,),daemon=True).start()


def udp(address,port):
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as server:
        server.bind((address,port))
        while True:
            data,source=server.recvfrom(65535); server.sendto(data,source)


def run():
    for target,args in ((tcp,()),(udp,(SERVER,12000)),(udp,(TRAP,12001))):
        threading.Thread(target=target,args=args,daemon=True).start()
