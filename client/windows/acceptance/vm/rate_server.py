"""Bounded one-stream rate sink/source inside the disposable lab network."""
import socket
import struct
import sys
import time

direct = sys.argv[1:] == ["direct"]
bind, expected = ("77.88.8.8", "192.168.201.52") if direct else ("10.77.0.10", "10.77.0.2")
block = bytes(range(256)) * 256
with socket.socket() as listener:
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((bind, 16001))
    listener.listen(2)
    while True:
        conn, peer = listener.accept()
        with conn:
            if peer[0] != expected:
                continue
            conn.settimeout(10)
            try:
                op = conn.recv(1)
                end = time.monotonic() + 25
                if op == b"D":
                    while time.monotonic() < end:
                        conn.sendall(block)
                elif op == b"U":
                    total = 0
                    while time.monotonic() < end:
                        data = conn.recv(len(block))
                        if not data:
                            conn.sendall(struct.pack("!Q", total))
                            break
                        total += len(data)
            except OSError:
                pass
