"""Receive datagrams addressed to the two underlay canaries on the VM router."""
import selectors
import socket

with selectors.DefaultSelector() as selector:
    for family, address in [(socket.AF_INET, ("198.18.11.10", 16101)),
                            (socket.AF_INET6, ("fd77:ff::10", 16102))]:
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.bind(address)
        selector.register(sock, selectors.EVENT_READ)
    while True:
        for key, _ in selector.select():
            key.fileobj.recvfrom(65535)
