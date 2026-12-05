import importlib.util
from pathlib import Path
import socket
import struct
import unittest
spec=importlib.util.spec_from_file_location('tun_peer',Path(__file__).with_name('peer.py'))
peer=importlib.util.module_from_spec(spec); spec.loader.exec_module(peer)

class PacketValidation(unittest.TestCase):
    def packet(self,src=peer.CLIENT,dst=peer.SERVER,length=20):
        return b'\x45\x00'+struct.pack('!H',length)+b'\0'*8+socket.inet_aton(src)+socket.inet_aton(dst)
    def test_exact_addresses_and_length(self):
        self.assertTrue(peer.valid_packet(self.packet(),peer.CLIENT,peer.SERVER))
        self.assertFalse(peer.valid_packet(self.packet(dst=peer.TRAP),peer.CLIENT,peer.SERVER))
        self.assertFalse(peer.valid_packet(self.packet(src=peer.TRAP),peer.CLIENT,peer.SERVER))
        self.assertFalse(peer.valid_packet(self.packet(length=21),peer.CLIENT,peer.SERVER))
        self.assertFalse(peer.valid_packet(b'\x65'+self.packet()[1:],peer.CLIENT,peer.SERVER))
        self.assertFalse(peer.valid_packet(b'\x44'+self.packet()[1:],peer.CLIENT,peer.SERVER))
        self.assertFalse(peer.valid_packet(self.packet()+bytes(peer.MTU),peer.CLIENT,peer.SERVER))
