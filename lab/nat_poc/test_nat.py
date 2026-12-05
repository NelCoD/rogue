import importlib.util
import json
import os
from pathlib import Path
import socket
import struct
import threading
import unittest
from unittest.mock import Mock, patch
import nft_kernel as nft

os.environ['GATEWAY_PREFIX']='10.251'
spec=importlib.util.spec_from_file_location('nat_peer',Path(__file__).with_name('peer.py'))
peer=importlib.util.module_from_spec(spec); spec.loader.exec_module(peer)


def decoded_rules(role):
    rows=[]
    for op,data in nft.lab_rules(role,'10.251'):
        fields=dict(nft.attributes(data))
        if op==3:
            if fields[3].rstrip(b'\0')==b'forward':
                assert struct.unpack('!I',fields[5])[0]==0
        if op!=6: continue
        row={'chain':fields[2].rstrip(b'\0').decode(),'expressions':[],'matches':[],'immediates':[],'nat_types':[]}
        for _,raw in nft.attributes(fields[4]):
            elem=dict(nft.attributes(raw)); name=elem[1].rstrip(b'\0').decode(); body=dict(nft.attributes(elem[2])); row['expressions'].append(name)
            if name=='cmp': row['matches'].append(dict(nft.attributes(body[3]))[1])
            if name=='immediate' and struct.unpack('!I',body[1])[0]==1:
                row['immediates'].append(dict(nft.attributes(body[2]))[1])
            if name=='nat': row['nat_types'].append(struct.unpack('!I',body[1])[0])
        rows.append(row)
    return rows


class RulesTests(unittest.TestCase):
    def test_client_dnat_is_fixed_and_forward_policy_is_drop(self):
        rows=decoded_rules('client'); forward=[r for r in rows if r['chain']=='forward']; nat=[r for r in rows if r['chain']=='prerouting']
        self.assertEqual(len(forward),4); self.assertEqual(forward[-1]['expressions'],['counter'])
        self.assertEqual([(r['matches'],r['immediates'],r['nat_types']) for r in nat],
           [([socket.inet_aton('10.251.1.2'),socket.inet_aton('10.251.1.20')],[socket.inet_aton('10.251.3.3')],[1]),
            ([socket.inet_aton('10.251.1.2'),socket.inet_aton('10.251.1.21')],[socket.inet_aton('10.251.3.4')],[1])])
        self.assertEqual(forward[2]['matches'],[socket.inet_aton('10.251.1.254'),socket.inet_aton('10.251.1.2'),b'\x01',b'\x03\x04'])
    def test_server_snat_is_fixed_and_forward_policy_is_drop(self):
        rows=decoded_rules('server'); forward=[r for r in rows if r['chain']=='forward']; nat=[r for r in rows if r['chain']=='postrouting']
        self.assertEqual(len(forward),3); self.assertEqual(forward[-1]['expressions'],['counter'])
        self.assertEqual(nat[0]['matches'],[socket.inet_aton('10.251.1.2'),socket.inet_aton('10.251.3.3')])
        self.assertEqual(nat[0]['immediates'],[socket.inet_aton('10.251.3.2')]); self.assertEqual(nat[0]['nat_types'],[0])
    def test_prefix_rejects_nonprivate_and_invalid(self):
        for value in ('8.8','10.253','10.025','10.256','10.1.2','172.15','1.2;evil',''):
            with self.subTest(prefix=value), self.assertRaises(ValueError): nft.lab_rules('client',value)
        for value in ('10.251','172.16','172.31','192.168'): nft.lab_rules('client',value)
        with self.assertRaises(ValueError): nft.lab_rules('other','10.251')
    def test_bad_netlink_attribute_rejected(self):
        for value in (b'\x02\x00\x01\x00',b'\x08\x00\x01\x00'):
            with self.assertRaises(ValueError): nft.attributes(value)


class IcmpPolicyTests(unittest.TestCase):
    @staticmethod
    def packet(src,dst,proto=1,kind=3,code=4):
        payload=bytes([kind,code])+b'\x00'*6
        return struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(payload),0,0,64,proto,0,socket.inet_aton(src),socket.inet_aton(dst))+payload
    def test_only_expected_router_frag_needed_is_allowed(self):
        self.assertTrue(peer.allowed_icmp_error(self.packet('10.251.1.254','10.251.1.2')))
        for packet in (self.packet('10.251.1.253','10.251.1.2'),self.packet('10.251.1.254','10.251.1.9'),
                       self.packet('10.251.1.254','10.251.1.2',17),self.packet('10.251.1.254','10.251.1.2',1,3,3),b''):
            self.assertFalse(peer.allowed_icmp_error(packet))


class SocketOptionTests(unittest.TestCase):
    def test_requested_tcp_nodelay_is_applied_and_verified(self):
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as sock:
            for mode,expected in (('on',1),('off',0)):
                with patch.dict(os.environ,{'ROGUE_TCP_NODELAY':mode}):
                    self.assertEqual(peer.configure_transport(sock),expected)
                    self.assertEqual(int(bool(sock.getsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY))),expected)
            with patch.dict(os.environ,{'ROGUE_TCP_NODELAY':'invalid'}), self.assertRaises(ValueError):
                peer.configure_transport(sock)


class RelayWriteTests(unittest.TestCase):
    def check_writes(self, role, queued, expected_batches, *, rejected=0, icmp_errors=0):
        # A datagram socket preserves the packet boundaries of a real TUN.
        tun, kernel = socket.socketpair(type=socket.SOCK_DGRAM)
        transport, reader = socket.socketpair()
        with tun, kernel, transport, reader, patch.object(peer, 'print', create=True) as events:
            reader.settimeout(3)
            for packet in queued:
                kernel.send(packet)
            stream = Mock(wraps=transport)
            relay = threading.Thread(target=peer.relay, args=(tun.fileno(), stream, role))
            relay.start()
            try:
                encoded = [b''.join(struct.pack('!H', len(p)) + p for p in batch)
                           for batch in expected_batches]
                expected = b''.join(encoded)
                self.assertEqual(peer.base.read_exact(reader, len(expected)), expected)
            finally:
                reader.shutdown(socket.SHUT_RDWR)
                relay.join(4)
            self.assertFalse(relay.is_alive())
            self.assertEqual([bytes(call.args[0]) for call in stream.sendall.call_args_list], encoded)
            counters = json.loads(events.call_args.args[0])['counters']
            self.assertEqual(counters['sent'], sum(map(len, expected_batches)))
            self.assertEqual(counters['tls_writes'], len(expected_batches))
            self.assertEqual(counters['rejected_out'], rejected)
            self.assertEqual(counters['icmp_errors_sent'], icmp_errors)

    def test_both_peers_flush_a_lone_packet_without_another_arrival(self):
        for role, src, dst in (('server', peer.RESOURCE, peer.APP), ('client', peer.APP, peer.RESOURCE)):
            with self.subTest(role=role):
                packet = IcmpPolicyTests.packet(src, dst, kind=8, code=0)
                self.check_writes(role, [packet], [[packet]])

    def test_queued_packets_are_bounded_ordered_and_filtered(self):
        self.assertEqual(peer.MAX_PACKETS_PER_WRITE, 8)
        for role, src, dst in (('server', peer.RESOURCE, peer.APP), ('client', peer.APP, peer.RESOURCE)):
            with self.subTest(role=role):
                packets = [IcmpPolicyTests.packet(src, dst, kind=8, code=i) for i in range(10)]
                if role == 'server':
                    packets[3] = IcmpPolicyTests.packet(peer.SERVER_ICMP, peer.APP)
                self.check_writes(role, [b'invalid', *packets], [packets[:7], packets[7:]],
                                  rejected=1, icmp_errors=int(role == 'server'))

if __name__=='__main__': unittest.main()
