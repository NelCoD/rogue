"""Bounded QUIC observation against public, independent IETF packet vectors."""
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

import quic_observer as q
from quic_test_vectors import V1,V2


def qvarint(n):
    if n<64: return bytes([n])
    if n<16384: return (n|0x4000).to_bytes(2,'big')
    raise ValueError('test integer too large')


def frame(offset,data): return b'\x06'+qvarint(offset)+qvarint(len(data))+data


def hello(name=b'example.com', ech=False):
    names=b'\x00'+len(name).to_bytes(2,'big')+name
    sni=len(names).to_bytes(2,'big')+names
    extensions=b'\x00\x00'+len(sni).to_bytes(2,'big')+sni
    if ech: extensions+=b'\xfe\x0d\x00\x01\x00'
    body=b'\x03\x03'+bytes(32)+b'\x00\x00\x02\x13\x01\x01\x00'+len(extensions).to_bytes(2,'big')+extensions
    return b'\x01'+len(body).to_bytes(3,'big')+body


class InitialVectorTests(unittest.TestCase):
    def test_keys_and_header_masks_against_ietf_vectors(self):
        cid=bytes.fromhex('8394c8f03e515708')
        vectors=[(1,'1f369613dd76d5467730efcbe3b1a22d','fa044b2f42a3fd3b46fb255c',
                  '9f50449e04a0e810283a1e9933adedd2','d1b1c98dd7689fb8ec11d242b123dc9b','437b9aec36'),
                 (0x6b3343cf,'8b1a0bc121284290a29e0971b5cd045d','91f73e2351d8fa91660e909f',
                  '45b95e15235d6f45a6b19cbcb0294ba9','ffe67b6abcdb4298b485dd04de806071','94a0c95e80')]
        provider=q.NativeCrypto()
        for version,key,iv,hp,sample,mask in vectors:
            with self.subTest(version=version):
                actual=q.initial_keys(cid,version)
                self.assertEqual(tuple(x.hex() for x in actual),(key,iv,hp))
                self.assertEqual(provider.header_mask(actual[2],bytes.fromhex(sample)).hex(),mask)

    def test_complete_v1_and_v2_rfc_packets(self):
        for packet,version in ((V1,'v1'),(V2,'v2')):
            with self.subTest(version=version):
                result=q.inspect_datagram(packet,['example.com'])
                self.assertEqual(result['status'],'parsed')
                self.assertEqual(result['version'],version)
                self.assertIs(result['sni_present'],True)
                self.assertIs(result['sni_match'],True)
                self.assertIs(result['ech_extension'],False)
                self.assertNotIn('example.com',json.dumps(result))
                self.assertIs(q.inspect_datagram(packet,['unrelated.example'])['sni_match'],False)
                self.assertIs(q.inspect_datagram(packet,['com'])['sni_match'],True)
                self.assertIs(q.inspect_datagram(packet,['ample.com'])['sni_match'],False)

    def test_authentication_failure_never_becomes_negative_detection(self):
        for packet in (V1,V2):
            altered=bytearray(packet); altered[400]^=1
            result=q.inspect_datagram(bytes(altered),['example.com'])
            self.assertEqual(result['status'],'unknown')
            self.assertIsNone(result['sni_match'])
            self.assertIn('authentication failed',result['reason'])

    def test_bounded_truncated_and_unsupported(self):
        for packet in (b'',V1[:5],V1[:50],V1[:-1],bytes(q.MAX_DATAGRAM+1)):
            with self.subTest(length=len(packet)):
                result=q.inspect_datagram(packet,['example.com'])
                self.assertNotEqual(result['status'],'parsed'); self.assertIsNone(result['sni_match'])
        unknown=bytearray(V1); unknown[1:5]=b'\x12\x34\x56\x78'
        self.assertEqual(q.inspect_datagram(bytes(unknown))['status'],'unsupported')
        self.assertEqual(q.inspect_datagram(V1+b'coalesced', ['example.com'])['status'],'parsed')
        class NoCrypto:
            def header_mask(self,*args): raise q.CryptoUnavailable()
        self.assertEqual(q.inspect_datagram(V1,crypto=NoCrypto())['status'],'unsupported')
        with patch.object(q.ctypes.util,'find_library',return_value=None), patch.object(q.ctypes,'CDLL',side_effect=OSError()):
            self.assertEqual(q.inspect_datagram(V1)['status'],'unsupported')
        with self.assertRaises(ValueError): q.inspect_datagram(V1,['*.example.com'])

    def test_offline_cli_does_not_report_hostname(self):
        script=Path(__file__).with_name('quic_observer.py')
        proc=subprocess.run([sys.executable,str(script),'--hex',V1.hex(),'--blocked-name','example.com'],capture_output=True,text=True,timeout=5)
        self.assertEqual(proc.returncode,0,proc.stderr)
        result=json.loads(proc.stdout)
        self.assertTrue(result['sni_match'])
        self.assertNotIn('example.com',proc.stdout)
        proc=subprocess.run([sys.executable,str(script),'--hex','00'],capture_output=True,text=True,timeout=5)
        self.assertEqual(proc.returncode,2)


class ParserTests(unittest.TestCase):
    def test_fragment_reassembly_within_one_packet_and_overlap(self):
        message=hello(ech=True)
        frames=frame(17,message[17:])+frame(0,message[:17])+b'\x00'*10
        self.assertEqual(q._handshake_from_frames(frames),message)
        self.assertEqual(q._hello_metadata(message),('example.com',True))
        self.assertEqual(q._handshake_from_frames(frame(0,message)+frame(0,message)),message)
        damaged=bytearray(message); damaged[10]^=1
        with self.assertRaises(q.ParseError): q._handshake_from_frames(frame(0,message)+frame(0,bytes(damaged)))
        with self.assertRaises(q.ParseError): q._handshake_from_frames(frame(3,message[3:]))
        with self.assertRaises(q.ParseError): q._handshake_from_frames(frame(0,message[:-1]))

    def test_frame_and_hello_limits(self):
        with self.assertRaises(q.ParseError): q._handshake_from_frames(b'\x01'*(q.MAX_FRAMES+1))
        with self.assertRaises(q.UnsupportedFrame): q._handshake_from_frames(b'\x1f')
        with self.assertRaises(q.ParseError): q._hello_metadata(hello(b'bad..example'))
        with self.assertRaises(q.ParseError): q._hello_metadata(hello()[:-1])

    def test_untrusted_random_datagrams_do_not_raise(self):
        for n in range(512):
            result=q.inspect_datagram(os.urandom(n%256),['example.com'])
            self.assertIn(result['status'],('unknown','unsupported','parsed'))
            if result['status']!='parsed': self.assertIsNone(result['sni_match'])


if __name__=='__main__': unittest.main()
