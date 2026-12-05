import socket
import struct
import unittest
from translate import checksum,replace_address

APP='10.251.1.2'; ALIAS='10.251.3.20'; RESOURCE='10.251.3.3'


def make_packet(proto,source,dest,payload,zero_udp=False):
    src=socket.inet_aton(source); dst=socket.inet_aton(dest)
    if proto==17: transport=bytearray(struct.pack('!HHHH',1234,4321,8+len(payload),0)+payload); index=6
    else: transport=bytearray(struct.pack('!HHIIBBHHH',1234,4321,100,0,0x50,0x18,4096,0,0)+payload); index=16
    pseudo=src+dst+struct.pack('!BBH',0,proto,len(transport))
    value=checksum(pseudo+transport)
    if not (proto==17 and zero_udp): transport[index:index+2]=struct.pack('!H',value or 0xffff if proto==17 else value)
    header=bytearray(struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(transport),1,0x4000,64,proto,0,src,dst))
    header[10:12]=struct.pack('!H',checksum(header))
    return bytes(header+transport)


def verify(packet):
    assert checksum(packet[:20])==0
    proto=packet[9]; segment=packet[20:]
    pseudo=packet[12:20]+struct.pack('!BBH',0,proto,len(segment))
    assert checksum(pseudo+segment)==0


class TranslationTests(unittest.TestCase):
    def test_round_trip_full_independent_checksums(self):
        for proto in (6,17):
            for payload in (b'',b'a',bytes(range(255)),bytes(range(251))*5):
                with self.subTest(proto=proto,length=len(payload)):
                    outbound=make_packet(proto,APP,RESOURCE,payload)
                    alias=replace_address(outbound,APP,ALIAS,True); verify(alias)
                    self.assertEqual(replace_address(alias,ALIAS,APP,True),outbound)
                    reply=make_packet(proto,RESOURCE,ALIAS,payload)
                    translated=replace_address(reply,ALIAS,APP,False); verify(translated)
                    self.assertEqual(replace_address(translated,APP,ALIAS,False),reply)
    def test_zero_udp_checksum_remains_disabled(self):
        packet=make_packet(17,APP,RESOURCE,b'abc',True)
        result=replace_address(packet,APP,ALIAS,True)
        self.assertEqual(result[26:28],b'\0\0'); self.assertEqual(checksum(result[:20]),0)
    def test_computed_zero_udp_checksum_is_encoded_as_ffff(self):
        pseudo=socket.inet_aton(ALIAS)+socket.inet_aton(RESOURCE)+struct.pack('!BBH',0,17,10)
        for value in range(65536):
            payload=struct.pack('!H',value)
            if checksum(pseudo+struct.pack('!HHHH',1234,4321,10,0)+payload)==0: break
        else: self.fail('no payload produces zero checksum')
        packet=make_packet(17,APP,RESOURCE,payload)
        translated=replace_address(packet,APP,ALIAS,True)
        self.assertEqual(translated[26:28],b'\xff\xff'); verify(translated)
    def test_invalid_inputs_rejected(self):
        packet=make_packet(17,APP,RESOURCE,b'abc')
        for bad in (packet[:7],b'\x46'+packet[1:],packet[:6]+b'\x20\x00'+packet[8:],packet[:9]+b'\x01'+packet[10:],packet[:24]+b'\x00\x01'+packet[26:]):
            with self.subTest(bad=bad[:20]), self.assertRaises(ValueError): replace_address(bad,APP,ALIAS,True)
        with self.assertRaises(ValueError): replace_address(packet,RESOURCE,ALIAS,True)

if __name__=='__main__': unittest.main()
