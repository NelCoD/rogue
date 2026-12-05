import socket
import struct
import unittest

import packet_capture as capture
import packet_capture_lab
from packet_dataset import scenarios


LOCAL = socket.inet_aton('10.249.2.3')
REMOTE = socket.inet_aton('10.249.2.2')


def frame(protocol='tcp', reverse=False, payload=b'x'*4, client_port=12345, fragment=0):
    src, dst = (LOCAL, REMOTE) if reverse else (REMOTE, LOCAL)
    sport, dport = (4433, client_port) if reverse else (client_port, 4433)
    header = struct.pack('!HH', sport, dport) + (b'\x00'*16 if protocol == 'tcp' else struct.pack('!HH', 8+len(payload), 0))
    ip = bytearray(20)
    ip[0] = 0x45
    ip[2:4] = struct.pack('!H', 20+len(header)+len(payload))
    ip[6:8] = struct.pack('!H', fragment)
    ip[9] = 6 if protocol == 'tcp' else 17
    ip[12:16], ip[16:20] = src, dst
    return b'\x00'*12+b'\x08\x00'+bytes(ip)+header+payload


class PacketCaptureTests(unittest.TestCase):
    def test_ipv4_tcp_udp_scope_directions_and_length(self):
        for protocol, size in [('tcp',44), ('udp',32)]:
            for reverse in (False, True):
                observed = capture.parse_frame(frame(protocol, reverse), LOCAL, REMOTE, 4433, protocol)
                self.assertEqual(observed, {'direction':capture.DIRECTIONS[int(reverse)], 'ip_bytes':size, 'client_port':12345})
            self.assertIsNone(capture.parse_frame(frame(protocol), LOCAL, REMOTE, 4434, protocol))
            self.assertIsNone(capture.parse_frame(frame(protocol), LOCAL, socket.inet_aton('10.1.1.1'), 4433, protocol))

    def test_truncation_fragments_and_vlan(self):
        data=frame()
        self.assertEqual(capture.parse_frame(data[:-1], LOCAL, REMOTE, 4433, 'tcp'), 'truncated_ip')
        self.assertEqual(capture.parse_frame(frame(fragment=0x2000), LOCAL, REMOTE, 4433, 'tcp'), 'fragmented_ipv4')
        vlan=data[:12]+b'\x81\x00\x00\x01'+data[12:]
        self.assertEqual(capture.parse_frame(vlan,LOCAL,REMOTE,4433,'tcp')['ip_bytes'],44)

    def test_windows_bursts_interarrival_and_direction_accounting(self):
        c=capture.Collector('tcp',window_ms=1000,burst_gap_ms=100)
        for index,(elapsed,reverse) in enumerate([(0,False),(100_000_000,True),(1_000_000_000,False)]):
            c.observe(capture.parse_frame(frame(reverse=reverse),LOCAL,REMOTE,4433,'tcp'), 100+elapsed)
        result=c.report('run','eth0',2_000_000_000,{'packets':3,'drops':0},'signal')
        self.assertEqual([x['interarrival_ns'] for x in result['packets']],[None,100_000_000,900_000_000])
        self.assertEqual([x['capture_elapsed_ns'] for x in result['packets']],[0,100_000_000,1_000_000_000])
        flow=result['flows'][0]
        self.assertEqual(flow['observed_duration_ns'],1_000_000_000)
        self.assertEqual([x['index'] for x in flow['windows']],[0,1])
        self.assertEqual(len(flow['bursts']),2)
        self.assertEqual(flow['totals']['client_to_server'],{'packets':2,'ip_bytes':88})
        self.assertEqual(flow['totals']['server_to_client'],{'packets':1,'ip_bytes':44})
        self.assertEqual(result['quality'],'no_known_capture_loss')
        self.assertNotIn('12345',str(result))

    def test_missing_kernel_stats_and_limits_are_not_complete(self):
        c=capture.Collector('udp', max_packets=1)
        record=capture.parse_frame(frame('udp'),LOCAL,REMOTE,4433,'udp')
        c.observe(record,10); c.observe(record,20)
        report=c.report('id','eth0',20,{'packets':None,'drops':None},'signal')
        self.assertEqual(report['excluded_by_limits'],1)
        self.assertEqual(report['quality'],'incomplete')
        self.assertEqual(capture.Collector('tcp').report('id','eth0',1,{'packets':0,'drops':0},'time_limit')['quality'],'incomplete')

    def test_service_scoped_capability_and_network(self):
        s=packet_capture_lab.service('image','id','10.249.2.3','10.249.2.2',4433,'tcp')
        self.assertEqual(s['network_mode'],'service:observer')
        self.assertEqual(s['cap_add'],['NET_RAW'])
        self.assertEqual(s['cap_drop'],['ALL'])
        self.assertEqual(s['profiles'],['packet-capture'])
        self.assertTrue(s['read_only'])
        self.assertNotIn('ports',s)
        with self.assertRaises(ValueError): capture.private_address('8.8.8.8')

    def test_udp_crosscheck_detects_missing_packets(self):
        c=capture.Collector('udp')
        for reverse in (False,True):
            c.observe(capture.parse_frame(frame('udp',reverse),LOCAL,REMOTE,4433,'udp'),10)
        report=c.report('id','eth0',20,{'packets':2,'drops':0},'signal')
        obs={'directions':{'client_to_server':{'received':1},'server_to_client':{'forwarded':1}}}
        self.assertEqual(packet_capture_lab.udp_crosscheck(report,obs)['status'],'match')
        obs['directions']['client_to_server']['received']=2
        self.assertEqual(packet_capture_lab.udp_crosscheck(report,obs)['status'],'mismatch')

    def test_extra_workloads_have_explicit_idle_and_sustained_timing(self):
        idle=scenarios.EXTRA['idle3']; sustained=scenarios.EXTRA['sustained']
        self.assertEqual((idle['requests'],idle['pause_seconds']),(2,3.0))
        self.assertEqual((sustained['requests'],sustained['pause_seconds']),(5,2.0))
        self.assertEqual(set(scenarios.LOADS),{'short','large','sequential','long','idle3','sustained'})
        self.assertEqual(len(scenarios.SHA256),64)


if __name__ == '__main__':
    unittest.main()
