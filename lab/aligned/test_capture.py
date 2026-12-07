import socket
import struct
import unittest

import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
from aligned import observer,capture


class AlignedCaptureTests(unittest.TestCase):
    def test_cold_and_warm_tcp_phase_detection(self):
        c=observer.Collector('tcp'); c.capture_start_ns=100
        syn={'direction':'client_to_server','ip_bytes':60,'client_port':1,
             'tcp_flags':{'syn':True,'ack':False,'fin':False,'rst':False}}
        data={'direction':'client_to_server','ip_bytes':100,'client_port':1,
              'tcp_flags':{'syn':False,'ack':True,'fin':False,'rst':False}}
        c.observe(syn,110); c.observe(data,200); c.observe(data,250)
        r=c.report('id','eth0',200,{'packets':3,'drops':0},'signal')
        cold=capture.segment(r,105,'tcp','cold',190)
        warm=capture.segment(r,190,'tcp','warm',290)
        self.assertEqual((cold['phase_check'],warm['phase_check']),('valid','valid'))
        self.assertEqual(len(cold['packets']),1)
        self.assertEqual(len(warm['packets']),2)
        self.assertEqual(capture.segment(r,105,'tcp','warm',190)['phase_check'],'unknown')
        with self.assertRaises(ValueError): capture.segment(r,99,'tcp','cold',190)

    def test_parses_syn_and_ack_without_saving_payload(self):
        local=socket.inet_aton('10.249.2.3'); remote=socket.inet_aton('10.249.2.2')
        ip=bytearray(20); ip[0]=0x45; ip[2:4]=struct.pack('!H',40); ip[9]=6
        ip[12:16]=remote; ip[16:20]=local
        tcp=bytearray(20); tcp[:4]=struct.pack('!HH',1234,4433); tcp[12]=0x50; tcp[13]=2
        row=observer.parse_frame(b'\0'*12+b'\x08\x00'+ip+tcp,local,remote,4433,'tcp')
        self.assertTrue(row['tcp_flags']['syn']); self.assertFalse(row['tcp_flags']['ack'])
        self.assertNotIn('payload',row)
        self.assertEqual(row['tcp_payload_bytes'],0)
        tcp[12]=0xb0; tcp[13]=16
        for n in (0, 9):
            ip[2:4]=struct.pack('!H',64+n)
            frame=b'\0'*12+b'\x08\x00'+ip+tcp+b'\0'*24+b'x'*n
            item=observer.parse_frame(frame,local,remote,4433,'tcp')
            self.assertEqual(item['tcp_payload_bytes'],n)
            self.assertNotIn('payload', item)
        tcp[12]=0x40
        self.assertEqual(observer.parse_frame(b'\0'*12+b'\x08\x00'+ip+tcp+b'\0'*33,
                                              local,remote,4433,'tcp'), 'invalid_tcp_header')

    def test_cold_boundary_excludes_delayed_prior_connection(self):
        c=observer.Collector('tcp'); c.capture_start_ns=100
        old={'direction':'server_to_client','ip_bytes':76,'client_port':1,
             'tcp_flags':{'syn':False,'ack':True,'fin':False,'rst':False}}
        syn={'direction':'client_to_server','ip_bytes':60,'client_port':2,
             'tcp_flags':{'syn':True,'ack':False,'fin':False,'rst':False}}
        c.observe(old,120); c.observe(syn,200)
        raw=c.report('id','eth0',200,{'packets':2,'drops':0},'signal')
        self.assertEqual(capture.segment(raw,100,'tcp','cold',290)['phase_check'],'unknown')
        filtered=capture.segment(raw,150,'tcp','cold',290)
        self.assertEqual(filtered['phase_check'],'valid')
        self.assertEqual(len(filtered['packets']),1)

    def test_checkpoint_refuses_incomplete_socket_drain(self):
        def execute(argv,**kwargs):
            if argv[1]=='kill': return ''
            return '{"event":"aligned_checkpoint","number":1,"time_ns":42,"drain_complete":false}'
        with self.assertRaisesRegex(RuntimeError,'did not drain'):
            capture.checkpoint(execute,'container',1)


if __name__=='__main__': unittest.main()
