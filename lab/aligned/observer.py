#!/usr/bin/env python3
"""Packet observer with TCP flags and a shared Linux monotonic clock origin."""
import argparse
import json
import select
import signal
import socket
import struct
import time
import packet_capture as base

parse_base = base.parse_frame
collector_base = base.Collector


def parse_frame(frame, local, remote, port, protocol):
    result = parse_base(frame, local, remote, port, protocol, inspect_udp=True)
    if isinstance(result, dict) and protocol == 'tcp':
        offset=14; ether=int.from_bytes(frame[12:14],'big')
        for _ in range(2):
            if ether not in (0x8100,0x88a8): break
            ether=int.from_bytes(frame[offset+2:offset+4],'big'); offset+=4
        ip=frame[offset:]; ihl=(ip[0]&15)*4; flags=ip[ihl+13]
        header=(ip[ihl+12] >> 4)*4
        if header < 20 or ihl+header > result['ip_bytes']:
            return 'invalid_tcp_header'
        # A SACK or timestamp ACK can exceed 60 bytes without carrying data.
        result['tcp_payload_bytes']=result['ip_bytes']-ihl-header
        result['tcp_flags']={'syn':bool(flags&2),'ack':bool(flags&16),'fin':bool(flags&1),'rst':bool(flags&4)}
    return result


class Collector(collector_base):
    def observe(self, record, now_ns):
        before=len(self.packets)
        super().observe(record,now_ns)
        if len(self.packets)>before and isinstance(record,dict):
            self.packets[-1]['tcp_flags']=record.get('tcp_flags')
            if 'tcp_payload_bytes' in record:
                self.packets[-1]['tcp_payload_bytes']=record['tcp_payload_bytes']

    def report(self,*args,**kwargs):
        result=super().report(*args,**kwargs)
        result['capture_origin_ns']=self.capture_start_ns
        result['schema']='rogue-aligned-packet-v1'
        return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--local-ip',required=True); p.add_argument('--remote-ip',required=True)
    p.add_argument('--port',required=True,type=int); p.add_argument('--protocol',choices=('tcp','udp'),required=True)
    p.add_argument('--run-id',required=True); p.add_argument('--window-ms',type=int,default=1000)
    p.add_argument('--burst-gap-ms',type=int,default=100); p.add_argument('--max-seconds',type=int,default=300)
    p.add_argument('--force-buffer-mib',type=int,default=0)
    args=p.parse_args(); local=base.private_address(args.local_ip); remote=base.private_address(args.remote_ip)
    if local==remote or not 1<=args.port<=65535 or not 1<=args.max_seconds<=900 or len(args.run_id)>128 or not 0<=args.force_buffer_mib<=32:
        raise ValueError('invalid capture scope')
    collector=Collector(args.protocol,args.window_ms,args.burst_gap_ms)
    interface=base.find_interface(args.local_ip); offloads=base.read_offloads(interface)
    running=True; pending=False; checkpoints=[]
    def stop(_signal,_frame):
        nonlocal running
        running=False
    def request_checkpoint(_signal,_frame):
        nonlocal pending
        pending=True
    signal.signal(signal.SIGTERM,stop); signal.signal(signal.SIGINT,stop); signal.signal(signal.SIGUSR1,request_checkpoint)
    with socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(3)) as sock:
        if args.force_buffer_mib: sock.setsockopt(socket.SOL_SOCKET,33,args.force_buffer_mib*1024*1024)
        else: sock.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,4*1024*1024)
        buffer_bytes=sock.getsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF)
        sock.bind((interface,0)); sock.setblocking(False)
        start=time.monotonic_ns(); collector.capture_start_ns=start
        print(json.dumps({'event':'packet_capture_ready','schema':'rogue-aligned-packet-v1','interface':interface}),flush=True)
        deadline=start+args.max_seconds*1_000_000_000
        def drain():
            end=time.monotonic()+2; count=0
            while time.monotonic()<end and count<100000:
                try: frame=sock.recv(131072)
                except BlockingIOError: return True
                collector.observe(parse_frame(frame,local,remote,args.port,args.protocol),time.monotonic_ns()); count+=1
            return False
        while running and time.monotonic_ns()<deadline:
            if pending:
                complete=drain(); item={'event':'aligned_checkpoint','number':len(checkpoints)+1,
                                        'time_ns':time.monotonic_ns(),'drain_complete':complete}
                checkpoints.append(item); pending=False; print(json.dumps(item),flush=True)
            ready,_,_=select.select([sock],[],[],.2)
            if ready:
                try: frame=sock.recv(131072)
                except BlockingIOError: continue
                collector.observe(parse_frame(frame,local,remote,args.port,args.protocol),time.monotonic_ns())
        drained=drain()
        try:
            packets,drops=struct.unpack('II',sock.getsockopt(263,6,8)); kernel={'packets':packets,'drops':drops}
        except OSError: kernel={'packets':None,'drops':None}
        report=collector.report(args.run_id,interface,time.monotonic_ns()-start,kernel,
                                'signal' if not running else 'time_limit',offloads,buffer_bytes,
                                drain_complete=drained and all(x['drain_complete'] for x in checkpoints))
        report['drain_complete']=drained; report['checkpoints']=checkpoints
        print(json.dumps(report,separators=(',',':')),flush=True)


if __name__=='__main__': main()
