#!/usr/bin/env python3
"""Packet observer with TCP flags and a shared Linux monotonic clock origin."""
import packet_capture as base

parse_base = base.parse_frame
collector_base = base.Collector


def parse_frame(frame, local, remote, port, protocol):
    result = parse_base(frame, local, remote, port, protocol)
    if isinstance(result, dict) and protocol == 'tcp':
        offset=14; ether=int.from_bytes(frame[12:14],'big')
        for _ in range(2):
            if ether not in (0x8100,0x88a8): break
            ether=int.from_bytes(frame[offset+2:offset+4],'big'); offset+=4
        ip=frame[offset:]; ihl=(ip[0]&15)*4; flags=ip[ihl+13]
        result['tcp_flags']={'syn':bool(flags&2),'ack':bool(flags&16),'fin':bool(flags&1),'rst':bool(flags&4)}
    return result


class Collector(collector_base):
    def observe(self, record, now_ns):
        before=len(self.packets)
        super().observe(record,now_ns)
        if len(self.packets)>before and isinstance(record,dict):
            self.packets[-1]['tcp_flags']=record.get('tcp_flags')

    def report(self,*args,**kwargs):
        result=super().report(*args,**kwargs)
        result['capture_origin_ns']=self.capture_start_ns
        result['schema']='rogue-aligned-packet-v1'
        return result


if __name__=='__main__':
    base.parse_frame=parse_frame
    base.Collector=Collector
    base.main()
