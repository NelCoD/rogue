#!/usr/bin/env python3
"""Fixed, isolated client forwarding and SNAT rules for Xray TUN PoC."""
import json
import os
from pathlib import Path
import sys

path=Path('/work/nat')
if not path.exists(): path=Path(__file__).resolve().parent.parent/'nat_poc'
sys.path.insert(0,str(path))
import nft_kernel as nft


def rules(prefix):
    nft.lab_rules('client',prefix)  # validates canonical private /16 and TUN disjointness
    app=prefix+'.1.2'; resource=prefix+'.3.3'; trap=prefix+'.3.4'; table='rogue_lab'
    ops=[nft.table(table),nft.chain(table,'forward','filter',2,0,0),nft.chain(table,'prerouting','nat',0,-100),nft.chain(table,'postrouting','nat',4,100)]
    for alias,target in ((prefix+'.1.20',resource),(prefix+'.1.21',trap)):
        ops.append(nft.rule(table,'prerouting',nft.ip_match(12,app)+nft.ip_match(16,alias)+nft.counter()+nft.nat(1,target)))
    for target in (resource,trap):
        for src,dst in ((app,target),(target,app)):
            ops.append(nft.rule(table,'forward',nft.ip_match(12,src)+nft.ip_match(16,dst)+nft.counter()+nft.accept()))
        ops.append(nft.rule(table,'postrouting',nft.ip_match(12,app)+nft.ip_match(16,target)+nft.counter()+nft.nat(0,'10.253.240.2')))
    ops.append(nft.rule(table,'forward',nft.counter()))
    return ops


if __name__=='__main__':
    nft.transaction(rules(os.environ['GATEWAY_PREFIX']))
    print(json.dumps({'status':'installed','rules':nft.dump_rules()}))
