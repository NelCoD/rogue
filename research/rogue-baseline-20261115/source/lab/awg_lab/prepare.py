#!/usr/bin/env python3
"""Prepare, but never start, a private five-role AWG laboratory.

The supplied images must already exist locally. No Docker, network, TUN,
routes or secrets are touched other than the newly created output directory.
"""
import argparse
import base64
import binascii
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import awg_preflight

IMAGE = re.compile(r'^sha256:[0-9a-f]{64}$')
SCRIPTS = Path(__file__).resolve().parent
TUN_SERVER = '10.253.240.1'
TUN_CLIENT = '10.253.240.2'


def validate_prefix(prefix):
    try:
        net=ipaddress.ip_network(prefix+'.0.0/16',strict=True)
        allowed=tuple(map(ipaddress.ip_network,('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')))
        if net.version!=4 or not any(net.subnet_of(a) for a in allowed): raise ValueError()
        for octet in (141,142,143,144):
            if ipaddress.ip_network(f'{prefix}.{octet}.0/24').overlaps(ipaddress.ip_network('10.253.240.0/30')):
                raise ValueError()
    except ValueError:
        raise ValueError('prefix must be a private IPv4 /16 outside the tunnel subnet') from None
    return prefix


def read_key(path):
    # Only standard 32-byte WireGuard-format keys, never copied into a report.
    try:
        text=Path(path).read_bytes().strip()
        if len(text)!=44 or len(base64.b64decode(text,validate=True))!=32: raise ValueError()
    except (OSError,ValueError,binascii.Error): raise ValueError('invalid or unreadable key file') from None
    return text+b'\n'


def compose_spec(root,prefix,awg_image,lab_image,backend='uapi',profile='baseline',seed=20261114,awg_profile='default',suite=False,per_cell=1,tunnel_id=''):
    validate_prefix(prefix)
    if backend not in ('uapi','cli'): raise ValueError('invalid configuration backend')
    if type(suite) is not bool or type(per_cell) is not int or not 1<=per_cell<=20: raise ValueError('invalid workload suite')
    if not isinstance(tunnel_id,str) or len(tunnel_id)>128: raise ValueError('invalid tunnel identifier')
    if profile not in ('baseline','delay','loss','reorder'): raise ValueError('invalid impairment profile')
    if awg_profile not in ('default','junk3'): raise ValueError('invalid AWG profile')
    seed=int(seed)
    if not IMAGE.fullmatch(awg_image) or not IMAGE.fullmatch(lab_image):
        raise ValueError('images must be explicit local sha256 IDs')
    root=Path(root).resolve(); scripts=root/'scripts'
    def bind(source,target):
        return {'type':'bind','source':str(source),'target':target,'read_only':True,
                'bind':{'create_host_path':False}}
    def service(image,role,networks):
        return {'image':image,'pull_policy':'never','read_only':True,'cap_drop':['ALL'],
                'security_opt':['no-new-privileges:true'],
                'environment':{'AWG_LAB_PREFIX':prefix,'AWG_LAB_CONFIG_BACKEND':backend,
                               'AWG_LAB_PROFILE':profile,'AWG_LAB_SEED':str(seed),
                               'AWG_LAB_SUITE':'1' if suite else '0','AWG_LAB_PER_CELL':str(per_cell),
                               'AWG_LAB_TUNNEL_ID':tunnel_id,
                               'AWG_LAB_TRANSPORT_PROFILE':awg_profile,
                               'PYTHONDONTWRITEBYTECODE':'1','PYTHONUNBUFFERED':'1'},
                'entrypoint':['python'],'command':['/lab/awg_lab/roles.py',role],
                'networks':networks,'volumes':[bind(scripts,'/lab/awg_lab')]}
    def net(ip): return {'ipv4_address':prefix+'.'+ip}
    app=service(lab_image,'app',{'appnet':net('141.2')})
    client=service(awg_image,'client',{'appnet':net('141.3'),'front':net('142.2')})
    observer=service(lab_image,'observer',{'front':net('142.3'),'back':net('143.2')})
    server=service(awg_image,'server',{'back':net('143.3'),'resource':net('144.2')})
    control=service(lab_image,'control',{'resource':net('144.3')})
    for peer,local,remote in ((client,'client','server'),(server,'server','client')):
        peer['cap_add']=['NET_ADMIN']
        peer['devices']=[{'source':'/dev/net/tun','target':'/dev/net/tun','permissions':'rw'}]
        peer['volumes'] += [bind(root/(local+'.key'),'/keys/private'),
                            bind(root/(remote+'.pub'),'/keys/peer.pub'),
                            {'type':'tmpfs','target':'/run/amneziawg','tmpfs':{'size':1048576,'mode':448}}]
    networks={name:{'internal':True,'ipam':{'config':[{'subnet':f'{prefix}.{octet}.0/24'}]}}
              for name,octet in (('appnet',141),('front',142),('back',143),('resource',144))}
    return {'services':{'app':app,'awg_client':client,'observer':observer,'awg_server':server,'control':control},
            'networks':networks}


def prepare(target,prefix,awg_image,lab_image,keys,backend='uapi',profile='baseline',seed=20261114,awg_profile='default',suite=False,per_cell=1,tunnel_id=''):
    validate_prefix(prefix)
    if not IMAGE.fullmatch(awg_image) or not IMAGE.fullmatch(lab_image): raise ValueError('invalid image ID')
    material={name:read_key(path) for name,path in keys.items()}
    if set(material)!={'client.key','client.pub','server.key','server.pub'}: raise ValueError('four keys required')
    target=Path(target).absolute()
    target.mkdir(mode=0o700,parents=False,exist_ok=False)
    try:
        (target/'scripts').mkdir(mode=0o700)
        shutil.copy2(SCRIPTS/'roles.py',target/'scripts'/'roles.py')
        shutil.copy2(SCRIPTS.parent/'udp_impair.py',target/'scripts'/'udp_impair.py')
        shutil.copy2(SCRIPTS.parent/'workload_contract.py',target/'scripts'/'workload_contract.py')
        for name,data in material.items():
            path=target/name
            fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,'wb') as f: f.write(data)
        spec=compose_spec(target,prefix,awg_image,lab_image,backend,profile,seed,awg_profile,suite,per_cell,tunnel_id)
        errors=awg_preflight.inspect(spec,target,{awg_image,lab_image})
        if errors: raise RuntimeError('internal preflight rejected template: '+'; '.join(errors))
        (target/'compose.json').write_text(json.dumps(spec,indent=2)+'\n')
        return target
    except BaseException:
        shutil.rmtree(target)
        raise


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--target',required=True,type=Path,help='new private directory; must not already exist')
    p.add_argument('--prefix',required=True,help='isolated private IPv4 /16 prefix')
    p.add_argument('--awg-image',required=True,help='local pinned image ID for peers')
    p.add_argument('--lab-image',required=True,help='local pinned image ID for other roles')
    p.add_argument('--backend',choices=('uapi','cli'),default='uapi',help='UAPI socket or awg CLI')
    p.add_argument('--profile',choices=('baseline','delay','loss','reorder'),default='baseline')
    p.add_argument('--seed',type=int,default=20261114)
    p.add_argument('--awg-profile',choices=('default','junk3'),default='default')
    for name in ('client-key','client-pub','server-key','server-pub'): p.add_argument('--'+name,required=True,type=Path)
    a=p.parse_args(); keys={'client.key':a.client_key,'client.pub':a.client_pub,'server.key':a.server_key,'server.pub':a.server_pub}
    try: result=prepare(a.target,a.prefix,a.awg_image,a.lab_image,keys,a.backend,a.profile,a.seed,a.awg_profile)
    except (OSError,ValueError,RuntimeError) as exc: p.exit(1,'awg_lab preparation failed: '+str(exc)+'\n')
    print(json.dumps({'status':'prepared_only','directory':str(result),'config':str(result/'compose.json'),
                      'warning':'keypair correspondence, image provenance, subnet availability, TUN and runtime isolation have not been verified'}))
    return 0


if __name__=='__main__': raise SystemExit(main())
