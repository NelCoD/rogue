#!/usr/bin/env python3
"""Probe Linux TUN in disposable network-none containers; no host routes changed.

Requires an already-present trusted image with Python. Results apply to this
Docker backend and are not a test of AmneziaWG or general network isolation.
"""
import argparse
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time


PROBE = r'''import errno,fcntl,json,os,socket,stat,struct,sys,time
hold=sys.argv[1]=='hold'
interfaces=lambda: sorted(name for _,name in socket.if_nameindex())
def active_interfaces():
 with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as ctl:
  return [name for name in interfaces() if struct.unpack('H',fcntl.ioctl(ctl.fileno(),0x8913,struct.pack('256s',name.encode()))[16:18])[0]&1]
status=open('/proc/self/status').read().splitlines()
cap=next(line.split(':',1)[1].strip() for line in status if line.startswith('CapEff:'))
with open('/proc/net/route') as routes:
 default=any(len(x.split())>1 and x.split()[1]=='00000000' for x in routes.readlines()[1:])
out={'namespace':os.readlink('/proc/self/ns/net'),'cap_eff':cap,
     'interfaces_before':interfaces(),'interfaces_up_before':active_interfaces(),'default_route':default,'device_exists':os.path.exists('/dev/net/tun'),
     'stage':None,'errno':None,'created':False,'removed_after_close':None}
fd=None
try:
 fd=os.open('/dev/net/tun',os.O_RDWR)
 st=os.fstat(fd)
 out['device_char']=stat.S_ISCHR(st.st_mode)
 out['device_major_minor']=[os.major(st.st_rdev),os.minor(st.st_rdev)]
 out['stage']='ioctl'
 fcntl.ioctl(fd,0x400454ca,struct.pack('16sH',b'labtun0',0x1001))
 out['created']=True
 out['interfaces_open']=interfaces()
 if hold:
  print(json.dumps(out),flush=True);time.sleep(60)
 os.close(fd);fd=None
 out['removed_after_close']='labtun0' not in interfaces()
except OSError as exc:
 out['stage']=out['stage'] or 'open';out['errno']=exc.errno
finally:
 if fd is not None:os.close(fd)
if not hold or not out['created']: print(json.dumps(out),flush=True)
'''


def command(args,timeout=20):
    return subprocess.run(args,text=True,capture_output=True,timeout=timeout)


def local_docker():
    host=os.environ.get('DOCKER_HOST')
    context=os.environ.get('DOCKER_CONTEXT')
    if host and not context:
        if not host.startswith('unix://'): raise ValueError('remote Docker host rejected')
        return
    name=context or checked(['docker','context','show'])
    endpoint=json.loads(checked(['docker','context','inspect','--format','{{json .Endpoints.docker.Host}}',name]))
    if not isinstance(endpoint,str) or not endpoint.startswith('unix://'):
        raise ValueError('remote Docker context rejected')


def checked(args,timeout=20):
    result=command(args,timeout)
    if result.returncode: raise RuntimeError('Docker command failed: '+args[1])
    return result.stdout.strip()


def options(image,name,device=False,admin=False):
    args=['docker','run','--rm','--pull','never','--name',name,'--label','org.codex.tun-probe='+name,
          '--network','none','--cap-drop','ALL','--security-opt','no-new-privileges',
          '--read-only','--pids-limit','32','--memory','128m']
    if admin: args+=['--cap-add','NET_ADMIN']
    if device: args+=['--device','/dev/net/tun:/dev/net/tun:rw']
    return args+['--entrypoint','python',image,'-c',PROBE]


def parse(result):
    if result.returncode:
        return {'status':'setup_error','exit_code':result.returncode}
    try:
        value=json.loads(result.stdout)
        if not isinstance(value,dict): raise ValueError()
        return {'status':'observed',**value}
    except ValueError:
        return {'status':'invalid_output'}


def assess(absent,no_admin,positive,anchor):
    """Distinguish unsupported setup from a tested denial and successful TUN."""
    values=(absent,no_admin,positive,anchor)
    if any(x.get('status')=='setup_error' for x in values):
        return 'inconclusive'
    try:
        no_network=lambda x: x['interfaces_up_before']==['lo'] and x['default_route'] is False
        if (all(no_network(x) for x in values)
            and absent['stage']=='open' and absent['errno']==2 and not absent['device_exists'] and int(absent['cap_eff'],16)==0
            and no_admin['device_exists'] and no_admin['device_char'] and no_admin['device_major_minor']==[10,200]
            and no_admin['stage']=='ioctl' and no_admin['errno']==1 and int(no_admin['cap_eff'],16)==0
            and positive['created'] and positive['removed_after_close'] and int(positive['cap_eff'],16)==1<<12
            and positive['device_char'] and positive['device_major_minor']==[10,200]
            and anchor['created'] and int(anchor['cap_eff'],16)==1<<12 and anchor['device_char']
            and anchor['device_major_minor']==[10,200] and 'labtun0' in anchor['interfaces_open']
            and anchor['alive_when_peer_observed'] is True
            and anchor['namespace']!=absent['namespace'] and 'labtun0' not in absent['interfaces_before']):
            return 'pass'
    except (KeyError,TypeError,ValueError):
        pass
    return 'fail'


def run(image):
    local_docker()
    image_id=checked(['docker','image','inspect','--format','{{.Id}}',image])
    if not (image_id.startswith('sha256:') and len(image_id)==71 and all(x in '0123456789abcdef' for x in image_id[7:])):
        raise ValueError('invalid local image ID')
    prefix='rogue-tun-'+secrets.token_hex(8)
    for suffix in ('-hold','-absent','-nocap','-positive'):
        present=checked(['docker','ps','-aq','--filter','name=^/'+prefix+suffix+'$'])
        if present: raise RuntimeError('generated container name already exists')
    hold_name=prefix+'-hold'; names=[prefix+s for s in ('-hold','-absent','-nocap','-positive')]; cleanup_ok=False
    report={'schema':1,'model':'disposable Docker network-none containers; Linux TUN ioctl',
            'image_id':image_id,'container_prefix':prefix,
            'limitations':['not AmneziaWG, not a packet or throughput test',
                           'no proof of Windows support or general host/internet isolation',
                           'CAP_NET_ADMIN is broad within the isolated network namespace']}
    try:
        args=options(image_id,hold_name,device=True,admin=True)
        # --rm and -d apply to this uniquely named container only.
        args.insert(2,'-d')
        result=command(args+['hold'])
        if result.returncode:
            anchor={'status':'setup_error','exit_code':result.returncode}
        else:
            deadline=time.monotonic()+10; anchor={'status':'invalid_output'}
            while time.monotonic()<deadline:
                logs=command(['docker','logs',hold_name])
                if logs.stdout.strip():
                    anchor=parse(logs);break
                time.sleep(.1)
        absent=parse(command(options(image_id,prefix+'-absent')+['once']))
        if anchor.get('status')=='observed':
            state=command(['docker','inspect','--format','{{.State.Running}}',hold_name])
            anchor['alive_when_peer_observed']=state.returncode==0 and state.stdout.strip()=='true'
        no_admin=parse(command(options(image_id,prefix+'-nocap',device=True)+['once']))
        positive=parse(command(options(image_id,prefix+'-positive',device=True,admin=True)+['once']))
        report.update(absent=absent,no_admin=no_admin,positive=positive,simultaneous_anchor=anchor)
        report['status']=assess(absent,no_admin,positive,anchor)
    finally:
        for name in names:
            owned=checked(['docker','ps','-aq','--filter','name=^/'+name+'$',
                           '--filter','label=org.codex.tun-probe='+name]).splitlines()
            for container in owned: command(['docker','rm','-f',container])
        cleanup_ok=all(not checked(['docker','ps','-aq','--filter','name=^/'+name+'$']) for name in names)
        report['cleanup_ok']=cleanup_ok
    if not cleanup_ok: report['status']='fail'
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image',required=True,help='pre-existing trusted local image ID')
    parser.add_argument('--output',type=Path,required=True,help='new report file')
    args=parser.parse_args()
    if args.output.exists(): parser.error('choose a new output file')
    try:
        result=run(args.image)
        with args.output.open('x') as f: json.dump(result,f,ensure_ascii=False,indent=2); f.write('\n')
    except (OSError,ValueError,RuntimeError,subprocess.TimeoutExpired) as exc:
        print('tun_probe: '+type(exc).__name__+': '+str(exc),file=sys.stderr);return 1
    print(json.dumps(result,ensure_ascii=False,indent=2))
    return 0 if result['status']=='pass' else 2 if result['status']=='inconclusive' else 1


if __name__=='__main__':sys.exit(main())
