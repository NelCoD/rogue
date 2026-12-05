#!/usr/bin/env python3
"""Statically check a proposed AWG Compose JSON; does not call Docker or open TUN.

This is an intentionally narrow policy check, not proof of runtime isolation.
It accepts JSON produced by `docker compose config --format json` for the
five-role AWG experiment described in research/awg-local-preparation.md.
"""
import argparse
import json
from pathlib import Path
import re
import sys


ATTACHMENTS = {'app': {'appnet'}, 'awg_client': {'appnet', 'front'},
               'observer': {'front', 'back'}, 'awg_server': {'back', 'resource'},
               'control': {'resource'}}
AWG_ROLES = {'awg_client', 'awg_server'}
NETWORKS = {'appnet', 'front', 'back', 'resource'}
IMAGE = re.compile(r'^sha256:[0-9a-f]{64}$')


def inspect(config, runtime_root, image_ids):
    """Return a list of policy violations; no filesystem/network mutation."""
    errors=[]
    root=Path(runtime_root)
    if not root.is_absolute() or not root.is_dir(): return ['runtime root must be an existing absolute directory']
    root=root.resolve()
    if not isinstance(config,dict): return ['configuration must be an object']
    if not image_ids or any(not isinstance(x,str) or not IMAGE.fullmatch(x) for x in image_ids):
        return ['at least one explicit local image ID is required']
    services=config.get('services'); networks=config.get('networks')
    if not isinstance(services,dict) or set(services)!=set(ATTACHMENTS):
        return ['service names must match the five-role AWG topology']
    if not isinstance(networks,dict) or set(networks)!=NETWORKS:
        return ['network names must match the four isolated segments']
    for name,network in networks.items():
        if (not isinstance(network,dict) or network.get('internal') is not True or network.get('external') or
            network.get('driver') not in (None,'bridge') or network.get('driver_opts')):
            errors.append(name+': network must be internal and not external')
    for name,service in services.items():
        if not isinstance(service,dict): errors.append(name+': service must be an object'); continue
        if service.get('image') not in image_ids or service.get('pull_policy')!='never' or service.get('build'):
            errors.append(name+': image must be explicitly approved by ID, pull_policy never, no build')
        dropped=service.get('cap_drop',[])
        if service.get('read_only') is not True or not isinstance(dropped,list) or set(dropped)!={'ALL'}:
            errors.append(name+': read-only root and cap_drop ALL required')
        options=service.get('security_opt',[])
        if not isinstance(options,list) or not options or any(x not in ('no-new-privileges:true','no-new-privileges=true') for x in options):
            errors.append(name+': only no-new-privileges is permitted')
        if any(service.get(k) for k in ('privileged','network_mode','pid','ipc','uts','userns_mode','cgroup',
                                         'ports','sysctls','device_cgroup_rules','links','extra_hosts',
                                         'volumes_from','secrets','configs','runtime')):
            errors.append(name+': unexpected namespace, connectivity, privilege or mount configuration')
        attached=service.get('networks',{})
        if not isinstance(attached,(dict,list)) or set(attached)!=ATTACHMENTS[name]:
            errors.append(name+': unexpected network attachment')
        capabilities=service.get('cap_add',[])
        if not isinstance(capabilities,list) or set(capabilities)!=({'NET_ADMIN'} if name in AWG_ROLES else set()):
            errors.append(name+': unexpected capabilities')
        devices=service.get('devices',[])
        expected=[{'source':'/dev/net/tun','target':'/dev/net/tun','permissions':'rw'}] if name in AWG_ROLES else []
        if devices!=expected:
            errors.append(name+': unexpected device; AWG peers require only /dev/net/tun rw')
        for volume in service.get('volumes',[]):
            if not isinstance(volume,dict): errors.append(name+': unresolved volume'); continue
            if volume.get('type')=='tmpfs' and volume.get('target') in ('/run/amneziawg','/var/run/amneziawg'):
                continue
            source=volume.get('source')
            if (volume.get('type')!='bind' or volume.get('read_only') is not True or
                not isinstance(source,str) or not Path(source).is_absolute() or
                not Path(source).resolve().is_relative_to(root)):
                errors.append(name+': only read-only bind mounts under runtime root are permitted')
    return errors


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config',required=True,type=Path,help='resolved Compose configuration JSON')
    parser.add_argument('--runtime-root',required=True,type=Path)
    parser.add_argument('--image-id',required=True,action='append',help='explicitly allowed local sha256 image ID; repeat as needed')
    args=parser.parse_args()
    try:
        config=json.loads(args.config.read_text())
        errors=inspect(config,args.runtime_root,set(args.image_id))
    except (OSError,ValueError,TypeError) as exc:
        print(json.dumps({'status':'error','reason':type(exc).__name__}),file=sys.stderr)
        return 2
    print(json.dumps({'status':'rejected' if errors else 'policy_pass',
                      'errors':errors,
                      'limitations':['static policy only; no runtime or egress check',
                                     'image origin, executable behavior and TUN functionality not verified']},ensure_ascii=False,indent=2))
    return 1 if errors else 0


if __name__=='__main__':sys.exit(main())
