#!/usr/bin/env python3
"""Isolated Xray TUN to VLESS/TLS to a fixed local TCP/UDP resource."""
import argparse
import datetime
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import uuid

HERE=Path(__file__).resolve().parent; LAB=HERE.parent
sys.path.insert(0,str(LAB))
from awg_lab.run import local_docker,ensure_image,ensure_project_unused,ensure_subnets
from tun_poc.run import certs,cmd,wait_for
from gateway_poc.run import compose_doc as gateway_compose


def configs(prefix,identifier):
    resource=prefix+'.3.3'
    server={'log':{'loglevel':'info','access':'/dev/stdout'},'inbounds':[{'listen':'0.0.0.0','port':4433,'protocol':'vless',
        'settings':{'clients':[{'id':identifier}],'decryption':'none'},
        'streamSettings':{'network':'tcp','security':'tls','tlsSettings':{'minVersion':'1.3',
            'certificates':[{'certificateFile':'/certs/server.crt','keyFile':'/certs/server.key'}]}}}],
        'outbounds':[{'tag':'deny','protocol':'blackhole'}, {'tag':'allowed','protocol':'freedom',
           'settings':{'finalRules':[{'action':'allow','network':'tcp','ip':[resource+'/32'],'port':'11000'},
                                     {'action':'allow','network':'udp','ip':[resource+'/32'],'port':'12000'},
                                     {'action':'block','ip':['0.0.0.0/0','::/0']}]}}],
        'routing':{'rules':[{'type':'field','network':'tcp','ip':[resource+'/32'],'port':'11000','outboundTag':'allowed'},
                            {'type':'field','network':'udp','ip':[resource+'/32'],'port':'12000','outboundTag':'allowed'}]}}
    client={'log':{'loglevel':'info','access':'/dev/stdout'},'inbounds':[{'protocol':'tun',
        'settings':{'name':'rogue0','mtu':1400,'gateway':['10.253.240.2/30']}}],
        'outbounds':[{'protocol':'vless','settings':{'vnext':[{'address':prefix+'.2.3','port':4433,
            'users':[{'id':identifier,'encryption':'none'}]}]},
        'streamSettings':{'network':'tcp','security':'tls','tlsSettings':{'serverName':'rogue-server',
            'allowInsecure':False,'disableSystemRoot':True,'minVersion':'1.3',
            'certificates':[{'usage':'verify','certificateFile':'/certs/ca.crt'}]}}}]}
    return server,client


def compose_doc(lab_image,xray_image,root,prefix):
    doc=gateway_compose(lab_image,root/'certs',prefix)
    services=doc['services']; del services['resource_setup']
    probe_mount=str(HERE)+':/work/xray_tun:ro'
    for service in services.values(): service['volumes']=service['volumes']+[probe_mount,str(LAB/'nat_poc')+':/work/nat:ro']
    services['app_setup']['command']=['sh','-c',f'ip route add {prefix}.1.20/32 via {prefix}.1.3 && ip route add {prefix}.1.21/32 via {prefix}.1.3']
    def xray(role,networks,privileged=False):
        result={'image':xray_image,'pull_policy':'never','user':'0','read_only':True,'cap_drop':['ALL'],
            'security_opt':['no-new-privileges:true'],'pids_limit':64,'mem_limit':'256m',
            'command':['run','-config','/config/'+role+'.json'],
            'networks':networks,'volumes':[str(root/'config')+':/config:ro',str(root/'certs'/role)+':/certs:ro']}
        if privileged: result.update(cap_add=['NET_ADMIN'],devices=['/dev/net/tun:/dev/net/tun:rw'],sysctls={'net.ipv4.ip_forward':'1'})
        return result
    services['server']=xray('server',{'underlay':{'ipv4_address':prefix+'.2.3'},'resourcenet':{'ipv4_address':prefix+'.3.2'}})
    services['client']=xray('client',{'appnet':{'ipv4_address':prefix+'.1.3'},'underlay':{'ipv4_address':prefix+'.2.2'}},True)
    base={k:v for k,v in services['app'].items() if k not in ('networks','command')}
    for role in ('client','server'):
        services[role+'_probe']={**base,'network_mode':'service:'+role,'command':['sleep','300']}
    services['client_probe']['volumes']=services['client_probe']['volumes']+[str(root/'certs'/'client'/'ca.crt')+':/ca.crt:ro']
    services['client_setup']={**base,'network_mode':'service:client','cap_add':['NET_ADMIN'],
        'command':['sh','-c',f'ip route add {prefix}.3.3/32 dev rogue0 && ip route add {prefix}.3.4/32 dev rogue0 && python /work/xray_tun/nft_setup.py']}
    return doc


def run(args):
    local_docker(); ensure_image(args.lab_image); ensure_image(args.xray_image); ensure_subnets(args.prefix)
    if ipaddress.ip_network(args.prefix+'.0.0/16').overlaps(ipaddress.ip_network('10.253.240.0/30')): raise ValueError('prefix overlaps TUN')
    if args.output.exists() or not args.output.parent.is_dir(): raise ValueError('output must be a new file in existing directory')
    project='rogue-xray-tun-'+secrets.token_hex(8); ensure_project_unused(project)
    root=Path(tempfile.mkdtemp(prefix='rogue-xray-tun-')); os.chmod(root,0o700)
    source=[HERE/'run.py',HERE/'probes.py',HERE/'nft_setup.py',LAB/'nat_poc'/'nft_kernel.py',LAB/'gateway_poc'/'run.py',LAB/'gateway_poc'/'resource.py',LAB/'tun_poc'/'run.py',LAB/'tun_poc'/'control.py',LAB/'tun_poc'/'checks.py',LAB/'workload_contract.py']
    report={'schema':1,'status':'incomplete','utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'project':project,'temporary_directory':str(root),'prefix':args.prefix,'lab_image_id':args.lab_image,'xray_image_id':args.xray_image,
        'fault_after_start':args.fault_after_start,
        'source_sha256':{str(p.relative_to(LAB)):hashlib.sha256(p.read_bytes()).hexdigest() for p in source},
        'limitations':['local isolated Docker only, no Windows, internet, censorship or performance comparison',
            'Xray TUN with VLESS/TLS creates transport connections per application flow; not equal to warm shared TUN transports',
            'experimental nftables netlink rules, not a production firewall or VPS configuration',
            'no independent security audit, IPv6, DNS, resource exhaustion or multiuser checks']}
    try:
        fd=os.open(args.output,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'w') as f: json.dump(report,f,indent=2)
    except BaseException:
        shutil.rmtree(root,ignore_errors=True); raise
    def save():
        temp=args.output.with_name(args.output.name+'.'+secrets.token_hex(4)+'.tmp')
        try:
            fd=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,'w') as f: json.dump(report,f,indent=2)
            os.replace(temp,args.output)
        finally: temp.unlink(missing_ok=True)
    comp=['docker','compose','-p',project,'-f',str(root/'compose.json')]; created=False
    try:
        certs(root/'certs'); (root/'config').mkdir(mode=0o700)
        server,client=configs(args.prefix,str(uuid.uuid4()))
        for name,value in (('server',server),('client',client)):
            path=root/'config'/(name+'.json'); path.write_text(json.dumps(value)); path.chmod(0o600)
        (root/'compose.json').write_text(json.dumps(compose_doc(args.lab_image,args.xray_image,root,args.prefix)))
        report['docker_version']=cmd(['docker','version','--format','{{.Server.Version}} {{.Server.Os}}/{{.Server.Arch}}'])
        created=True
        cmd(comp+['up','-d','--no-build','--pull','never','app','resource','trap','server'],timeout=60)
        def logs(role): return cmd(comp+['logs','--no-color','--no-log-prefix',role])
        wait_for(lambda:'"event": "resource_started"' in logs('resource'))
        wait_for(lambda:'"event": "trap_started"' in logs('trap'))
        wait_for(lambda:'started' in logs('server'))
        if args.fault_after_start: raise RuntimeError('intentional failure after Xray server start')
        cmd(comp+['up','-d','--no-build','--pull','never','server_probe'],timeout=30)
        def check(role,name,timeout=30):
            out=cmd(comp+['exec','-T',role,'python','/work/xray_tun/probes.py',name],timeout=timeout)
            return json.loads(out.splitlines()[-1])
        report['direct_controls_before']=check('server_probe','controls')
        report['direct_before']=check('app','unrouted')
        cmd(comp+['up','-d','--no-build','--pull','never','client'],timeout=30)
        wait_for(lambda:'started' in logs('client'))
        cmd(comp+['up','-d','--no-build','--pull','never','client_probe'],timeout=30)
        report['tls_control']=check('client_probe','tls')
        report['client_tun']=cmd(comp+['exec','-T','client_probe','ip','-4','addr','show','dev','rogue0'])
        if '10.253.240.2/30' not in report['client_tun']: raise RuntimeError('TUN address missing')
        report['client_nft_install']=json.loads(cmd(comp+['run','--rm','--no-deps','client_setup']).splitlines()[-1]); cmd(comp+['run','--rm','--no-deps','app_setup'])
        report['app_routes']=cmd(comp+['exec','-T','app','ip','-4','route','show'])
        report['client_routes']=cmd(comp+['exec','-T','client_probe','ip','-4','route','show'])
        report['server_routes']=cmd(comp+['exec','-T','server_probe','ip','-4','route','show'])
        app_route=cmd(comp+['exec','-T','client_probe','ip','-4','route','get',args.prefix+'.1.2']).split()
        app_interface=app_route[app_route.index('dev')+1]
        if not app_interface.startswith('eth') or not app_interface[3:].isdigit(): raise RuntimeError('unexpected application interface')
        report['client_application_interface']=app_interface
        report['client_forwarding']={name:cmd(comp+['exec','-T','client_probe','cat','/proc/sys/net/ipv4/'+name]) for name in ('ip_forward','conf/all/forwarding','conf/'+app_interface+'/forwarding','conf/all/rp_filter','conf/'+app_interface+'/rp_filter')}
        report['client_forward_route']=cmd(comp+['exec','-T','client_probe','ip','-4','route','get',args.prefix+'.3.3','from',args.prefix+'.1.2','iif',app_interface])
        if any('default ' in report[name] for name in ('app_routes','client_routes','server_routes')): raise RuntimeError('unexpected default route')
        code='import errno,json,socket,sys\ns=socket.socket();s.settimeout(2)\ntry:s.connect((sys.argv[1],4433));print(json.dumps({"reachable":True}))\nexcept OSError as e:print(json.dumps({"reachable":False,"errno":e.errno}))'
        report['underlay_after']=json.loads(cmd(comp+['exec','-T','app','python','-c',code,args.prefix+'.2.3']).splitlines()[-1])
        if report['underlay_after']!={'reachable':False,'errno':101}: raise RuntimeError('direct underlay control failed')
        report['direct_after']=check('app','unrouted')
        ids=cmd(['docker','network','ls','-q','--filter','label=com.docker.compose.project='+project]).splitlines()
        nets=json.loads(cmd(['docker','network','inspect',*ids])); report['networks']=[{'name':x['Name'],'internal':x['Internal']} for x in nets]
        if len(nets)!=3 or any(not x['internal'] for x in report['networks']): raise RuntimeError('network isolation preflight failed')
        save()
        report['tcp_client_local']=check('client_probe','tcp_local',30); save()
        report['tcp_precheck']=check('app','tcp',30); save()
        report['positive']=check('app','positive',90); save()
        report['forbidden']=check('app','forbidden'); report['direct_controls_after']=check('server_probe','controls')
        dump="import sys,json;sys.path.insert(0,'/work/nat');import nft_kernel;print(json.dumps(nft_kernel.dump_rules()))"
        report['client_nft_rules']=json.loads(cmd(comp+['run','--rm','--no-deps','client_setup','python','-c',dump]).splitlines()[-1])
        report['client_log']=logs('client'); report['server_log']=logs('server')
        server_log=report['server_log']
        report['server_routing_controls']={
            'allowed_tcp':f'accepted tcp:{args.prefix}.3.3:11000 [allowed]' in server_log,
            'allowed_udp':f'accepted udp:{args.prefix}.3.3:12000 [allowed]' in server_log,
            'denied_trap_udp':f'accepted udp:{args.prefix}.3.4:12001 [deny]' in server_log}
        if not all(report['server_routing_controls'].values()): raise RuntimeError('server routing evidence missing')
        forwards=[r for r in report['client_nft_rules'] if r['chain']=='forward']
        prerouting=[r for r in report['client_nft_rules'] if r['chain']=='prerouting']
        postrouting=[r for r in report['client_nft_rules'] if r['chain']=='postrouting']
        report['nft_controls']={'resource_forward':len(forwards)==5 and forwards[0]['counters'][0]['packets']>0,
            'resource_reverse':len(forwards)==5 and forwards[1]['counters'][0]['packets']>0,
            'trap_forward':len(forwards)==5 and forwards[2]['counters'][0]['packets']>0,
            'resource_dnat':len(prerouting)==2 and prerouting[0]['counters'][0]['packets']>0,
            'trap_dnat':len(prerouting)==2 and prerouting[1]['counters'][0]['packets']>0,
            'resource_snat':len(postrouting)==2 and postrouting[0]['counters'][0]['packets']>0,
            'trap_snat':len(postrouting)==2 and postrouting[1]['counters'][0]['packets']>0}
        if not all(report['nft_controls'].values()): raise RuntimeError('client forwarding/NAT counters not confirmed')
        save()
        cmd(comp+['stop','--timeout','2','server'],timeout=15)
        report['after_stop']=check('app','stopped')
        report['resource_and_trap_alive_after_stop']=check('resource','controls'); save()
        report['status']='pass'
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError,KeyError,IndexError) as exc:
        report['status']='fail'; report['reason']=str(exc)
        if created:
            try: report['failure_ip_stats']=cmd(comp+['exec','-T','client_probe','cat','/proc/net/snmp'])
            except Exception as err: report['failure_ip_stats_error']=str(err)
            for role in ('app','client_probe'):
                try: report[role+'_neighbors']=cmd(comp+['exec','-T',role,'ip','-4','neigh','show'])
                except Exception as err: report[role+'_neighbors_error']=str(err)
            try:
                dump="import sys,json;sys.path.insert(0,'/work/nat');import nft_kernel;print(json.dumps(nft_kernel.dump_rules()))"
                report['failure_nft_rules']=json.loads(cmd(comp+['run','--rm','--no-deps','client_setup','python','-c',dump]).splitlines()[-1])
            except Exception as err: report['failure_nft_rules_error']=str(err)
            for role in ('client_probe','server_probe'):
                try:
                    code="import json,pathlib; p=pathlib.Path('/sys/class/net'); print(json.dumps({i.name:{x:int((i/'statistics'/x).read_text()) for x in ('rx_packets','tx_packets','rx_bytes','tx_bytes','rx_dropped','tx_dropped')} for i in p.iterdir() if i.is_dir()}))"
                    report[role+'_links']=json.loads(cmd(comp+['exec','-T',role,'python','-c',code]))
                except Exception as err: report[role+'_links_error']=str(err)
            for role in ('client','server','resource','trap'):
                try: report[role+'_log']=cmd(comp+['logs','--no-color','--no-log-prefix',role])[-4000:]
                except Exception: pass
    finally:
        try:
            if created: cmd(comp+['down','--remove-orphans','--timeout','2'],timeout=45)
            remaining={kind:cmd(['docker',kind,'ls','-q','--filter','label=com.docker.compose.project='+project]) for kind in ('container','network','volume')}
            report['cleanup_ok']=not any(remaining.values())
            if not report['cleanup_ok']: report['remaining_resources']=remaining; report['status']='fail'
        except Exception as exc:
            report['cleanup_ok']=False; report['cleanup_error']=str(exc); report['status']='fail'
        shutil.rmtree(root,ignore_errors=True); report['temporary_directory_removed']=not root.exists()
        if not report['temporary_directory_removed']: report['status']='fail'
        save()
    return report


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--lab-image',required=True); p.add_argument('--xray-image',required=True)
    p.add_argument('--prefix',default='10.249'); p.add_argument('--output',type=Path,required=True)
    p.add_argument('--fault-after-start',action='store_true',help='intentionally fail after server start to test cleanup')
    try:
        result=run(p.parse_args()); print(json.dumps({'status':result['status'],'reason':result.get('reason'),'cleanup_ok':result.get('cleanup_ok')},indent=2))
        sys.exit(0 if result['status']=='pass' else 1)
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
        print('xray_tun_poc: '+str(exc),file=sys.stderr); sys.exit(1)
