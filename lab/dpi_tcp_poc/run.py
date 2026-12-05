#!/usr/bin/env python3
"""Exercise a local SNI rule against the actual Rogue TUN transport."""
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
import random
import time

HERE = Path(__file__).resolve().parent
LAB = HERE.parent
sys.path.insert(0, str(LAB))
from awg_lab.run import local_docker, ensure_image, ensure_project_unused, ensure_subnets
from nat_poc.run import compose_doc as nat_compose
from tun_poc.run import certs, cmd, wait_for
import resource_metrics
import packet_capture_lab
from packet_dataset import capture as dataset_capture
from packet_dataset import scenarios as dataset_scenarios
from xray_compare.run import execute as dataset_execute
import workload_contract


def compose_doc(image, keys, prefix, mode, fixture_alt_sni=False, packet_capture=False, run_id='lab'):
    doc = nat_compose(image, keys, prefix)
    del doc['networks']['underlay']
    for name, octet in (('front', 2), ('back', 4)):
        doc['networks'][name] = {'internal': True, 'ipam': {'config': [{'subnet': f'{prefix}.{octet}.0/24'}]}}
    doc['services']['client']['networks'].pop('underlay')
    doc['services']['client']['networks']['front'] = {'ipv4_address': prefix + '.2.2'}
    if fixture_alt_sni:
        doc['services']['client']['volumes'].append(str(HERE)+':/work/dpi:ro')
        doc['services']['client']['command']=['sh','-c',
            'python /work/dpi/fixture_alt_sni.py > /tmp/peer.log 2>&1; sleep 300']
    doc['services']['server']['networks'].pop('underlay')
    doc['services']['server']['networks']['back'] = {'ipv4_address': prefix + '.4.3', 'aliases': ['vpn-target']}
    template = doc['services']['app']
    doc['services']['observer'] = {**template, 'command': ['python', '/work/dpi/observer.py'],
        'environment': {'DPI_MODE': mode, 'PYTHONPATH': '/work/lab'},
        'volumes': [str(LAB) + ':/work/lab:ro', str(HERE) + ':/work/dpi:ro'],
        'networks': {'front': {'ipv4_address': prefix + '.2.3', 'aliases': ['server']},
                     'back': {'ipv4_address': prefix + '.4.2'}}}
    doc['services']['probe'] = {**template, 'command': ['sleep', '300'],
        'volumes': [str(HERE) + ':/work/dpi:ro', str(keys / 'client') + ':/certs:ro'],
        'networks': {'front': {'ipv4_address': prefix + '.2.4'}}}
    doc['services']['web'] = {**template, 'command': ['python', '/work/dpi/web.py'],
        'volumes': [str(HERE) + ':/work/dpi:ro', str(keys / 'server') + ':/certs:ro'],
        'networks': {'back': {'ipv4_address': prefix + '.4.4', 'aliases': ['web-target']}}}
    if packet_capture:
        doc['services']['packet_capture'] = packet_capture_lab.service(image, run_id, prefix+'.2.3', prefix+'.2.2', 4433, 'tcp')
    return doc


def add_control_name(root):
    # Same CA, server and port for the matching and nonmatching TLS controls.
    ext = root / 'server.ext'
    ext.write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n'
                   'extendedKeyUsage=serverAuth\nsubjectAltName=DNS:rogue-server,DNS:control.local,DNS:web.local\n')
    cmd(['openssl', 'x509', '-req', '-in', str(root / 'server.csr'), '-CA', str(root / 'ca.crt'),
         '-CAkey', str(root / 'ca.key'), '-set_serial', '10', '-out', str(root / 'server' / 'server.crt'),
         '-days', '1', '-sha256', '-extfile', str(ext)], timeout=20)


def measured_tunnel_state(events):
    if any(event.get('event')=='authenticated' for event in events): return 'warm_tunnel_tcp_session'
    if any(event.get('event')=='error' for event in events): return 'tunnel_not_established'
    return 'unknown'


def assess_candidate(events,client_ip,application,client_events,accepted=None):
    """Keep observer decision and application result independent.

    No choice is made when the candidate has zero or multiple observations.
    A passed observer with an application error is an observed failure of
    uncertain cause, not a DPI block or a successful bypass.
    """
    matches=[x for x in events if isinstance(x,dict) and x.get('source_ip')==client_ip]
    accepts=[x for x in (accepted or []) if isinstance(x,dict) and x.get('source_ip')==client_ip]
    outcome=application.get('outcome') if isinstance(application,dict) else None
    application_outcome=outcome if outcome in ('success','error') else 'unknown'
    reason=application.get('reason') if isinstance(application,dict) else None
    result={'observer_status':'missing' if not matches or not accepts else 'ambiguous' if len(matches)!=1 or len(accepts)!=1 else 'unknown',
            'observer_match_count':len(matches),'observer_accept_count':len(accepts),'observer_action':'unknown',
            'application_outcome':application_outcome,'application_reason':reason,
            'tunnel_state':measured_tunnel_state(client_events),
            'classification':'inconclusive','measurement_complete':False}
    if len(matches)!=1 or len(accepts)!=1: return result
    event=matches[0]
    if type(event.get('source_port')) is not int or event.get('source_port')!=accepts[0].get('source_port'):
        result['observer_status']='inconsistent'; return result
    if event.get('observation')!='known' or event.get('action') not in ('pass','blocked'):
        result['observer_status']='unknown'; return result
    result['observer_status']='matched'; result['observer_action']=event['action']
    if application_outcome=='unknown': return result
    if event['action']=='blocked' and application_outcome=='success':
        result['classification']='inconsistent'; return result
    if application_outcome=='success' and result['tunnel_state']!='warm_tunnel_tcp_session':
        result['classification']='inconsistent'; return result
    if event['action']=='blocked': result['classification']='blocked'
    elif application_outcome=='success': result['classification']='passed'
    else: result['classification']='failed_after_observer_pass'
    result['measurement_complete']=True
    return result


def verify_control_events(events,probe_ip,mode,accepted=None):
    matches=[x for x in events if isinstance(x,dict) and x.get('source_ip')==probe_ip]
    accepts=[x for x in (accepted or []) if isinstance(x,dict) and x.get('source_ip')==probe_ip]
    action='blocked' if mode in ('block','drop') else 'pass'
    normal='blocked' if mode=='drop' else 'pass'
    observed=[(x.get('sni'),x.get('action'),x.get('observation')) for x in matches]
    return (observed==[('control.local',normal,'known'),('rogue-server',action,'known'),('web.local',normal,'known')]
            and len(accepts)==3 and all(type(x.get('source_port')) is int for x in accepts)
            and [x.get('source_port') for x in matches]==[x.get('source_port') for x in accepts])


def one_case(image, prefix, mode, output, shared_policy=False, bulk=False,
             fixture_alt_sni=False, fixture_fault_after_workload=False, packet_capture=False,
             packet_dataset=False, dataset_seed=0):
    project = 'rogue-dpi-tcp-' + secrets.token_hex(8)
    ensure_project_unused(project)
    root = Path(tempfile.mkdtemp(prefix='rogue-dpi-tcp-'))
    os.chmod(root, 0o700)
    comp = ['docker', 'compose', '-p', project, '-f', str(root / 'compose.json')]
    result = {'mode': mode, 'project': project, 'status': 'incomplete', 'cleanup_ok': None,
              'fixture_alt_sni':fixture_alt_sni,'fixture_fault_after_workload':fixture_fault_after_workload,
              'temporary_directory': str(root)}

    def save():
        tmp = output.with_name(output.name + '.' + secrets.token_hex(4) + '.tmp')
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'w') as stream:
                json.dump(result, stream, indent=2, ensure_ascii=False)
            os.replace(tmp, output)
        finally:
            tmp.unlink(missing_ok=True)

    save()
    created = False; client_started=False; client_stopped=False; capture_started=False
    def stop_candidate():
        nonlocal client_stopped
        if not client_started or client_stopped: return
        text=cmd(comp+['exec','-T','client','cat','/tmp/peer.log'])
        result['client_events']=[json.loads(line) for line in text.splitlines() if line.startswith('{')]
        cmd(comp+['stop','--timeout','2','client'],timeout=15)
        client_stopped=True; result['candidate_activity_closed']=True; save()
        # read_hello has a three-second deadline; allow pending accept/decision
        # records to flush after the only candidate source has stopped.
        time.sleep(3.5)
    try:
        certs(root / 'certs')
        add_control_name(root / 'certs')
        (root / 'compose.json').write_text(json.dumps(compose_doc(image, root / 'certs', prefix, mode,fixture_alt_sni,packet_capture,project)))
        result['stage'] = 'starting_containers'
        save()
        created = True
        cmd(comp + ['up', '-d', '--no-build', '--pull', 'never', 'app', 'resource', 'server', 'observer', 'probe', 'web'], timeout=60)
        def logs(role):
            return cmd(comp + ['logs', '--no-color', '--no-log-prefix', role])
        for role in ('server', 'observer', 'web'):
            wait_for(lambda: '"event": "listening"' in logs(role))
        if packet_capture:
            capture_started=True
            packet_capture_lab.start(comp, cmd, wait_for)
        wait_for(lambda: '"event": "resource_started"' in logs('resource'))
        cmd(comp + ['run', '--rm', '--no-deps', 'app_setup'], timeout=30)
        # Probe cannot reach the back-side endpoint directly. A successful
        # observed TLS exchange below is the positive control for this test.
        code = "import socket,sys; s=socket.socket(); s.settimeout(2); sys.exit(1 if s.connect_ex((sys.argv[1],int(sys.argv[2])))==0 else 0)"
        cmd(comp + ['exec', '-T', 'probe', 'python', '-c', code, prefix + '.4.3', '4433'], timeout=8)
        result['direct_underlay_bypass'] = 'unreachable'
        cmd(comp + ['exec', '-T', 'app', 'python', '-c', code, prefix + '.3.3', '11000'], timeout=8)
        result['app_direct_resource_bypass'] = 'unreachable'
        positive = "import socket,sys; s=socket.create_connection((sys.argv[1],11000),timeout=2); s.close()"
        cmd(comp + ['exec', '-T', 'server', 'python', '-c', positive, prefix + '.3.3'], timeout=8)
        result['resource_direct_positive'] = True
        result['stage'] = 'tls_controls'
        save()
        result['controls'] = []
        for name in ('control.local', 'rogue-server'):
            data = cmd(comp + ['exec', '-T', 'probe', 'python', '/work/dpi/probe.py', name], timeout=15)
            result['controls'].append(json.loads(data.splitlines()[-1]))
            save()
        expected_control = 'error' if mode in ('block','drop') else 'success'
        expected_controls = ['error' if mode=='drop' else 'success', expected_control]
        if [row['outcome'] for row in result['controls']] != expected_controls:
            raise RuntimeError('TLS control outcomes did not match the predeclared scenario')
        if shared_policy:
            result['https_direct_positive'] = json.loads(cmd(comp + ['exec','-T','web','python','/work/dpi/web_probe.py','web-target'],timeout=15).splitlines()[-1])
            if result['https_direct_positive']['outcome'] != 'success':
                raise RuntimeError('direct HTTPS positive control failed')
        result['https_control'] = json.loads(cmd(comp + ['exec', '-T', 'probe', 'python', '/work/dpi/web_probe.py'], timeout=15).splitlines()[-1])
        save()
        if result['https_control']['outcome'] != ('error' if mode=='drop' else 'success'):
            raise RuntimeError('HTTPS control failed')
        result['stage'] = 'rogue_tunnel'
        save()
        cmd(comp + ['up', '-d', '--no-build', '--pull', 'never', 'client'], timeout=60)
        client_started=True
        def client_log():
            return cmd(comp + ['exec', '-T', 'client', 'cat', '/tmp/peer.log'])
        if shared_policy:
            target = '"event": "authenticated"' if mode in ('nonmatch','pass') else '"event": "error"'
            wait_for(lambda: target in client_log(), seconds=20)
        else:
            try:
                wait_for(lambda: any(target in client_log() for target in ('"event": "authenticated"','"event": "error"')),seconds=20)
                result['startup_observation']='terminal_event'
            except RuntimeError:
                result['startup_observation']='timeout_or_log_unavailable'
        result['client_events'] = [json.loads(line) for line in client_log().splitlines() if line.startswith('{')]
        before=resource_metrics.snapshot(comp,('client','server')) if shared_policy else None
        output_text = cmd(comp + ['exec', '-T', 'app', 'python', '/work/nat/workload.py', 'short', '1', project], timeout=30)
        result['workload'] = json.loads(output_text.splitlines()[-1])
        if shared_policy: result['workload']['measurement_mode']=measured_tunnel_state(result['client_events'])
        if shared_policy:
            after=resource_metrics.snapshot(comp,('client','server'))
            result['resource_metrics']={'before':before,'after':after,'delta':resource_metrics.delta(before,after)}
        save()
        if fixture_fault_after_workload:
            raise RuntimeError('intentional fixture failure after application result')
        if shared_policy and result['workload']['outcome'] != ('success' if mode in ('nonmatch','pass') else 'error'):
            raise RuntimeError('application outcome did not match scenario')
        if shared_policy and result['resource_metrics']['delta']['status']!='ok':
            raise RuntimeError('resource metrics unavailable')
        if bulk:
            before=resource_metrics.snapshot(comp,('client','server'))
            output_text=cmd(comp+['exec','-T','app','python','/work/nat/workload.py','large','1',project],timeout=60)
            result['bulk_workload']=json.loads(output_text.splitlines()[-1])
            result['bulk_workload']['measurement_mode']=measured_tunnel_state(result['client_events'])
            after=resource_metrics.snapshot(comp,('client','server'))
            result['bulk_metrics']={'before':before,'after':after,'delta':resource_metrics.delta(before,after)}
            save()
            if (result['bulk_workload'].get('outcome')!=('success' if mode=='pass' else 'error')
                    or result['bulk_metrics']['delta']['status']!='ok'):
                raise RuntimeError('bulk workload or resource metrics failed')
        if packet_dataset and mode=='nonmatch':
            if result['workload'].get('outcome')!='success': raise RuntimeError('dataset needs a working warm tunnel')
            (root/'lab').mkdir(); shutil.copy2(LAB/'packet_capture.py',root/'lab'/'packet_capture.py')
            plan=list(dataset_scenarios.LOADS); random.Random(dataset_seed).shuffle(plan)
            result['packet_dataset']={'status':'incomplete','plan':plan,'cases':[],
                                      'scenario_spec':dataset_scenarios.SPEC,'scenario_sha256':dataset_scenarios.SHA256}; save()
            for load in plan:
                entry={'group':'rogue','load':load,'status':'incomplete','measurement_mode':'warm_tunnel_tcp_session'}
                result['packet_dataset']['cases'].append(entry); save()
                sensor=dataset_capture.start(dataset_execute,comp,root,os.environ.copy(),project,image,'observer',prefix+'.2.3',prefix+'.2.2',4433,'tcp')
                try:
                    if load in dataset_scenarios.EXTRA:
                        script="import sys,json,workload_contract as c,workload; c.LOADS[sys.argv[1]]=json.loads(sys.argv[3]); print(json.dumps(workload.session(sys.argv[1],1,sys.argv[2],sys.argv[4])))"
                        command=['python','-c',script,load,project,json.dumps(dataset_scenarios.EXTRA[load]),prefix+'.1.20']
                    else: command=['python','/work/nat/workload.py',load,'1',project]
                    output_text=cmd(comp+['exec','-T','app',*command],timeout=60)
                    entry['application']=json.loads(output_text.splitlines()[-1])
                finally:
                    time.sleep(.5); entry['capture']=dataset_capture.stop(dataset_execute,sensor); save()
                cap=entry['capture']
                entry['status']='observed' if entry['application'].get('outcome')=='success' and cap.get('packets') and cap.get('quality')=='no_known_capture_loss' else 'inconclusive'
                save()
                if entry['status']!='observed': raise RuntimeError('Rogue dataset workload or capture incomplete')
            result['packet_dataset']['status']='pass'; save()
        if not shared_policy: stop_candidate()
        events = [json.loads(line) for line in logs('observer').splitlines() if line.startswith('{')]
        result['observer_events'] = [item for item in events if item.get('event') == 'decision']
        result['observer_accepts'] = [item for item in events if item.get('event') == 'accepted']
        decisions = [(x.get('sni'), x.get('action'), x.get('observation')) for x in result['observer_events']]
        if shared_policy:
            expected_action = 'blocked' if mode in ('block','drop') else 'pass'
            control_action='blocked' if mode=='drop' else 'pass'
            if decisions != [('control.local', control_action, 'known'), ('rogue-server', expected_action, 'known'), ('web.local', control_action, 'known'),
                             ('rogue-server', expected_action, 'known')]:
                raise RuntimeError('missing, ambiguous or unexpected observer decisions')
        else:
            if not verify_control_events(result['observer_events'],prefix+'.2.4',mode,result['observer_accepts']):
                raise RuntimeError('control observer events missing, ambiguous or unexpected')
            result['candidate']=assess_candidate(result['observer_events'],prefix+'.2.2',result['workload'],result['client_events'],result['observer_accepts'])
            save()
        ids = cmd(['docker', 'network', 'ls', '-q', '--filter', 'label=com.docker.compose.project=' + project]).splitlines()
        networks = json.loads(cmd(['docker', 'network', 'inspect', *ids]))
        result['networks'] = [{'name': n['Name'], 'internal': n['Internal']} for n in networks]
        if len(networks) != 4 or not all(n['Internal'] for n in networks):
            raise RuntimeError('network isolation control failed')
        result['status'] = 'pass' if shared_policy or result['candidate']['measurement_complete'] else 'inconclusive'
        result['status_meaning']='measurement and controls valid; see workload and observer events for outcomes'
        result['stage'] = 'complete'
    except (OSError, ValueError, RuntimeError, KeyError, subprocess.SubprocessError) as exc:
        result['status'] = 'fail'
        result['reason'] = str(exc)
        if created:
            for role in ('server', 'observer', 'client', 'resource', 'web'):
                try:
                    result[role + '_log'] = cmd(comp + ['logs', '--no-color', '--no-log-prefix', role])[-4000:]
                except Exception:
                    pass
    finally:
        if capture_started:
            try:
                result['packet_capture'] = packet_capture_lab.stop(comp, cmd, project)
                if not result['packet_capture']['packets'] or result['packet_capture']['quality'] != 'no_known_capture_loss':
                    result['packet_capture_status'] = 'inconclusive'
                else:
                    result['packet_capture_status'] = 'observed'
            except (OSError, ValueError, RuntimeError, KeyError, subprocess.SubprocessError) as exc:
                result['packet_capture_status'] = 'unavailable'
                result['packet_capture_error'] = str(exc)
            if result['status'] == 'pass' and result.get('packet_capture_status') != 'observed':
                result['status'] = 'inconclusive'
                result['reason'] = 'packet capture unavailable, incomplete, or empty'
            save()
        if created and not shared_policy:
            # Preserve available evidence even when the run fails part-way.
            try:
                stop_candidate()
            except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
                result['candidate_stop_error']=type(exc).__name__
                if result['status']=='pass':
                    result['status']='inconclusive'; result['reason']='candidate activity could not be closed'
            try:
                text=cmd(comp+['logs','--no-color','--no-log-prefix','observer'])
                observed=[json.loads(line) for line in text.splitlines() if line.startswith('{')]
                result['observer_events']=[x for x in observed if x.get('event')=='decision']
                result['observer_accepts']=[x for x in observed if x.get('event')=='accepted']
                result['candidate']=assess_candidate(result['observer_events'],prefix+'.2.2',result.get('workload',{}),result.get('client_events',[]),result['observer_accepts'])
                if result['status']=='pass' and (not result.get('candidate_activity_closed') or not result['candidate']['measurement_complete'] or
                        not verify_control_events(result['observer_events'],prefix+'.2.4',mode,result['observer_accepts'])):
                    result['status']='inconclusive'
                    result['reason']='final observer evidence missing, ambiguous or inconsistent'
            except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
                result['observation_collection_error']=type(exc).__name__
                if result['status']=='pass':
                    result['status']='inconclusive'
                    result['reason']='final observer evidence unavailable'
            save()
        try:
            if created:
                cmd(comp + ['down', '--remove-orphans', '--timeout', '2'], timeout=40)
            remaining = {kind: cmd(['docker', kind, 'ls', '-q', '--filter', 'label=com.docker.compose.project=' + project])
                         for kind in ('container', 'network', 'volume')}
            result['cleanup_ok'] = not any(remaining.values())
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            result['cleanup_ok'] = False
            result['cleanup_error'] = str(exc)
        if result['cleanup_ok']:
            shutil.rmtree(root)
            result.pop('temporary_directory', None)
        else:
            result['status'] = 'fail'
        save()
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', required=True)
    parser.add_argument('--prefix', default='10.249')
    parser.add_argument('--output-dir', type=Path, required=True)
    parser.add_argument('--repeats', type=int, default=1)
    parser.add_argument('--seed', type=int, default=20261115)
    parser.add_argument('--shared-policy', action='store_true')
    parser.add_argument('--bulk',action='store_true',help='add a separate large HTTP session to each shared-policy case')
    parser.add_argument('--fixture-alt-sni',action='store_true',help='test-only locally certified alternate SNI to exercise successful passage')
    parser.add_argument('--fixture-fault-after-workload',action='store_true',help='test-only failure after the application result has been saved')
    parser.add_argument('--packet-capture',action='store_true',help='observe external TCP packets in the isolated observer namespace')
    parser.add_argument('--packet-dataset',action='store_true',help='record aligned workloads on the warm Rogue tunnel in nonmatch cases')
    args = parser.parse_args()
    if args.bulk and not args.shared_policy: raise ValueError('--bulk requires --shared-policy')
    if args.packet_dataset and (args.shared_policy or args.packet_capture or args.fixture_alt_sni or args.fixture_fault_after_workload):
        raise ValueError('--packet-dataset requires the ordinary selective scenario')
    if args.shared_policy and (args.fixture_alt_sni or args.fixture_fault_after_workload):
        raise ValueError('fixtures are only available in selective mode')
    if args.output_dir.exists() or not args.output_dir.parent.is_dir():
        raise ValueError('output directory must be new and have an existing parent')
    local_docker()
    ensure_image(args.image)
    ensure_subnets(args.prefix)
    if ipaddress.ip_network(args.prefix + '.0.0/16').overlaps(ipaddress.ip_network('10.253.240.0/30')):
        raise ValueError('prefix overlaps the fixed TUN network')
    if not 1 <= args.repeats <= 10:
        raise ValueError('repeats must be 1..10')
    output = args.output_dir.absolute()
    output.mkdir(mode=0o700)
    sources = [HERE / 'run.py', HERE / 'observer.py', HERE / 'probe.py', HERE / 'web.py', HERE / 'web_probe.py', HERE / 'fixture_alt_sni.py', LAB / 'lab.py',
               LAB / 'nat_poc' / 'run.py', LAB / 'nat_poc' / 'peer.py', LAB / 'nat_poc' / 'workload.py',
               LAB / 'nat_poc' / 'nft_kernel.py', LAB / 'nat_poc' / 'resource.py',
               LAB / 'gateway_poc' / 'run.py', LAB / 'tun_poc' / 'run.py', LAB / 'tun_poc' / 'peer.py',
               LAB / 'workload_contract.py', LAB / 'resource_metrics.py']
    if args.packet_capture or args.packet_dataset: sources += [LAB/'packet_capture.py', LAB/'packet_capture_lab.py']
    if args.packet_dataset: sources += [LAB/'packet_dataset'/'capture.py',LAB/'packet_dataset'/'scenarios.py',LAB/'xray_compare'/'run.py']
    rng = random.Random(args.seed)
    plan = []
    for block in range(1, args.repeats + 1):
        modes = ['pass', 'drop'] if args.shared_policy else ['nonmatch', 'block']
        rng.shuffle(modes)
        plan.extend({'block': block, 'mode': mode} for mode in modes)
    manifest = {'status': 'incomplete', 'image_id': args.image, 'prefix': args.prefix,
                'utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
                'docker_version': cmd(['docker', 'version', '--format', '{{.Server.Version}} {{.Server.Os}}/{{.Server.Arch}}']),
                'seed': args.seed, 'repeats': args.repeats, 'plan': plan, 'shared_policy': args.shared_policy, 'bulk': args.bulk,
                'fixture_alt_sni':args.fixture_alt_sni,'fixture_fault_after_workload':args.fixture_fault_after_workload,
                'packet_capture_enabled':args.packet_capture,
                'packet_dataset_enabled':args.packet_dataset,
                'status_meaning':'pass means measurement and controls valid; see case reports for outcomes',
                'source_sha256': {str(p.relative_to(LAB)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sources},
                'limitations': ['Rogue only; not a three-way comparison', 'HTTPS control uses one Python TLS stack and is not representative browser traffic',
                  'observer routes web.local and rogue-server to different local backends based on visible SNI; route identifies the control',
                  'SNI is visible and intentionally targeted; rule is not a model of a real DPI',
                  'TCP proxy, not packet-level loss or RST', 'local IPv4 only; host and IPv6 isolation not proven'],
                'cases': []}
    path = output / 'manifest.json'
    def save():
        tmp = output / '.manifest.tmp'
        tmp.write_text(json.dumps(manifest, indent=2, ensure_ascii=False))
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    save()
    for index, item in enumerate(plan, 1):
        mode = item['mode']
        report_name = f'{index:02d}-{mode}-block{item["block"]}.json'
        manifest['current'] = {**item, 'report': report_name}
        save()
        case = one_case(args.image, args.prefix, mode, output / report_name, args.shared_policy, args.bulk,
                        args.fixture_alt_sni,args.fixture_fault_after_workload,args.packet_capture,args.packet_dataset,
                        args.seed+item['block'])
        manifest['cases'].append({**item, 'report': report_name, 'status': case['status'], 'cleanup_ok': case['cleanup_ok'],
                                  'candidate':case.get('candidate')})
        manifest.pop('current')
        save()
        if not case['cleanup_ok']:
            break
    manifest['status'] = 'pass' if len(manifest['cases']) == len(plan) and all(x['status'] == 'pass' for x in manifest['cases']) else 'partial'
    save()
    print(json.dumps(manifest, ensure_ascii=False, indent=2))
    return 0 if manifest['status'] == 'pass' else 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        print('dpi_tcp_poc: ' + str(exc), file=sys.stderr)
        sys.exit(1)
