import base64
import copy
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

import awg_preflight
from awg_lab import keys, prepare, roles, run


class AWGLabPreparationTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name); self.awg='sha256:'+'a'*64; self.lab='sha256:'+'b'*64
        self.keys={}
        for idx,name in enumerate(('client.key','client.pub','server.key','server.pub')):
            path=self.root/('input-'+name); path.write_bytes(base64.b64encode(bytes([idx+1])*32)+b'\n'); self.keys[name]=path

    def test_peer_udp_probe_requires_positive_control_and_complete_echo(self):
        control={'success':True,'verified_sizes':[32,512,1200],'role':'control'}
        client={'success':True,'verified_sizes':[32,512,1200],'role':'client'}
        with patch.object(run,'command',side_effect=['',json.dumps(control),json.dumps(client)]) as command:
            result=run.udp_peer_probe('server-id','client-id')
        self.assertEqual(result['status'],'pass'); self.assertEqual(result['scope'],'peer_TUN_only')
        self.assertEqual(command.call_args_list[0].args[0][:4],['docker','exec','-d','server-id'])
        client['verified_sizes']=[32]
        with patch.object(run,'command',side_effect=['',json.dumps(control),json.dumps(client)]):
            with self.assertRaises(RuntimeError): run.udp_peer_probe('server-id','client-id')

    def test_prepared_spec_passes_narrow_policy_and_has_fixed_boundaries(self):
        target=prepare.prepare(self.root/'new','10.250',self.awg,self.lab,self.keys)
        spec=json.loads((target/'compose.json').read_text())
        self.assertEqual(awg_preflight.inspect(spec,target,{self.awg,self.lab}),[])
        self.assertEqual({name for name,s in spec['services'].items() if s.get('cap_add')}, {'awg_client','awg_server'})
        self.assertTrue(all(n['internal'] for n in spec['networks'].values()))
        self.assertTrue(all(not s.get('ports') and not s.get('privileged') for s in spec['services'].values()))
        # Windows stat() reports a synthetic mode, not the Windows ACL.
        if os.name == 'posix':
            self.assertEqual((target/'client.key').stat().st_mode & 0o777,0o600)
        self.assertNotIn(self.keys['client.key'].read_text().strip(),(target/'compose.json').read_text())
        for role,network in (('app','resource'),('awg_client','back'),('awg_server','front')):
            broken=copy.deepcopy(spec); broken['services'][role]['networks'][network]={}
            self.assertTrue(awg_preflight.inspect(broken,target,{self.awg,self.lab}))

    def test_invalid_inputs_and_existing_directory_are_not_overwritten(self):
        for prefix in ('8.8','127.0','10.250.1','localhost'):
            with self.subTest(prefix=prefix),self.assertRaises(ValueError):
                prepare.prepare(self.root/'new',prefix,self.awg,self.lab,self.keys)
        self.keys['client.key'].write_text('bad key')
        with self.assertRaises(ValueError): prepare.prepare(self.root/'new','10.250',self.awg,self.lab,self.keys)
        self.assertFalse((self.root/'new').exists())
        existing=self.root/'existing'; existing.mkdir(); (existing/'keep').write_text('unchanged')
        self.keys['client.key'].write_bytes(base64.b64encode(bytes([1])*32))
        with self.assertRaises(FileExistsError): prepare.prepare(existing,'10.250',self.awg,self.lab,self.keys)
        self.assertEqual((existing/'keep').read_text(),'unchanged')

    def test_docker_compose_normalization_keeps_policy(self):
        if not __import__('shutil').which('docker'): self.skipTest('Docker CLI unavailable')
        target=prepare.prepare(self.root/'new','10.250',self.awg,self.lab,self.keys)
        proc=subprocess.run(['docker','compose','-f',str(target/'compose.json'),'config','--format','json'],
                            capture_output=True,text=True,timeout=10)
        if proc.returncode and 'not a docker command' in proc.stderr: self.skipTest('Docker Compose unavailable')
        self.assertEqual(proc.returncode,0,proc.stderr)
        self.assertEqual(awg_preflight.inspect(json.loads(proc.stdout),target,{self.awg,self.lab}),[])


class AWGLabRoleTests(unittest.TestCase):
    def test_client_uses_only_observer_udp_endpoint(self):
        daemon=Mock(); daemon.poll.return_value=None
        with patch.dict('os.environ',{'AWG_LAB_PREFIX':'10.250','AWG_LAB_TRANSPORT_PROFILE':'default'}), patch.object(roles,'read_raw_key',side_effect=[b'a'*32,b'b'*32]), \
             patch.object(roles,'read_uapi_junk',return_value={'jc':0,'jmin':0,'jmax':0}), patch.object(roles,'apply_uapi') as uapi, patch.object(roles,'run_checked') as run, patch('builtins.print'):
            roles.configure_tunnel('client',daemon)
        payload=uapi.call_args.args[0]
        self.assertIn(b'private_key='+b'a'.hex().encode()*32+b'\n',payload)
        self.assertIn(b'public_key='+b'b'.hex().encode()*32+b'\n',payload)
        self.assertIn(b'allowed_ip=10.253.240.1/32\n',payload)
        self.assertIn(b'endpoint=10.250.142.3:51820\n',payload)
        self.assertTrue(payload.endswith(b'\n\n'))
        self.assertEqual(run.call_args_list[0].args[0],['ip','address','add','10.253.240.2/30','dev','awg0'])

    def test_uapi_does_not_accept_failure_or_unbounded_reply(self):
        for reply,ok in ((b'errno=0\n\n',True),(b'errno=-22\n\n',False),(b'x'*1024,False),(b'',False)):
            sock=Mock(); sock.__enter__=Mock(return_value=sock); sock.__exit__=Mock(return_value=False)
            sock.recv.side_effect=[reply,b'']
            with self.subTest(reply=reply[:20]),patch.object(roles.socket,'AF_UNIX',1,create=True), \
                    patch.object(roles.socket,'socket',return_value=sock):
                if ok: roles.apply_uapi(b'set=1\n\n')
                else:
                    with self.assertRaises(RuntimeError): roles.apply_uapi(b'set=1\n\n')
                sock.connect.assert_called_once_with('/var/run/amneziawg/awg0.sock')

    def test_cli_backend_still_uses_fixed_observer_endpoint(self):
        daemon=Mock(); daemon.poll.return_value=None
        with patch.dict('os.environ',{'AWG_LAB_PREFIX':'10.250','AWG_LAB_CONFIG_BACKEND':'cli','AWG_LAB_TRANSPORT_PROFILE':'default'}), \
             patch.object(roles,'read_raw_key',side_effect=[b'a'*32,b'b'*32]), \
             patch.object(roles,'read_uapi_junk',return_value={'jc':0,'jmin':0,'jmax':0}), patch.object(roles.subprocess,'run',return_value=Mock(returncode=0)), patch.object(roles,'run_checked') as run, patch('builtins.print'):
            roles.configure_tunnel('client',daemon)
        cmd=run.call_args_list[0].args[0]
        self.assertEqual(cmd[:5],['awg','set','awg0','private-key','/keys/private'])
        self.assertEqual(cmd[-2:],['endpoint','10.250.142.3:51820'])
        self.assertNotIn((b'a'*32).hex(),cmd)

    def test_explicit_junk_profile_and_secret_redaction(self):
        with patch.dict('os.environ',{'AWG_LAB_PREFIX':'10.250'}):
            client=roles.uapi_request('client',b'a'*32,b'b'*32,'junk3')
            server=roles.uapi_request('server',b'a'*32,b'b'*32,'junk3')
        self.assertIn(b'jc=3\njmin=40\njmax=80\n',client)
        self.assertNotIn(b'jc=',server)
        sock=Mock(); sock.__enter__=Mock(return_value=sock); sock.__exit__=Mock(return_value=False)
        sock.recv.return_value=b'private_key=secret\njc=3\njmin=40\njmax=80\npublic_key=key\nerrno=0\n\n'
        with patch.object(roles.socket,'AF_UNIX',1,create=True),patch.object(roles.socket,'socket',return_value=sock):
            values=roles.read_uapi_junk()
        self.assertEqual(values,{'jc':3,'jmin':40,'jmax':80})
        self.assertNotIn('secret',json.dumps(values))

    def test_missing_tun_or_permission_failure_stops_before_proxy(self):
        with patch.object(roles.Path,'exists',return_value=False), patch.object(roles.subprocess,'Popen') as spawn:
            with self.assertRaises(RuntimeError): roles.peer('client')
            spawn.assert_not_called()
        daemon=Mock()
        with patch.object(roles.Path,'exists',return_value=True), patch.object(roles.subprocess,'Popen',return_value=daemon), \
             patch.object(roles,'configure_tunnel',side_effect=subprocess.CalledProcessError(1,'ip')), patch.object(roles,'fixed_proxy') as proxy:
            with self.assertRaises(subprocess.CalledProcessError): roles.peer('client')
            proxy.assert_not_called(); daemon.terminate.assert_called_once(); daemon.wait.assert_called_once()


class AWGTestKeys(unittest.TestCase):
    def test_openssl_generates_distinct_matching_pairs_without_overwrite(self):
        if not __import__('shutil').which('openssl'): self.skipTest('OpenSSL unavailable')
        with tempfile.TemporaryDirectory() as root:
            target=keys.generate(Path(root)/'keys')
            publics=[]
            for role in ('client','server'):
                secret=base64.b64decode((target/(role+'.key')).read_bytes(),validate=False)
                public=base64.b64decode((target/(role+'.pub')).read_bytes(),validate=False)
                self.assertEqual(len(secret),32); self.assertEqual(len(public),32)
                if os.name == 'posix':
                    self.assertEqual((target/(role+'.key')).stat().st_mode & 0o777,0o600)
                verify=subprocess.run(['openssl','pkey','-inform','DER','-pubout','-outform','DER'],
                    input=keys.PRIVATE_PREFIX+secret,capture_output=True,check=True,timeout=10)
                self.assertEqual(verify.stdout,keys.PUBLIC_PREFIX+public)
                publics.append(public)
            self.assertNotEqual(publics[0],publics[1])
            with self.assertRaises(FileExistsError): keys.generate(target)


class AWGLabRunnerTests(unittest.TestCase):
    def test_unobserved_impairment_is_inconclusive_not_success(self):
        one={'received':2,'received_bytes':100,'simulated_drops':0,'queue_drops':0,
             'forwarded':2,'forwarded_bytes':100,'send_errors':0}
        obs={'profile':'loss','seed':42,'parameters':roles.PROFILES['loss'],
             'directions':{'client_to_server':dict(one),'server_to_client':dict(one)},
             'pending_at_stop':{'client_to_server':0,'server_to_client':0},
             'reordered':{'client_to_server':0,'server_to_client':0}}
        with self.assertRaises(run.Inconclusive): run.assess_observer(obs,'loss',42)
        obs['directions']['client_to_server']['simulated_drops']=1
        obs['directions']['client_to_server']['forwarded']=1
        self.assertEqual(run.assess_observer(obs,'loss',42),obs['directions'])
        obs['profile']='reorder'; obs['parameters']=roles.PROFILES['reorder']
        with self.assertRaises(run.Inconclusive): run.assess_observer(obs,'reorder',42)
        obs['reordered']['server_to_client']=1
        self.assertEqual(run.assess_observer(obs,'reorder',42),obs['directions'])
        obs['directions']['client_to_server']['queue_drops']=1
        obs['directions']['client_to_server']['forwarded']=0
        with self.assertRaises(RuntimeError): run.assess_observer(obs,'reorder',42)

    def test_tun_probes_never_pull_and_use_an_isolated_network(self):
        with patch.object(run,'command',return_value='{"device_open":false,"created":false,"errno":2}') as cmd:
            run.tun_probe('sha256:'+'a'*64,False,False)
        args=cmd.call_args.args[0]
        self.assertIn('--pull',args); self.assertEqual(args[args.index('--pull')+1],'never')
        self.assertEqual(args[args.index('--network')+1],'none')
        self.assertNotIn('--privileged',args); self.assertNotIn('--device',args); self.assertNotIn('--cap-add',args)
        with patch.object(run,'command',return_value='{"device_open":true,"created":true,"errno":null}') as cmd:
            run.tun_probe('sha256:'+'a'*64,True,True)
        args=cmd.call_args.args[0]
        self.assertIn('/dev/net/tun:/dev/net/tun:rw',args)
        self.assertEqual(args[args.index('--cap-add')+1],'NET_ADMIN')

    def test_project_collision_prevents_container_creation(self):
        def fake(args,*_a,**_kw):
            if args[1:3]==['compose','ls']: return '[]'
            if args[1:3]==['container','ls']: return 'preexisting'
            raise AssertionError(args)
        with patch.object(run,'command',side_effect=fake):
            with self.assertRaises(RuntimeError): run.ensure_project_unused('collision')

    def test_unsupported_tun_is_recorded_and_keeps_no_keys(self):
        with tempfile.TemporaryDirectory() as root:
            output=Path(root)/'report.json'; args=Mock(output=output,prefix='10.250',backend='uapi',profile='baseline',seed=42,awg_profile='default',
                awg_image='sha256:'+'a'*64,lab_image='sha256:'+'b'*64)
            with patch.object(run,'local_docker'),patch.object(run,'ensure_image'),patch.object(run,'ensure_subnets'), \
                 patch.object(run,'ensure_project_unused'),patch.object(run,'tun_probe',return_value={'created':False,'device_open':False,'errno':2}):
                report=run.run(args)
            self.assertEqual(report['status'],'unsupported')
            self.assertTrue(report['cleanup_ok']); self.assertNotIn('temporary_directory',report)
            self.assertEqual(json.loads(output.read_text())['status'],'unsupported')
            if os.name == 'posix':
                self.assertEqual(output.stat().st_mode&0o777,0o600)

    def test_success_requires_observer_and_cleans_only_owned_project(self):
        if not __import__('shutil').which('openssl'): self.skipTest('OpenSSL unavailable')
        with tempfile.TemporaryDirectory() as root:
            output=Path(root)/'report.json'; args=Mock(output=output,prefix='10.250',backend='uapi',profile='baseline',seed=42,awg_profile='default',
                awg_image='sha256:'+'a'*64,lab_image='sha256:'+'b'*64)
            probes=[{'created':False,'device_open':False,'errno':2},
                    {'created':False,'device_open':True,'errno':1},
                    {'created':True,'device_open':True,'errno':None}]
            calls=[]
            counts={'client_to_server':{'received':3,'received_bytes':150,'simulated_drops':0,'queue_drops':0,'forwarded':3,'forwarded_bytes':150,'send_errors':0},
                    'server_to_client':{'received':2,'received_bytes':100,'simulated_drops':0,'queue_drops':0,'forwarded':2,'forwarded_bytes':100,'send_errors':0}}
            def fake_command(argv,**_kwargs):
                calls.append(argv)
                if argv[:2]==['docker','compose']:
                    if 'config' in argv: return Path(argv[argv.index('-f')+1]).read_text()
                    if 'ps' in argv: return 'id-'+argv[-1]
                    if 'up' in argv or 'stop' in argv or 'down' in argv: return ''
                if argv[:2]==['docker','wait']: return '0'
                if argv[:3]==['docker','logs','id-app']:
                    return json.dumps({'role':'app','verified_response':True,'direct_tcp':{'control':'unreachable','server_tun':'unreachable'}})
                if argv[:3] in (['docker','logs','id-awg_client'],['docker','logs','id-awg_server']):
                    role='client' if argv[-1]=='id-awg_client' else 'server'
                    return json.dumps({'role':role,'status':'profile_verified','backend':'uapi','profile':'default',
                                       'junk':{'jc':0,'jmin':0,'jmax':0}})
                if argv[:3]==['docker','logs','id-observer']:
                    return '\n'.join(json.dumps(x) for x in ({'role':'observer','seen':'client_to_server'},
                        {'role':'observer','seen':'server_to_client'}, {'role':'observer','status':'stopped','directions':counts,
                            'profile':'baseline','seed':42,'parameters':roles.PROFILES['baseline'],
                            'pending_at_stop':{'client_to_server':0,'server_to_client':0},'reordered':{'client_to_server':0,'server_to_client':0}}))
                if len(argv)>2 and argv[1] in ('container','network','volume') and argv[2]=='ls': return ''
                raise AssertionError(argv)
            with patch.object(run,'local_docker'),patch.object(run,'ensure_image'),patch.object(run,'ensure_subnets'), \
                 patch.object(run,'ensure_project_unused'),patch.object(run,'tun_probe',side_effect=probes), \
                 patch.object(run,'command',side_effect=fake_command):
                report=run.run(args)
            self.assertEqual(report['status'],'ok'); self.assertTrue(report['cleanup_ok'])
            self.assertEqual(report['observer']['directions'],counts)
            self.assertNotIn('temporary_directory',report)
            self.assertNotIn('private_key=',output.read_text())
            compose_calls=[x for x in calls if x[:2]==['docker','compose']]
            self.assertTrue(any('down' in x for x in compose_calls))
            self.assertTrue(all(report['project'] in x for x in compose_calls))

    def test_delivery_failure_is_not_hidden_by_missing_loss_effect(self):
        if not __import__('shutil').which('openssl'): self.skipTest('OpenSSL unavailable')
        with tempfile.TemporaryDirectory() as root:
            args=Mock(output=Path(root)/'report.json',prefix='10.250',backend='uapi',profile='loss',seed=42,awg_profile='default',
                      awg_image='sha256:'+'a'*64,lab_image='sha256:'+'b'*64)
            probes=[{'created':False,'device_open':False,'errno':2},
                    {'created':False,'device_open':True,'errno':1},
                    {'created':True,'device_open':True,'errno':None}]
            counts={'received':2,'received_bytes':100,'simulated_drops':0,'queue_drops':0,
                    'forwarded':2,'forwarded_bytes':100,'send_errors':0}
            def fake_command(argv,**_kwargs):
                if argv[:2]==['docker','compose']:
                    if 'config' in argv: return Path(argv[argv.index('-f')+1]).read_text()
                    if 'ps' in argv: return 'id-'+argv[-1]
                    if 'up' in argv or 'stop' in argv or 'down' in argv: return ''
                if argv[:2]==['docker','wait']: return '1'
                if argv[:3]==['docker','logs','id-app']: return ''
                if argv[:3] in (['docker','logs','id-awg_client'],['docker','logs','id-awg_server']):
                    role='client' if argv[-1]=='id-awg_client' else 'server'
                    return json.dumps({'role':role,'status':'profile_verified','backend':'uapi','profile':'default',
                                       'junk':{'jc':0,'jmin':0,'jmax':0}})
                if argv[:3]==['docker','logs','id-observer']:
                    return '\n'.join(json.dumps(x) for x in ({'role':'observer','seen':'client_to_server'},
                        {'role':'observer','seen':'server_to_client'}, {'role':'observer','status':'stopped',
                         'directions':{'client_to_server':counts,'server_to_client':counts},'profile':'loss','seed':42,
                         'parameters':roles.PROFILES['loss'],'pending_at_stop':{'client_to_server':0,'server_to_client':0},
                         'reordered':{'client_to_server':0,'server_to_client':0}}))
                if len(argv)>2 and argv[1] in ('container','network','volume') and argv[2]=='ls': return ''
                raise AssertionError(argv)
            with patch.object(run,'local_docker'),patch.object(run,'ensure_image'),patch.object(run,'ensure_subnets'), \
                 patch.object(run,'ensure_project_unused'),patch.object(run,'tun_probe',side_effect=probes), \
                 patch.object(run,'command',side_effect=fake_command):
                report=run.run(args)
            self.assertEqual(report['status'],'fail')
            self.assertIn('verified AWG response',report['reason'])
            self.assertTrue(report['cleanup_ok'])


if __name__=='__main__': unittest.main()
