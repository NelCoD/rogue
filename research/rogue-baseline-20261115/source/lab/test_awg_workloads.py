"""Exercise the common workloads over real, local socket pairs."""
import contextlib
import json
import socket
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import workload_contract as contract
from awg_lab import roles,run


class WorkloadTests(unittest.TestCase):
    def exchange(self,load):
        client,server=socket.socketpair()
        def serve():
            try: roles.control_connection(server)
            finally: server.close()
        worker=threading.Thread(target=serve); worker.start()
        try:
            with patch.dict('os.environ',{'AWG_LAB_PREFIX':'10.250','AWG_LAB_TRANSPORT_PROFILE':'junk3'}), \
                 patch.object(roles.socket,'create_connection',return_value=client):
                return roles.workload_session({'load':load,'repetition':1},'tunnel-test')
        finally:
            with contextlib.suppress(OSError): client.close()
            worker.join(timeout=5)
            self.assertFalse(worker.is_alive())

    def test_all_four_loads_verify_bodies_requests_and_timing(self):
        for load in contract.LOADS:
            with self.subTest(load=load):
                row=self.exchange(load); spec=contract.LOADS[load]
                self.assertEqual(row['outcome'],'success')
                self.assertEqual(row['tunnel_id'],'tunnel-test')
                self.assertEqual(row['measurement_mode'],'warm_tunnel_tcp_session')
                self.assertEqual(len(row['attempts']),spec['requests'])
                self.assertEqual(row['useful_down'],len(contract.BODIES[spec['path']])*spec['requests'])
                self.assertEqual(row['useful_up'],sum(len(contract.REQUEST_TEMPLATE.format(path=spec['path'],connection='close' if i==spec['requests']-1 else 'keep-alive').encode()) for i in range(spec['requests'])))
                self.assertTrue(all(x['outcome']=='success' for x in row['attempts']))
                self.assertGreaterEqual(row['first_verified_ms'],0)
                self.assertLessEqual(row['first_verified_ms'],row['session_duration_ms']+1)

    def test_failure_does_not_become_success_or_zero_latency(self):
        client,server=socket.socketpair()
        def fail():
            server.recv(2048); server.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nno'); server.close()
        worker=threading.Thread(target=fail); worker.start()
        try:
            with patch.dict('os.environ',{'AWG_LAB_PREFIX':'10.250'}), patch.object(roles.socket,'create_connection',return_value=client):
                row=roles.workload_session({'load':'short','repetition':1},'tunnel-test')
            self.assertEqual(row['outcome'],'error'); self.assertIsNone(row['first_verified_ms'])
            self.assertEqual(row['attempts'][0]['outcome'],'error')
        finally: client.close(); worker.join(timeout=5)

    def test_wire_requests_against_independent_http_fixture(self):
        # Deliberately independent constants: fail if both AWG sides drift from
        # the common HTTP contract in the same way.
        definitions={'short':('/short',1), 'large':('/large',1),
                     'sequential':('/short',3), 'long':('/short',2)}
        for load,(path,count) in definitions.items():
            with self.subTest(load=load):
                client,server=socket.socketpair(); captured=[]
                def fixture():
                    try:
                        pending=b''
                        for i in range(count):
                            while b'\r\n\r\n' not in pending:
                                chunk=server.recv(2048)
                                if not chunk: return
                                pending+=chunk
                            head,pending=pending.split(b'\r\n\r\n',1); captured.append(head+b'\r\n\r\n')
                            body=(b'Local control resource.\n'*32768 if path=='/large' else b'Local control resource.\n')
                            server.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: '+str(len(body)).encode()+b'\r\n\r\n'+body)
                    finally: server.close()
                worker=threading.Thread(target=fixture); worker.start()
                try:
                    with patch.dict('os.environ',{'AWG_LAB_PREFIX':'10.250'}), patch.object(roles.socket,'create_connection',return_value=client):
                        row=roles.workload_session({'load':load,'repetition':1},'independent-fixture')
                    expected=[('GET '+path+' HTTP/1.1\r\nHost: localhost\r\nConnection: '+
                               ('close' if i==count-1 else 'keep-alive')+'\r\n\r\n').encode() for i in range(count)]
                    self.assertEqual(row['outcome'],'success'); self.assertEqual(captured,expected)
                    self.assertEqual(row['useful_down'],count*(786432 if path=='/large' else 24))
                finally: client.close(); worker.join(timeout=5)

    def test_original_smoke_response_is_preserved(self):
        client,server=socket.socketpair(); worker=threading.Thread(target=lambda: roles.control_connection(server)); worker.start()
        try:
            client.sendall(roles.REQUEST); result=b''
            while len(result)<len(roles.RESPONSE): result+=client.recv(4096)
            self.assertEqual(result,roles.RESPONSE)
        finally: client.close(); server.close(); worker.join(timeout=5)

    def test_canonical_contract_and_seeded_plan(self):
        self.assertEqual(contract.SPEC_SHA256,'2ea90894bde59f47f7870d735bcb236b2e8379b63a1d3044caffc8adcf28f26b')
        self.assertEqual(len(contract.BODIES['/large']),786432)
        self.assertEqual(contract.build_plan(42,2),contract.build_plan(42,2))
        self.assertEqual(len(contract.build_plan(42,2)),8)
        with self.assertRaises(ValueError): contract.build_plan(42,0)

    def test_runtime_identity_must_match_executed_source(self):
        plan=contract.build_plan(42,1); project='example-tunnel'
        report={'source_sha256':{'roles.py':'correct-roles','workload_contract.py':'correct-contract'}}
        identity={'role':'workload_identity','roles_sha256':'correct-roles',
                  'contract_sha256':'correct-contract','workload_spec_sha256':contract.SPEC_SHA256}
        rows=[{'role':'workload_session','session':{**case,'tunnel_id':project,
                'measurement_mode':'warm_tunnel_tcp_session'}} for case in plan]
        completed={'role':'app','workload_complete':True,'workload_sessions':len(rows)}
        def log(items): return '\n'.join(json.dumps(item) for item in items)
        run.collect_workloads('id',report,plan,project,log([identity,*rows,completed]))
        self.assertTrue(report['workload_runtime_sha_verified']); self.assertTrue(report['workload_complete'])
        identity['roles_sha256']='different'
        run.collect_workloads('id',report,plan,project,log([identity,*rows,completed]))
        self.assertFalse(report['workload_runtime_sha_verified']); self.assertFalse(report['workload_complete'])

    def test_failed_wait_preserves_partial_rows_before_cleanup(self):
        if not __import__('shutil').which('openssl'): self.skipTest('OpenSSL unavailable')
        with tempfile.TemporaryDirectory() as root:
            args=Mock(output=Path(root)/'report.json',prefix='10.250',backend='uapi',profile='baseline',seed=42,
                      awg_profile='default',suite=True,per_cell=1,awg_image='sha256:'+'a'*64,lab_image='sha256:'+'b'*64)
            probes=[{'created':False,'device_open':False,'errno':2},
                    {'created':False,'device_open':True,'errno':1},
                    {'created':True,'device_open':True,'errno':None}]
            project='rogue-awg-'+('a'*16); first=contract.build_plan(42,1)[0]
            row={**first,'tunnel_id':project,'measurement_mode':'warm_tunnel_tcp_session','outcome':'success'}
            calls=[]
            def fake_command(argv,**_kwargs):
                calls.append(argv)
                if len(argv)>2 and argv[1:3]==['-m','unittest']: return ''
                if argv[:2]==['docker','compose']:
                    if 'config' in argv: return Path(argv[argv.index('-f')+1]).read_text()
                    if 'ps' in argv: return 'id-'+argv[-1]
                    if any(x in argv for x in ('up','stop','down')): return ''
                if argv[:2]==['docker','wait']: raise subprocess.TimeoutExpired(argv,60)
                if argv[:3]==['docker','logs','id-app']: return json.dumps({'role':'workload_session','session':row})
                if len(argv)>2 and argv[1] in ('container','network','volume') and argv[2]=='ls': return ''
                raise AssertionError(argv)
            with patch.object(run,'local_docker'),patch.object(run,'ensure_image'),patch.object(run,'ensure_subnets'), \
                 patch.object(run,'ensure_project_unused'),patch.object(run,'tun_probe',side_effect=probes), \
                 patch.object(run.secrets,'token_hex',return_value='a'*16),patch.object(run,'command',side_effect=fake_command):
                report=run.run(args)
            self.assertEqual(report['status'],'fail'); self.assertFalse(report['workload_complete'])
            self.assertEqual(report['workload_sessions'],[row]); self.assertTrue(report['cleanup_ok'])
            stop=next(i for i,x in enumerate(calls) if 'stop' in x)
            logs=next(i for i,x in enumerate(calls) if x[:3]==['docker','logs','id-app'])
            down=next(i for i,x in enumerate(calls) if 'down' in x)
            self.assertLess(stop,logs); self.assertLess(logs,down)


if __name__=='__main__': unittest.main()
