from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from xray_compare import audit_nodelay, nodelay, profiles, run, summarize


class ProfileTests(unittest.TestCase):
    def test_exit_packet_timing_uses_the_first_data_after_write(self):
        row=dict(end_ns=100000,attempts=[dict(latency_ms=1)],first_verified_ms=4,
                 writes={'exit':dict(start_ns=2000,before=dict(unacked=1,unsent=1183),
                                     after=dict(unsent=1318))})
        ack=dict(direction='client_to_server',ip_bytes=52,capture_elapsed_ns=60000,
                 tcp_flags=dict(syn=False,ack=True,rst=False,fin=False))
        data=dict(ack,direction='server_to_client',ip_bytes=1370,capture_elapsed_ns=63000)
        result=audit_nodelay.observed_write(row,[dict(data,capture_elapsed_ns=50),ack,data],1000)
        self.assertEqual(result['write_to_packet_us'],62)
        self.assertEqual(result['ack_to_packet_us'],3)
        self.assertIsNone(audit_nodelay.observed_write(row,[data],1000)['ack_to_packet_us'])
        with self.assertRaises(ValueError):
            audit_nodelay.observed_write(row,[ack],1000)

    def test_nodelay_factorial_and_socket_verification(self):
        cases=nodelay.plan(42,3)
        self.assertEqual(len(cases),24)
        for i in range(0,len(cases),4):
            batch=cases[i:i+4]
            self.assertEqual({(c['client'],c['exit']) for c in batch},{(0,0),(0,1),(1,0),(1,1)})
            self.assertEqual(len({(c['load'],c['repetition']) for c in batch}),1)
        row=dict(start_ns=100,end_ns=200,exit=1)
        event=dict(index=0,role='exit',enabled=1,start_ns=120,end_ns=121)
        nodelay.verify_traces([row],'exit',[event])
        for change in (dict(enabled=0),dict(role='client'),dict(index=1),dict(end_ns=202)):
            with self.assertRaises(RuntimeError):
                nodelay.verify_traces([row],'exit',[dict(event,**change)])

    def test_reuse_is_scoped_to_xhttp(self):
        config=run.overlay('10.247','lab','xray',matrix=True,reuse=True)
        self.assertEqual(config.count('LAB_XHTTP_REUSE'),4)
        self.assertNotIn('LAB_XHTTP_REUSE',run.overlay('10.247','lab','xray',matrix=True))
        for slot,name in profiles.XRAY.items():
            server,client=run.configs('10.247','test')
            keygen=Mock(return_value='PrivateKey: '+'a'*43+'\nPassword (PublicKey): '+'b'*43+'\n')
            profiles.configure(server,client,'10.247',slot,keygen,'image',reuse=True)
            stream=client['outbounds'][0]['streamSettings']
            if name in profiles.XHTTP:
                self.assertEqual(stream['xhttpSettings']['xmux']['maxConnections'],1)
                self.assertGreater(stream['xhttpSettings']['xmux']['cMaxReuseTimes'],80)
            else:
                self.assertNotIn('xhttpSettings',stream)

    def test_shared_flow_requires_primer_and_bidirectional_data_without_reconnect(self):
        def packet(t, direction, size, syn=False, fin=False):
            return dict(flow_id=1,capture_elapsed_ns=t,ip_bytes=size,direction=direction,
                        tcp_flags=dict(syn=syn,ack=not syn,fin=fin,rst=False))
        up,down='client_to_server','server_to_client'
        packets=[packet(2,up,60,syn=True),packet(3,down,800),packet(22,up,200),
                 packet(25,down,700),packet(35,down,52,fin=True)]
        data=dict(quality='no_known_capture_loss',drain_complete=True,capture_origin_ns=100,
                  flows=[dict(flow_id=1)],packets=packets,
                  vpn_detection={'flows':[dict(flow_id=1,verdict='inconclusive')]})
        primer=dict(start_ns=100,end_ns=110)
        row=dict(start_ns=120,end_ns=130)
        profiles.attach_reused(primer,[row],data)
        self.assertEqual(row['wire'],dict(flow_id=1,window_ip_bytes=900,window_packets=2))
        self.assertEqual(primer['wire']['verdict'],'inconclusive')
        for fault in (dict(flows=[{},{}]),dict(packets=packets[1:]),
                      dict(packets=packets+[packet(23,up,60,syn=True)]),
                      dict(packets=packets+[packet(12,up,52,fin=True)]),
                      dict(packets=packets[:3]+[packet(24,down,52)])):
            with self.assertRaises(RuntimeError):
                profiles.attach_reused(primer,[row],dict(data,**fault))

    def test_report_update_retries_only_transient_windows_locks(self):
        with patch.object(run.os, 'name', 'nt'), patch.object(run.time, 'sleep'), \
                patch.object(run.os, 'replace', side_effect=[PermissionError(), None]) as replace:
            run.replace_report('tmp', 'dest')
            self.assertEqual(replace.call_count, 2)
        with patch.object(run.os, 'name', 'nt'), patch.object(run.time, 'sleep'), \
                patch.object(run.os, 'replace', side_effect=PermissionError()) as replace:
            with self.assertRaises(PermissionError):
                run.replace_report('tmp', 'dest')
            self.assertEqual(replace.call_count, 7)

    def test_settings_preserve_local_exit_and_separate_credentials(self):
        for slot, name in profiles.XRAY.items():
            with self.subTest(profile=name):
                server, client = run.configs('10.247', 'test-id')
                original = deepcopy(server)
                generate = Mock(return_value='PrivateKey: '+'a'*43+'\nPassword (PublicKey): '+'b'*43+'\n')
                profiles.configure(server, client, '10.247', slot, generate, 'image')
                self.assertEqual(original['routing'], server['routing'])
                self.assertEqual(original['outbounds'], server['outbounds'])
                peer = client['outbounds'][0]
                self.assertEqual(peer['settings']['vnext'][0]['address'], f'10.247.142.{slot}')
                src, dst = peer['streamSettings'], server['inbounds'][0]['streamSettings']
                for side in (src, dst):
                    self.assertEqual(side['network'], 'xhttp' if 'xhttp' in name else 'tcp')
                    self.assertEqual(side['security'], 'reality' if 'reality' in name else 'tls')
                if 'reality' in name:
                    self.assertNotIn('tlsSettings', src)
                    self.assertNotIn('a'*43, json.dumps(client))
                    self.assertEqual(dst['realitySettings']['target'], '10.247.144.4:10443')
                    self.assertEqual(dst['realitySettings']['shortIds'], [src['realitySettings']['shortId']])
                    cmd = generate.call_args.args[0]
                    self.assertEqual(cmd[cmd.index('--network')+1], 'none')
                    self.assertEqual(cmd[cmd.index('--pull')+1], 'never')
                else:
                    generate.assert_not_called()
                    self.assertFalse(src['tlsSettings']['allowInsecure'])
                    self.assertTrue(src['tlsSettings']['disableSystemRoot'])
                if 'xhttp' in name:
                    self.assertEqual(src['xhttpSettings']['mode'], 'stream-one')
                    self.assertEqual(src['xhttpSettings']['xmux']['cMaxReuseTimes'], 1)
                    self.assertEqual(src['xhttpSettings']['path'], dst['xhttpSettings']['path'])
                if name == 'vless_tls':
                    self.assertEqual((server,client), run.configs('10.247','test-id'))

    def test_bad_key_material_fails_without_disclosing_it(self):
        with self.assertRaisesRegex(RuntimeError, '^unexpected Xray X25519 output$'):
            profiles.keypair(Mock(return_value='PrivateKey: secret'), 'image')

    def test_plan_is_balanced_and_paired(self):
        plan = profiles.plan(22, 3)
        self.assertEqual(plan, profiles.plan(22, 3))
        self.assertNotEqual(plan, profiles.plan(23, 3))
        self.assertEqual(len(plan), 60)
        for i in range(0,60,5):
            rows = plan[i:i+5]
            self.assertEqual({r['group'] for r in rows}, set(profiles.GROUPS))
            self.assertEqual(len({(r['load'], r['repetition']) for r in rows}), 1)
        self.assertEqual(Counter(r['load'] for r in plan), {load:15 for load in run.LOADS})

    def test_success_requires_each_request_and_all_logical_bytes(self):
        row = dict(load='sequential', outcome='success', attempts=[{'outcome':'success'}]*3,
                   first_verified_ms=1, session_duration_ms=3, useful_up=187, useful_down=72)
        self.assertTrue(profiles.verified(row))
        for fault in (dict(useful_down=71),dict(useful_up=186),dict(outcome='error'),
                      dict(attempts=row['attempts'][:2]),dict(first_verified_ms=None)):
            self.assertFalse(profiles.verified(dict(row, **fault)))

    def test_matrix_keeps_the_original_topology_as_default(self):
        original = run.overlay('10.247','lab','xray')
        expanded = run.overlay('10.247','lab','xray',matrix=True)
        self.assertNotIn('xray_client-8:', original)
        for slot in profiles.slots(True):
            self.assertIn('xray_client'+profiles.suffix(slot)+':', expanded)
            self.assertIn(f'LAB_PRIMARY_EXIT_HOST: "{slot+1}"', expanded)
            self.assertIn(f'ipv4_address: 10.247.145.{slot+1}', expanded)
        self.assertNotIn('ports:', expanded)

    def test_canary_checks_the_correct_server(self):
        records = [{'event':'accepted','peer':'10.247.145.17'}]
        self.assertFalse(run.canary_checks({}, {}, records, '10.247','p','n',16)['canary_no_xray_connection'])

    def test_ambiguous_observer_event_is_not_a_new_transport(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'state/dpi'
            path.mkdir(parents=True)
            event = dict(time=2,listen_port=8000,action='pass',sni_present=True,first_record_bytes=100)
            (path/'events-5.jsonl').write_text((json.dumps(event)+'\n')*2)
            row = dict(group='rogue',_began=1,_ended=3)
            profiles.observe(Path(tmp),[row])
            self.assertFalse(row['fresh_transport'])

    def test_capture_rejects_dropped_packets_reuse_and_unmatched_syn(self):
        row = {'start_ns':110, 'end_ns':130}
        syn = dict(flow_id=1, direction='client_to_server', ip_bytes=60, capture_elapsed_ns=12,
                   tcp_flags=dict(syn=True,ack=False,fin=False,rst=False))
        reply = dict(syn, direction='server_to_client', capture_elapsed_ns=16,
                     tcp_flags=dict(syn=False,ack=True,fin=True,rst=False))
        data = dict(quality='no_known_capture_loss',drain_complete=True,capture_origin_ns=100,
                    flows=[dict(flow_id=1)],packets=[syn,reply],
                    vpn_detection={'flows':[dict(flow_id=1,verdict='inconclusive')]})
        profiles.attach_flows([row],data)
        self.assertEqual(row['wire']['ip_bytes'],120)
        for fault in (dict(quality='incomplete'),dict(drain_complete=False),
                      dict(packets=[reply]),dict(packets=[syn,syn,reply])):
            with self.assertRaises(RuntimeError):
                profiles.attach_flows([row],dict(data,**fault))
        with self.assertRaises(RuntimeError):
            profiles.attach_flows([row,dict(row)],data)


class MatrixAuditTests(unittest.TestCase):
    def setUp(self):
        schedule = profiles.plan(12,1)
        self.block = dict(schema='rogue-xray-matrix-v1',project='a',seed=12,per_cell=1,
                          status='ok',cleanup_ok=True,workload_alignment_verified=True,
                          workload_spec=run.workload_contract.SPEC,
                          workload_spec_sha256=run.workload_contract.SPEC_SHA256,
                          plan=schedule,sessions=[],warmup=dict.fromkeys(profiles.GROUPS,True),
                          profile_checks={name:dict.fromkeys(summarize.CHECKS,True) for name in profiles.XRAY.values()})
        for k in ('lab_image_id','xray_image_id','xray_version','runner_sha256','app_sha256','profiles_sha256'):
            self.block[k] = 'fixed'
        for i,case in enumerate(schedule):
            load = case['load']
            up, down = profiles.expected_bytes(load)
            self.block['sessions'].append(dict(case,outcome='success',outer_connections=1,
                fresh_transport=True,observer={'action':'pass','sni_present':True},start_ns=i*10+1,end_ns=i*10+10,
                attempts=[{'outcome':'success','latency_ms':1}]*run.workload_contract.LOADS[load]['requests'],
                useful_up=up,useful_down=down,first_verified_ms=2,session_duration_ms=3,
                wire=dict(ip_bytes=123,packets=6,teardown_seen=True,verdict='web_like')))

    def test_incomplete_duplicate_or_reordered_runs_do_not_enter_summary(self):
        summarize.validate(self.block)
        for change in (dict(cleanup_ok=False),dict(warmup={}),dict(profile_checks={}),
                       dict(sessions=self.block['sessions'][:-1]),dict(plan=self.block['plan'][::-1])):
            with self.assertRaises(ValueError):
                summarize.validate(dict(self.block,**change))
        with self.assertRaises(ValueError):
            summarize.summarize([self.block,self.block])
        with self.assertRaises(ValueError):
            summarize.summarize([self.block,dict(self.block,project='b',xray_image_id='other')])

    def test_paired_delta_uses_matching_block(self):
        reports=[]
        for i,(candidate,baseline) in enumerate([(3,4),(10,5),(11,100)]):
            block=deepcopy(self.block)
            block['project']=str(i)
            for row in block['sessions']:
                row['session_duration_ms']=baseline if row['group']=='vless_tls' else candidate
            summarize.validate(block)
            reports.append(block)
        doc=summarize.summarize(reports)
        cell=doc['groups']['rogue']['loads']['short']
        self.assertEqual((doc['sessions'],cell['n'],cell['median_ms']), (60,3,10))
        self.assertEqual(cell['median_paired_delta_vs_vless_tls_ms'], -1)
        self.assertEqual(cell['faster_than_vless_tls'],2)

    def test_reuse_summary_counts_transports_once_and_cannot_mix_modes(self):
        block=deepcopy(self.block)
        block.update(schema=profiles.REUSE_SCHEMA,project='warm',primers={})
        for row in block['sessions']:
            row['start_ns']+=100
            row['end_ns']+=100
        for i,group in enumerate(profiles.XHTTP):
            rows=[r for r in block['sessions'] if r['group']==group]
            primer=deepcopy(next(r for r in rows if r['load']=='short'))
            primer.update(start_ns=10*i+1,end_ns=10*i+10)
            block['primers'][group]=primer
            for row in rows:
                row.update(outer_connections=0,fresh_transport=False,
                           wire=dict(flow_id=1,window_ip_bytes=900,window_packets=3))
        summarize.validate(block)
        output=summarize.summarize([block])['groups']['xhttp_tls']
        self.assertEqual(output['detector'],{'web_like':1})
        self.assertEqual((output['outer_flows'],output['reused_sessions']),(1,4))
        self.assertNotIn('detector',output['loads']['short'])
        with self.assertRaises(ValueError):
            summarize.summarize([self.block,block])
        with self.assertRaises(ValueError):
            summarize.validate(dict(block,primers={}))


if __name__ == '__main__':
    unittest.main()
