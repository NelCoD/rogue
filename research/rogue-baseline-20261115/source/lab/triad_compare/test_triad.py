import copy
import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
import workload_contract as contract
import analysis
import run


def sample_rogue():
    project='rogue-example'; seed=42; plan=contract.build_plan(seed,1); rows=[]
    for case in plan:
        spec=contract.LOADS[case['load']]
        rows.append({**case,'kind':'rogue','tunnel_id':project,'outcome':'success','first_verified_ms':2.0,
                     'session_duration_ms':3.0,'useful_up':10,'useful_down':len(contract.BODIES[spec['path']])*spec['requests'],
                     'attempts':[{'outcome':'success'} for _ in range(spec['requests'])],
                     'workload_source_sha256':'w','contract_source_sha256':'c'})
    return {'status':'pass','cleanup_ok':True,'measurement_mode':'warm_tunnel_tcp_session','project':project,
       'tunnel_id':project,'seed':seed,'workload_per_load':1,'workload_plan':plan,'workload_sessions':rows,
       'workload_complete':True,'workload_spec':contract.SPEC,'workload_spec_sha256':contract.SPEC_SHA256,
       'networks':[{'internal':True} for _ in range(3)],'routes':{name:'10.0.0.0/24 dev eth0' for name in ('app','client','server','resource','trap')},
       'source_sha256':{'nat_poc/workload.py':'w','workload_contract.py':'c'},
       'bad_auth':{'bad_auth_rejected':True},'server_identity':{'wrong_server_name_rejected':True},
       'server_policy_probe':{'injected_allowed_echo':True},'positive':{'trap_timed_out':True,'udp_payload_sizes':[0,1,100,1372]},
       'direct_controls_before':{'resource_direct_positive':True},'direct_controls_after':{'trap_direct_positive':True},
       'after_stop':{'resource_unreachable_after_stop':True},'client_tun_removed_after_stop':True}


class TriadTests(unittest.TestCase):
    def test_schedule_is_seeded_balanced_and_uses_independent_blocks(self):
        schedule=run.schedule(42,3)
        self.assertEqual(schedule,run.schedule(42,3)); self.assertEqual(len(schedule),9)
        for block in (1,2,3): self.assertEqual({x['kind'] for x in schedule if x['block']==block},set(analysis.KINDS))
    def test_per_cell_is_forwarded_to_every_adapter(self):
        args=argparse.Namespace(prefix='10.249',per_cell=3,lab_image='a',xray_image='b',awg_image='c',awg_profile='junk3')
        for kind in analysis.KINDS:
            command=run.child_command({'kind':kind,'seed':42},args,Path('/tmp/result.json'))
            self.assertEqual(command[command.index('--per-cell')+1],'3')
    def test_valid_rogue_rejects_missing_controls_and_source_mismatch(self):
        raw=sample_rogue(); self.assertEqual(len(analysis.verify_report('rogue',raw)),4)
        for mutate in ('control','source','plan','contract','cleanup','status'):
            bad=copy.deepcopy(raw)
            if mutate=='control': bad['positive']['trap_timed_out']=False
            elif mutate=='source': bad['workload_sessions'][0]['workload_source_sha256']='wrong'
            elif mutate=='plan': bad['workload_plan'][0]['load']='other'
            elif mutate=='contract': bad['workload_spec_sha256']='wrong'
            elif mutate=='cleanup': bad['cleanup_ok']=False
            else: bad['status']='fail'
            with self.subTest(case=mutate),self.assertRaises(ValueError): analysis.verify_report('rogue',bad)
    def test_missing_and_failed_runs_are_not_successes(self):
        rows=analysis.verify_report('rogue',sample_rogue())
        entries=[{'kind':'rogue','verified':True,'validated_rows':rows},{'kind':'rogue','verified':False}]
        value=analysis.summarize(entries,3,1)['rogue']
        self.assertEqual((value['runs_planned'],value['runs_verified'],value['runs_not_verified'],value['runs_not_started']),(3,1,1,1))
        self.assertEqual((value['planned_sessions'],value['verified_sessions']),(12,4))
        self.assertEqual(value['loads']['short']['sessions'],1)
    def test_udp_scopes_do_not_turn_unsupported_into_failures(self):
        self.assertEqual(analysis.udp_result('xray',{})['app_path'],'unsupported')
        self.assertEqual(analysis.udp_result('awg',{})['app_path'],'unsupported')
        self.assertEqual(analysis.udp_result('awg',{})['peer_tun_probe']['status'],'unknown')
        self.assertEqual(analysis.udp_result('rogue',sample_rogue())['app_path'],'pass')
        self.assertEqual(analysis.udp_result('rogue',None)['app_path'],'unknown')
    def test_partial_raw_session_outcomes_are_kept_separately(self):
        raw={'status':'fail','workload_sessions':[{'load':'short','outcome':'success'},
             {'load':'large','outcome':'error'},{'load':'long','outcome':'unrecognized'}]}
        entry={'kind':'rogue','verified':False,'observed_sessions':run.observed_sessions('rogue',raw)}
        result=run.observed_summary([entry],2,1)['rogue']
        self.assertEqual((result['planned_sessions'],result['observed_raw_sessions']),(8,3))
        self.assertEqual((result['raw_success'],result['raw_error'],result['raw_unknown']),(1,1,1))
        self.assertEqual(analysis.summarize([entry],2,1)['rogue']['verified_sessions'],0)
    def test_failed_runs_are_kept_and_cleanup_uncertainty_stops_schedule(self):
        with tempfile.TemporaryDirectory() as directory:
            args=argparse.Namespace(repeats=1,seed=42,prefix='10.249',awg_profile='junk3',
                output_dir=Path(directory)/'new',lab_image='a',xray_image='b',awg_image='c')
            def fake(command,**kwargs):
                if command[1:3]==['-m','unittest']: return subprocess.CompletedProcess(command,0,'','')
                Path(command[-1]).write_text(json.dumps({'status':'fail','cleanup_ok':False,'project':'test-project'}))
                return subprocess.CompletedProcess(command,1,'','simulated failure')
            with patch.object(run,'local_docker'),patch.object(run,'ensure_image'),patch.object(run,'ensure_subnets'), \
                 patch.object(run.subprocess,'run',side_effect=fake):
                result=run.run(args)
            self.assertEqual(result['status'],'partial'); self.assertEqual(len(result['runs']),1)
            self.assertFalse(result['runs'][0]['verified']); self.assertEqual(result['runs'][0]['raw_status'],'fail')
            self.assertIn('cleanup',result['stopped_reason'])
            saved=json.loads((args.output_dir/'manifest.json').read_text())
            self.assertEqual(saved['status'],'partial'); self.assertEqual(len(saved['plan']),3)
            self.assertEqual(sum(saved['summary'][k]['runs_not_started'] for k in analysis.KINDS),2)

if __name__=='__main__': unittest.main()
