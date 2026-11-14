import copy
import unittest

import compare_results as comparison
import workload_contract as contract


def session(load,kind,tunnel='same-tunnel',outcome='success'):
    spec=contract.LOADS[load]; body=contract.SPEC['responses'][spec['path']]['bytes']
    if outcome=='success':
        row={'load':load,'outcome':outcome,'first_verified_ms':10.0,'session_duration_ms':100.0,
             'useful_up':100,'useful_down':body*spec['requests'],
             'attempts':[{'outcome':'success'} for _ in range(spec['requests'])]}
    else:
        row={'load':load,'outcome':outcome,'first_verified_ms':None,'session_duration_ms':100.0,
             'useful_up':0,'useful_down':0,'attempts':[]}
    if kind=='xray':
        row.update(group='xray',observer={'rules':{'alpn_no_http11':False,'hello_over_1024':True,
                                                    'duration_ge_1000ms':None,'up_ge_4096':False}})
    else: row.update(tunnel_id=tunnel,repetition=1)
    return row


def reports():
    common={'workload_spec':copy.deepcopy(contract.SPEC),'workload_spec_sha256':contract.SPEC_SHA256,
            'status':'ok','cleanup_ok':True,'lab_image_id':'lab-id','seed':42}
    xray={**copy.deepcopy(common),'project':'xray-project','mode':'fingerprint_observe',
          'probes_complete':True,'measurement_mode':'cold_transport_tcp_session','per_cell':1,
          'workload_alignment_verified':True,
          'xray_image_id':'xray-id','app_sha256':'a','runner_sha256':'b','xray_version':'test',
          'isolation_checks':{'control_allowed':True,
                              'app_cannot_directly_reach_dpi':True,'app_cannot_directly_reach_xray_server':True,
                              'app_cannot_directly_reach_control':True,'canary_positive_echo':True,
                              'canary_positive_logged':True,'canary_xray_request_sent':True,
                              'canary_no_xray_connection':True,'canary_no_negative_nonce':True,'canary_no_xray_echo':True},
          'sessions':[session(load,'xray') for load in contract.LOADS]+[
                    dict(session(load,'xray'),group='https') for load in contract.LOADS]}
    awg={**copy.deepcopy(common),'project':'awg-project','profile':'baseline',
         'impairment_parameters':{'loss':0.0,'delay_ms':0.0,'hold_probability':0.0,'hold_ms':0.0},
         'workload_complete':True,'measurement_mode':'warm_tunnel_tcp_session','workload_per_load':1,
         'workload_alignment_verified':True,'workload_runtime_sha_verified':True,
         'awg_image_id':'awg-id','awg_profile':'default','backend':'uapi','source_sha256':{'roles.py':'c'},
         'app_result':{'verified_response':True,'direct_tcp':{'control':'unreachable','server_tun':'unreachable'}},
         'observer_saw_bidirectional_udp':True,
         'workload_sessions':[session(load,'awg') for load in contract.LOADS]}
    xray['plan']=[{'group':row['group'],'load':row['load']} for row in xray['sessions']]
    awg['workload_plan']=[{'load':row['load'],'repetition':row['repetition']} for row in awg['workload_sessions']]
    return xray,awg


class ComparisonTests(unittest.TestCase):
    def test_strict_rejects_mixed_tunnel_states(self):
        xray,awg=reports()
        with self.assertRaisesRegex(comparison.ComparisonError,'tunnel_state_mismatch'):
            comparison.compare([xray],[awg])

    def test_explicit_mismatch_is_descriptive_and_tunnel_clusters_preserved(self):
        xray,awg=reports(); result=comparison.compare([xray],[awg],allow_state_mismatch=True)
        self.assertTrue(result['tunnel_state_mismatch'])
        self.assertEqual(result['status'],'descriptive_only')
        self.assertEqual(result['independent_tunnel_attempts_all_loads'],{'xray':4,'awg':1})
        self.assertEqual(result['summary']['xray']['short']['rules']['hello_over_1024']['true'],1)
        self.assertEqual(result['summary']['xray']['short']['rules']['duration_ge_1000ms']['unknown'],1)
        self.assertEqual(result['summary']['awg']['short']['rules']['hello_over_1024']['not_applicable'],1)
        self.assertEqual(result['https_control_summary']['short']['rules']['hello_over_1024']['true'],1)
        self.assertIsNone(result['summary']['awg']['short']['first_verified_p95_ms'])
        self.assertIsNone(result['summary']['awg']['short']['first_verified_p50_ms'])

    def test_refuses_different_workload_or_incomplete_plan(self):
        xray,awg=reports()
        for mutate in (lambda r:r.update(workload_spec_sha256='wrong'),
                       lambda r:r['workload_spec']['loads']['short'].update(requests=2),
                       lambda r:r.update(workload_complete=False),
                       lambda r:r['workload_sessions'].pop(),
                       lambda r:r.update(profile='loss')):
            bad=copy.deepcopy(awg); mutate(bad)
            with self.subTest(bad=bad),self.assertRaises(comparison.ComparisonError):
                comparison.compare([xray],[bad],True)

    def test_failure_not_counted_as_latency_or_zero_rate(self):
        xray,awg=reports(); awg['workload_sessions'][0]=session('short','awg',outcome='error')
        summary=comparison.compare([xray],[awg],True)['summary']['awg']['short']
        self.assertEqual((summary['sessions'],summary['successful'],summary['errors']),(1,0,1))
        self.assertEqual(summary['first_verified_n'],0)
        self.assertIsNone(summary['useful_down_bytes_per_second'])

    def test_refuses_false_success_ambiguous_identity_and_duplicate_runs(self):
        xray,awg=reports()
        bad=copy.deepcopy(awg); bad['workload_sessions'][0]['useful_down']=1
        with self.assertRaises(comparison.ComparisonError): comparison.compare([xray],[bad],True)
        bad=copy.deepcopy(awg); del bad['workload_sessions'][0]['tunnel_id']
        with self.assertRaises(comparison.ComparisonError): comparison.compare([xray],[bad],True)
        with self.assertRaises(comparison.ComparisonError): comparison.compare([xray],[awg,awg],True)
        other=copy.deepcopy(awg); other['project']='another'; other['awg_profile']='junk3'
        with self.assertRaises(comparison.ComparisonError): comparison.compare([xray],[awg,other],True)

    def test_refuses_failed_run_or_unconfirmed_path_controls(self):
        xray,awg=reports()
        for kind,mutate in (('xray',lambda r:r.update(status='fail')),
                            ('xray',lambda r:r.update(workload_alignment_verified=False)),
                            ('xray',lambda r:r['isolation_checks'].update(control_allowed=False)),
                            ('xray',lambda r:r['isolation_checks'].update(canary_positive_logged=False)),
                            ('awg',lambda r:r.update(status='incomplete')),
                            ('awg',lambda r:r.update(workload_alignment_verified=False)),
                            ('awg',lambda r:r.update(workload_runtime_sha_verified=False)),
                            ('awg',lambda r:r['app_result']['direct_tcp'].update(control='reachable')),
                            ('awg',lambda r:r.update(observer_saw_bidirectional_udp=False))):
            a,b=copy.deepcopy(xray),copy.deepcopy(awg); mutate(a if kind=='xray' else b)
            with self.subTest(kind=kind),self.assertRaises(comparison.ComparisonError):
                comparison.compare([a],[b],True)

    def test_missing_observation_is_not_false_rule(self):
        xray,awg=reports(); del xray['sessions'][0]['observer']
        result=comparison.compare([xray],[awg],True)['summary']['xray']['short']['rules']['hello_over_1024']
        self.assertEqual((result['missing'],result['false'],result['true']),(1,0,0))

    def test_percentiles_require_samples_and_do_not_inflate_independence(self):
        xray,awg=reports(); xray['per_cell']=20; awg['workload_per_load']=20
        xray['sessions']=[session(load,'xray') for load in contract.LOADS for _ in range(20)]+[
            dict(session(load,'xray'),group='https') for load in contract.LOADS for _ in range(20)]
        awg['workload_sessions']=[dict(session(load,'awg'),repetition=i+1) for load in contract.LOADS for i in range(20)]
        xray['plan']=[{'group':row['group'],'load':row['load']} for row in xray['sessions']]
        awg['workload_plan']=[{'load':row['load'],'repetition':row['repetition']} for row in awg['workload_sessions']]
        result=comparison.compare([xray],[awg],True)
        group=result['summary']['awg']['short']
        self.assertEqual(group['sessions'],20)
        self.assertEqual(group['independent_tunnel_attempts'],1)
        self.assertEqual(group['first_verified_p95_ms'],10.0)
        self.assertEqual(result['independent_tunnel_attempts_all_loads']['awg'],1)


if __name__=='__main__': unittest.main()
