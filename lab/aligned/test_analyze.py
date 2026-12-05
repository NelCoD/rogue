import unittest

from analyze import GROUPS,LOADS,analyze,add_case
from packet_dataset.analyze import FEATURES


class AlignedAnalysisTests(unittest.TestCase):
    def rows(self):
        rows=[]
        for rep in (1,2):
            for group in GROUPS:
                for phase in ('cold','warm'):
                    for load in LOADS:
                        val=60 if phase=='cold' else (130 if group=='rogue' else 80)
                        rows.append({'group':group,'phase':phase,'load':load,'repetition':rep,
                                     'project':group+str(rep),'features':{name:val for name in FEATURES}})
        return rows

    def test_old_rule_is_rechecked_separately_by_phase(self):
        result=analyze(self.rows())
        self.assertEqual(result['prior_rogue_rule']['cold']['counts']['tp'],0)
        self.assertEqual(result['prior_rogue_rule']['warm']['counts']['tp'],12)
        self.assertEqual(result['prior_rogue_rule']['warm']['counts']['fp'],0)
        self.assertEqual(result['comparisons']['rogue_vs_https/cold']['test_n'],30)

    def test_refuses_project_leak_and_missing_samples(self):
        rows=self.rows(); rows[-1]['project']=rows[-1]['group']+'1'
        with self.assertRaisesRegex(ValueError,'project leaks'): analyze(rows)
        with self.assertRaisesRegex(ValueError,'exactly two'): analyze(self.rows()[:-1])

    def test_fin_in_measured_tcp_window_is_not_a_warm_sample(self):
        case={'group':'xray','phase':'warm','load':'short','status':'observed',
              'phase_start_checkpoint_ns':10,'phase_end_checkpoint_ns':20,
              'application':{'outcome':'success','prewarm_verified':True,'connection_reused':True,'verified_bytes':24},
              'capture_raw':{'schema':'rogue-aligned-packet-v1','quality':'no_known_capture_loss','drain_complete':True,
                  'capture_origin_ns':0,'capture_duration_ns':30,'packets':[{'capture_elapsed_ns':25}],
                  'checkpoints':[{'number':1,'time_ns':10,'drain_complete':True},{'number':2,'time_ns':20,'drain_complete':True}]},
              'capture':{'schema':'rogue-aligned-packet-v1','phase_check':'valid','capture_origin_ns':10,'capture_duration_ns':10,
                  'flows':[{'bursts':[{}]}],
                  'packets':[{'tcp_flags':{'syn':False,'ack':True,'fin':True,'rst':False},'ip_bytes':100,
                              'capture_elapsed_ns':1,'interarrival_ns':None,'direction':'client_to_server'}]}}
        with self.assertRaisesRegex(ValueError,'ambiguous'): add_case([],case,'project',1,'sample')
        case['capture']['packets'][0]['tcp_flags']['fin']=False
        rows=[]; add_case(rows,case,'project',1,'sample')
        self.assertEqual(len(rows),1)

    def test_http3_warm_requires_both_drained_checkpoints(self):
        case={'group':'http3','phase':'warm','load':'short','status':'observed',
              'phase_start_checkpoint_ns':10,'phase_end_checkpoint_ns':20,
              'application':{'outcome':'success','prewarm_verified':True,'connection_reused':True,
                             'application_protocol':'HTTP/3','negotiated':{'alpn':'h3'},'verified_bytes':24},
              'capture_raw':{'schema':'rogue-aligned-packet-v1','quality':'no_known_capture_loss','drain_complete':True,
                  'capture_origin_ns':0,'capture_duration_ns':30,'packets':[{'capture_elapsed_ns':25}],
                  'checkpoints':[{'number':1,'time_ns':10,'drain_complete':True},
                                 {'number':2,'time_ns':20,'drain_complete':False}]},
              'capture':{'schema':'rogue-aligned-packet-v1','phase_check':'valid','capture_origin_ns':10,'capture_duration_ns':10,
                         'flows':[{'bursts':[{}]}],
                         'packets':[{'ip_bytes':100,'capture_elapsed_ns':1,'interarrival_ns':None,'direction':'client_to_server'}]}}
        with self.assertRaisesRegex(ValueError,'ambiguous'): add_case([],case,'project',1,'sample')
        case['capture_raw']['checkpoints'][1]['drain_complete']=True
        rows=[]; add_case(rows,case,'project',1,'sample')
        self.assertEqual(len(rows),1)


if __name__=='__main__': unittest.main()
