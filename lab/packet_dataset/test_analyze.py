import unittest
from analyze import analyze, compare, features, sample


def row(group,project,value):
    names=('first_ip_bytes','packets','mean_ip_bytes','max_ip_bytes','observed_duration_ms','max_gap_ms','burst_count','client_fraction')
    return {'group':group,'load':'short','project':project,'status':'observed','features':{name:value for name in names}}


class AnalysisTests(unittest.TestCase):
    def test_features_from_packet_events(self):
        cap={'packets':[{'ip_bytes':40,'capture_elapsed_ns':20,'interarrival_ns':None,'direction':'client_to_server'},
                        {'ip_bytes':60,'capture_elapsed_ns':1_000_020,'interarrival_ns':1_000_000,'direction':'server_to_client'}],
             'flows':[{'bursts':[{},{}]}]}
        f=features(cap)
        self.assertEqual(f['observed_duration_ms'],1)
        self.assertEqual(f['mean_ip_bytes'],50)
        self.assertEqual(f['burst_count'],2)
        self.assertEqual(f['client_fraction'],.5)

    def test_split_is_by_project_and_threshold_is_fitted_on_train_only(self):
        rows=[row('xray','vpn1',10),row('https','web1',1),row('xray','vpn2',0),row('https','web2',20)]
        result=compare(rows,'xray',('https',))
        self.assertEqual(result['projects'],{'xray':['vpn1','vpn2'],'https':['web1','web2']})
        self.assertEqual(result['rule']['train_balanced_accuracy'],1)
        self.assertEqual(result['rule']['test_balanced_accuracy'],0)
        self.assertEqual(result['rule']['test_confusion'],{'tp':0,'fn':1,'fp':1,'tn':0})
        self.assertEqual(result['rule']['test_rates']['false_positive_rate'],1)

    def test_missing_project_or_unknown_does_not_become_negative(self):
        rows=[row('xray','vpn1',10),row('https','web1',1)]
        self.assertEqual(compare(rows,'xray',('https',))['status'],'insufficient_projects')
        unknown=sample('xray','short','p',{'status':'incomplete','capture':{}},'source')
        self.assertEqual(unknown['status'],'unknown')
        summary=analyze(rows+[unknown])['summaries']
        entry=next(s for s in summary if s['group']=='xray')
        self.assertEqual((entry['samples'],entry['known']),(2,1))


if __name__=='__main__': unittest.main()
