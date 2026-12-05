import unittest
import summary
import run


class SummaryTests(unittest.TestCase):
    def test_missing_unverified_and_failed_are_separate(self):
        plan=[{'kind':'rogue','block':1},{'kind':'rogue','block':2},{'kind':'xray','block':1}]
        rows=[{'kind':'rogue','block':1,'mode':'pass','verified':False,
               'application_outcome':'success','control_outcome':'error'},
              {'kind':'rogue','block':2,'mode':'pass','verified':True,
               'application_outcome':'error','control_outcome':'success'}]
        result=summary.summarize(plan,rows)['rogue']['pass']
        self.assertEqual((result['planned_independent_projects'],result['recorded_projects'],result['verified_projects']), (2,2,1))
        self.assertEqual(result['raw_application_outcomes'],{'success':1,'error':1,'unknown':0})
        self.assertEqual(result['verified_application_outcomes'],{'success':0,'error':1,'unknown':0})
        self.assertEqual((result['planned_sample_success_bounds']['lower'],result['planned_sample_success_bounds']['upper']),(0,0.5))
        self.assertEqual(summary.summarize(plan,rows)['xray']['drop']['not_recorded'],1)
        with self.assertRaises(ValueError): summary.summarize(plan,rows+[rows[0]])

    def test_visible_unit_threshold_keeps_unknowns_and_strict_boundary(self):
        row=run.add_visibility({},'TLS first record',1024,1025)
        self.assertFalse(row['candidate_gt_1024'])
        self.assertTrue(row['control_gt_1024'])
        row=run.add_visibility({},'UDP first datagram',None,True)
        self.assertIsNone(row['candidate_gt_1024'])
        self.assertIsNone(row['control_gt_1024'])
        self.assertEqual(run.first_record({'observer_events':[{'first_record_bytes':1234}]}),1234)
        self.assertIsNone(run.first_record({'observer_events':[{'first_record_bytes':1234},{'first_record_bytes':2345}]}))

    def test_bulk_goodput_needs_verified_bytes_and_resource_counters(self):
        metrics={'delta':{'status':'ok','peer_cpu_ns':10,'peer_ethernet_bytes':20}}
        application={'load':'large','outcome':'success','session_duration_ms':1000,'useful_down':786432}
        result=run.bulk_result(application,metrics,'warm','success')
        self.assertTrue(result['verified']); self.assertEqual(result['useful_MB_per_second'],0.786)
        invalid=run.bulk_result(dict(application,useful_down=1),metrics,'warm','success')
        self.assertFalse(invalid['verified']); self.assertIsNone(invalid['verified_useful_down_bytes'])
        failed=run.bulk_result({'load':'large','outcome':'error','session_duration_ms':10},metrics,'denied','error')
        self.assertTrue(failed['verified']); self.assertIsNone(failed['useful_MB_per_second'])

    def test_bulk_failure_and_unstarted_project_are_not_counted_as_success(self):
        plan=[{'kind':'awg','block':1},{'kind':'awg','block':2}]
        rows=[{'kind':'awg','block':1,'mode':'pass','verified':False,
               'application_outcome':'success','control_outcome':'success','bulk':{'outcome':'error'}}]
        result=summary.summarize(plan,rows)['awg']['pass']
        self.assertEqual(result['bulk_raw_outcomes'],{'success':0,'error':1,'unknown':0})
        self.assertEqual(result['bulk_verified_outcomes'],{'success':0,'error':0,'unknown':0})
        self.assertEqual(result['not_recorded'],1)
        self.assertEqual(result['planned_sample_success_bounds']['unresolved'],2)


if __name__=='__main__': unittest.main()
