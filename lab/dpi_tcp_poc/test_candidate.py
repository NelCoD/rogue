import unittest
import run


IP='10.249.2.2'
PROBE='10.249.2.4'


def event(ip,action='pass',sni='rogue-server',observation='known',port=200):
    return {'source_ip':ip,'source_port':port,'action':action,'sni':sni,'observation':observation}


def accepted(ip,port=200): return {'source_ip':ip,'source_port':port,'event':'accepted'}


class CandidateOutcomeTests(unittest.TestCase):
    def test_pass_and_block_are_both_valid_observations(self):
        passed=run.assess_candidate([event(IP,'pass','control.local')],IP,
            {'outcome':'success'},[{'event':'authenticated'}],[accepted(IP)])
        self.assertTrue(passed['measurement_complete'])
        self.assertEqual((passed['classification'],passed['observer_action'],passed['application_outcome']),('passed','pass','success'))
        blocked=run.assess_candidate([event(IP,'blocked')],IP,{'outcome':'error','reason':'timeout'},[{'event':'error'}],[accepted(IP)])
        self.assertTrue(blocked['measurement_complete'])
        self.assertEqual((blocked['classification'],blocked['observer_action'],blocked['application_outcome']),('blocked','blocked','error'))
        self.assertEqual(blocked['application_reason'],'timeout')

    def test_failure_after_pass_is_not_counted_as_a_block(self):
        row=run.assess_candidate([event(IP)],IP,{'outcome':'error','reason':'connection or response failure'},[{'event':'error'}],[accepted(IP)])
        self.assertTrue(row['measurement_complete'])
        self.assertEqual(row['classification'],'failed_after_observer_pass')

    def test_missing_unknown_ambiguous_and_inconsistent_are_not_success(self):
        good={'outcome':'success'}; auth=[{'event':'authenticated'}]
        self.assertEqual(run.assess_candidate([],IP,good,auth,[accepted(IP)])['observer_status'],'missing')
        ambiguous=run.assess_candidate([event(IP),event(IP)],IP,good,auth,[accepted(IP),accepted(IP,201)])
        self.assertEqual(ambiguous['observer_status'],'ambiguous')
        self.assertFalse(ambiguous['measurement_complete'])
        self.assertFalse(run.assess_candidate([event(IP,'error',observation='unknown')],IP,good,auth,[accepted(IP)])['measurement_complete'])
        self.assertEqual(run.assess_candidate([event(IP,'blocked')],IP,good,auth,[accepted(IP)])['classification'],'inconsistent')
        self.assertEqual(run.assess_candidate([event(IP)],IP,good,[],[accepted(IP)])['classification'],'inconsistent')
        self.assertFalse(run.assess_candidate([event(IP)],IP,{},auth,[accepted(IP)])['measurement_complete'])
        self.assertEqual(run.assess_candidate([event(IP)],IP,good,auth,[accepted(IP,201)])['observer_status'],'inconsistent')
        self.assertFalse(run.assess_candidate([event(IP)],IP,good,auth,[])['measurement_complete'])
        # An accepted retry without a decision must not be silently ignored.
        self.assertEqual(run.assess_candidate([event(IP)],IP,good,auth,[accepted(IP),accepted(IP,201)])['observer_status'],'ambiguous')

    def test_controls_are_separated_by_observed_source_not_sni_label(self):
        controls=[event(PROBE,'pass','control.local',port=101),event(PROBE,'blocked','rogue-server',port=102),event(PROBE,'pass','web.local',port=103)]
        accepts=[accepted(PROBE,101),accepted(PROBE,102),accepted(PROBE,103),accepted(IP)]
        candidate=event(IP,'pass','control.local')
        self.assertTrue(run.verify_control_events(controls+[candidate],PROBE,'block',accepts))
        self.assertFalse(run.verify_control_events(controls+[controls[0],candidate],PROBE,'block',accepts))
        self.assertEqual(run.assess_candidate(controls+[candidate],IP,{'outcome':'success'},[{'event':'authenticated'}],accepts)['classification'],'passed')


if __name__=='__main__': unittest.main()
