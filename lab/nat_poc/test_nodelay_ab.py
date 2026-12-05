import hashlib
import json
from pathlib import Path
import tempfile
import unittest
import analyze_nodelay
import nodelay_ab


class ExperimentTests(unittest.TestCase):
    def test_schedule_pairs_and_balances_order(self):
        plan=nodelay_ab.schedule(42,6)
        self.assertEqual(plan,nodelay_ab.schedule(42,6))
        self.assertEqual(len(plan),12)
        for i in range(0,len(plan),2):
            self.assertEqual({x['mode'] for x in plan[i:i+2]},{'on','off'})
            self.assertEqual(plan[i]['seed'],plan[i+1]['seed'])
        self.assertEqual(sum(plan[i]['mode']=='on' for i in range(0,12,2)),3)

    def test_unverified_sessions_and_missing_runs_remain_visible(self):
        entries=[{'mode':'off','verified':False,'observed_sessions':[{'outcome':'success'},{'outcome':'error'}]}]
        summary=nodelay_ab.summarize(entries,2,1)
        self.assertEqual(summary['off']['failed_or_unverified_runs'],1)
        self.assertEqual(summary['off']['not_started_runs'],1)
        self.assertEqual(summary['off']['observed_sessions'],2)
        self.assertEqual(summary['off']['observed_success'],1)
        self.assertEqual(summary['off']['observed_error_or_blocked'],1)
        self.assertEqual(summary['off']['loads']['short']['successful_sessions'],0)
        self.assertEqual(summary['on']['not_started_runs'],2)

    def test_audit_retains_partial_result_and_rejects_changed_raw_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory); plan=nodelay_ab.schedule(42,1); raw={'status':'fail','workload_sessions':[{'load':'short','outcome':'error'}]}
            rawpath=root/'run.json'; rawpath.write_text(json.dumps(raw)); entry={**plan[0],'verified':False,'raw_report':'run.json',
                'raw_sha256':hashlib.sha256(rawpath.read_bytes()).hexdigest(),
                'observed_sessions':[{'load':'short','outcome':'error'}]}
            manifest={'plan':plan,'seed':42,'blocks':1,'per_cell':1,'runs':[entry],'status':'partial'}
            manifest['summary']=nodelay_ab.summarize(manifest['runs'],1,1)
            path=root/'manifest.json'; path.write_text(json.dumps(manifest))
            self.assertEqual(analyze_nodelay.analyze(path)['status'],'partial')
            rawpath.write_text('{}')
            with self.assertRaisesRegex(ValueError,'hash mismatch'): analyze_nodelay.analyze(path)


if __name__=='__main__': unittest.main()
