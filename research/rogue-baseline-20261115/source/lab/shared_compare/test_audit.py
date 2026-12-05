import hashlib
import json
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

import audit
import summary


class AuditTests(unittest.TestCase):
    def test_audit_recomputes_summary_and_rejects_tampered_raw(self):
        plan=audit.run.schedule(42,1)
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory); runs=[]; rows=[]
            for case in plan:
                path=root/(case['kind']+'.json'); path.write_text(json.dumps({'cases':[]}))
                runs.append({**case,'report':path.name,'report_sha256':hashlib.sha256(path.read_bytes()).hexdigest(),
                             'exit_code':0,'cleanup_ok':True,'verified':True})
                rows.extend([{**case,'mode':mode,'verified':True,'application_outcome':'success',
                              'control_outcome':'success'} for mode in ('pass','drop')])
            data={'status':'descriptive_only','strict_cross_participant_comparison':'rejected','source_sha256':{},
                  'seed':42,'repeats':1,'plan':plan,'runs':runs,'rows':rows,
                  'summary':summary.summarize(plan,rows),'images':{}}
            manifest=root/'manifest.json'; manifest.write_text(json.dumps(data))
            def fake_assess(case,raw,path,images,bulk=False):
                return True,[{**case,'mode':mode,'verified':True,'application_outcome':'success',
                              'control_outcome':'success'} for mode in ('pass','drop')]
            with patch.object(audit.run,'sources_match',return_value=True),patch.object(audit.run,'assess',side_effect=fake_assess):
                self.assertEqual(audit.audit(manifest)['status'],'pass')
                (root/runs[0]['report']).write_text('{}')
                with self.assertRaises(ValueError): audit.audit(manifest)


if __name__=='__main__': unittest.main()
