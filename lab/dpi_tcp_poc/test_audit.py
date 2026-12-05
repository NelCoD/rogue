import hashlib
import json
from pathlib import Path
import random
import tempfile
import unittest
from unittest.mock import patch

import audit
import run


class OutcomeAuditTests(unittest.TestCase):
    def test_audit_accepts_both_outcomes_and_rejects_ambiguous_candidate(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory); lab=root/'lab'; lab.mkdir()
            source=lab/'source.py'; source.write_text('source')
            source_hash=hashlib.sha256(source.read_bytes()).hexdigest()
            modes=['nonmatch','block']; random.Random(42).shuffle(modes)
            plan=[{'block':1,'mode':mode} for mode in modes]; cases=[]
            for mode in modes:
                action='blocked' if mode=='block' else 'pass'
                outcome='error' if mode=='block' else 'success'
                events=[{'source_ip':'10.249.2.4','source_port':p,'sni':s,'action':a,'observation':'known'} for p,s,a in
                    ((1,'control.local','pass'),(2,'rogue-server',action),(3,'web.local','pass'))]
                events.append({'source_ip':'10.249.2.2','source_port':4,'sni':'rogue-server','action':action,'observation':'known'})
                accepts=[{'source_ip':'10.249.2.4','source_port':p} for p in (1,2,3)]+[{'source_ip':'10.249.2.2','source_port':4}]
                client=[{'event':'error' if mode=='block' else 'authenticated'}]
                workload={'outcome':outcome,'useful_down':0 if mode=='block' else 24}
                candidate=run.assess_candidate(events,'10.249.2.2',workload,client,accepts)
                name=mode+'.json'
                raw={'mode':mode,'status':'pass','cleanup_ok':True,'candidate_activity_closed':True,
                     'direct_underlay_bypass':'unreachable','app_direct_resource_bypass':'unreachable','resource_direct_positive':True,
                     'https_control':{'outcome':'success'},'observer_events':events,'observer_accepts':accepts,
                     'client_events':client,'workload':workload,'candidate':candidate}
                (root/name).write_text(json.dumps(raw))
                cases.append({'block':1,'mode':mode,'report':name,'status':'pass','cleanup_ok':True,'candidate':candidate})
            report={'status':'pass','shared_policy':False,'seed':42,'repeats':1,'prefix':'10.249',
                    'source_sha256':{'source.py':source_hash},'plan':plan,'cases':cases}
            manifest=root/'manifest.json'; manifest.write_text(json.dumps(report))
            with patch.object(run,'LAB',lab):
                self.assertEqual(audit.audit(manifest)['status'],'pass')
                path=root/cases[0]['report']; raw=json.loads(path.read_text())
                raw['observer_accepts'].append({'source_ip':'10.249.2.2','source_port':5})
                path.write_text(json.dumps(raw))
                with self.assertRaises(ValueError): audit.audit(manifest)


if __name__=='__main__': unittest.main()
