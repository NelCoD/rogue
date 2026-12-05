import argparse
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import run


class ComparisonTests(unittest.TestCase):
    def test_schedule_is_balanced_and_repeatable(self):
        plan=run.schedule(42,3)
        self.assertEqual(plan,run.schedule(42,3))
        for block in (1,2,3):
            self.assertEqual({x['kind'] for x in plan if x['block']==block},set(run.KINDS))

    def test_child_commands_request_separate_scenarios(self):
        args=argparse.Namespace(prefix='10.249',lab_image='lab',xray_image='xray',awg_image='awg',awg_profile='junk3')
        for kind in run.KINDS:
            command=run.child_command({'kind':kind,'seed':42},args,Path('/tmp/new-output'))
            self.assertIn('--prefix',command)
            self.assertIn('--sni-experiment' if kind=='xray' else '--repeats',command)

    def test_xray_allows_retries_but_not_missing_or_disagreeing_events(self):
        images={'lab':'lab','xray':'xray','awg':'awg'}
        cases=[]
        for mode in ('nonmatch','block'):
            for group in ('xray','https'):
                action='blocked' if mode=='block' else 'pass'
                event={'mode':'sni_block','sni_present':True,'action':action,'reason':'SNI rule'}
                events=[event,event] if mode=='block' and group=='xray' else [event]
                cases.append({'mode':mode,'group':group,'passed':True,'observer_events':events,
                              'observer_match_count':len(events),
                              'application':{'outcome':'error' if mode=='block' else 'success'}})
        raw={'status':'ok','cleanup_ok':True,'lab_image_id':'lab','xray_image_id':'xray',
             'runner_sha256':hashlib.sha256((run.LAB/'xray_compare'/'run.py').read_bytes()).hexdigest(),
             'app_sha256':hashlib.sha256((run.LAB/'lab.py').read_bytes()).hexdigest(),
             'isolation_checks':{name:True for name in run.XRAY_ISOLATION},'probes_complete':True,'sni_experiment':{'cases':cases}}
        self.assertTrue(run.assess('xray',raw,Path('/tmp/result.json'),images)[0])
        bad=copy.deepcopy(raw); bad['sni_experiment']['cases'][-1]['observer_events']=[]
        self.assertFalse(run.assess('xray',bad,Path('/tmp/result.json'),images)[0])
        bad=copy.deepcopy(raw); bad['cleanup_ok']=False
        self.assertEqual(run.assess('xray',bad,Path('/tmp/result.json'),images)[:2],(False,False))

    def test_rogue_missing_controls_and_unknown_cleanup_never_pass(self):
        images={'lab':'lab','xray':'xray','awg':'awg'}
        with tempfile.TemporaryDirectory() as directory:
            base=Path(directory); cases=[]
            for mode in ('nonmatch','block'):
                name=mode+'.json'; detail={'mode':mode,'status':'pass','cleanup_ok':True,
                    'direct_underlay_bypass':'unreachable','app_direct_resource_bypass':'unreachable',
                    'resource_direct_positive':True,'https_control':{'outcome':'success'},
                    'workload':{'outcome':'error' if mode=='block' else 'success'}}
                action='blocked' if mode=='block' else 'pass'
                detail['observer_events']=[{'sni':name,'action':a,'observation':'known'} for name,a in
                    [('control.local','pass'),('rogue-server',action),('web.local','pass'),('rogue-server',action)]]
                detail['controls']=[{'sni':'control.local','outcome':'success'},
                                    {'sni':'rogue-server','outcome':'error' if mode=='block' else 'success'}]
                (base/name).write_text(json.dumps(detail))
                cases.append({'mode':mode,'report':name,'status':'pass','cleanup_ok':True})
            path=base/'manifest.json'
            source='workload_contract.py'
            raw={'status':'pass','image_id':'lab','cases':cases,
                 'source_sha256':{source:hashlib.sha256((run.LAB/source).read_bytes()).hexdigest()}}
            self.assertEqual(run.assess('rogue',raw,path,images)[:2],(True,True))
            bad=copy.deepcopy(raw); bad['cases'][0]['cleanup_ok']=None
            self.assertEqual(run.assess('rogue',bad,path,images)[:2],(False,False))
            bad=copy.deepcopy(raw); bad['status']='incomplete'; bad['current']={'mode':'block'}
            self.assertEqual(run.assess('rogue',bad,path,images)[:2],(False,False))
            detail=json.loads((base/'block.json').read_text()); detail['observer_events'][1]['action']='pass'
            (base/'block.json').write_text(json.dumps(detail))
            self.assertFalse(run.assess('rogue',raw,path,images)[0])
            detail=json.loads((base/'block.json').read_text()); del detail['resource_direct_positive']
            (base/'block.json').write_text(json.dumps(detail))
            self.assertFalse(run.assess('rogue',raw,path,images)[0])


if __name__=='__main__': unittest.main()
