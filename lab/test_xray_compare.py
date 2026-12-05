import tempfile
import argparse
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from xray_compare import run


class XrayCompareTests(unittest.TestCase):
    def test_explicit_remote_context_cannot_be_hidden_by_local_host(self):
        remote=json.dumps([{'Endpoints':{'docker':{'Host':'tcp://remote:2376'}}}])
        with patch.dict('os.environ',{'DOCKER_HOST':'unix:///tmp/docker.sock','DOCKER_CONTEXT':'remote'},clear=True), \
             patch.object(run,'execute',return_value=remote) as execute:
            with self.assertRaises(ValueError): run.validate_docker_endpoint()
            execute.assert_called_once_with(['docker','context','inspect','remote'])

    def test_existing_report_is_not_overwritten_or_started(self):
        with tempfile.TemporaryDirectory() as directory:
            output=Path(directory)/'result.json'; output.write_text('preserve')
            args=argparse.Namespace(output=output,per_cell=1)
            with patch.object(run,'validate_docker_endpoint') as docker, self.assertRaises(ValueError):run.run(args)
            docker.assert_not_called()
            self.assertEqual(output.read_text(),'preserve')

    def test_prefix_rejects_public_and_overlaps(self):
        self.assertEqual(run.validate_prefix('10.249',['10.248.141.0/24']), '10.249')
        for prefix, existing in [('8.8',[]),('10.249',['10.249.143.0/24']),('172.32',[])]:
            with self.subTest(prefix=prefix), self.assertRaises(ValueError): run.validate_prefix(prefix,existing)

    def test_correlation_never_selects_ambiguous_or_outside_window(self):
        event={'time':2,'listen_port':8000}
        self.assertEqual(run.event_for([event],1,3),event)
        self.assertIsNone(run.event_for([event,event],1,3))
        self.assertIsNone(run.event_for([event],3,4))
        self.assertIsNone(run.event_for([dict(event,listen_port=8001)],1,3))

    def test_config_limits_exit_and_disables_socks_udp(self):
        server,client=run.configs('10.249','test-identity')
        self.assertFalse(client['inbounds'][0]['settings']['udp'])
        rules=server['outbounds'][1]['settings']['finalRules']
        self.assertEqual(rules[0]['ip'],['10.249.145.3/32'])
        self.assertEqual(rules[0]['port'],'11000')
        self.assertEqual(rules[-1]['action'],'block')

    def test_only_complete_observation_is_accepted(self):
        rules={'alpn_no_http11':True,'hello_over_1024':False,'duration_ge_1000ms':True,'up_ge_4096':False}
        row={'outcome':'success','observer':{'action':'pass','rules':rules}}
        self.assertTrue(run.valid_observation(row))
        self.assertFalse(run.valid_observation({'outcome':'success','observer':{'action':'pass','rules':{}}}))
        self.assertFalse(run.valid_observation({'outcome':'success','observer':{'action':'pass','rules':dict(rules,up_ge_4096=None)}}))
        self.assertFalse(run.valid_observation({'outcome':'error','observer':{'action':'pass','rules':rules}}))

    def test_sni_scenario_requires_application_and_observer_agreement(self):
        plan=run.sni_cases(42)
        self.assertEqual(plan,run.sni_cases(42))
        self.assertEqual({(x['mode'],x['group']) for x in plan},
                         {(m,g) for m in ('block','nonmatch') for g in ('xray','https')})
        event={'mode':'sni_block','sni_present':True,'action':'blocked','reason':'SNI rule'}
        case={'mode':'block','group':'https'}
        row={'outcome':'blocked','application_outcome':'error'}
        self.assertTrue(run.sni_case_valid(case,row,[event]))
        self.assertFalse(run.sni_case_valid(case,dict(row,application_outcome='success'),[event]))
        self.assertFalse(run.sni_case_valid(case,row,[dict(event,sni_present=None)]))
        self.assertFalse(run.sni_case_valid(case,row,None))
        self.assertFalse(run.sni_case_valid(case,row,[event,event]))
        case['group']='xray'
        self.assertTrue(run.sni_case_valid(case,row,[event,event]))
        self.assertFalse(run.sni_case_valid(case,row,[event,dict(event,action='pass')]))

    def test_shared_policy_rejects_missing_or_disagreeing_controls(self):
        case={'mode':'drop','group':'xray'}
        row={'outcome':'error'}
        event={'mode':'reset','action':'blocked','reason':'forced disconnect'}
        self.assertTrue(run.shared_case_valid(case,row,[event,event]))
        self.assertFalse(run.shared_case_valid(case,{'outcome':'success'},[event]))
        self.assertFalse(run.shared_case_valid(case,row,[dict(event,mode='pass')]))
        self.assertFalse(run.shared_case_valid(dict(case,group='https'),row,[event,event]))
        self.assertTrue(run.shared_case_valid({'mode':'pass','group':'https'},
                                             {'application_outcome':'success'},[{'mode':'pass','action':'pass'}]))

    def test_canary_requires_positive_control_and_detects_false_denial(self):
        prefix='10.249'; positive='a'*32; negative='b'*32
        events=[{'event':'accepted','peer':prefix+'.145.3'},
                {'event':'message','peer':prefix+'.145.3','token':positive}]
        direct={'verified_echo':True}
        blocked={'greeting_ok':True,'request_sent':True,'result':'closed_or_timeout'}
        self.assertTrue(all(run.canary_checks(direct,blocked,events,prefix,positive,negative).values()))
        self.assertFalse(run.canary_checks({'verified_echo':False},blocked,events,prefix,positive,negative)['canary_positive_echo'])
        self.assertFalse(run.canary_checks(direct,blocked,[],prefix,positive,negative)['canary_positive_logged'])
        self.assertFalse(run.canary_checks(direct,{'greeting_ok':True,'request_sent':False},events,prefix,positive,negative)['canary_xray_request_sent'])
        # A target receiving an Xray connection can return EOF; that is not a denial.
        leaked=events+[{'event':'accepted','peer':prefix+'.145.5'}]
        self.assertFalse(run.canary_checks(direct,blocked,leaked,prefix,positive,negative)['canary_no_xray_connection'])
        leaked.append({'event':'message','peer':prefix+'.145.5','token':negative})
        self.assertFalse(run.canary_checks(direct,blocked,leaked,prefix,positive,negative)['canary_no_negative_nonce'])

    def test_canary_records_require_valid_events(self):
        records=run.read_canary_records('{"event":"accepted","peer":"10.0.0.1"}\n')
        self.assertEqual(records[0]['event'],'accepted')
        for bad in ('noise', '{"event":"other"}', '[]'):
            with self.subTest(bad=bad), self.assertRaises((ValueError,json.JSONDecodeError)):
                run.read_canary_records(bad)

    def test_preflight_rejects_unsafe_mounts_ports_and_networks(self):
        names=('app','client','dpi','relay','relay_backup','exit','control','https',
               'dpi_xray','relay_xray','xray_client','xray_server','canary')
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory); lab='sha256:'+'a'*64; xray='sha256:'+'b'*64
            attachments={'app':{'appnet','management'},'client':{'appnet','entry'},
                'dpi':{'entry','transit','transit_backup'},'relay':{'transit','exitnet'},
                'relay_backup':{'transit_backup','exitnet_backup'},'exit':{'exitnet','exitnet_backup','resource'},
                'control':{'resource'},'https':{'exitnet'},
                'dpi_xray':{'entry','transit'},'relay_xray':{'transit','exitnet'},
                'xray_client':{'appnet','entry'},'xray_server':{'exitnet','resource'},'canary':{'resource'}}
            services={name:{'image':xray if name in ('xray_client','xray_server') else lab,
                             'pull_policy':'never','read_only':True,'cap_drop':['ALL'],
                             'security_opt':['no-new-privileges:true'],'networks':{x:{} for x in attachments[name]},
                             'volumes':[{'type':'bind','source':str(root/'state')}]} for name in names}
            config={'services':services,'networks':{name:{'internal':True} for name in
                    ('appnet','entry','transit','transit_backup','exitnet','exitnet_backup','resource','management')}}
            run.validate_compose(config,root,lab,xray)
            services['client']['volumes'][0]['source']='/tmp/elsewhere'
            with self.assertRaises(RuntimeError):run.validate_compose(config,root,lab,xray)
            services['client']['volumes'][0]['source']=str(root/'state')
            services['app']['ports']=[{'host_ip':'127.0.0.1'}]
            with self.assertRaises(RuntimeError):run.validate_compose(config,root,lab,xray)
            del services['app']['ports']
            config['networks']['entry']['internal']=False
            with self.assertRaises(RuntimeError):run.validate_compose(config,root,lab,xray)
            config['networks']['entry']['internal']=True
            config['networks']['management']['internal']=False
            with self.assertRaises(RuntimeError):run.validate_compose(config,root,lab,xray)


if __name__=='__main__': unittest.main()
