"""Paired cold/warm Xray and HTTPS controls using the same HTTP session."""
import hashlib
import json
import os
from pathlib import Path
import random
import secrets
import time

from aligned import capture
from aligned.process import HeldProcess
from packet_dataset import scenarios
import workload_contract

HERE=Path(__file__).resolve().parent
LAB=HERE.parent
GROUPS=('xray','https1','https2','https12')
LOADS=tuple(scenarios.LOADS)


def run(execute,compose,root,env,project,lab_image,prefix,seed,report,save,node_image=None,groups_override=None,loads_override=None):
    script=(HERE/'http_client.py').read_text()
    groups=groups_override or (GROUPS+('node_https1',) if node_image else GROUPS)
    loads=loads_override or LOADS
    if 'node_https1' in groups and not node_image: raise ValueError('Node group requires a local image')
    if len(groups)!=len(set(groups)) or len(loads)!=len(set(loads)): raise ValueError('duplicate group or load')
    plan=[{'group':g,'load':load,'phase':phase} for g in groups for load in loads for phase in ('cold','warm')]
    random.Random(seed).shuffle(plan)
    field={'status':'incomplete','plan':plan,'cases':[],
           'source_sha256':{str(p.relative_to(LAB)):hashlib.sha256(p.read_bytes()).hexdigest() for p in
                            (HERE/'xray_cases.py',HERE/'http_client.py',HERE/'http_client.js',HERE/'process.py',HERE/'capture.py',HERE/'observer.py',LAB/'packet_capture.py')},
           'node_image_id':node_image,
           'scenario_sha256':scenarios.SHA256,
           'limits':['Xray and HTTPS use different clients and proxy paths',
                     'HTTPS variants use Python/OpenSSL and optionally Node/OpenSSL, not representative browsers',
                     'warm means a verified request was completed on the same transport connection',
                     'phase boundaries are sensor checkpoints after draining its socket queue',
                     'capture timestamps are userspace observation times']}
    report['aligned']=field; save()
    for case in plan:
        group,load,phase=case['group'],case['load'],case['phase']
        row={**case,'status':'incomplete'}; field['cases'].append(row); save()
        obs,local,remote,port=(('dpi_xray',prefix+'.142.4',prefix+'.142.5',8000) if group=='xray' else
                               ('dpi',prefix+'.142.3',prefix+'.142.2',8001))
        sensor=capture.start(execute,compose,root,env,project,lab_image,obs,local,remote,port,'tcp')
        held=None; node_name=None
        try:
            if group=='node_https1':
                target=execute(compose+['ps','-q','app'],cwd=root,env=env,timeout=15)
                if not target or '\n' in target: raise RuntimeError('ambiguous Node network namespace')
                node_name=project+'-node-'+secrets.token_hex(5)
                command=['docker','run','-i','--pull','never','--name',node_name,'--label','com.docker.compose.project='+project,
                         '--network','container:'+target,'--read-only','--cap-drop','ALL','--security-opt','no-new-privileges:true',
                         '--pids-limit','32','--memory','128m','--entrypoint','node',
                         '--mount','type=bind,src='+str(root/'lab'/'aligned'/'http_client.js')+',dst=/work/client.js,readonly',
                         '--mount','type=bind,src='+str(root/'secrets'/'client'/'ca.crt')+',dst=/work/ca.crt,readonly',
                         node_image,'/work/client.js',phase,prefix,load,json.dumps(scenarios.LOADS[load])]
            else:
                command=compose+['exec','-T','app','python','-u','-c',script,group,phase,prefix,load,
                                 json.dumps(scenarios.LOADS[load])]
            held=HeldProcess(command,cwd=root,env=env)
            if phase=='warm':
                held.event('prewarm_ready'); row['phase_start_checkpoint_ns']=capture.checkpoint(execute,sensor,1)
                held.send('begin')
            row['application']=held.event('workload_complete')
            row['phase_end_checkpoint_ns']=capture.checkpoint(execute,sensor,2 if phase=='warm' else 1)
            held.finish(); held=None
        finally:
            if held is not None: held.close()
            if node_name is not None:
                import subprocess
                subprocess.run(['docker','rm','-f',node_name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
            time.sleep(.3); row['capture_raw']=capture.stop(execute,sensor); save()
        app=row['application']; raw=row['capture_raw']
        start=row.get('phase_start_checkpoint_ns',raw['capture_origin_ns'])
        row['capture']=capture.segment(raw,start,'tcp',phase,row['phase_end_checkpoint_ns'])
        expected=len(workload_contract.BODIES[scenarios.LOADS[load]['path']])*scenarios.LOADS[load]['requests']
        valid=(app.get('outcome')=='success' and app.get('verified_bytes')==expected and
               app.get('prewarm_verified')==(phase=='warm') and app.get('connection_reused')==(phase=='warm') and
               raw.get('quality')=='no_known_capture_loss' and row['capture']['phase_check']=='valid')
        row['status']='observed' if valid else 'inconclusive'; save()
        if not valid: raise RuntimeError('aligned Xray/HTTPS workload or observation incomplete')
    field['status']='pass'; save()
