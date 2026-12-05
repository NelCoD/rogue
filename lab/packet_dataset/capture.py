"""Short-lived capture sidecar for one explicitly scoped local workload."""
import json
import secrets
import time
from traffic_detection.runtime import annotate


def start(execute, compose, cwd, env, project, image, observer, local_ip, remote_ip, port, protocol):
    target=execute(compose+['ps','-q',observer],cwd=cwd,env=env,timeout=15)
    if not target or '\n' in target: raise RuntimeError('capture target is missing or ambiguous')
    name=project+'-capture-'+secrets.token_hex(5)
    capture_path=cwd/'lab'/'packet_capture.py'
    args=['docker','run','-d','--pull','never','--name',name,
          '--label','com.docker.compose.project='+project,'--network','container:'+target,
          '--read-only','--cap-drop','ALL','--cap-add','NET_RAW','--cap-add','NET_ADMIN','--security-opt','no-new-privileges:true',
          '--pids-limit','32','--memory','128m','--mount','type=bind,src='+str(capture_path)+',dst=/capture.py,readonly',
          '--entrypoint','python',image,'-u','/capture.py','--local-ip',local_ip,'--remote-ip',remote_ip,
          '--port',str(port),'--protocol',protocol,'--run-id',name,'--force-buffer-mib','16']
    created=False
    try:
        execute(args,timeout=30); created=True
        deadline=time.monotonic()+20
        while time.monotonic()<deadline:
            logs=execute(['docker','logs',name],timeout=10)
            if '"event": "packet_capture_ready"' in logs:
                return name
            state=execute(['docker','inspect','--format','{{.State.Running}}',name],timeout=10)
            if state!='true': raise RuntimeError('capture exited before ready: '+logs[-500:])
            time.sleep(.1)
        raise RuntimeError('capture readiness timeout')
    except BaseException:
        if created: execute(['docker','rm','-f',name],timeout=20)
        raise


def stop(execute, name):
    try:
        execute(['docker','stop','--time','10',name],timeout=20)
        logs=execute(['docker','logs',name],timeout=15)
        rows=[json.loads(line) for line in logs.splitlines() if line.startswith('{')]
        ready=[r for r in rows if r.get('event')=='packet_capture_ready']
        result=[r for r in rows if r.get('event')=='packet_capture_stopped']
        if len(ready)!=1 or len(result)!=1 or result[0].get('schema')!='rogue-packet-observation-v1' or result[0].get('run_id')!=name:
            raise RuntimeError('capture report missing or ambiguous')
        return annotate(result[0])
    finally:
        execute(['docker','rm','-f',name],timeout=20)
