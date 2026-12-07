"""Run and validate an aligned observer in a private observer namespace."""
import json
import secrets
import time
from pathlib import Path
from traffic_detection.runtime import annotate

HERE=Path(__file__).resolve().parent
LAB=HERE.parent


def start(execute,compose,root,env,project,image,service,local,remote,port,protocol):
    target=execute(compose+['ps','-q',service],cwd=root,env=env,timeout=15)
    if not target or '\n' in target: raise RuntimeError('ambiguous capture namespace')
    name=project+'-aligned-'+secrets.token_hex(5)
    args=['docker','run','-d','--pull','never','--name',name,'--label','com.docker.compose.project='+project,
          '--network','container:'+target,'--read-only','--cap-drop','ALL','--cap-add','NET_RAW','--cap-add','NET_ADMIN',
          '--security-opt','no-new-privileges:true','--pids-limit','32','--memory','128m',
          '--mount','type=bind,src='+str(LAB/'packet_capture.py')+',dst=/work/packet_capture.py,readonly',
          '--mount','type=bind,src='+str(HERE/'observer.py')+',dst=/work/observer.py,readonly',
          '--entrypoint','python',image,'-u','/work/observer.py','--local-ip',local,'--remote-ip',remote,
          '--port',str(port),'--protocol',protocol,'--run-id',name,'--force-buffer-mib','16']
    created=False
    try:
        execute(args,timeout=30); created=True; deadline=time.monotonic()+20
        while time.monotonic()<deadline:
            text=execute(['docker','logs',name],timeout=10)
            if '"event": "packet_capture_ready"' in text: return name
            if execute(['docker','inspect','--format','{{.State.Running}}',name],timeout=10)!='true':
                raise RuntimeError('aligned observer exited: '+text[-500:])
            time.sleep(.1)
        raise RuntimeError('aligned observer readiness timeout')
    except BaseException:
        if created: execute(['docker','rm','-f',name],timeout=20)
        raise


def stop(execute,name):
    try:
        execute(['docker','stop','--time','10',name],timeout=20)
        rows=[json.loads(s) for s in execute(['docker','logs',name],timeout=20).splitlines() if s.startswith('{')]
        ready=[r for r in rows if r.get('event')=='packet_capture_ready']
        result=[r for r in rows if r.get('event')=='packet_capture_stopped']
        if len(ready)!=1 or len(result)!=1 or result[0].get('schema')!='rogue-aligned-packet-v1' or result[0].get('run_id')!=name:
            raise RuntimeError('aligned observer report missing or ambiguous')
        return annotate(result[0])
    finally:
        execute(['docker','rm','-f',name],timeout=20)


def checkpoint(execute,name,number):
    """Ask the sensor to drain its socket and return a monotonic boundary."""
    execute(['docker','kill','--signal','USR1',name],timeout=15)
    deadline=time.monotonic()+15
    while time.monotonic()<deadline:
        rows=[json.loads(line) for line in execute(['docker','logs',name],timeout=10).splitlines() if line.startswith('{')]
        matches=[r for r in rows if r.get('event')=='aligned_checkpoint']
        if len(matches)>=number:
            item=matches[number-1]
            if item.get('number')!=number or item.get('drain_complete') is not True:
                raise RuntimeError('capture checkpoint did not drain')
            return item['time_ns']
        time.sleep(.1)
    raise RuntimeError('capture checkpoint unavailable')


def segment(report,start_ns,protocol,phase,end_ns=None):
    """Keep packets inside markers obtained from the same Linux VM clock."""
    from aligned.observer import Collector
    origin=report['capture_origin_ns']; end=origin+report['capture_duration_ns']
    if end_ns is None: end_ns=end
    if not origin<=start_ns<end_ns<=end: raise ValueError('marker outside capture window')
    out=Collector(protocol,report['window_ms'],report['burst_gap_ms'])
    out.capture_start_ns=start_ns
    for packet in report['packets']:
        now=origin+packet['capture_elapsed_ns']
        if start_ns<=now<end_ns:
            record={'client_port':packet['flow_id'],'direction':packet['direction'],
                    'ip_bytes':packet['ip_bytes'],'tcp_flags':packet.get('tcp_flags')}
            if 'tcp_payload_bytes' in packet:
                record['tcp_payload_bytes']=packet['tcp_payload_bytes']
            out.observe(record,now)
    section=out.report(report['run_id'],report['interface'],end_ns-start_ns,report['kernel'],report['stop_reason'],
                       report.get('observed_interface_offloads'),report.get('socket_receive_buffer_bytes'))
    # Quality and loss counters describe the entire original capture window.
    section['quality']=report['quality']; section['unparseable']=report['unparseable']
    section['excluded_by_limits']=report['excluded_by_limits']
    flags=[p['tcp_flags'] for p in section['packets'] if p.get('tcp_flags')]
    if protocol=='tcp':
        if phase=='cold': valid=bool(flags and flags[0]['syn'] and not flags[0]['ack'])
        else: valid=bool(flags and not any(f['syn'] for f in flags))
    else: valid=bool(section['packets'])
    section['phase_check']='valid' if valid else 'unknown'
    return annotate(section)
