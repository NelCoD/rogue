"""Validate and describe three local baselines without causal ranking."""
import math
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
import compare_results as existing
import workload_contract as contract

KINDS=('rogue','xray','awg')
MODES={'rogue':'warm_tunnel_tcp_session','awg':'warm_tunnel_tcp_session','xray':'cold_transport_tcp_session'}


def nat_rows(report):
    if report.get('status')!='pass' or report.get('cleanup_ok') is not True: raise ValueError('rogue run not fully passed or cleaned')
    if report.get('measurement_mode')!=MODES['rogue'] or report.get('workload_complete') is not True: raise ValueError('rogue suite incomplete')
    if report.get('workload_spec_sha256')!=contract.SPEC_SHA256 or report.get('workload_spec')!=contract.SPEC: raise ValueError('rogue contract mismatch')
    nets=report.get('networks'); routes=report.get('routes')
    if (not isinstance(nets,list) or len(nets)!=3 or any(not isinstance(x,dict) or x.get('internal') is not True for x in nets) or
        not isinstance(routes,dict) or set(routes)!={'app','client','server','resource','trap'} or
        any(not isinstance(x,str) or 'default ' in x for x in routes.values())):
        raise ValueError('rogue network controls incomplete')
    project=report.get('project'); plan=report.get('workload_plan'); rows=report.get('workload_sessions'); per=report.get('workload_per_load')
    if not isinstance(project,str) or not project or report.get('tunnel_id')!=project: raise ValueError('rogue tunnel identity missing')
    if type(per) is not int or not 1<=per<=20 or not isinstance(plan,list) or not isinstance(rows,list) or len(plan)!=len(rows) or len(rows)!=per*len(contract.LOADS):
        raise ValueError('rogue plan incomplete')
    if plan!=contract.build_plan(report.get('seed'),per): raise ValueError('rogue plan differs from seed')
    source=report.get('source_sha256',{}); workload=source.get('nat_poc/workload.py'); contract_hash=source.get('workload_contract.py')
    if not isinstance(workload,str) or not isinstance(contract_hash,str): raise ValueError('rogue source identity missing')
    controls=(report.get('bad_auth',{}).get('bad_auth_rejected') is True,
              report.get('server_identity',{}).get('wrong_server_name_rejected') is True,
              report.get('server_policy_probe',{}).get('injected_allowed_echo') is True,
              report.get('positive',{}).get('trap_timed_out') is True,
              report.get('direct_controls_before',{}).get('resource_direct_positive') is True,
              report.get('direct_controls_after',{}).get('trap_direct_positive') is True,
              report.get('after_stop',{}).get('resource_unreachable_after_stop') is True,
              report.get('client_tun_removed_after_stop') is True)
    if not all(controls): raise ValueError('rogue local controls incomplete')
    normalized=[]
    for i,(case,row) in enumerate(zip(plan,rows)):
        if not isinstance(row,dict) or (row.get('load'),row.get('repetition'))!=(case.get('load'),case.get('repetition')):
            raise ValueError('rogue case mismatch')
        if row.get('workload_source_sha256')!=workload or row.get('contract_source_sha256')!=contract_hash or row.get('tunnel_id')!=project:
            raise ValueError('rogue runtime identity mismatch')
        if row.get('outcome')!='success': raise ValueError('rogue failed session')
        item=existing._row(row,'awg',project,i)
        item['rules']={name:'missing' for name in existing.RULES}
        normalized.append(item)
    return normalized


def verify_report(kind,report):
    if kind not in KINDS or not isinstance(report,dict): raise ValueError('invalid participant or report')
    if kind=='rogue': return nat_rows(report)
    if kind=='xray' and report.get('network_configuration')!={'all_compose_networks_internal':True,'published_ports':0,'dashboard_started':False}:
        raise ValueError('Xray isolated network preflight missing')
    mode,rows=existing._require_run(report,kind)
    if mode!=MODES[kind]: raise ValueError('unexpected tunnel state')
    return [existing._row(row,kind,report['project'],index) for index,row in rows]


def summarize(entries,repeats,per_cell):
    output={}
    for kind in KINDS:
        runs=[x for x in entries if x['kind']==kind]; verified=[x for x in runs if x.get('verified') is True]
        rows=[row for run in verified for row in run.get('validated_rows',[])]
        output[kind]={'runs_planned':repeats,'runs_started':len(runs),'runs_verified':len(verified),
          'runs_not_verified':len(runs)-len(verified),'runs_not_started':repeats-len(runs),
          'planned_sessions':repeats*per_cell*len(contract.LOADS),'verified_sessions':len(rows),
          'measurement_mode':MODES[kind], 'loads':existing._summary(rows)}
    return output


def udp_result(kind,report):
    if kind=='xray':
        return {'app_path':'unsupported','reason':'this Xray SOCKS adapter has UDP disabled; not a statement about Xray generally'}
    if not isinstance(report,dict): return {'app_path':'unknown','reason':'no report'}
    if kind=='awg':
        probe=report.get('peer_udp_probe')
        return {'app_path':'unsupported','reason':'existing app adapter is TCP-only',
                'peer_tun_probe':probe if isinstance(probe,dict) else {'status':'unknown'}}
    positive=report.get('positive')
    if not isinstance(positive,dict) or 'udp_payload_sizes' not in positive:
        return {'app_path':'unknown','reason':'UDP result not recorded'}
    return {'app_path':'pass' if positive.get('udp_payload_sizes')==[0,1,100,1372] else 'error',
            'verified_payload_sizes':positive.get('udp_payload_sizes'),'fragmentation':report.get('fragmentation'),
            'scope':'app through NAT tunnel to controlled resource; not equivalent to peer-only AWG probe'}
