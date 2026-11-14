#!/usr/bin/env python3
"""Describe comparable local Xray/AWG workload reports without ranking them.

Defaults to rejecting different tunnel states. --allow-state-mismatch permits
side-by-side descriptive output only; it is not a fair cold-start comparison.
"""
import argparse
import hashlib
import json
import math
from pathlib import Path
import statistics
import sys

import workload_contract as contract

RULES=('alpn_no_http11','hello_over_1024','duration_ge_1000ms','up_ge_4096')
LOADS=tuple(contract.LOADS)


class ComparisonError(ValueError):
    pass


def _num(value):
    if type(value) not in (int,float): return False
    try: return math.isfinite(value) and value>=0
    except OverflowError: return False


def _spec(report):
    if report.get('workload_spec_sha256')!=contract.SPEC_SHA256 or report.get('workload_spec')!=contract.SPEC:
        raise ComparisonError('missing or different workload contract; do not infer from older reports')


def _require_run(report,kind):
    if not isinstance(report,dict): raise ComparisonError('report must be an object')
    _spec(report)
    if report.get('status')!='ok': raise ComparisonError(kind+': overall run status is not ok')
    if report.get('cleanup_ok') is not True: raise ComparisonError(kind+': cleanup not confirmed')
    if not isinstance(report.get('project'),str) or not report['project']:
        raise ComparisonError(kind+': missing project identity')
    if kind=='xray':
        if report.get('workload_alignment_verified') is not True:
            raise ComparisonError('xray: workload alignment not independently verified')
        checks=report.get('isolation_checks')
        expected=('control_allowed','app_cannot_directly_reach_dpi',
                  'app_cannot_directly_reach_xray_server','app_cannot_directly_reach_control',
                  'canary_positive_echo','canary_positive_logged','canary_xray_request_sent',
                  'canary_no_xray_connection','canary_no_negative_nonce','canary_no_xray_echo')
        if not isinstance(checks,dict) or any(checks.get(k) is not True for k in expected):
            raise ComparisonError('xray: local path controls not confirmed')
        if report.get('mode')!='fingerprint_observe': raise ComparisonError('xray: observer mode not confirmed')
        if report.get('probes_complete') is not True: raise ComparisonError('xray: workload plan incomplete')
        mode=report.get('measurement_mode')
        if mode!='cold_transport_tcp_session': raise ComparisonError('xray: missing or unexpected measurement mode')
        if not isinstance(report.get('sessions'),list): raise ComparisonError('xray: missing sessions')
        plan=report.get('plan'); sessions=report['sessions']
        if (not isinstance(plan,list) or len(plan)!=len(sessions) or
            any(not isinstance(case,dict) or not isinstance(row,dict) or
                (case.get('group'),case.get('load'))!=(row.get('group'),row.get('load'))
                for case,row in zip(plan,sessions))):
            raise ComparisonError('xray: recorded sessions do not match the plan')
        rows=[(i,r) for i,r in enumerate(report['sessions']) if isinstance(r,dict) and r.get('group')=='xray']
        per=report.get('per_cell')
    else:
        if report.get('workload_alignment_verified') is not True:
            raise ComparisonError('awg: workload alignment not independently verified')
        if report.get('workload_runtime_sha_verified') is not True:
            raise ComparisonError('awg: executing workload source hashes not verified')
        app=report.get('app_result')
        if (not isinstance(app,dict) or app.get('verified_response') is not True or
            app.get('direct_tcp')!={'control':'unreachable','server_tun':'unreachable'} or
            report.get('observer_saw_bidirectional_udp') is not True):
            raise ComparisonError('awg: local path controls not confirmed')
        if report.get('profile')!='baseline': raise ComparisonError('awg: impairment profile is not baseline')
        params=report.get('impairment_parameters')
        if not isinstance(params,dict) or params!={'loss':0.0,'delay_ms':0.0,'hold_probability':0.0,'hold_ms':0.0}:
            raise ComparisonError('awg: baseline impairment parameters not confirmed')
        if report.get('workload_complete') is not True: raise ComparisonError('awg: workload plan incomplete')
        mode=report.get('measurement_mode')
        if mode!='warm_tunnel_tcp_session': raise ComparisonError('awg: missing or unexpected measurement mode')
        if not isinstance(report.get('workload_sessions'),list): raise ComparisonError('awg: missing sessions')
        plan=report.get('workload_plan'); sessions=report['workload_sessions']
        if (not isinstance(plan,list) or len(plan)!=len(sessions) or
            any(not isinstance(case,dict) or not isinstance(row,dict) or
                (case.get('load'),case.get('repetition'))!=(row.get('load'),row.get('repetition'))
                for case,row in zip(plan,sessions))):
            raise ComparisonError('awg: recorded sessions do not match the plan')
        rows=list(enumerate(report['workload_sessions']))
        per=report.get('workload_per_load')
    if type(per) is not int or not 1<=per<=1000: raise ComparisonError(kind+': planned sample count missing')
    if len(rows)!=per*len(LOADS): raise ComparisonError(kind+': missing or extra sessions')
    for load in LOADS:
        if sum(isinstance(row,dict) and row.get('load')==load for _,row in rows)!=per:
            raise ComparisonError(kind+': unbalanced or unknown load')
        if kind=='awg':
            repetitions=[row.get('repetition') for _,row in rows if row.get('load')==load]
            if any(type(value) is not int for value in repetitions) or set(repetitions)!=set(range(1,per+1)):
                raise ComparisonError('awg: duplicate or missing repetition')
    return mode,rows


def _rules(row,kind):
    if kind=='awg': return {name:'not_applicable' for name in RULES}
    observer=row.get('observer')
    if not isinstance(observer,dict): return {name:'missing' for name in RULES}
    rules=observer.get('rules')
    if not isinstance(rules,dict): return {name:'unknown' for name in RULES}
    result={}
    for name in RULES:
        value=rules.get(name)
        result[name]='true' if value is True else 'false' if value is False else 'unknown'
    return result


def _row(row,kind,project,index):
    if not isinstance(row,dict) or row.get('load') not in LOADS: raise ComparisonError(kind+': invalid session')
    outcome=row.get('outcome')
    if outcome not in ('success','error','blocked'): raise ComparisonError(kind+': unknown outcome')
    for field in ('first_verified_ms','session_duration_ms','useful_up','useful_down'):
        value=row.get(field)
        if value is not None and not _num(value): raise ComparisonError(kind+': invalid '+field)
    if any(row.get(field) is not None and type(row[field]) is not int for field in ('useful_up','useful_down')):
        raise ComparisonError(kind+': byte counts must be integers')
    attempts=row.get('attempts')
    if not isinstance(attempts,list) or len(attempts)>contract.LOADS[row['load']]['requests']:
        raise ComparisonError(kind+': invalid attempt list')
    if any(not isinstance(a,dict) or a.get('outcome') not in ('success','error','blocked') for a in attempts):
        raise ComparisonError(kind+': invalid attempt outcome')
    duration=row.get('session_duration_ms'); first=row.get('first_verified_ms')
    if duration is None or duration<=0 or (first is not None and first>duration+0.02):
        raise ComparisonError(kind+': invalid monotonic duration')
    if outcome=='success':
        expected=contract.SPEC['responses'][contract.LOADS[row['load']]['path']]['bytes']*contract.LOADS[row['load']]['requests']
        if first is None or row.get('useful_down')!=expected or len(attempts)!=contract.LOADS[row['load']]['requests'] or any(a['outcome']!='success' for a in attempts):
            raise ComparisonError(kind+': success lacks complete verified response')
    if kind=='awg':
        tunnel=row.get('tunnel_id')
        if not isinstance(tunnel,str) or not tunnel: raise ComparisonError('awg: missing tunnel cluster identity')
    else:
        tunnel='session-'+str(index)
    return {'load':row['load'],'outcome':outcome,'first_verified_ms':first,
            'duration_ms':duration,'useful_down':row.get('useful_down'),
            'attempts':attempts,'tunnel':project+':'+tunnel,'rules':_rules(row,kind)}


def _summary(rows):
    result={}
    for load in LOADS:
        part=[row for row in rows if row['load']==load]
        success=[row for row in part if row['outcome']=='success']
        times=[row['first_verified_ms'] for row in part if row['first_verified_ms'] is not None]
        successful_first=[row['first_verified_ms'] for row in success]
        times.sort(); successful_first.sort()
        duration=sum(row['duration_ms'] for row in success)
        rules={name:{value:sum(row['rules'][name]==value for row in part) for value in ('true','false','unknown','missing','not_applicable')} for name in RULES}
        result[load]={'sessions':len(part),'independent_tunnel_attempts':len({row['tunnel'] for row in part}),
          'successful':len(success),'blocked':sum(row['outcome']=='blocked' for row in part),
          'errors':sum(row['outcome']=='error' for row in part),
          'attempts_started':sum(len(row['attempts']) for row in part),
          'attempts_successful':sum(a['outcome']=='success' for row in part for a in row['attempts']),
          'first_verified_n':len(times),'first_verified_p50_ms':statistics.median(times) if len(times)>=2 else None,
          'first_verified_p95_ms':times[math.ceil(.95*len(times))-1] if len(times)>=20 else None,
          'successful_first_verified_n':len(successful_first),
          'successful_first_verified_p50_ms':statistics.median(successful_first) if len(successful_first)>=2 else None,
          'useful_down_bytes_successful':sum(row['useful_down'] for row in success) if success else None,
          'successful_session_duration_ms':round(duration,3) if success else None,
          'useful_down_bytes_per_second':round(sum(row['useful_down'] for row in success)*1000/duration,2) if duration else None,
          'rules':rules}
    return result


def compare(xray_reports,awg_reports,allow_state_mismatch=False):
    if not xray_reports or not awg_reports: raise ComparisonError('at least one report for each participant is required')
    all_rows={'xray':[],'awg':[]}; https_controls=[]; modes={}; projects=set(); sources={}; signatures={}
    for kind,reports in (('xray',xray_reports),('awg',awg_reports)):
        sources[kind]=[]
        for report in reports:
            mode,rows=_require_run(report,kind)
            if kind in modes and modes[kind]!=mode: raise ComparisonError(kind+': mixed tunnel states')
            modes[kind]=mode
            fields=('xray_image_id','lab_image_id','app_sha256','runner_sha256','xray_version') if kind=='xray' else ('awg_image_id','lab_image_id','awg_profile','backend','source_sha256')
            if any(report.get(field) is None for field in fields): raise ComparisonError(kind+': missing version or source identity')
            signature={field:report[field] for field in fields}
            if kind in signatures and signatures[kind]!=signature: raise ComparisonError(kind+': mixed images, configuration or source versions')
            signatures[kind]=signature
            if report['project'] in projects: raise ComparisonError('duplicate project: reports may describe the same sessions')
            projects.add(report['project'])
            all_rows[kind].extend(_row(row,kind,report['project'],i) for i,row in rows)
            if kind=='xray':
                controls=[(i,row) for i,row in enumerate(report['sessions']) if isinstance(row,dict) and row.get('group')=='https']
                if any(sum(row.get('load')==load for _,row in controls)!=report['per_cell'] for load in LOADS) or len(controls)!=report['per_cell']*len(LOADS):
                    raise ComparisonError('xray: HTTPS control plan incomplete')
                https_controls.extend(_row(row,'xray',report['project'],i) for i,row in controls)
            sources[kind].append({key:report.get(key) for key in ('project','seed','time','lab_image_id','xray_image_id','awg_image_id','xray_version','awg_profile','backend','prefix')})
    mismatch=modes['xray']!=modes['awg']
    if mismatch and not allow_state_mismatch:
        raise ComparisonError('tunnel_state_mismatch: Xray cold TLS sessions vs AWG warm shared tunnel')
    warnings=['Separate Docker projects and time periods; paths, ports, authentication and adapters differ.',
              'Only overall ok reports are accepted; excluded failed runs prevent inference about overall reliability.',
              'A common workload hash is a recorded contract, not independent proof of the executed binaries.',
              'AWG sessions sharing one tunnel are correlated; tunnel attempts are reported separately.',
              'The HTTPS control is HTTP/1.1 only and is not representative of normal web traffic.',
              'TCP ClientHello rules are not applicable to the AWG UDP outer transport.',
              'No direct causal ranking, real-network inference or p95 claim for small samples.']
    if mismatch: warnings.insert(0,'tunnel_state_mismatch: Xray includes a new TLS tunnel; AWG uses an already established TUN.')
    return {'schema':1,'status':'descriptive_only','workload_spec_sha256':contract.SPEC_SHA256,
            'analyzer_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            'measurement_modes':modes,'tunnel_state_mismatch':mismatch,'warnings':warnings,
            'sources':sources,'participant_signatures':signatures,
            'independent_tunnel_attempts_all_loads':{kind:len({row['tunnel'] for row in rows}) for kind,rows in all_rows.items()},
            'summary':{kind:_summary(rows) for kind,rows in all_rows.items()},
            'https_control_summary':_summary(https_controls)}


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--xray',type=Path,action='append',required=True)
    p.add_argument('--awg',type=Path,action='append',required=True)
    p.add_argument('--allow-state-mismatch',action='store_true')
    p.add_argument('--output',type=Path,required=True,help='new output file, never overwritten')
    args=p.parse_args(argv)
    try:
        if args.output.exists(): raise ComparisonError('output already exists')
        xray=[json.loads(path.read_text()) for path in args.xray]
        awg=[json.loads(path.read_text()) for path in args.awg]
        result=compare(xray,awg,args.allow_state_mismatch)
        with args.output.open('x') as f: json.dump(result,f,ensure_ascii=False,indent=2); f.write('\n')
    except (OSError,ValueError,TypeError) as exc:
        print('compare_results: '+str(exc),file=sys.stderr); return 1
    print(json.dumps({'status':result['status'],'output':str(args.output),'warnings':result['warnings']},ensure_ascii=False,indent=2))
    return 0


if __name__=='__main__': raise SystemExit(main())
