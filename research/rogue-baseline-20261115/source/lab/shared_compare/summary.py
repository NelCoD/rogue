"""Summarize outcomes without replacing missing or unverified data with zero."""
KINDS=('rogue','xray','awg')
MODES=('pass','drop')


def summarize(plan,rows):
    keys={(p['block'],p['kind'],mode) for p in plan for mode in MODES}
    seen=set()
    for row in rows:
        key=(row['block'],row['kind'],row['mode'])
        if key not in keys or key in seen: raise ValueError('unexpected or duplicate result')
        seen.add(key)
    result={}
    for kind in KINDS:
        result[kind]={}
        for mode in MODES:
            group=[row for row in rows if row['kind']==kind and row['mode']==mode]
            planned=sum(1 for p in plan if p['kind']==kind)
            verified=[row for row in group if row.get('verified') is True]
            def counts(values,field):
                return {name:sum(row.get(field)==name for row in values) for name in ('success','error')} | {
                    'unknown':sum(row.get(field) not in ('success','error') for row in values)}
            known=counts(verified,'application_outcome')
            unresolved=planned-known['success']-known['error']
            result[kind][mode]={
                'planned_independent_projects':planned,'recorded_projects':len(group),
                'not_recorded':planned-len(group),'verified_projects':len(verified),
                'unverified_projects':len(group)-len(verified),
                'raw_application_outcomes':counts(group,'application_outcome'),
                'verified_application_outcomes':counts(verified,'application_outcome'),
                'raw_ordinary_control_outcomes':counts(group,'control_outcome'),
                'verified_ordinary_control_outcomes':counts(verified,'control_outcome'),
                'planned_sample_success_bounds':{
                    'lower':known['success']/planned if planned else None,
                    'upper':(known['success']+unresolved)/planned if planned else None,
                    'unresolved':unresolved,
                    'meaning':'accounting bounds over planned projects, not a confidence interval or population availability'},
                'bulk_raw_outcomes':counts([{'value':r.get('bulk',{}).get('outcome')} for r in group],'value'),
                'bulk_verified_outcomes':counts([{'value':r.get('bulk',{}).get('outcome')} for r in verified],'value'),
                'first_unit_over_1024':{
                    'candidate_flagged':sum(r.get('candidate_gt_1024') is True for r in verified),
                    'candidate_not_flagged':sum(r.get('candidate_gt_1024') is False for r in verified),
                    'candidate_unknown':sum(r.get('candidate_gt_1024') is None for r in verified),
                    'ordinary_flagged':sum(r.get('control_gt_1024') is True for r in verified),
                    'ordinary_not_flagged':sum(r.get('control_gt_1024') is False for r in verified),
                    'ordinary_unknown':sum(r.get('control_gt_1024') is None for r in verified)},
                'measurements':[{'block':r['block'],'measurement_mode':r.get('measurement_mode'),
                    'first_verified_ms':r.get('first_verified_ms'),'session_duration_ms':r.get('session_duration_ms'),
                    'peer_cpu_ns':r.get('peer_cpu_ns'),'peer_ethernet_bytes':r.get('peer_ethernet_bytes'),
                    'visible_unit':r.get('visible_unit'),'candidate_first_unit_bytes':r.get('candidate_first_unit_bytes'),
                    'control_first_unit_bytes':r.get('control_first_unit_bytes'), 'bulk':r.get('bulk')}
                    for r in verified]}
    return result
