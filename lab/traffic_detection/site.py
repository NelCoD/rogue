"""Separate site timing, site context, passive and two-point observations. Offline only."""
from bisect import bisect_left
from collections import Counter
from datetime import datetime
import hashlib
import json
import math
from statistics import median

from traffic_detection import endpoints
from tun_compare.report_store import read_bytes


PEERS = {'direct':'10.246.1.2','nat':'10.246.3.254','rogue_split':'10.246.3.2',
         'vless_tls':'10.246.3.2','awg':'10.246.3.2'}
IFACES = {'rogue_split':'vpntest0','vless_tls':'rogue0','awg':'awg0'}
PROFILES = {'clean':(0,0,0),'delay':(20,0,0),'far':(50,0,0),'jitter':(20,5,0),
            'loss':(20,0,3),'slow_app':(0,0,0)}
MARGIN_US = 10000


def context(data):
    """No lookup, no address storage, no use of these labels in packet or timing rules."""
    start = datetime.fromisoformat(data['browser_time'])
    exit_time = datetime.fromisoformat(data['exit_time'])
    if start.tzinfo is None or exit_time.tzinfo is None or start!=exit_time:
        raise ValueError('expected one instant with two explicit UTC offsets')
    if not data['sources'] or not data['exit_zone']:
        raise ValueError('missing context provenance')
    providers = set()
    hosting = set()
    asns = set()
    for source in data['sources']:
        name = source['provider']
        if not name or name in providers:
            raise ValueError('duplicate or blank provider')
        providers.add(name)
        h, asn = source.get('hosting'),source.get('asn')
        if h is not None:
            if type(h)!=bool:
                raise ValueError('invalid hosting value')
            hosting.add(h)
        if asn is not None:
            if type(asn)!=int or not 0<asn<2**32:
                raise ValueError('invalid ASN')
            asns.add(asn)
    return dict(schema='rogue-site-context-v1',action='observe_only',exit_zone=data['exit_zone'],
                offset_delta_min=int((start.utcoffset()-exit_time.utcoffset()).total_seconds()/60),
                providers=sorted(providers),asns=sorted(asns),asn_conflict=len(asns)>1,
                hosting='conflict' if len(hosting)>1 else next(iter(hosting),None),
                reputation=data.get('reputation'),prefix_history=data.get('prefix_history'))


def location(values):
    if not values:
        return None
    ordered = sorted(values)
    return dict(n=len(values),median_ms=median(ordered)/1000,
                p95_ms=ordered[math.ceil(.95*len(values))-1]/1000)


def gap(sessions,key):
    deltas = []
    votes = []
    for row in sessions:
        differences = [x['app_us']-x[key] for x in row if x[key] is not None and x[key]>0]
        deltas.extend(differences)
        if len(differences)>=7:
            votes.append(median(differences)>MARGIN_US)
    status = 'inconclusive'
    if len(votes)==3:
        status = 'review' if sum(votes)>=2 else 'below_margin'
    return dict(status=status,above=sum(votes),usable_sessions=len(votes),paired=location(deltas))


def timing(sessions):
    """Only site-visible data, with no route label, browser context or passive metadata."""
    if len(sessions)!=3 or any(len(row)!=10 for row in sessions):
        raise ValueError('expected three sessions of ten measured exchanges')
    samples = [x for row in sessions for x in row]
    for x in samples:
        if any(type(x[k])!=int or x[k]<0 for k in ('start_ns','app_us','tcp_us','retrans')):
            raise ValueError('invalid timing')
        if not x['app_us'] or (x['icmp_us'] is not None and
                               (type(x['icmp_us'])!=int or x['icmp_us']<=0)):
            raise ValueError('invalid app or ICMP RTT')
    return dict(app=location([x['app_us'] for x in samples]),
                tcp=location([x['tcp_us'] for x in samples if x['tcp_us']]),
                icmp=location([x['icmp_us'] for x in samples if x['icmp_us']]),
                icmp_timeouts=sum(x['icmp_us'] is None for x in samples),
                app_minus_tcp=gap(sessions,'tcp_us'),app_minus_icmp=gap(sessions,'icmp_us'))


def two_points(samples, capture):
    """Shared VM monotonic clock only. Negative control shifts the site timestamps by 11 ms."""
    if capture['quality']!='no_known_capture_loss' or not capture.get('drain_complete'):
        return dict(status='inconclusive')
    origin = capture['capture_origin_ns']
    times = sorted(origin+p['capture_elapsed_ns'] for p in capture['packets']
                   if p['direction']=='client_to_server' and p.get('tcp_payload_bytes',1)>0)
    def matches(shift):
        used = 0
        for x in samples:
            end = x['start_ns']+x['app_us']*1000+shift
            i = bisect_left(times,end-2_000_000,lo=used)
            if i<len(times) and times[i]<=end+2_000_000:
                used = i+1
                yield 1
    return dict(status='measured',events=len(samples),matched=sum(matches(0)),shifted=sum(matches(11_000_000)))


def browser_signals(b):
    report = b['report']
    values = report['samples_ms']
    if (len(values)!=10 or any(type(t) not in (float,int) or not math.isfinite(t) or t<=0 for t in values)
            or report.get('error') or b['kind']!='browser'):
        raise ValueError('incomplete browser timing')
    def compare(addresses):
        if not addresses:
            return 'inconclusive'
        return 'same_peer' if set(addresses)=={b['peer']} else 'different_peer'
    sources = {kind:[r['peer'] for r in b['checks'] if r['kind']==kind] for kind in ('dns','stun')}
    reflexive = [r['address'] for r in report['candidates'] if r['kind']=='srflx']
    local = [a for r in report['candidates'] for a in (r['address'],r['related'])
             if a in (PEERS['direct'],'fd42:246:1::2','10.253.240.2') and a!=b['peer']]
    canary = [b[k] for k in ('canary','filtered','restored')]
    if any(row['source']!='fd42:246:1::2' or type(row['echo'])!=bool for row in canary):
        raise ValueError('invalid IPv6 control')
    return dict(version=b['version'],dns=compare(sources['dns']),stun=compare(sources['stun']),
                dns_types=sorted({r['qtype'] for r in b['checks'] if r['kind']=='dns'}),
                ice=report['ice'],reflexive=compare(reflexive),client_address_in_ice=bool(local),
                ipv6_lan='reachable' if [r['echo'] for r in canary]==[True,False,True] else 'inconclusive',
                zone=report['zone'],offset_min=report['offset_min'],fetch_median_ms=round(median(values),3))


def shape(cell,expected,seed):
    delay,jitter,loss = expected
    dropped = 0
    for i, side in enumerate(('down','up')):
        before,after = cell['before'][side],cell['after'][side]
        o = before['options']
        d = o.get('delay',{})
        if (before['kind']!='netem' or after['kind']!='netem' or not before['root'] or not after['root']
                or o!=after['options'] or before['handle']!=after['handle'] or o['limit']!=8192
                or d.get('delay',0)!=delay/1000 or d.get('jitter',0)!=jitter/1000
                or o.get('loss-random',{}).get('loss',0)!=loss/100
                or ((jitter or loss) and o.get('seed')!=seed+i)
                or after['packets']<=before['packets'] or after['drops']<before['drops']):
            raise ValueError('incorrect line profile or counters')
        dropped += after['drops']-before['drops']
    return dropped


def validate(report):
    run = report['run']
    mode = run['mode']
    pilot = ('slow_app' not in run['profiles'] and 'browser' not in report['images']
             and all('client_pause_ms' not in cell for cell in run['profiles'].values()))
    expected = dict(PROFILES)
    if pilot:
        del expected['slow_app']
        expected['loss'] = (20,0,1)
    if (report['schema']!='rogue-site-v1' or mode not in PEERS or not run['cleanup']
            or set(run['profiles'])!=set(expected) or not run['network']['client']['no_resource_route']
            or ('browser' in report['images'])!=('browser' in run)):
        raise ValueError('incomplete site run')
    if mode in IFACES and (run['route']['interface']!=IFACES[mode] or run['route']['mtu']!=1400
                           or not run['blocked_after_stop']):
        raise ValueError('unconfirmed tunnel route or shutdown')
    if mode=='rogue_split' and run['running_sha256']!=report['gateway']['binary']:
        raise ValueError('unverified gateway')
    network = run['network']
    if any(not n['matched'] or n['udp_segmentation']['after'] or any(n['after'].values())
           for n in [network['client'],network['server'],*network['router']]):
        raise ValueError('unverified offloads')
    cap = endpoints.unpack(run['observation'])
    passive = endpoints.assess(cap,'10.246.1.254')
    if (not cap['run_id'].startswith(run['project']+'-aligned-') or passive!=run['passive']
            or cap['schema']!='rogue-aligned-packet-v1' or not cap['drain_complete']
            or not cap['packets'] or passive['reason']=='partial_or_sliced_observation'):
        raise ValueError('incorrect passive capture')
    start = cap['capture_origin_ns']
    end = start+cap['capture_duration_ns']
    seen = set()
    result = dict(passive=passive,site={},two_points={},line_drops={})
    for i,(key,params) in enumerate(expected.items()):
        cell = run['profiles'][key]
        if not pilot and cell.get('client_pause_ms')!=(40 if key=='slow_app' else 0):
            raise ValueError('unexpected application pause')
        result['line_drops'][key] = shape(cell,params,report['seed']+2*i)
        rows = []
        for session in cell['sessions']:
            if session['token'] in seen or session['peer']!=PEERS[mode] or session['kind']!='timing':
                raise ValueError('duplicate session or incorrect peer')
            seen.add(session['token'])
            rows.append(session['samples'])
        result['site'][key] = timing(rows)
        samples = [x for row in rows for x in row]
        for x in samples:
            if x['start_ns']<start:
                raise ValueError('overlapping or out-of-order sessions')
            start = x['start_ns']+x['app_us']*1000
            if start>end:
                raise ValueError('session outside sensor coverage')
        result['two_points'][key] = two_points(samples,cap)
    if 'browser' in report['images']:
        if run['browser']['peer']!=PEERS[mode]:
            raise ValueError('unexpected browser route')
        result['browser'] = browser_signals(run['browser'])
    return result


def replay(folder):
    results = {}
    seen = set()
    builds = None
    inputs = {}
    for mode in PEERS:
        data = read_bytes(folder/(mode+'.json'))
        inputs[mode] = hashlib.sha256(data.replace(b'\r\n',b'\n')).hexdigest()
        report = json.loads(data)
        current = [report[k] for k in ('seed','images','sources','client_sha256','gateway')]
        if report['run']['mode']!=mode or (builds and current!=builds):
            raise ValueError('mismatched build or mode')
        builds = current
        for value in (report['run']['project'],report['cert_sha256'],report['run']['observation']['sha256']):
            if value in seen:
                raise ValueError('reused project, certificate or capture')
            seen.add(value)
        results[mode] = validate(report)
    return dict(schema='rogue-site-summary-v1',action='observe_only',margin_ms=MARGIN_US/1000,
                inputs_lf_sha256=inputs,passive_counts=dict(Counter(r['passive']['verdict'] for r in results.values())),
                results=results)
