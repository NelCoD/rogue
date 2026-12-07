"""Plan, match and audit TUN cycles. No processes or Docker calls here."""
from dataclasses import dataclass
from statistics import median
import sys

from compare import COMMON
from duplex import detail, matrix
from flow_audit import unique_projects
from run import sha

DURATIONS = {'clean':60, 'delay':300, 'loss':300}
# Include the code that creates the topology and reads counters. Rogue-only
# changes must not invalidate a peer measurement on the same lab base.
LAB_SOURCES = (*COMMON, 'lab/tun_compare/run.py', 'lab/tun_compare/target.py',
               'lab/awg_lab/keys.py', 'lab/vps_server/fixture.py', 'lab/vps_server/run.py',
               'client/windows/acceptance/desktop_fixture.py', 'client/windows/tun_bench_linux_test.go')


def sources(root):
    return {name:sha(root/name) for name in LAB_SOURCES}


@dataclass(frozen=True)
class Job:
    arm: str
    profile: str
    seconds: int
    seed: int
    single: bool

    @property
    def name(self):
        suffix = '-' + str(self.seed) if self.arm in ('before','after') else ''
        return self.arm + '-' + self.profile + suffix + '.json'

    @property
    def load(self):
        return self.seconds * (5 if self.arm=='peers' else 1)

    def command(self, runner, images, output):
        args = [sys.executable, str(runner), '--network', self.profile, '--duplex',
                '--seconds', str(self.seconds), '--seed', str(self.seed),
                '--shape-after' if self.profile=='clean' else '--shape-before']
        if self.arm=='peers':
            args.extend(['--group','peers'])
        else:
            args.extend(['--group','ab','--http2','flows','--flow-read','16384'])
        if self.single:
            args.extend(['--only','rogue_split'])
        for key in ('gateway','pki','xray','awg'):
            args.extend(['--'+key, images[key]])
        return [*args,'--output',str(output)]


def plan(stage, seed, profile=None):
    if not 1 <= seed <= 2**31-7:
        raise ValueError('invalid seed')
    if stage=='quick':
        return [Job('rogue',p,30,seed,True) for p in ('delay','loss')]
    if stage=='confirm' and profile in DURATIONS:
        return [Job(arm,profile,60,seed+i,True) for i in range(3)
                for arm in (('after','before') if i%2 else ('before','after'))]
    if stage=='full':
        return [Job(arm,p,duration,seed,arm!='peers') for p,duration in DURATIONS.items()
                for arm in ('rogue','peers')]
    raise ValueError('invalid stage or missing confirmation profile')


def check_report(job, report, env):
    peers = job.arm=='peers'
    expected = dict(schema='rogue-tun-comparison-v2', status='pass', duplex=True,
                    network_profile=job.profile, seconds=job.seconds, seed=job.seed,
                    group='peers' if peers else 'ab', only='rogue_split' if job.single else None,
                    http2=None if peers else 'flows', shape_before=job.profile!='clean',
                    docker=env['docker'], images=env['images'][job.arm], observe=False)
    if (any(report.get(k)!=v for k,v in expected.items()) or report.get('activity')
            or any(report['sources'].get(k)!=v for k,v in env['sources'].items())):
        raise ValueError('wrong workload, images or environment for '+job.name)
    if not peers and (not report.get('go_gateway') or report.get('flow_read')!=16384
                      or report['go_gateway']['mode']!='adaptive'):
        raise ValueError('expected flows, split capable Go gateway and 16 KiB cap')
    return detail(report,allow_single=job.single)


def peer_key(env):
    return {k:env[k] for k in ('docker','machine','sources')} | {'images':env['images']['peers']}


def check_peers(jobs, reports, env):
    peers = [j for j in jobs if j.arm=='peers']
    if len(peers)!=3 or set(reports)!={j.name for j in peers}:
        raise ValueError('incomplete peer matrix')
    unique_projects(reports.values())
    for job in peers:
        check_report(job, reports[job.name], env)


def summarize(stage, jobs, reports, env):
    if set(reports)!={j.name for j in jobs}:
        raise ValueError('unexpected or missing measurement')
    unique_projects(reports.values())
    builds = {}
    rows = []
    for job in jobs:
        report = reports[job.name]
        stats = check_report(job,report,env)
        if job.arm!='peers':
            identity = [report['binary_sha256'], report['go_gateway']['binary']]
            if builds.setdefault(job.arm,identity)!=identity:
                raise ValueError('Rogue build changed between measurements')
        for row,project in zip(stats,report['projects'],strict=True):
            rows.append(dict(arm=job.arm,seed=job.seed,utc=project['sessions'][0]['utc'],
                **{k:row[k] for k in ('transport','profile','seconds','download','upload',
                'download_gap_ms','upload_block_gap_ms','p95_ms','udp_sent','udp_missed','cpu_ms_per_mib')}))
    result = dict(builds=builds, rows=rows)
    if stage=='full':
        matrix(list(reports.values()), sustained_loss=True, split_only=True)
    if stage=='confirm':
        if builds['before']==builds['after']:
            raise ValueError('before and after are the same binaries')
        pairs = {r['seed']:{} for r in rows}
        for row in rows:
            pairs[row['seed']][row['arm']]=row
        result['median_paired_delta'] = {
            k:median(p['after'][k]-p['before'][k] for p in pairs.values())
            for k in ('download','upload','download_gap_ms','upload_block_gap_ms','udp_missed','cpu_ms_per_mib')}
    return result
