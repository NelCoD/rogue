"""Offline scheduling, validation and cache tests. No command may reach Docker."""
from contextlib import redirect_stdout, redirect_stderr
from copy import deepcopy
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import cycle
from cycle_plan import LAB_SOURCES, plan, summarize
import cycle_store as store
from report_store import read_report, source_key

SEED = 20261206


def archived(name):
    return read_report(cycle.REFERENCE / (name+'.json'))


class PlanTests(unittest.TestCase):
    def test_docker_identity_and_images_are_verified_without_running_workloads(self):
        info=dict(ServerVersion='29',KernelVersion='6',Architecture='x86_64',ID='test-machine',
                  NCPU=4,MemTotal=4096,OSType='linux',OperatingSystem='Linux')
        def command(args):
            if args[:2]==['docker','info']:
                return json.dumps(info)
            self.assertEqual(args[:3],['docker','image','inspect'])
            return 'sha256:'+store.digest(args[-1].encode())
        with patch.object(cycle.run,'local_docker'),patch.object(cycle.run,'cmd',side_effect=command):
            args=cycle.parse(['full'])
            snapshot=cycle.environment(args)
            self.assertEqual(snapshot['docker'],'29 6 x86_64')
            self.assertNotIn('test-machine',json.dumps(snapshot))
            self.assertNotEqual(snapshot['images']['rogue']['gateway'],snapshot['images']['peers']['gateway'])
            info['NCPU']=8
            self.assertNotEqual(cycle.environment(args)['machine'],snapshot['machine'])

    def test_no_process_or_history_on_preview(self):
        with patch.object(cycle,'environment') as env, patch.object(cycle,'run_job') as run, \
                patch.object(store,'exclusive') as lock,redirect_stdout(StringIO()):
            for cmd in [['quick'],['confirm','--profile','loss'],['full']]:
                cycle.main(cmd+['--plan'])
            env.assert_not_called()
            run.assert_not_called()
            lock.assert_not_called()

    def test_timing_and_arms(self):
        quick = plan('quick',SEED)
        self.assertEqual([(j.profile,j.seconds) for j in quick],[('delay',30),('loss',30)])
        confirm = plan('confirm',SEED,'loss')
        self.assertEqual([j.arm for j in confirm],['before','after','after','before','before','after'])
        self.assertEqual([j.seed for j in confirm],[SEED+i//2 for i in range(6)])
        self.assertEqual(sum(j.load for j in confirm),360)
        for j in quick+confirm:
            args = j.command('runner',dict.fromkeys(['gateway','pki','xray','awg'],'image'),'file')
            for k,v in [('--only','rogue_split'),('--http2','flows'),('--flow-read','16384')]:
                self.assertEqual(args[args.index(k)+1],v)
        full = plan('full',SEED)
        self.assertEqual(sum(j.load for j in full),3960)
        self.assertEqual(sum(j.load for j in full if j.arm!='peers'),660)

    def test_confirmation_pairs_and_build_identity(self):
        jobs = plan('confirm',SEED,'loss')
        reports = {}
        for i,j in enumerate(jobs):
            r = archived('control-small')
            p, = r['projects']
            p['project'] = 'synthetic-'+str(i)
            p['sessions'][0]['utc']=f'2026-12-06T00:0{i}:00+00:00'
            r['binary_sha256']=('a' if j.arm=='after' else 'b')*64
            reports[j.name]=r
        # Isolate the paired estimator; per-report auditing is exercised below.
        def stats(j,r,env):
            value = 1 if j.arm=='before' else (3,100,2)[j.seed-SEED]
            return [dict(transport='rogue_split',profile='loss',seconds=60,download=value,upload=1,
                         download_gap_ms=1,upload_block_gap_ms=1,p95_ms=80,udp_sent=600,udp_missed=0,cpu_ms_per_mib=1)]
        with patch('cycle_plan.check_report',side_effect=stats):
            result = summarize('confirm',jobs,reports,{})
            self.assertEqual(result['median_paired_delta']['download'],2)
            for r in reports.values():
                r['binary_sha256']='b'*64
            with self.assertRaisesRegex(ValueError,'same binaries'):
                summarize('confirm',jobs,reports,{})


class OfflineCycleTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.jobs = plan('full',SEED)
        peer = archived('peers-loss')
        rogue = archived('rogue-loss')
        self.env = dict(docker=peer['docker'],machine='fixture',
                        images=dict(peers=peer['images'],rogue=rogue['images']),
                        sources={k:peer['sources'][source_key(peer['sources'], k)] for k in LAB_SOURCES})
        for obj,key,value in [(store,'ROOT',self.root),(cycle,'environment',lambda a:deepcopy(self.env)),
                              (cycle,'run_job',self.replay)]:
            stub = patch.object(obj,key,value)
            stub.start()
            self.addCleanup(stub.stop)
        self.calls = []

    def replay(self,command,work):
        # Reuse recorded packets/timings. Simulate one common runner revision
        # across the fixtures in memory; never rewrite the research archives.
        dest = Path(command[-1])
        self.calls.append(dest.stem)
        r = archived('final-delay' if dest.stem=='rogue-delay' else dest.stem)
        if '--only' in command:
            r['only'] = command[command.index('--only')+1]
            r['projects'] = [p for p in r['projects'] if p['transport']==r['only']]
            r['plan'] = [p for p in r['plan'] if p[0]==r['only']]
        r['sources'].update(self.env['sources'])
        dest.write_text(json.dumps(r),encoding='utf-8')

    def invoke(self,*argv):
        output = StringIO()
        with redirect_stdout(output), redirect_stderr(StringIO()):
            cycle.main(list(argv))
        return output.getvalue()

    def test_cold_warm_and_refresh_with_rotation(self):
        self.assertIn('3960 s',self.invoke('full'))
        first = store.inventory(self.root)[0][0]
        self.assertEqual(len(self.calls),6)
        self.calls.clear()
        self.assertIn('660 s',self.invoke('full','--peers','require'))
        self.assertEqual(self.calls,['rogue-clean','rogue-delay','rogue-loss'])
        self.invoke('full')
        current = store.inventory(self.root)
        self.assertEqual(len(current),2)
        self.assertFalse((self.root/first['id']).exists())
        self.assertEqual(current[0][0]['peer_origin'],first['id'])
        self.assertEqual(len(current[0][0]['rows']),18)
        self.assertIn('cache',self.invoke('show',current[0][0]['id']))
        self.assertIn('3960 s',self.invoke('full','--peers','fresh'))
        self.assertEqual(self.calls[-1],'peers-loss')

    def test_mismatches_do_not_launch_a_required_cache_run(self):
        self.invoke('full')
        self.calls.clear()
        for change in ('docker','machine','xray','awg','pki','gateway','sources','seed'):
            changed=deepcopy(self.env)
            args=['full','--peers','require']
            if change=='seed':
                args+=['--seed',str(SEED+1)]
            elif change=='sources':
                changed['sources'][LAB_SOURCES[0]]='unknown'
            elif change in ('machine','docker'):
                changed[change]='changed'
            else:
                changed['images']['peers'][change]='other'
            with self.subTest(change=change),patch.object(self,'env',changed), \
                    self.assertRaisesRegex(ValueError,'no compatible'):
                self.invoke(*args)
        self.assertEqual(self.calls,[])
        self.env['images']['rogue']['gateway']='new-rogue'
        self.assertIsNotNone(cycle.cached_peers(self.root,self.jobs,self.env)[0])

    def test_historical_reference_only_for_context(self):
        context = cycle.historical_context(self.root,plan('quick',SEED),self.env)
        self.assertEqual(context['origin'],'tun-flow-20261206')
        self.assertEqual(len(context['rows']),10)
        self.assertTrue(all(r['seconds']==300 for r in context['rows']))
        self.assertEqual(cycle.cached_peers(self.root,self.jobs,self.env),(None,{}))
        self.env['images']['rogue']['awg']='changed'
        self.assertIsNone(cycle.historical_context(self.root,plan('quick',SEED),self.env))

    def test_wrong_shape_is_rejected_and_partial_is_preserved(self):
        with self.assertRaises(ValueError):
            self.invoke('quick','--issue','wrong-duration')
        meta = store.inventory(self.root)[0][0]
        self.assertEqual(meta['status'],'failed')
        self.assertEqual(meta['failed_step'],'rogue-delay.json')
        self.assertEqual(len(meta['files']),1)
        self.invoke('resolve','wrong-duration')
        self.assertEqual(store.inventory(self.root),[])

    def test_failure_auto_group_pin_and_no_raw_stderr(self):
        with patch.object(cycle,'run_job',side_effect=RuntimeError('sensitive test text')):
            for _ in range(2):
                with self.assertRaises(RuntimeError):
                    self.invoke('quick')
        (meta,pinned),=store.inventory(self.root)
        self.assertFalse(pinned)
        self.assertNotIn('sensitive test text',json.dumps(meta))
        self.assertTrue(meta['issue'].startswith('auto-'))
        self.invoke('pin',meta['id'])
        self.invoke('resolve',meta['issue'])
        self.assertIn('PIN',self.invoke('list'))
        self.assertIn('Would remove 0',self.invoke('cleanup'))
        self.assertIn('Removed 0',self.invoke('cleanup','--apply'))

    def test_invalid_telemetry_is_not_a_cache_hit(self):
        self.invoke('full')
        before = store.inventory(self.root)[0][0]
        source = self.root/before['id']
        files = {k:cycle.read_bytes(source/k) for k in before['files']}
        for profile in ('clean','delay','loss'):
            k='peers-'+profile+'.json'
            report=json.loads(files[k])
            report['projects'][0]['cleanup']=False
            files[k]=json.dumps(report).encode()
        with TemporaryDirectory() as work:
            root = Path(work)
            store.seal(root,before,files)
            with redirect_stderr(StringIO()):
                self.assertEqual(cycle.cached_peers(root,self.jobs,self.env),(None,{}))
