import sys
import unittest
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
from aligned.process import HeldProcess


class HeldProcessTests(unittest.TestCase):
    def test_keeps_workload_open_across_both_checkpoints(self):
        script="import json,sys; print(json.dumps({'event':'prewarm_ready'}),flush=True); assert sys.stdin.readline().strip()=='begin'; print(json.dumps({'event':'workload_complete','outcome':'success'}),flush=True); assert sys.stdin.readline().strip()=='release'"
        proc=HeldProcess([sys.executable,'-u','-c',script])
        try:
            self.assertEqual(proc.event('prewarm_ready')['event'],'prewarm_ready')
            self.assertIsNone(proc.process.poll())
            proc.send('begin')
            self.assertEqual(proc.event('workload_complete')['outcome'],'success')
            self.assertIsNone(proc.process.poll())
            proc.finish()
        finally: proc.close()

    def test_failed_child_is_not_treated_as_success(self):
        proc=HeldProcess([sys.executable,'-c','import sys; print("failure",file=sys.stderr); sys.exit(2)'])
        try:
            with self.assertRaisesRegex(RuntimeError,'failure'): proc.event('workload_complete',timeout=2)
        finally: proc.close()


if __name__=='__main__': unittest.main()
