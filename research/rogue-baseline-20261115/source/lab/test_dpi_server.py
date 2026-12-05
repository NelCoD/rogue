"""Exercise experiment serialization and failure recovery at the app boundary."""
import json
from pathlib import Path
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch

import experiment_transaction
import lab


class ServerExperimentTests(unittest.TestCase):
    def test_regular_run_restores_state_and_keeps_partial_result_on_failure(self):
        with tempfile.TemporaryDirectory() as root:
            dpi=Path(root)/'dpi'; client=Path(root)/'client'; results=Path(root)/'results'
            for path in (dpi,client,results): path.mkdir()
            (dpi/'config.json').write_bytes(b'original dpi')
            (client/'config.json').write_bytes(b'original client')
            transaction=experiment_transaction.ExperimentTransaction(dpi,client)
            def interrupted(size,seed,n,on_row):
                (dpi/'config.json').write_bytes(b'changed')
                (client/'config.json').unlink()
                on_row({'outcome':'success'})
                raise RuntimeError('simulated failure')
            with patch.object(lab,'RESULTS_DIR',results), patch.object(lab,'dpi_transaction',transaction), patch.object(lab,'_run_experiment_locked',side_effect=interrupted):
                with self.assertRaises(RuntimeError): lab.run_experiment('smoke',42,1)
            self.assertEqual((dpi/'config.json').read_bytes(),b'original dpi')
            self.assertEqual((client/'config.json').read_bytes(),b'original client')
            self.assertFalse(transaction.journal.exists())
            files=list(results.glob('run-progress-*.json'))
            self.assertEqual(len(files),1)
            stored=json.loads(files[0].read_text())
            self.assertEqual(stored['status'],'fail')
            self.assertTrue(stored['configuration_restored'])
            self.assertEqual(stored['sessions'],[{'outcome':'success'}])
            self.assertFalse((results/'latest.json').exists())

    def test_failed_run_restores_configs_and_saves_partial_report(self):
        with tempfile.TemporaryDirectory() as root:
            dpi=Path(root)/'dpi'; client=Path(root)/'client'; results=Path(root)/'results'
            for path in (dpi,client,results): path.mkdir()
            (dpi/'config.json').write_bytes(b'original dpi')
            (client/'config.json').write_bytes(b'original client')
            transaction=experiment_transaction.ExperimentTransaction(dpi,client)
            def interrupted(_post,_seed,_repeats,rows,on_reference,on_row):
                (dpi/'config.json').write_bytes(b'changed')
                (client/'config.json').unlink()
                row={'scenario':'pass','kind':'vpn','observation':'known',
                     'observed_action':'pass','passed':True}
                rows.append(row); on_row(row)
                raise RuntimeError('simulated failure')
            with patch.object(lab,'RESULTS_DIR',results), patch.object(lab,'dpi_transaction',transaction), patch.object(lab.dpi_scenarios,'run_cases',side_effect=interrupted):
                report=lab.run_dpi_scenarios(42,1)
            self.assertEqual(report['status'],'fail')
            self.assertTrue(report['configuration_restored'])
            self.assertEqual((dpi/'config.json').read_bytes(),b'original dpi')
            self.assertEqual((client/'config.json').read_bytes(),b'original client')
            self.assertFalse(transaction.journal.exists())
            stored=json.loads((results/report['report_file']).read_text())
            self.assertEqual(len(stored['sessions']),1)
            self.assertEqual(stored['status'],'fail')

    def test_competing_api_requests_are_rejected_during_suite(self):
        entered=threading.Event(); release=threading.Event()
        server=lab.ThreadHTTP(('127.0.0.1',0),lab.AppHandler)
        serving=threading.Thread(target=server.serve_forever,daemon=True); serving.start()
        url='http://127.0.0.1:'+str(server.server_address[1])
        def post(path,body):
            req=urllib.request.Request(url+path,data=json.dumps(body).encode(),headers={'Content-Type':'application/json'})
            with urllib.request.urlopen(req,timeout=3) as response: return response.status
        def suite(*_args):
            entered.set(); release.wait(3)
            return {'status':'ok'}
        result=[]
        def run(): result.append(post('/dpi-scenarios',{'repeats':1}))
        try:
            with patch.object(lab,'run_dpi_scenarios',side_effect=suite):
                worker=threading.Thread(target=run); worker.start()
                self.assertTrue(entered.wait(2))
                for path,body in (('/mode',{'mode':'pass'}),('/single',{}),('/run',{'size':'smoke'})):
                    with self.subTest(path=path), self.assertRaises(urllib.error.HTTPError) as err: post(path,body)
                    self.assertEqual(err.exception.code,409)
                    err.exception.close()
                release.set(); worker.join(3)
            self.assertEqual(result,[200])
        finally:
            release.set(); server.shutdown(); server.server_close(); serving.join(3)

    def test_recovery_failure_disables_further_mutations(self):
        server=lab.ThreadHTTP(('127.0.0.1',0),lab.AppHandler)
        serving=threading.Thread(target=server.serve_forever,daemon=True); serving.start()
        url='http://127.0.0.1:'+str(server.server_address[1])
        def post(path,body):
            req=urllib.request.Request(url+path,data=json.dumps(body).encode(),headers={'Content-Type':'application/json'})
            with urllib.request.urlopen(req,timeout=3) as response: return response.status
        try:
            with patch.object(lab,'run_dpi_scenarios',side_effect=experiment_transaction.RecoveryError('failed')):
                for path,body in (('/dpi-scenarios',{}),('/mode',{}),('/run',{})):
                    with self.subTest(path=path), self.assertRaises(urllib.error.HTTPError) as err: post(path,body)
                    self.assertEqual(err.exception.code,503)
                    err.exception.close()
        finally:
            lab.transaction_fault=False
            server.shutdown(); server.server_close(); serving.join(3)


if __name__=='__main__': unittest.main()
