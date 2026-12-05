"""Extra comparison workloads; base HTTP contract remains unchanged."""
import hashlib
import json
import workload_contract

EXTRA={'idle3':{'path':'/short','requests':2,'pause_seconds':3.0},
       'sustained':{'path':'/short','requests':5,'pause_seconds':2.0}}
LOADS={**workload_contract.LOADS,**EXTRA}
SPEC={'version':'packet-dataset-v1','base_spec_sha256':workload_contract.SPEC_SHA256,'extra_loads':EXTRA}
SHA256=hashlib.sha256(json.dumps(SPEC,sort_keys=True,separators=(',',':')).encode()).hexdigest()
