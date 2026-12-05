"""Canonical HTTP/1.1 comparison workloads, with no network side effects."""
import hashlib
import json
import random

LOADS={'short': {'path':'/short','requests':1,'pause_seconds':0},
       'large': {'path':'/large','requests':1,'pause_seconds':0},
       'sequential': {'path':'/short','requests':3,'pause_seconds':0},
       'long': {'path':'/short','requests':2,'pause_seconds':1.0}}
BODY=b'Local control resource.\n'*1024
BODIES={'/':BODY, '/short':b'Local control resource.\n', '/large':BODY*32}
REQUEST_TEMPLATE='GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: {connection}\r\n\r\n'
SPEC={'version':'http1-lab-v1','loads':LOADS,
      'responses':{path:{'bytes':len(BODIES[path]),'sha256':hashlib.sha256(BODIES[path]).hexdigest()}
                   for path in ('/short','/large')},
      'request_template':REQUEST_TEMPLATE}
SPEC_SHA256=hashlib.sha256(json.dumps(SPEC,sort_keys=True,separators=(',',':'),
                                     ensure_ascii=True,allow_nan=False).encode('ascii')).hexdigest()

def build_plan(seed,per_cell):
    if type(per_cell) is not int or not 1<=per_cell<=20: raise ValueError('invalid per-cell count')
    result=[{'load':load,'repetition':i+1} for load in LOADS for i in range(per_cell)]
    random.Random(int(seed)).shuffle(result)
    return result
