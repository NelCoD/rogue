"""Use the published calibration on the host as a capture is collected or replayed."""
from dataclasses import asdict
from functools import lru_cache
import hashlib
import json
import math
from pathlib import Path

from traffic_detection.classify import Profile, Reference, inspect_capture

REFERENCE_FILE = Path(__file__).with_name('references.json')
SCHEMA = 'rogue-packet-references-v1'


def encode_references(references):
    rows = [json.dumps(asdict(ref), separators=(',', ':'), allow_nan=False) for ref in references]
    return ('{"schema":"' + SCHEMA + '","references":[\n' + ',\n'.join(rows) + '\n]}\n').encode()


@lru_cache(maxsize=1)
def published_references():
    encoded = REFERENCE_FILE.read_bytes()
    data = json.loads(encoded)
    if data['schema'] != SCHEMA:
        raise ValueError('unsupported calibration')
    references = tuple(Reference(row['transport'], row['kind'], Profile(**row['profile']))
                       for row in data['references'])
    return references, hashlib.sha256(encoded).hexdigest()


def verify_calibration(rebuilt):
    """Verify order and values, allowing only adjacent floats for libm timing logs."""
    actual = json.loads(encode_references(rebuilt))
    published = json.loads(REFERENCE_FILE.read_bytes())
    adjusted = 0
    for a, b in zip(actual['references'], published['references'], strict=True):
        for i, (x, y) in enumerate(zip(a['profile']['times'], b['profile']['times'], strict=True)):
            if x != y and math.isfinite(x) and math.isfinite(y) and math.nextafter(x, y) == y:
                a['profile']['times'][i] = y
                adjusted += 1
    if actual != published:
        raise ValueError('dataset does not reproduce the published reference set')
    return adjusted


def annotate(capture):
    references, digest = published_references()
    capture['vpn_detection'] = {'schema': 'rogue-passive-detection-v1', 'references_sha256': digest,
                                'flows': inspect_capture(capture, references)}
    return capture
