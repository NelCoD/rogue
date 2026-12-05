#!/bin/sh
set -eu
umask 077
case "${1:-init}" in
    init)
        if [ ! -f /issuer/site/authority/ca.crt ]; then
            python3 /provision.py init /issuer/site rogue-server
        fi
        if [ ! -f /issuer/other/authority/ca.crt ]; then
            python3 /provision.py init /issuer/other foreign.invalid
        fi ;;
    revoke|rotate) python3 /provision.py "$1" /issuer/site ;;
    *) exit 2 ;;
esac
cp /issuer/site/runtime/* /runtime/
cp /issuer/site/peer/peer.* /peer/
cp /issuer/site/authority/ca.crt /peer/ca.crt
cp /issuer/other/authority/ca.crt /peer/foreign-ca.crt
python3 - <<'PY'
import json
from pathlib import Path
profile = dict(endpoint="10.77.0.2", server_name="rogue-server", test_subnet="10.77.0.10/32",
               dns="10.77.0.10", key="peer.key", certificate="peer.crt", ca="ca.crt")
for name, changes in [("profile", {}), ("wrong-name", {"server_name": "wrong.invalid"}),
                      ("foreign-ca", {"ca": "foreign-ca.crt"})]:
    Path("/peer", name+".json").write_text(json.dumps(profile | changes))
PY
if [ "${1:-init}" = init ]; then exec sleep infinity; fi
