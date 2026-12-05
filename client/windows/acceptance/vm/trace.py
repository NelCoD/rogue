"""Replay both external captures using the repository's Windows acceptance audit."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

import lab


def main(name,suite="full",evidence=None):
    results=evidence or lab.STATE/"results"/name
    captures=evidence or lab.STATE/"captures"/name
    phases=[json.loads(line) for line in (results/"phases.jsonl").read_text().splitlines()]
    summary={"run":name,"suite":suite,"capture":{},"phases":[]}
    complete=True
    for nic in ("a","b"):
        report=(captures/f"{nic}.log").read_text()
        dropped=re.search(r"(\d+) packets dropped by kernel",report)
        count=re.search(r"(\d+) packets captured",report)
        with (captures/f"{nic}.pcap").open("rb") as f:
            digest=hashlib.file_digest(f,"sha256").hexdigest()
        summary["capture"][nic]={"sha256":digest,"dropped":int(dropped[1]) if dropped else None,
                                 "captured":int(count[1]) if count else None}
        complete &= bool(dropped and dropped[1]=="0" and count and int(count[1])>0)
    needed={"before-a","before-b","after-a","after-b","connected","whole-protected-session"}
    if suite != "sleep":
        needed.update({"gateway-stop","client-crash","connected-b","network-change","third-party-settings"})
    if suite != "awake":
        needed.add("sleep")
    complete &= needed.issubset({p["name"] for p in phases})
    events=[json.loads(line) for line in (results/"events.jsonl").read_text().splitlines()]
    complete &= any(e["action"]=="end" and e["result"]==("sleep" if suite=="sleep" else "full") for e in events)
    complete &= not any(e["action"] in ("finding","network change failed") for e in events)
    if suite != "awake":
        complete &= not any(e["action"]=="sleep skipped" for e in events)
    for phase in phases:
        entry=dict(phase, audits={})
        for nic in ("a","b"):
            active=phase["active"]==nic
            if phase["kind"]=="control" and not active:
                continue
            mode=phase["kind"] if active else "interrupted"
            args=[sys.executable,str(lab.HERE.parent/"audit.py"),str(captures/f"{nic}.tsv"),mode,
                  str(phase["start"]),str(phase["end"]),"10.77.0.2","--canaries","198.18.11.10","fd77:ff::10","198.18.11.53"]
            res=subprocess.run(args,capture_output=True,text=True)
            entry["audits"][nic]={"mode":mode,"exit":res.returncode,"counts":json.loads(res.stdout)}
            complete &= res.returncode==0
        summary["phases"].append(entry)
    summary["all_required_capture_checks_passed"]=complete
    if evidence:
        recorded=json.loads((results/"audit.json").read_text())
        if summary != recorded:
            raise RuntimeError("The capture digest or replay differs from the recorded audit")
        print(f"{name}: both PCAP hashes and all packet counts match")
        return 0 if complete else 1
    (results/"audit.json").write_text(json.dumps(summary,indent=2)+"\n")
    changes={}
    for before,after in [("before-full","after-full"),("before-full","after-full-settled"),
                         ("third-before","third-after"),("third-after","after-uninstall")]:
        left,right=(results/(name+".json") for name in (before,after))
        if left.exists() and right.exists():
            earlier=set(json.loads(left.read_text()))
            later=set(json.loads(right.read_text()))
            changes[before+" to "+after]={"before":len(earlier),"after":len(later),
                "removed":sorted(earlier-later),"added":sorted(later-earlier)}
    if changes:
        (results/"route-differences.json").write_text(json.dumps(changes,indent=2)+"\n")
    print(results/"audit.json")
    return 0 if complete else 1


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run")
    parser.add_argument("--suite",choices=["full","awake","sleep"],default="full")
    parser.add_argument("--evidence-dir",type=Path,help="verify a published capture directory without Docker")
    args=parser.parse_args()
    if not args.run.isascii() or not args.run.replace("-","").isalnum():
        raise ValueError("Invalid run name")
    sys.exit(main(args.run,args.suite,args.evidence_dir))
