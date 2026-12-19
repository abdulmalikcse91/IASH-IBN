#!/usr/bin/env python3
"""Checks one campaign stage after it ran with IASH_GT2=1 and IASH_RUNLOG_DIR.

usage: validate_stage.py <campaign.jsonl> <first_line_of_this_stage (1-based)> <runlog_dir>
For every successful run line of this stage: the IASH_GT2 fields are present, the reachability of c1, c2 and g1 was
measured (no probe error), the run's controller-log folder exists, holds one non-empty log per controller, and no
log contains a Python traceback. Exit 0 only if every check passes.
"""
import glob, json, os, sys

f, first, d = sys.argv[1], int(sys.argv[2]), sys.argv[3]
lines = open(f).read().splitlines()[first - 1:]
bad, n_ok, n_err = [], 0, 0
for k, l in enumerate(lines, first):
    r = json.loads(l)
    if r.get("error"): n_err += 1; continue
    n_ok += 1; tag = f"line {k} ({r['controllers']}c share{r.get('share_rollback')} K{r.get('ml_confirm')} {r['attack']} {r['fault'] or 'storm' + str(r['storm'])} rep{r['rep']})"
    for x in ("gt2_all_legit_ok", "gt2_target_client_ok", "gt2_legit_rule_switches", "gt2_reach", "ctl_log_dir"):
        if x not in r: bad.append(f"{tag}: field {x} missing")
    if r.get("fault") == "false_positive_block" and "t_inject" not in r: bad.append(f"{tag}: t_inject missing")
    reach = r.get("gt2_reach", {})
    for h in ("c1", "c2", "g1"):
        if reach.get(h) is None: bad.append(f"{tag}: reachability of {h} not measured {reach.get(h + '_error', '')}")
    ld = r.get("ctl_log_dir")
    if ld:
        L = sorted(glob.glob(os.path.join(ld, "ryu*.log")))
        if len(L) != r["controllers"]: bad.append(f"{tag}: {len(L)} controller logs, expected {r['controllers']}")
        for p in L:
            t = open(p, errors="replace").read()
            if not t.strip(): bad.append(f"{tag}: empty log {p}")
            if "Traceback" in t: bad.append(f"{tag}: traceback in {p}")
run_dirs = glob.glob(os.path.join(d, "*_run_*")); tb_dirs = glob.glob(os.path.join(d, "*_previous_testbed")) + glob.glob(os.path.join(d, "*_from_before_this_process"))
print(f"run lines {n_ok}, error lines {n_err}, per-run log folders {len(run_dirs)}, testbed log folders {len(tb_dirs)}")
if len(run_dirs) < n_ok: bad.append(f"only {len(run_dirs)} per-run log folders for {n_ok} runs")
for p in glob.glob(os.path.join(d, "*", "ryu*.log")):
    if "Traceback" in open(p, errors="replace").read(): bad.append(f"traceback in {p}")
print("PASS" if not bad else "FAIL:\n  " + "\n  ".join(sorted(set(bad))))
sys.exit(0 if not bad else 1)
