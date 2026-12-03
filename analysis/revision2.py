"""Analysis of the second-revision experiments and of goodput in the main campaign.

Usage: python3 analysis/revision2.py RESULTS_REV RESULTS_REV2

Writes into RESULTS_REV2:
  validation_summary.csv  original vs hardened backend (C2, C3, C3a), exact Mann-Whitney U per metric
  stall_runs.csv          one row per open-loop C0 diagnostic run, with kernel TCP counter deltas
  stall_summary.csv       medians per offered rate and condition (default / load generator at nice 19)
  stall_tests.csv         default vs nice (exact Mann-Whitney U) and Spearman correlations with p99
and into RESULTS_REV/summary:
  goodput.csv             per configuration and load level: successful (authenticated) requests/s and the
                          share of requests rejected, timed out or dropped, with p50/p99 latency
"""
import glob
import json
import os
import re
import sys

import numpy as np
import pandas as pd
import scipy.stats as sps


def validation(rev2):
    rows = []
    for f in glob.glob(os.path.join(rev2, "validation", "*", "*.json")):
        r = json.load(open(f))
        g, b = r["gateway"], r["backend"]
        m = re.search(r"(C3a|C3|C2)_c(\d+)_r(\d)", f)
        reqs = max(g["requests"], 1)
        rows.append(dict(backend={"v1": "original", "v2": "hardened"}[f.split(os.sep)[-2]], config=m.group(1),
                         clients=int(m.group(2)), rps=r["throughput_rps"], lat_p99_ms=r["latency"]["p99_us"] / 1000,
                         gw_cpu_us_per_req=1e6 * g["cpu_seconds"] / reqs, be_cpu_us_per_req=1e6 * b["cpu_seconds"] / reqs,
                         errors=sum((r.get("errors") or {}).values())))
    d = pd.DataFrame(rows)
    out = []
    for (cfg, c), g in d.groupby(["config", "clients"]):
        a, b = g[g.backend == "original"], g[g.backend == "hardened"]
        for m in ["rps", "lat_p99_ms", "gw_cpu_us_per_req", "be_cpu_us_per_req"]:
            p = sps.mannwhitneyu(b[m], a[m], alternative="two-sided", method="exact").pvalue
            out.append(dict(config=cfg, clients=c, metric=m, original=a[m].median(), hardened=b[m].median(),
                            diff_pct=100 * (b[m].median() / a[m].median() - 1), mwu_p=p, n_original=len(a),
                            n_hardened=len(b)))
    o = pd.DataFrame(out)
    o.to_csv(os.path.join(rev2, "validation_summary.csv"), index=False)
    return o, d


def stall(rev2):
    rows = []
    for f in glob.glob(os.path.join(rev2, "stall", "*", "*.json")):
        if f.endswith(".tcp.json"):
            continue
        r = json.load(open(f))
        g, b = r["gateway"], r["backend"]
        t = json.load(open(f[:-5] + ".tcp.json"))
        dt = {k: t["after"][k] - t["before"][k] for k in t["before"]}
        dur = r["duration_s"]
        rows.append(dict(condition=f.split(os.sep)[-2], offered_rate=int(re.search(r"_r(\d+)_rep", f).group(1)),
                         rps=r["throughput_rps"], lat_p50_ms=r["latency"]["p50_us"] / 1000,
                         lat_p99_ms=r["latency"]["p99_us"] / 1000, lat_max_ms=r["latency"]["max_us"] / 1000,
                         forward_max_ms=g["stage_forward"]["max_us"] / 1000,
                         gateway_own_max_ms=max(g["stage_parse"]["max_us"], g["stage_map"]["max_us"],
                                                g["stage_auth"]["max_us"]) / 1000,
                         backend_handler_max_ms=b["handle"]["max_us"] / 1000,
                         internal_new_connections=g["internal_new_connections"],
                         loadgen_cpu_pct=100 * r["loadgen_cpu_seconds"] / dur, backend_cpu_pct=100 * b["cpu_seconds"] / dur,
                         gateway_cpu_pct=100 * g["cpu_seconds"] / dur, tcp_retrans_segs=dt["Tcp:RetransSegs"],
                         tcp_loss_probes=dt["TcpExt:TCPLossProbes"], tcp_rto_timeouts=dt["TcpExt:TCPTimeouts"],
                         softnet_dropped=dt["softnet_dropped"]))
    d = pd.DataFrame(rows).sort_values(["offered_rate", "condition"])
    d.to_csv(os.path.join(rev2, "stall_runs.csv"), index=False)
    s = d.groupby(["offered_rate", "condition"]).median(numeric_only=True).reset_index()
    s.to_csv(os.path.join(rev2, "stall_summary.csv"), index=False)
    tests = []
    for rt, g in d.groupby("offered_rate"):
        a, b = g[g.condition == "default"].lat_p99_ms, g[g.condition == "nice"].lat_p99_ms
        tests.append(dict(test="p99 default vs nice", offered_rate=rt,
                          statistic=np.nan, p=sps.mannwhitneyu(a, b, alternative="two-sided", method="exact").pvalue))
    for x in ["internal_new_connections", "tcp_loss_probes", "tcp_retrans_segs", "backend_handler_max_ms",
              "loadgen_cpu_pct", "softnet_dropped"]:
        r = sps.spearmanr(d[x], d.lat_p99_ms)
        tests.append(dict(test=f"spearman {x} ~ p99", offered_rate="all", statistic=r.statistic, p=r.pvalue))
    t = pd.DataFrame(tests)
    t.to_csv(os.path.join(rev2, "stall_tests.csv"), index=False)
    return d, s, t


def goodput(rev):
    rows = []
    for exp in ["closed", "open", "grid", "idle", "churn"]:
        for f in glob.glob(os.path.join(rev, exp, "*.json")):
            r = json.load(open(f))
            bc = r["backend"]["counters"]
            e = r.get("errors") or {}
            dropped = r.get("dropped", 0)
            total = r["completed_ok"] + sum(e.values()) + dropped
            auth_rej = bc.get("bad_signature", 0) + bc.get("replay", 0) + bc.get("stale", 0)
            timeouts = bc.get("batch_root_wait_timeout", 0)
            g = r["gateway"]
            rows.append(dict(experiment=exp, config=g["config"], churn=bool(g.get("internal_single_use")),
                             mode=r["mode"], clients=r.get("concurrency"), offered_rate=r.get("offered_rate"),
                             payload=r["payload_bytes"], batch_window_ms=g.get("batch_window_ms"),
                             batch_max=g.get("batch_max"), batch_idle_us=g.get("batch_idle_us"),
                             goodput_rps=r["throughput_rps"], requests=total,
                             rejected_auth_pct=100 * auth_rej / max(total, 1),
                             root_wait_timeout_pct=100 * timeouts / max(total, 1),
                             other_error_pct=100 * (sum(e.values()) - timeouts - auth_rej) / max(total, 1),
                             dropped_pct=100 * dropped / max(total, 1),
                             failed_pct=100 * (total - r["completed_ok"]) / max(total, 1),
                             lat_p50_ms=r["latency"]["p50_us"] / 1000, lat_p99_ms=r["latency"]["p99_us"] / 1000))
    d = pd.DataFrame(rows)
    keys = ["experiment", "config", "churn", "mode", "clients", "offered_rate", "payload", "batch_window_ms",
            "batch_max", "batch_idle_us"]
    s = d.groupby(keys, dropna=False).agg(reps=("goodput_rps", "size"), goodput_rps=("goodput_rps", "median"),
                                          rejected_auth_pct=("rejected_auth_pct", "median"),
                                          root_wait_timeout_pct=("root_wait_timeout_pct", "median"),
                                          other_error_pct=("other_error_pct", "median"),
                                          dropped_pct=("dropped_pct", "median"), failed_pct=("failed_pct", "median"),
                                          lat_p50_ms=("lat_p50_ms", "median"), lat_p99_ms=("lat_p99_ms", "median"),
                                          total_requests=("requests", "sum")).reset_index()
    s.to_csv(os.path.join(rev, "summary", "goodput.csv"), index=False)
    return d, s


if __name__ == "__main__":
    rev, rev2 = sys.argv[1], sys.argv[2]
    o, _ = validation(rev2)
    print(f"validation: {len(o)} comparisons, smallest p = {o.mwu_p.min():.3f}, "
          f"largest |diff| = {o.diff_pct.abs().max():.1f}%")
    d, s, t = stall(rev2)
    print(t.round(4).to_string())
    _, g = goodput(rev)
    print(f"goodput table: {len(g)} rows")
