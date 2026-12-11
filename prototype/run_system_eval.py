#!/usr/bin/env python3
"""
Two-Party Threshold ECDSA Prototype Evaluation Suite.

Runs the four systems experiments on unmodified release binaries
(`br_mpc_party_release` + SQLite WAL persistence):
  1. exp1 (system_burst_resilience.csv):
       pool_capacity=64, burst_size in [40, 60, 80, 100], post_bind_retry=0.20, 5 seeds
  2. exp2 (system_wan_latency.csv):
       wan_rtt_ms in [0, 20, 50, 100], 10% post-bind retry, 10 req/s, 5 seeds x 60 reqs
  3. exp3 (system_sla_goodput.csv):
       SLA P95 <= 150 ms, post_bind_retry_rate in [0.00, 0.10, 0.20, 0.30],
       rate sweep [4..40] step 2 req/s, 5 seeds x 500 reqs
  4. exp4 (system_critical_path_breakdown.csv):
       b in [1, 2, 4, 8] x 5 seeds x 200 signing calls via online_microbench + br_mpc_party_release
"""
from __future__ import annotations

import argparse
import concurrent.futures
import csv
import json
import math
import os
import pathlib
import random
import secrets
import shutil
import statistics
import subprocess
import tempfile
import time

PROTO_DIR = pathlib.Path(__file__).resolve().parent
BR_MPC_SRC = PROTO_DIR / "mpc-lib"
PLANS_V4 = PROTO_DIR / "fault_plans/v4"
PLANS_S5 = PROTO_DIR / "fault_plans/s5"

ALL_SEEDS = [20261202, 20261203, 20261204, 20261205, 20261206]

POLICY_LABELS = {
    "strict_nb": "Strict-NB (b=1)",
    "jit_nb1": "JIT-NB (b=1)",
    "jit_nb2": "JIT-NB (b=2)",
    "jit_nb4": "JIT-NB (b=4)",
    "jit_nb8": "JIT-NB (b=8)",
    "deferred": "Deferred",
    "on_demand_nb4": "On-demand-NB (b=4)",
}
POLICY_CAPS = {
    "strict_nb": 1,
    "jit_nb1": 1,
    "jit_nb2": 2,
    "jit_nb4": 4,
    "jit_nb8": 8,
    "deferred": 1,
    "on_demand_nb4": 4,
}


class EvalPaths:
    def __init__(self, build_root: pathlib.Path, out_dir: pathlib.Path, work_dir: pathlib.Path) -> None:
        self.build_root = build_root
        self.bin_dir = build_root / "br_mpc"
        self.runner = self.bin_dir / "br_mpc_runner"
        self.party_release = self.bin_dir / "br_mpc_party_release"
        self.approver = self.bin_dir / "br_mpc_approver"
        self.driver_dir = PROTO_DIR / "bin"
        self.out_dir = out_dir
        self.raw_root = work_dir
        self.shm_base = "/dev/shm" if (os.path.isdir("/dev/shm") and os.access("/dev/shm", os.W_OK)) else None


def percentile(vals: list[float], p: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = (len(s) - 1) * p
    lo, hi = int(math.floor(idx)), int(math.ceil(idx))
    return s[lo] if lo == hi else s[lo] + (s[hi] - s[lo]) * (idx - lo)


def mean_std(vals: list[float]) -> tuple[float, float]:
    if not vals:
        return 0.0, 0.0
    mu = statistics.mean(vals)
    sd = statistics.stdev(vals) if len(vals) > 1 else 0.0
    return mu, sd


def gen_fault_plan(path: pathlib.Path, num_requests: int, seed: int,
                   p_precheck: float, p_post_bind_retry: float) -> pathlib.Path:
    if path.exists():
        return path
    path.parent.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed)
    p_sid = 0.5 * p_post_bind_retry
    p_rbf = 0.5 * p_post_bind_retry
    with path.open("w", encoding="utf-8") as f:
        for ridx in range(num_requests):
            rid = f"req-{ridx:06d}"
            for att in range(32):
                u = rng.random()
                if u < p_precheck:
                    flt = "PRECHECK_REJECT"
                elif u < p_precheck + p_sid:
                    flt = "POST_BIND_NEW_SID"
                elif u < p_precheck + p_sid + p_rbf:
                    flt = "POST_BIND_RBF_DIGEST"
                else:
                    flt = "NONE"
                f.write(json.dumps({"request_id": rid, "attempt_index": att, "scheduled_fault": flt},
                                   separators=(",", ":")) + "\n")
                if flt == "NONE":
                    break
    return path


def compile_cpp_driver(paths: EvalPaths, src_name: str, bin_name: str) -> pathlib.Path:
    src = PROTO_DIR / src_name
    paths.driver_dir.mkdir(parents=True, exist_ok=True)
    out_bin = paths.driver_dir / bin_name
    lib_core = paths.bin_dir / "libbr_mpc_core.a"
    lib_cosigner = paths.build_root / "src/common/libcosigner.so"
    if not lib_core.exists() or not lib_cosigner.exists():
        raise FileNotFoundError(
            f"Missing built C++ libraries under {paths.build_root}. Build prototype/mpc-lib with CMake first."
        )
    if (
        out_bin.exists()
        and out_bin.stat().st_mtime >= src.stat().st_mtime
        and out_bin.stat().st_mtime >= lib_core.stat().st_mtime
    ):
        return out_bin

    cxx = shutil.which("c++") or "c++"
    cmd = [
        cxx, "-std=c++17", "-O3", "-DNDEBUG",
        f"-I{BR_MPC_SRC / 'br_mpc'}",
        f"-I{BR_MPC_SRC / 'include'}",
        f"-I{BR_MPC_SRC / 'src/common'}",
        f"-I{paths.build_root / 'src/common'}",
        str(src), "-o", str(out_bin),
        f"-Wl,-rpath,{paths.build_root / 'src/common'}",
        str(lib_core),
        str(lib_cosigner),
        "-lsqlite3", "-lcrypto", "-ldl", "-lsecp256k1", "-luuid", "-lpthread",
    ]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"Compile {src_name} failed:\n{r.stderr}")
    print(f"[COMPILED] {out_bin}", flush=True)
    return out_bin


def run_runner_on_shm(
    paths: EvalPaths,
    save_dir: pathlib.Path,
    run_id: str,
    policy: str,
    fault_profile: str,
    plan_path: pathlib.Path,
    seed: int,
    num_requests: int,
    pool_capacity: int,
    batch_size: int,
    concurrency: int,
    refill_workers: int,
    deadline_ms: int,
    arrival_rate_rps: float,
) -> dict:
    meta_p = save_dir / "s5_metrics.json"
    if meta_p.exists():
        return json.loads(meta_p.read_text(encoding="utf-8"))

    save_dir.mkdir(parents=True, exist_ok=True)
    shm_dir = pathlib.Path(tempfile.mkdtemp(prefix=f"br_s5_{run_id}_", dir=paths.shm_base))
    try:
        cmd = [
            str(paths.runner),
            "--party-bin", str(paths.party_release),
            "--approver-bin", str(paths.approver),
            "--run-id", run_id,
            "--out-dir", str(shm_dir),
            "--policy", policy,
            "--suite", "s5_system",
            "--workflow", "nb_auth_v3",
            "--retry-mode", "semantic_plan",
            "--fault-profile", fault_profile,
            "--fault-plan", str(plan_path),
            "--seed", str(seed),
            "--requests", str(num_requests),
            "--pool-capacity", str(pool_capacity),
            "--batch-size", str(batch_size),
            "--concurrency", str(concurrency),
            "--refill-workers", str(refill_workers),
            "--max-preproc-concurrency", str(refill_workers),
            "--deadline-ms", str(deadline_ms),
            "--arrival-rate-rps", f"{arrival_rate_rps:.4f}",
        ]
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"Runner failed {run_id}: rc={r.returncode}\n{r.stderr}")

        s = json.loads((shm_dir / "summary.json").read_text(encoding="utf-8"))
        assert s.get("ledger_consistent"), f"ledger_consistent=False in {run_id}"
        assert s.get("cpu_partition_exact"), f"cpu_partition_exact=False in {run_id}"

        lats: list[float] = []
        sla_150_ok = 0
        delivered = 0
        with (shm_dir / "requests.csv").open("r", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                if row["outcome"] == "DELIVERED" and row["signature_verified"] == "true":
                    delivered += 1
                    dt_ms = (int(row["finished_ns"]) - int(row["offered_ns"])) / 1e6
                    lats.append(dt_ms)
                    if dt_ms <= 150.0:
                        sla_150_ok += 1

        inv_cons = int(s["inventory_consumed"])
        waited = int(s["requests_waited_for_pool"])
        if policy.startswith("on_demand"):
            hit_pct = 0.0
        else:
            hit_pct = max(0.0, (1.0 - waited / max(1, inv_cons)) * 100.0)

        meas_wall_s = int(s["measurement_wall_ns"]) / 1e9
        metrics = {
            "run_id": run_id,
            "policy": policy,
            "seed": seed,
            "requests": num_requests,
            "verified_deliveries": delivered,
            "inventory_consumed": inv_cons,
            "requests_waited_for_pool": waited,
            "pool_hit_rate_pct": hit_pct,
            "sla_pass_rate_pct": (sla_150_ok / num_requests) * 100.0 if num_requests > 0 else 0.0,
            "mean_latency_ms": statistics.mean(lats) if lats else float("inf"),
            "p50_latency_ms": percentile(lats, 0.50) if lats else float("inf"),
            "p95_latency_ms": percentile(lats, 0.95) if lats else float("inf"),
            "slots_per_delivery": inv_cons / max(1, delivered),
            "eff_rps": delivered / max(1e-9, meas_wall_s),
            "sla_goodput_rps": sla_150_ok / max(1e-9, meas_wall_s),
            "meas_wall_s": meas_wall_s,
        }
        shutil.copy2(shm_dir / "summary.json", save_dir / "summary.json")
        meta_p.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
        return metrics
    finally:
        shutil.rmtree(shm_dir, ignore_errors=True)


def run_exp1(paths: EvalPaths, seeds: list[int], smoke: bool = False) -> None:
    print(f"\n=== [EXP 1] Burst Resilience (pool_capacity=64, 20% post-bind retry, {len(seeds)} seeds) ===", flush=True)
    burst_sizes = [40] if smoke else [40, 60, 80, 100]
    policies = ["jit_nb4", "on_demand_nb4"] if smoke else ["strict_nb", "jit_nb1", "jit_nb2", "jit_nb4", "jit_nb8", "on_demand_nb4"]
    p_pre = 0.074
    p_retry = 0.20

    plans = {}
    for bs in burst_sizes:
        for sd in seeds:
            plans[(bs, sd)] = gen_fault_plan(
                PLANS_S5 / f"s5_burst_n{bs}_pb20_s{sd}.jsonl", bs, sd, p_pre, p_retry
            )

    jobs = []
    for bs in burst_sizes:
        for pol in policies:
            for sd in seeds:
                run_id = f"b{bs}__{pol}__s{sd}"
                save_dir = paths.raw_root / "s5_burst" / f"b{bs}" / run_id
                jobs.append((bs, pol, sd, save_dir, run_id, plans[(bs, sd)]))

    results: dict[tuple[int, str], list[dict]] = {(bs, pol): [] for bs in burst_sizes for pol in policies}

    def _exec(job):
        bs, pol, sd, save_dir, run_id, plan = job
        return bs, pol, run_runner_on_shm(
            paths=paths, save_dir=save_dir, run_id=run_id, policy=pol, fault_profile="s5_burst20",
            plan_path=plan, seed=sd, num_requests=bs, pool_capacity=64, batch_size=4,
            concurrency=24, refill_workers=16, deadline_ms=15000, arrival_rate_rps=120.0,
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        for done, (bs, pol, m) in enumerate(ex.map(_exec, jobs), start=1):
            results[(bs, pol)].append(m)
            if done % 15 == 0 or done == len(jobs):
                print(
                    f"  [EXP1 {done:3d}/{len(jobs)}] b={bs:3d} {pol:14s} "
                    f"hit={m['pool_hit_rate_pct']:5.1f}% sla={m['sla_pass_rate_pct']:5.1f}% p95={m['p95_latency_ms']:6.1f}ms",
                    flush=True,
                )

    rows = []
    for bs in burst_sizes:
        for pol in policies:
            grp = results[(bs, pol)]
            hit_mu, hit_sd = mean_std([g["pool_hit_rate_pct"] for g in grp])
            sla_mu, sla_sd = mean_std([g["sla_pass_rate_pct"] for g in grp])
            p95_mu, p95_sd = mean_std([g["p95_latency_ms"] for g in grp])
            mean_mu, _ = mean_std([g["mean_latency_ms"] for g in grp])
            sl_mu, _ = mean_std([g["slots_per_delivery"] for g in grp])
            rows.append({
                "burst_size": bs,
                "policy": pol,
                "policy_label": POLICY_LABELS[pol],
                "cap": POLICY_CAPS[pol],
                "post_bind_retry_rate": f"{p_retry:.2f}",
                "precheck_reject_rate": f"{p_pre:.3f}",
                "pool_capacity": 64,
                "n_seeds": len(grp),
                "pool_hit_rate_pct": f"{hit_mu:.2f}",
                "pool_hit_rate_std": f"{hit_sd:.2f}",
                "sla_pass_rate_pct": f"{sla_mu:.2f}",
                "sla_pass_rate_std": f"{sla_sd:.2f}",
                "p95_latency_ms": f"{p95_mu:.2f}",
                "p95_latency_std": f"{p95_sd:.2f}",
                "mean_latency_ms": f"{mean_mu:.2f}",
                "slots_per_delivery": f"{sl_mu:.4f}",
            })

    paths.out_dir.mkdir(parents=True, exist_ok=True)
    out_csv = paths.out_dir / "system_burst_resilience.csv"
    with out_csv.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print(f"[SAVED] {out_csv} ({len(rows)} rows)", flush=True)


def check_netem_capability() -> tuple[bool, str]:
    r = subprocess.run(["tc", "qdisc", "add", "dev", "lo", "root", "netem", "delay", "1ms"],
                       capture_output=True, text=True)
    if r.returncode == 0:
        subprocess.run(["tc", "qdisc", "del", "dev", "lo", "root"], capture_output=True)
        return True, "tc_qdisc_netem"
    return False, f"userspace_tcp_delay_proxy (tc netem unavailable: {r.stderr.strip()})"


def run_exp2(paths: EvalPaths, seeds: list[int], smoke: bool = False) -> None:
    print(f"\n=== [EXP 2] WAN RTT Latency Amplification ({len(seeds)} seeds x 60 reqs) ===", flush=True)
    has_netem, method_desc = check_netem_capability()
    print(f"  [WAN METHOD] has_cap_net_admin={has_netem} -> {method_desc}", flush=True)
    method_tag = "tc_netem" if has_netem else "userspace_tcp_delay_proxy"

    wan_bin = compile_cpp_driver(paths, "wan_proxy_bench.cpp", "wan_proxy_bench")
    rtts = [20] if smoke else [0, 20, 50, 100]
    policies = ["jit_nb4", "on_demand_nb4"] if smoke else ["jit_nb4", "jit_nb1", "strict_nb", "deferred", "on_demand_nb4"]

    jobs = []
    for rtt in rtts:
        for pol in policies:
            for sd in seeds:
                run_id = f"rtt{rtt}__{pol}__s{sd}"
                save_dir = paths.raw_root / "s5_wan" / f"rtt{rtt}" / run_id
                plan = PLANS_V4 / f"v4_nb10_n60_s{sd}.jsonl"
                jobs.append((rtt, pol, sd, save_dir, run_id, plan))

    def _exec(job):
        rtt, pol, sd, save_dir, run_id, plan = job
        meta_p = save_dir / "s5_wan_metrics.json"
        if meta_p.exists():
            return rtt, pol, json.loads(meta_p.read_text(encoding="utf-8"))
        save_dir.mkdir(parents=True, exist_ok=True)
        shm_dir = pathlib.Path(tempfile.mkdtemp(prefix=f"br_wan_{run_id}_", dir=paths.shm_base))
        try:
            r = subprocess.run([
                str(wan_bin),
                "--party-bin", str(paths.party_release),
                "--approver-bin", str(paths.approver),
                "--out-dir", str(shm_dir),
                "--run-id", run_id,
                "--policy", pol,
                "--fault-plan", str(plan),
                "--requests", "60",
                "--pool-capacity", "64",
                "--batch-size", "4",
                "--concurrency", "24",
                "--refill-workers", "16",
                "--seed", str(sd),
                "--arrival-rate-rps", "10.0",
                "--wan-rtt-ms", str(rtt),
            ], capture_output=True, text=True)
            if r.returncode != 0:
                raise RuntimeError(f"wan_proxy_bench failed {run_id}: {r.stderr}")
            lats = [float(row["e2e_latency_ms"]) for row in csv.DictReader((shm_dir / "wan_latencies.csv").open())]
            assert len(lats) == 60
            m = {
                "run_id": run_id,
                "wan_rtt_ms": rtt,
                "policy": pol,
                "seed": sd,
                "mean_e2e_latency_ms": statistics.mean(lats),
                "p95_e2e_latency_ms": percentile(lats, 0.95),
            }
            meta_p.write_text(json.dumps(m, indent=2), encoding="utf-8")
            return rtt, pol, m
        finally:
            shutil.rmtree(shm_dir, ignore_errors=True)

    results: dict[tuple[int, str], list[dict]] = {(rtt, pol): [] for rtt in rtts for pol in policies}
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        for done, (rtt, pol, m) in enumerate(ex.map(_exec, jobs), start=1):
            results[(rtt, pol)].append(m)
            if done % 10 == 0 or done == len(jobs):
                print(
                    f"  [EXP2 {done:3d}/{len(jobs)}] rtt={rtt:3d}ms {pol:14s} "
                    f"mean={m['mean_e2e_latency_ms']:6.1f}ms p95={m['p95_e2e_latency_ms']:6.1f}ms",
                    flush=True,
                )

    rows = []
    for rtt in rtts:
        od_grp = results[(rtt, "on_demand_nb4")]
        od_mean, _ = mean_std([g["mean_e2e_latency_ms"] for g in od_grp])
        od_p95, _ = mean_std([g["p95_e2e_latency_ms"] for g in od_grp])
        for pol in policies:
            grp = results[(rtt, pol)]
            m_mu, m_sd = mean_std([g["mean_e2e_latency_ms"] for g in grp])
            p_mu, p_sd = mean_std([g["p95_e2e_latency_ms"] for g in grp])
            rows.append({
                "wan_rtt_ms": rtt,
                "policy": pol,
                "policy_label": POLICY_LABELS[pol],
                "cap": POLICY_CAPS[pol],
                "post_bind_retry_rate": "0.10",
                "arrival_rate_rps": "10.0",
                "n_seeds": len(grp),
                "n_requests_per_seed": 60,
                "wan_injection_method": method_tag,
                "mean_e2e_latency_ms": f"{m_mu:.2f}",
                "mean_e2e_latency_std": f"{m_sd:.2f}",
                "p95_e2e_latency_ms": f"{p_mu:.2f}",
                "p95_e2e_latency_std": f"{p_sd:.2f}",
                "speedup_vs_ondemand_mean": f"{(od_mean / max(1e-6, m_mu)):.2f}",
                "speedup_vs_ondemand_p95": f"{(od_p95 / max(1e-6, p_mu)):.2f}",
            })

    paths.out_dir.mkdir(parents=True, exist_ok=True)
    out_csv = paths.out_dir / "system_wan_latency.csv"
    with out_csv.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print(f"[SAVED] {out_csv} ({len(rows)} rows)", flush=True)


def run_exp3(paths: EvalPaths, seeds: list[int], smoke: bool = False) -> None:
    print(f"\n=== [EXP 3] SLA-Constrained Max Goodput (P95 <= 150 ms, {len(seeds)} seeds) ===", flush=True)
    retry_rates = [0.20] if smoke else [0.00, 0.10, 0.20, 0.30]
    policies = ["jit_nb4", "on_demand_nb4"] if smoke else ["strict_nb", "jit_nb1", "jit_nb2", "jit_nb4", "deferred", "on_demand_nb4"]
    p_pre = 0.074
    sla_thresh = 150.0
    n_reqs = 80 if smoke else 500
    rps_grid = [8, 12] if smoke else list(range(4, 42, 2))

    plans = {}
    for rr in retry_rates:
        r_tag = f"pb{int(round(rr * 100)):02d}"
        for sd in seeds:
            plans[(rr, sd)] = gen_fault_plan(
                PLANS_S5 / f"s5_goodput_n{n_reqs}_{r_tag}_s{sd}.jsonl", n_reqs, sd, p_pre, rr
            )

    def eval_rate_single(rr: float, pol: str, rps: int, sd: int) -> dict:
        r_tag = f"pb{int(round(rr * 100)):02d}"
        run_id = f"{r_tag}__{pol}__rps{rps:02d}__s{sd}"
        save_dir = paths.raw_root / "s5_goodput" / r_tag / pol / f"rps{rps:02d}" / f"s{sd}"
        return run_runner_on_shm(
            paths=paths, save_dir=save_dir, run_id=run_id, policy=pol, fault_profile=f"s5_gp_{r_tag}",
            plan_path=plans[(rr, sd)], seed=sd, num_requests=n_reqs, pool_capacity=64,
            batch_size=4, concurrency=24, refill_workers=16, deadline_ms=15000,
            arrival_rate_rps=float(rps),
        )

    cache_nseed: dict[tuple[float, str, int], list[dict]] = {}

    def eval_rate_seeds(rr: float, pol: str, rps: int) -> list[dict]:
        key = (rr, pol, rps)
        if key in cache_nseed:
            return cache_nseed[key]
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(5, len(seeds))) as ex:
            res = list(ex.map(lambda sd: eval_rate_single(rr, pol, rps, sd), seeds))
        cache_nseed[key] = res
        return res

    rows = []
    for rr in retry_rates:
        od_res = eval_rate_seeds(rr, "on_demand_nb4", rps_grid[0])
        od_p95_mu, od_p95_sd = mean_std([g["p95_latency_ms"] for g in od_res])
        print(f"  [EXP3] retry={rr:.2f} on_demand_nb4 @ {rps_grid[0]} rps -> P95={od_p95_mu:.1f}ms => max_goodput=0.00 req/s", flush=True)

        for pol in policies:
            if pol == "on_demand_nb4":
                rows.append({
                    "post_bind_retry_rate": f"{rr:.2f}",
                    "early_cancel_baseline_rate": f"{p_pre:.3f}",
                    "policy": pol,
                    "policy_label": POLICY_LABELS[pol],
                    "cap": POLICY_CAPS[pol],
                    "sla_p95_threshold_ms": f"{sla_thresh:.1f}",
                    "n_seeds": len(seeds),
                    "offered_rps_at_max_goodput": 0,
                    "max_goodput_rps": "0.00",
                    "max_goodput_std": "0.00",
                    "p95_at_max_goodput_ms": f"{od_p95_mu:.2f}",
                    "p95_at_max_goodput_std": f"{od_p95_sd:.2f}",
                    "sla_pass_rate_pct": "0.00",
                    "slots_per_delivery": f"{statistics.mean([g['slots_per_delivery'] for g in od_res]):.4f}",
                })
                continue

            lo, hi = 0, len(rps_grid) - 1
            best_idx_s0 = -1
            while lo <= hi:
                mid = (lo + hi) // 2
                m0 = eval_rate_single(rr, pol, rps_grid[mid], seeds[0])
                if m0["p95_latency_ms"] <= sla_thresh:
                    best_idx_s0 = mid
                    lo = mid + 1
                else:
                    hi = mid - 1

            cand_idx = max(0, best_idx_s0)
            while True:
                grp = eval_rate_seeds(rr, pol, rps_grid[cand_idx])
                p95_mu, _ = mean_std([g["p95_latency_ms"] for g in grp])
                if p95_mu <= sla_thresh:
                    if cand_idx + 1 < len(rps_grid):
                        nxt_grp = eval_rate_seeds(rr, pol, rps_grid[cand_idx + 1])
                        nxt_p95, _ = mean_std([g["p95_latency_ms"] for g in nxt_grp])
                        if nxt_p95 <= sla_thresh:
                            cand_idx += 1
                            continue
                    break
                else:
                    if cand_idx == 0:
                        break
                    cand_idx -= 1

            best_grp = eval_rate_seeds(rr, pol, rps_grid[cand_idx])
            p95_mu, p95_sd = mean_std([g["p95_latency_ms"] for g in best_grp])
            if p95_mu <= sla_thresh:
                gp_mu, gp_sd = mean_std([g["sla_goodput_rps"] for g in best_grp])
                sla_mu, _ = mean_std([g["sla_pass_rate_pct"] for g in best_grp])
                off_rps = rps_grid[cand_idx]
            else:
                gp_mu, gp_sd, sla_mu, off_rps = 0.0, 0.0, 0.0, 0
            sl_mu, _ = mean_std([g["slots_per_delivery"] for g in best_grp])

            print(
                f"  [EXP3] retry={rr:.2f} {pol:14s} offered={off_rps:2d} rps -> "
                f"goodput={gp_mu:5.2f} req/s, P95={p95_mu:6.1f}ms, slots={sl_mu:.3f}",
                flush=True,
            )
            rows.append({
                "post_bind_retry_rate": f"{rr:.2f}",
                "early_cancel_baseline_rate": f"{p_pre:.3f}",
                "policy": pol,
                "policy_label": POLICY_LABELS[pol],
                "cap": POLICY_CAPS[pol],
                "sla_p95_threshold_ms": f"{sla_thresh:.1f}",
                "n_seeds": len(best_grp),
                "offered_rps_at_max_goodput": off_rps,
                "max_goodput_rps": f"{gp_mu:.2f}",
                "max_goodput_std": f"{gp_sd:.2f}",
                "p95_at_max_goodput_ms": f"{p95_mu:.2f}",
                "p95_at_max_goodput_std": f"{p95_sd:.2f}",
                "sla_pass_rate_pct": f"{sla_mu:.2f}",
                "slots_per_delivery": f"{sl_mu:.4f}",
            })

    paths.out_dir.mkdir(parents=True, exist_ok=True)
    out_csv = paths.out_dir / "system_sla_goodput.csv"
    with out_csv.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print(f"[SAVED] {out_csv} ({len(rows)} rows)", flush=True)


def run_exp4(paths: EvalPaths, seeds: list[int], smoke: bool = False) -> None:
    print(f"\n=== [EXP 4] Online Critical-Path CPU Breakdown ({len(seeds)} seeds) ===", flush=True)
    mb_bin = compile_cpp_driver(paths, "online_microbench.cpp", "online_microbench")
    caps = [4] if smoke else [1, 2, 4, 8]
    n_reqs = 40 if smoke else 200

    plans_slice: dict[int, pathlib.Path] = {}
    for sd in seeds:
        dst = PLANS_S5 / f"s5_critpath_n{n_reqs}_s{sd}.jsonl"
        if not dst.exists():
            dst.parent.mkdir(parents=True, exist_ok=True)
            src = PLANS_V4 / f"v4_crit32_n1000_s{sd}.jsonl"
            lines = []
            for line in src.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                rec = json.loads(line)
                idx = int(rec["request_id"].split("-")[1])
                if idx < n_reqs:
                    lines.append(line)
            dst.write_text("\n".join(lines) + "\n", encoding="utf-8")
        plans_slice[sd] = dst

    rows = []
    for b in caps:
        seed_metrics = []
        for sd in seeds:
            run_id = f"cp_b{b}_s{sd}"
            out_dir = paths.raw_root / "s5_critpath" / f"b{b}" / run_id
            req_csv = out_dir / "microbench_requests.csv"
            sum_json = out_dir / "microbench_summary.json"

            if not (req_csv.exists() and sum_json.exists()):
                out_dir.mkdir(parents=True, exist_ok=True)
                handoff_dir = pathlib.Path(tempfile.mkdtemp(prefix=f"br_cp_{run_id}_"))
                policy_file = handoff_dir / "approver_policy.conf"
                port_file = handoff_dir / "approver.port"
                pubkey_file = handoff_dir / "approver.pk"
                approver_log = handoff_dir / "approver.jsonl"
                sk_path = handoff_dir / "approver_sk.bin"
                auth_key_hex = secrets.token_hex(32)

                base_args = [
                    str(mb_bin),
                    "--party-bin", str(paths.party_release),
                    "--out-dir", str(out_dir),
                    "--run-id", run_id,
                    "--fault-plan", str(plans_slice[sd]),
                    "--requests", str(n_reqs),
                    "--cap", str(b),
                    "--pool-capacity", "64",
                    "--batch-size", "4",
                    "--concurrency", "24",
                    "--refill-workers", "16",
                    "--seed", str(sd),
                    "--arrival-rate-rps", "32.0",
                ]
                rexp = subprocess.run(base_args + ["--export-policy-only", str(policy_file)],
                                      capture_output=True, text=True)
                if rexp.returncode != 0:
                    raise RuntimeError(f"Policy export failed: {rexp.stderr}")

                approver_proc = None
                try:
                    env = os.environ.copy()
                    env["LD_LIBRARY_PATH"] = f"{paths.build_root / 'src/common'}:{env.get('LD_LIBRARY_PATH', '')}"
                    approver_proc = subprocess.Popen([
                        str(paths.approver),
                        "--key-file", str(sk_path),
                        "--pubkey-file", str(pubkey_file),
                        "--port-file", str(port_file),
                        "--policy-file", str(policy_file),
                        "--host", "127.0.0.1", "--port", "0",
                        "--auth-key", auth_key_hex,
                        "--approver-log", str(approver_log),
                    ], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)

                    for _ in range(100):
                        if port_file.exists() and pubkey_file.exists() and port_file.stat().st_size > 0 and pubkey_file.stat().st_size > 0:
                            break
                        if approver_proc.poll() is not None:
                            raise RuntimeError(f"Approver died: {approver_proc.stderr.read().decode()}")
                        time.sleep(0.05)

                    rm = subprocess.run(
                        base_args + [
                            "--external-approver-port-file", str(port_file),
                            "--external-approver-pubkey-file", str(pubkey_file),
                            "--external-approver-auth-key", auth_key_hex,
                        ],
                        capture_output=True, text=True,
                    )
                    if rm.returncode != 0:
                        raise RuntimeError(f"Microbench failed {run_id}: {rm.stdout}\n{rm.stderr}")
                finally:
                    if approver_proc is not None and approver_proc.poll() is None:
                        approver_proc.terminate()
                        try:
                            approver_proc.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            approver_proc.kill()
                    shutil.rmtree(handoff_dir, ignore_errors=True)

            s = json.loads(sum_json.read_text(encoding="utf-8"))
            recs = list(csv.DictReader(req_csv.open("r", encoding="utf-8")))
            assert len(recs) == n_reqs

            pp_cpu = float(s["preproc_cpu_per_slot_ms"])
            base_sign = statistics.mean(
                (int(r["approver_cpu_ns"]) + int(r["h_complete_sign_crypto_cpu_ns"])
                 + int(r["c_complete_sign_crypto_cpu_ns"]) + int(r["coord_agg_verify_wall_ns"])) / 1e6
                for r in recs
            )
            rerand = statistics.mean(int(r["h_bind_crypto_cpu_ns"]) / 1e6 for r in recs)
            sqlite_wal = statistics.mean(
                (int(r["h_bind_state_cpu_ns"]) + int(r["clean_abort_state_cpu_ns"])
                 + int(r["h_complete_state_cpu_ns"]) + int(r["c_complete_state_cpu_ns"])) / 1e6
                for r in recs
            )
            tot = base_sign + rerand + sqlite_wal
            seed_metrics.append({
                "offline_preproc_ms": pp_cpu,
                "online_base_sign_ms": base_sign,
                "online_rerand_ms": rerand,
                "online_sqlite_wal_ms": sqlite_wal,
                "online_total_ms": tot,
            })

        off_mu, off_sd = mean_std([m["offline_preproc_ms"] for m in seed_metrics])
        base_mu, _ = mean_std([m["online_base_sign_ms"] for m in seed_metrics])
        rer_mu, _ = mean_std([m["online_rerand_ms"] for m in seed_metrics])
        wal_mu, _ = mean_std([m["online_sqlite_wal_ms"] for m in seed_metrics])
        tot_mu, tot_sd = mean_std([m["online_total_ms"] for m in seed_metrics])
        pct = (tot_mu / off_mu) * 100.0 if off_mu > 0 else 0.0

        print(
            f"  [EXP4] b={b}: offline={off_mu:.2f}ms | base={base_mu:.3f}ms rerand={rer_mu:.3f}ms "
            f"wal={wal_mu:.3f}ms => online_total={tot_mu:.3f}ms ({pct:.2f}%)",
            flush=True,
        )
        rows.append({
            "cap_b": b,
            "policy_label": f"JIT-NB (b={b})",
            "n_seeds": len(seed_metrics),
            "requests_per_seed": n_reqs,
            "total_signing_calls": len(seed_metrics) * n_reqs,
            "offline_preproc_ms": f"{off_mu:.3f}",
            "offline_preproc_std": f"{off_sd:.3f}",
            "online_base_sign_ms": f"{base_mu:.4f}",
            "online_rerand_ms": f"{rer_mu:.4f}",
            "online_sqlite_wal_ms": f"{wal_mu:.4f}",
            "online_total_ms": f"{tot_mu:.4f}",
            "online_total_std": f"{tot_sd:.4f}",
            "online_pct_of_offline": f"{pct:.2f}",
        })

    paths.out_dir.mkdir(parents=True, exist_ok=True)
    out_csv = paths.out_dir / "system_critical_path_breakdown.csv"
    with out_csv.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print(f"[SAVED] {out_csv} ({len(rows)} rows)", flush=True)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--phase", choices=["exp1", "exp2", "exp3", "exp4", "all"], default="all")
    ap.add_argument("--build-dir", type=pathlib.Path, default=BR_MPC_SRC / "build",
                    help="CMake build directory for prototype/mpc-lib")
    ap.add_argument("--out-dir", type=pathlib.Path, default=PROTO_DIR / "data",
                    help="Output directory for CSV results (default: prototype/data)")
    ap.add_argument("--work-dir", type=pathlib.Path, default=PROTO_DIR / ".eval_tmp",
                    help="Scratch directory for intermediate run records")
    ap.add_argument("--seeds", type=int, default=5, help="Number of seeds to run (1..5, default: 5)")
    ap.add_argument("--smoke", action="store_true", help="Run minimal 1-seed smoke verification")
    args = ap.parse_args()

    n_seeds = 1 if args.smoke else max(1, min(len(ALL_SEEDS), args.seeds))
    seeds = ALL_SEEDS[:n_seeds]
    paths = EvalPaths(args.build_dir.resolve(), args.out_dir.resolve(), args.work_dir.resolve())

    t0 = time.monotonic()
    if args.phase in ("exp1", "all"):
        run_exp1(paths, seeds, smoke=args.smoke)
    if args.phase in ("exp2", "all"):
        run_exp2(paths, seeds, smoke=args.smoke)
    if args.phase in ("exp4", "all"):
        run_exp4(paths, seeds, smoke=args.smoke)
    if args.phase in ("exp3", "all"):
        run_exp3(paths, seeds, smoke=args.smoke)
    print(f"\nSYSTEM_EVAL_{args.phase.upper()}_OK elapsed={time.monotonic()-t0:.1f}s", flush=True)


if __name__ == "__main__":
    main()
