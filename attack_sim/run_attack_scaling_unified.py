#!/usr/bin/env python3
"""
Unified Full-Grid Three-List Matching Attack in Ideal Experiment R.

Grid:
  - Curves: E1_Fp293_q311, E2_Fp313_q293, E3_Fp16001_q15907
  - Binding caps b: [1, 2, 4, 8, 16, 32, 64, uncapped] (8 levels)
  - ExpA2_fixed_T (24 configs, default 2,000 trials/config):
      E1 (T <= 36), E2 (T <= 36), E3 (T <= 120) x 8 b levels
  - ExpB_scaling (192 configs, default 2,000 trials/config):
      E3 x 8 b levels x 24 unified T_budget targets

Output:
  data/attack_probability_results_unified.csv (216 rows)
"""
from __future__ import annotations

import sys
sys.dont_write_bytecode = True

import argparse
import csv
import multiprocessing as mp
import os
import pathlib
import time

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
ROOT_DIR = SCRIPT_DIR.parent
sys.path.insert(0, str(SCRIPT_DIR))
sys.path.insert(0, str(ROOT_DIR / "bounds"))

from run_task3_attack_scaling import (
    verify_curve_instance,
    run_cell,
    max_a_for_fixed_T,
)

B_GRID: list[int | None] = [1, 2, 4, 8, 16, 32, 64, None]
EXP_B_T_GRID: list[int] = [
    15, 22, 30, 38, 46, 55, 65, 75,
    88, 102, 118, 135, 155, 180, 210, 240,
    275, 315, 360, 410, 465, 525, 585, 650,
]
DEFAULT_TRIALS = 2000
SEED_BASE = 2026120900

_WORKER_MODELS: dict[str, object] = {}


def _init_worker() -> None:
    import contextlib
    import io
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        _WORKER_MODELS["E1_Fp293_q311"] = verify_curve_instance(
            "E1_Fp293_q311", p=293, A=1, B=4, expected_q=311, expected_kappa=2
        )
        _WORKER_MODELS["E2_Fp313_q293"] = verify_curve_instance(
            "E2_Fp313_q293", p=313, A=2, B=2, expected_q=293, expected_kappa=4
        )
        _WORKER_MODELS["E3_Fp16001_q15907"] = verify_curve_instance(
            "E3_Fp16001_q15907", p=16001, A=2, B=1, expected_q=15907, expected_kappa=4
        )


def _run_task(task: tuple) -> tuple[int, dict]:
    idx, exp_group, curve_name, strategy_label, b, a, d_a, tp, tn, ts, tg, th, n_trials, seed = task
    model = _WORKER_MODELS[curve_name]
    prob_row, _ = run_cell(
        exp_group=exp_group,
        model=model,
        env_name="Real_R",
        strategy_label=strategy_label,
        b=b,
        a=a,
        d_a=d_a,
        tp=tp,
        tn=tn,
        ts=ts,
        tg=tg,
        th=th,
        n_trials=n_trials,
        seed=seed,
        mode="three_list",
    )
    return idx, prob_row


def build_tasks(n_trials: int) -> list[tuple]:
    tasks: list[tuple] = []
    idx = 0

    for curve_name, t_fix in [
        ("E1_Fp293_q311", 36),
        ("E2_Fp313_q293", 36),
        ("E3_Fp16001_q15907", 120),
    ]:
        for b in B_GRID:
            a, d_a = max_a_for_fixed_T(t_fix, b)
            cost = 1 + d_a + 1 + (a - 1) + a
            assert cost <= t_fix, f"{curve_name} b={b} cost={cost} > {t_fix}"
            idx += 1
            tasks.append((
                idx - 1,
                "ExpA2_fixed_T",
                curve_name,
                f"three_list_fixedT{t_fix}_a{a}",
                b,
                a,
                d_a,
                1, d_a, 1, a - 1, a,
                n_trials,
                SEED_BASE + idx,
            ))

    for b in B_GRID:
        for t_fix in EXP_B_T_GRID:
            a, d_a = max_a_for_fixed_T(t_fix, b)
            cost = 1 + d_a + 1 + (a - 1) + a
            assert cost <= t_fix, f"E3 b={b} T={t_fix} cost={cost} > {t_fix}"
            idx += 1
            tasks.append((
                idx - 1,
                "ExpB_scaling",
                "E3_Fp16001_q15907",
                f"scaling_T{t_fix}_a{a}",
                b,
                a,
                d_a,
                1, d_a, 1, a - 1, a,
                n_trials,
                SEED_BASE + idx,
            ))

    assert len(tasks) == 24 + 192 == 216
    return tasks


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--trials", type=int, default=DEFAULT_TRIALS, help="Trials per configuration (default: 2000)")
    ap.add_argument(
        "--out",
        type=pathlib.Path,
        default=SCRIPT_DIR / "data/attack_probability_results_unified.csv",
        help="Output CSV path",
    )
    ap.add_argument("--workers", type=int, default=0, help="Worker process count (0=auto)")
    args = ap.parse_args()

    t0 = time.time()
    verify_curve_instance("E1_Fp293_q311", p=293, A=1, B=4, expected_q=311, expected_kappa=2)
    verify_curve_instance("E2_Fp313_q293", p=313, A=2, B=2, expected_q=293, expected_kappa=4)
    verify_curve_instance("E3_Fp16001_q15907", p=16001, A=2, B=1, expected_q=15907, expected_kappa=4)

    tasks = build_tasks(args.trials)
    n_workers = args.workers if args.workers > 0 else min(96, os.cpu_count() or 16, len(tasks))
    print(
        f"[ATTACK_SIM] Launching {len(tasks)} configurations ({args.trials} trials each = "
        f"{len(tasks) * args.trials:,} trials) across {n_workers} workers...",
        flush=True,
    )

    results: list[dict | None] = [None] * len(tasks)
    with mp.Pool(processes=n_workers, initializer=_init_worker) as pool:
        for done_cnt, (idx, pr) in enumerate(pool.imap_unordered(_run_task, tasks, chunksize=1), start=1):
            results[idx] = pr
            if done_cnt % 24 == 0 or done_cnt == len(tasks) or pr["exp_group"] == "ExpA2_fixed_T":
                print(
                    f"  [{done_cnt:3d}/{len(tasks)}] [{pr['exp_group']:13s}] {pr['curve']:17s} "
                    f"b={pr['b']:8s} a={pr['list_size_a']:3d} T={pr['T_budget']:3d} T/L={pr['T_over_L_qb']:6s} "
                    f"wins={pr['wins']:4d}/{pr['N_trials']} ({pr['obs_rate']}) "
                    f"CI=[{pr['cp_ci95_lo']},{pr['cp_ci95_hi']}]",
                    flush=True,
                )

    rows = [r for r in results if r is not None]
    assert len(rows) == 216

    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    viols = sum(1 for r in rows if r["ci_lo_exceeds_bound"] == "True")
    nt_cnt = sum(1 for r in rows if r["nontrivial_U5D_lt_1"] == "True")
    elapsed = time.time() - t0
    print(f"\n[SAVED] {args.out} ({len(rows)} rows)")
    print(f"ATTACK_SCALING_OK total_cells={len(rows)} nontrivial_U5D_lt1={nt_cnt} ci_exceed_bound={viols} elapsed={elapsed:.2f}s")


if __name__ == "__main__":
    main()
