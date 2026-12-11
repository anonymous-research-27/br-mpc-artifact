#!/usr/bin/env python3
"""
Task 3 (Phase 4 Revised): Validate Three-List Bounded-Retry Attack Trends & Query Scaling
Strictly on E1 (q=311), E2 (q=293), and E3 (q=15907). NO Bellman recursion.
Outputs:
  - tables/attack_probability_results.csv
  - tables/attack_query_breakdown.csv
"""
from __future__ import annotations

import csv
import math
import pathlib
import random
import sys
from fractions import Fraction

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))
sys.path.insert(0, str(SCRIPT_DIR.parent / "bounds"))

from exact_bounds import params_5d, bound_new_5d, bound_new_poly, bound_new_c22
from ideal_sim_core import CurveModel, RealTape, RealExperiment, SymbolicExperiment, _modinv


def clopper_pearson_95(k: int, n: int) -> tuple[float, float]:
    """Exact two-sided 95% Clopper-Pearson binomial CI using pure log-space Beta CDF."""
    if n <= 0:
        return (0.0, 1.0)
    alpha = 0.05

    def binom_sf(p: float, k_min: int) -> float:
        # P(X >= k_min) for X ~ Bin(n, p)
        if p <= 0.0:
            return 1.0 if k_min <= 0 else 0.0
        if p >= 1.0:
            return 1.0 if k_min <= n else 0.0
        lp = math.log(p)
        lq = math.log(1.0 - p)
        ln_fact_n = math.lgamma(n + 1)
        tot = 0.0
        for i in range(k_min, n + 1):
            log_pmf = ln_fact_n - math.lgamma(i + 1) - math.lgamma(n - i + 1) + i * lp + (n - i) * lq
            tot += math.exp(log_pmf)
        return min(1.0, tot)

    def binom_cdf(p: float, k_max: int) -> float:
        if p <= 0.0:
            return 1.0
        if p >= 1.0:
            return 1.0 if k_max >= n else 0.0
        lp = math.log(p)
        lq = math.log(1.0 - p)
        ln_fact_n = math.lgamma(n + 1)
        tot = 0.0
        for i in range(0, k_max + 1):
            log_pmf = ln_fact_n - math.lgamma(i + 1) - math.lgamma(n - i + 1) + i * lp + (n - i) * lq
            tot += math.exp(log_pmf)
        return min(1.0, tot)

    if k == 0:
        lo = 0.0
    else:
        a, b = 0.0, k / n
        for _ in range(60):
            m = 0.5 * (a + b)
            if binom_sf(m, k) < alpha / 2.0:
                a = m
            else:
                b = m
        lo = a

    if k == n:
        hi = 1.0
    else:
        a, b = k / n, 1.0
        for _ in range(60):
            m = 0.5 * (a + b)
            if binom_cdf(m, k) < alpha / 2.0:
                b = m
            else:
                a = m
        hi = b
    return (lo, hi)


def verify_curve_instance(name: str, p: int, A: int, B: int, expected_q: int, expected_kappa: int) -> CurveModel:
    """Independently verify non-singularity, prime order q, coordinate encoding, and exact fiber."""
    disc = (-16 * (4 * (A ** 3) + 27 * (B ** 2))) % p
    assert disc != 0, f"{name} is singular!"
    cm = CurveModel.make_weierstrass(p=p, a=A, b=B)
    cm.name = name
    assert cm.q == expected_q, f"{name}: expected q={expected_q}, got {cm.q}"
    # Verify primality of q
    for d in range(2, int(math.isqrt(cm.q)) + 1):
        assert cm.q % d != 0, f"{name}: q={cm.q} not prime"
    # Verify signed x-coordinate symmetry chi(-P) == chi(P) and exact fiber size
    fiber_counts: dict[int, int] = {}
    for pt_idx in range(1, cm.q):
        neg_idx = cm.neg(pt_idx)
        assert cm.chi(pt_idx) == cm.chi(neg_idx), f"{name}: chi(-P) != chi(P) at {pt_idx}"
        r = cm.chi(pt_idx)
        fiber_counts[r] = fiber_counts.get(r, 0) + 1
    k_star = max(fiber_counts.values())
    k_plus = max(v for r, v in fiber_counts.items() if r != 0)
    assert k_star == expected_kappa, f"{name}: expected kappa*={expected_kappa}, got {k_star}"
    assert cm.kappa_star == k_star and cm.kappa_plus == k_plus
    print(f"[CURVE VERIFIED] {name}: F_{p}, y^2=x^3+{A}x+{B}, disc={disc}!=0, "
          f"prime q={cm.q}, q^(1/3)={cm.q**(1/3):.3f}, sqrt(q)={math.sqrt(cm.q):.3f}, "
          f"kappa*={k_star}, kappa+={k_plus}")
    return cm


def thm3_5d_unclipped_and_clipped(q: int, kappa_star: int, b: int | None,
                                  tp: int, tn: int, ts: int, tg: int, th: int) -> tuple[Fraction, Fraction]:
    """Compute exact unclipped rational value AND clipped min(1, ...) of Theorem 3 Eq. (24)."""
    comps = params_5d(b, tp, tn, ts, tg, th, kappa_star=kappa_star)
    unclipped = Fraction(comps["J"], q) + Fraction(comps["P_Sigma"] + comps["P_dist"], q - 1)
    clipped = bound_new_5d(b, tp, tn, ts, tg, th, q=q, kappa_star=kappa_star)
    assert min(Fraction(1), unclipped) == clipped
    return unclipped, clipped


def sample_real_tape(model: CurveModel, rng: random.Random, n_p: int, n_n: int, n_h: int) -> RealTape:
    q = model.q
    e_tbl, d_tbl = model.sample_signed_permutation(rng)
    return RealTape(
        x=rng.randrange(1, q),
        e_tbl=e_tbl,
        d_tbl=d_tbl,
        k_tape=[rng.randrange(1, q) for _ in range(n_p)],
        mu_tape=[rng.randrange(1, q) for _ in range(n_n)],
        h_tape=[rng.randrange(0, q) for _ in range(n_h)],
    )


def execute_three_list_trial(exp, model: CurveModel, a: int, d_a: int, count_all_matches: bool = True) -> dict:
    """
    Execute §10.2 Three-List Matching Attack strictly through oracle interfaces P/N/S/G/H.
    Records exact per-oracle submissions, actual new/cached/rejected N, actual 3-list matches,
    and whether finish() verified a valid forgery.
    """
    q = model.q
    cnts = {"P": 0, "N": 0, "S": 0, "G": 0, "H": 0}
    n_new = 0
    n_cached = 0
    n_rej = 0
    s_acc = 0
    s_rej = 0
    h_final_extra = 0
    matches_found = 0

    def pack(win: bool, aborted: bool) -> dict:
        c = dict(exp.counts) if hasattr(exp, "counts") else dict(cnts)
        nc = exp.n_call if hasattr(exp, "n_call") else sum(cnts.values())
        return {
            "win": win, "aborted": aborted,
            "matches": matches_found, "n_new": n_new, "n_cached": n_cached, "n_rej": n_rej,
            "s_acc": s_acc, "s_rej": s_rej, "h_final_extra": h_final_extra,
            "counts": c, "n_call": nc,
        }

    R = exp.query_P(); cnts["P"] += 1
    if R is None or getattr(exp, "aborted", False):
        return pack(False, getattr(exp, "aborted", False))

    # Build F = {chi(gamma * R) : 1 <= gamma <= a, chi != 0} using a-1 G calls
    F_map: dict[int, int] = {}
    cur = R
    r1 = model.chi(cur)
    if r1 != 0:
        F_map[r1] = 1
    for gamma in range(2, a + 1):
        cur = exp.query_G(cur, R); cnts["G"] += 1
        if cur is None or getattr(exp, "aborted", False):
            return pack(False, getattr(exp, "aborted", False))
        fv = model.chi(cur)
        if fv != 0 and fv not in F_map:
            F_map[fv] = gamma

    # Query d_a distinct bindings on m = 1
    binds: list[tuple[int, int, int]] = []
    for idx in range(d_a):
        res = exp.query_N(R, 1, idx); cnts["N"] += 1
        if getattr(exp, "aborted", False):
            return pack(False, True)
        if not isinstance(res, tuple):
            n_rej += 1
            continue
        n_new += 1
        Y, mu = res
        r_i = model.chi(Y)
        binds.append((idx, mu, r_i))

    # Query a distinct hashes and find 3-list matches (gamma, i, j)
    chosen = None
    for j in range(a):
        w = f"m_{j}"
        h = exp.query_H(w); cnts["H"] += 1
        if h is None or getattr(exp, "aborted", False):
            return pack(False, getattr(exp, "aborted", False))
        if h == 1:
            continue
        for idx, mu, r_i in binds:
            if r_i == 0:
                continue
            target_r = (h * r_i) % q
            if target_r in F_map:
                gamma = F_map[target_r]
                matches_found += 1
                if chosen is None:
                    chosen = (idx, mu, r_i, w, h, gamma, target_r)
                    if not count_all_matches:
                        break
        if chosen is not None and not count_all_matches:
            break

    if chosen is None:
        return pack(False, False)

    idx, mu, r_i, w, h, gamma, target_r = chosen
    sres = exp.query_S(R, 1, idx); cnts["S"] += 1
    if getattr(exp, "aborted", False):
        return pack(False, True)
    if not isinstance(sres, tuple):
        s_rej += 1
        return pack(False, False)
    r_sig, s_sig = sres
    s_acc += 1
    # Forge signature on w: f = target_r = (h * r_i) mod q, sigma = (h * mu * s_sig * gamma^-1) mod q
    sigma = (h * mu * s_sig * _modinv(gamma, q)) % q
    # w was already queried to H, so finish(w, ...) does NOT trigger an unqueried final H eval
    win = exp.finish(w, target_r, sigma)
    return pack(win, getattr(exp, "aborted", False))


def _best_nonzero_fiber_f(model: CurveModel) -> int:
    counts: dict[int, int] = {}
    for pid in range(1, model.q):
        c = model.chi(pid)
        if c != 0:
            counts[c] = counts.get(c, 0) + 1
    return max(counts.items(), key=lambda kv: kv[1])[0]


def execute_zero_query_trial(exp, model: CurveModel) -> dict:
    """Zero-query strategy: output w='zero_q' (1 uncharged final H eval), f=argmax nonzero fiber, sigma=1."""
    f = _best_nonzero_fiber_f(model)
    win = exp.finish("zero_q_unqueried", f, 1)
    return {
        "win": win, "aborted": False, "matches": 0,
        "n_new": 0, "n_cached": 0, "n_rej": 0, "s_acc": 0, "s_rej": 0,
        "h_final_extra": 1, "counts": dict(exp.counts), "n_call": exp.n_call,
    }


def execute_th0_pns_trial(exp, model: CurveModel) -> dict:
    """TH=0 strategy with P/N/S calls: obtains 1 signature on m=1, then guesses forgery on unqueried w."""
    R = exp.query_P()
    res = exp.query_N(R, 1, 0)
    s_acc, s_rej, n_new, n_rej = 0, 0, 0, 0
    if isinstance(res, tuple):
        n_new = 1
        sres = exp.query_S(R, 1, 0)
        if isinstance(sres, tuple):
            s_acc = 1
        else:
            s_rej = 1
    else:
        n_rej = 1
    f = _best_nonzero_fiber_f(model)
    win = exp.finish("th0_unqueried", f, 1)
    return {
        "win": win, "aborted": False, "matches": 0,
        "n_new": n_new, "n_cached": 0, "n_rej": n_rej, "s_acc": s_acc, "s_rej": s_rej,
        "h_final_extra": 1, "counts": dict(exp.counts), "n_call": exp.n_call,
    }


def run_cell(
    exp_group: str,
    model: CurveModel,
    env_name: str,
    strategy_label: str,
    b: int | None,
    a: int,
    d_a: int,
    tp: int, tn: int, ts: int, tg: int, th: int,
    n_trials: int,
    seed: int,
    mode: str = "three_list",
) -> tuple[dict, dict]:
    rng = random.Random(seed)
    q = model.q
    t_budget = tp + tn + ts + tg + th
    b_eff = a if b is None else min(b, a)
    L_qb = max(q ** (1.0 / 3.0), math.sqrt(q / (q if b is None else b)))
    exp_matches = (a * a * b_eff) / q if mode == "three_list" else 0.0

    wins = 0
    aborts = 0
    sum_matches = 0
    sum_p = sum_n_new = sum_n_cached = sum_n_rej = sum_s_acc = sum_s_rej = 0
    sum_g = sum_h_exp = sum_h_fin = sum_tot = 0

    for _ in range(n_trials):
        if env_name == "Real_R":
            tape = sample_real_tape(model, rng, n_p=max(tp, 1), n_n=max(tn, 1), n_h=max(th + 1, 2))
            exp = RealExperiment(model, b, tape, budget_5d=(tp, tn, ts, tg, th), budget_total=t_budget)
        else:
            exp = SymbolicExperiment(model, b, rng)

        if mode == "three_list":
            r = execute_three_list_trial(exp, model, a=a, d_a=d_a, count_all_matches=True)
        elif mode == "zero_query":
            r = execute_zero_query_trial(exp, model)
        elif mode == "th0_pns":
            r = execute_th0_pns_trial(exp, model)
        else:
            raise ValueError(mode)

        if r["win"]:
            wins += 1
        if r["aborted"]:
            aborts += 1
        sum_matches += r["matches"]
        sum_p += r["counts"]["P"]
        sum_n_new += r["n_new"]
        sum_n_cached += r["n_cached"]
        sum_n_rej += r["n_rej"]
        sum_s_acc += r["s_acc"]
        sum_s_rej += r["s_rej"]
        sum_g += r["counts"]["G"]
        sum_h_exp += r["counts"]["H"]
        sum_h_fin += r["h_final_extra"]
        sum_tot += r["n_call"]

    obs_rate = wins / n_trials
    ci_lo, ci_hi = clopper_pearson_95(wins, n_trials)
    u5d_unclip, u5d_clip = thm3_5d_unclipped_and_clipped(q, model.kappa_star, b, tp, tn, ts, tg, th)
    u4_poly = bound_new_poly(b, t_budget, q=q)
    u4_c22 = bound_new_c22(b, t_budget, q=q)
    eq7_exact = f"{float(Fraction(model.kappa_plus, q)):.6f}" if th == 0 else "NA"

    # A statistical observation above u5d_clip would require investigation (check CI lower bound vs u5d_clip)
    ci_exceeds_bound = ci_lo > float(u5d_clip)
    if th == 0:
        ci_exceeds_bound = ci_lo > float(Fraction(model.kappa_plus, q))

    b_str = "uncapped" if b is None else str(b)
    prob_row = {
        "exp_group": exp_group,
        "curve": model.name,
        "q": q,
        "kappa_star": model.kappa_star,
        "kappa_plus": model.kappa_plus,
        "env": env_name,
        "strategy": strategy_label,
        "b": b_str,
        "list_size_a": a,
        "d_a_binds_requested": d_a,
        "TP_budget": tp,
        "TN_budget": tn,
        "TS_budget": ts,
        "TG_budget": tg,
        "TH_budget": th,
        "T_budget": t_budget,
        "L_qb": f"{L_qb:.4f}",
        "T_over_L_qb": f"{(t_budget / L_qb):.4f}",
        "expected_matches_a2minba_q": f"{exp_matches:.4f}",
        "mean_observed_matches": f"{(sum_matches / n_trials):.4f}",
        "N_trials": n_trials,
        "seed": seed,
        "wins": wins,
        "obs_rate": f"{obs_rate:.6f}",
        "cp_ci95_lo": f"{ci_lo:.6f}",
        "cp_ci95_hi": f"{ci_hi:.6f}",
        "avg_queries_submitted": f"{(sum_tot / n_trials):.2f}",
        "symbolic_aborts": aborts,
        "thm3_5d_unclipped": f"{float(u5d_unclip):.6f}",
        "thm3_5d_clipped": f"{float(u5d_clip):.6f}",
        "nontrivial_U5D_lt_1": str(u5d_clip < 1),
        "thm4_poly_upper": f"{float(u4_poly):.6f}",
        "thm4_c22_upper": f"{float(u4_c22):.6f}",
        "eq7_exact_th0": eq7_exact,
        "ci_lo_exceeds_bound": str(ci_exceeds_bound),
        "note": "Specified test strategy in ideal EC-GGM+ROM (NOT optimal adversary; finite-group consistency check only)",
    }

    brk_row = {
        "exp_group": exp_group,
        "curve": model.name,
        "q": q,
        "env": env_name,
        "strategy": strategy_label,
        "b": b_str,
        "list_size_a": a,
        "T_budget": t_budget,
        "N_trials": n_trials,
        "mean_P_submitted": f"{(sum_p / n_trials):.3f}",
        "mean_N_new": f"{(sum_n_new / n_trials):.3f}",
        "mean_N_cached": f"{(sum_n_cached / n_trials):.3f}",
        "mean_N_rejected": f"{(sum_n_rej / n_trials):.3f}",
        "mean_S_accepted": f"{(sum_s_acc / n_trials):.3f}",
        "mean_S_rejected": f"{(sum_s_rej / n_trials):.3f}",
        "mean_G_submitted": f"{(sum_g / n_trials):.3f}",
        "mean_H_explicit": f"{(sum_h_exp / n_trials):.3f}",
        "mean_H_final_uncharged": f"{(sum_h_fin / n_trials):.3f}",
        "mean_total_submitted": f"{(sum_tot / n_trials):.3f}",
        "mean_three_list_matches": f"{(sum_matches / n_trials):.4f}",
        "expected_matches_a2minba_q": f"{exp_matches:.4f}",
        "wins": wins,
        "obs_rate": f"{obs_rate:.6f}",
    }
    return prob_row, brk_row


def max_a_for_fixed_T(T: int, b: int | None) -> tuple[int, int]:
    """Choose largest list size a such that 1 (P) + min(b,a) (N) + 1 (S) + (a-1) (G) + a (H) <= T."""
    best_a = 1
    best_d = 1
    for a in range(1, T):
        d = a if b is None else min(b, a)
        cost = 1 + d + 1 + (a - 1) + a
        if cost <= T:
            best_a = a
            best_d = d
    return best_a, best_d


def main():
    out_tables = pathlib.Path(sys.argv[1])
    out_tables.mkdir(parents=True, exist_ok=True)

    # 1. Verify all 3 curves independently
    E1 = verify_curve_instance("E1_Fp293_q311", p=293, A=1, B=4, expected_q=311, expected_kappa=2)
    E2 = verify_curve_instance("E2_Fp313_q293", p=313, A=2, B=2, expected_q=293, expected_kappa=4)
    E3 = verify_curve_instance("E3_Fp16001_q15907", p=16001, A=2, B=1, expected_q=15907, expected_kappa=4)

    prob_rows: list[dict] = []
    brk_rows: list[dict] = []
    seed_cur = 2026124001

    def add_cell(*args, **kwargs):
        nonlocal seed_cur
        seed_cur += 1
        pr, br = run_cell(*args, seed=seed_cur, **kwargs)
        prob_rows.append(pr)
        brk_rows.append(br)
        print(
            f"  [{pr['exp_group']:14s}] {pr['curve']:17s} {pr['env']:10s} b={pr['b']:8s} "
            f"a={pr['list_size_a']:3d} T={pr['T_budget']:3d} T/L={pr['T_over_L_qb']:6s} "
            f"matches={pr['mean_observed_matches']:6s}(exp {pr['expected_matches_a2minba_q']:6s}) "
            f"wins={pr['wins']:4d}/{pr['N_trials']} ({pr['obs_rate']}) "
            f"CI=[{pr['cp_ci95_lo']},{pr['cp_ci95_hi']}] U5D={pr['thm3_5d_clipped']}"
        )

    # --- EXP A1: Fixed list size a=12 across b in {1,2,4,8,16,uncapped} on E1, E2, E3 (with Symbolic_S cross-check) ---
    print("\n=== EXP A1: Fixed list size a=12 (actual T varies with TN=min(b,a); explicitly broken down) ===")
    for model, n_tr in [(E1, 2000), (E2, 2000), (E3, 1000)]:
        a = 12
        for b in [1, 2, 4, 8, 16, None]:
            d_a = a if b is None else min(b, a)
            for env in ["Real_R", "Symbolic_S"]:
                add_cell("ExpA1_fixed_a", model, env, f"three_list_a{a}", b, a, d_a,
                         1, d_a, 1, a - 1, a, n_tr)

    # --- EXP A2: Strictly fixed total query budget T across ALL b in {1,2,4,8,16,uncapped} ---
    print("\n=== EXP A2: Strictly fixed total query budget T (E1/E2: T=36; E3: T=120) ===")
    for model, T_fix, n_tr in [(E1, 36, 2000), (E2, 36, 2000), (E3, 120, 1000)]:
        for b in [1, 2, 4, 8, 16, None]:
            a, d_a = max_a_for_fixed_T(T_fix, b)
            cost = 1 + d_a + 1 + (a - 1) + a
            assert cost <= T_fix
            add_cell("ExpA2_fixed_T", model, "Real_R", f"three_list_fixedT{T_fix}_a{a}", b, a, d_a,
                     1, d_a, 1, a - 1, a, n_tr)

    # --- EXP B: Query Complexity Scaling T / L(q, b) on E3 (q=15907) and E1 (q=311) ---
    print("\n=== EXP B: Query Scaling around L(q,b) = max(q^(1/3), sqrt(q/b)) ===")
    # On E3 (q=15907): q^(1/3)=25.15, sqrt(q)=126.12 -> clear 5x separation between sqrt(q/b) and q^(1/3)!
    e3_a_grid = {
        1:    [20, 40, 60, 80, 105, 130, 160],
        2:    [16, 30, 45, 65, 85, 110],
        4:    [12, 22, 34, 48, 64, 80],
        8:    [10, 18, 28, 38, 50, 62],
        16:   [10, 16, 24, 32, 42, 52],
        None: [10, 16, 22, 28, 36, 46],
    }
    for b, a_list in e3_a_grid.items():
        for a in a_list:
            d_a = a if b is None else min(b, a)
            add_cell("ExpB_scaling", E3, "Real_R", f"scaling_a{a}", b, a, d_a,
                     1, d_a, 1, a - 1, a, 1000)

    # Also compact scaling sweep on E1 (q=311)
    e1_a_grid = {
        1:    [6, 10, 14, 18, 24],
        4:    [4, 7, 10, 14, 18],
        None: [4, 6, 8, 10, 13],
    }
    for b, a_list in e1_a_grid.items():
        for a in a_list:
            d_a = a if b is None else min(b, a)
            add_cell("ExpB_scaling", E1, "Real_R", f"scaling_a{a}", b, a, d_a,
                     1, d_a, 1, a - 1, a, 2000)

    # --- EXP C: Non-trivial U5D < 1 probability regime on E3 (q=15907) ---
    print("\n=== EXP C: Non-trivial U5D < 1 regime on E3 (q=15907) ===")
    add_cell("ExpC_nontrivial", E3, "Real_R", "zero_query_opt", 1, 0, 0, 0, 0, 0, 0, 0, 2000, mode="zero_query")
    add_cell("ExpC_nontrivial", E3, "Real_R", "th0_with_pns", 4, 0, 0, 1, 1, 1, 0, 0, 2000, mode="th0_pns")
    for b, a_list in [(1, [6, 10, 14, 18]), (2, [6, 10, 14]), (4, [6, 10, 14])]:
        for a in a_list:
            d_a = min(b, a)
            for env in ["Real_R", "Symbolic_S"]:
                add_cell("ExpC_nontrivial", E3, env, f"nontrivial_a{a}", b, a, d_a,
                         1, d_a, 1, a - 1, a, 1000)

    # Write CSVs
    p_csv = out_tables / "attack_probability_results.csv"
    with p_csv.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(prob_rows[0].keys()))
        w.writeheader()
        w.writerows(prob_rows)

    b_csv = out_tables / "attack_query_breakdown.csv"
    with b_csv.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(brk_rows[0].keys()))
        w.writeheader()
        w.writerows(brk_rows)

    viols = sum(1 for r in prob_rows if r["ci_lo_exceeds_bound"] == "True")
    nt_cnt = sum(1 for r in prob_rows if r["nontrivial_U5D_lt_1"] == "True")
    print(f"\nTASK3_ATTACK_SCALING_OK total_cells={len(prob_rows)} nontrivial_U5D_lt1={nt_cnt} ci_exceed_bound={viols}")


if __name__ == "__main__":
    main()
