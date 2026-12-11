#!/usr/bin/env python3
"""
Exact Arbitrary-Precision Security Bounds & Query Thresholds.
Uses Python arbitrary-precision int and fractions.Fraction for all group-order,
probability, and threshold evaluations (no floating-point threshold logic).

Implements:
  1. New concise total-budget bound (constant 22)
  2. New unrelaxed polynomial bound (Theorem 4)
  3. New 5D multi-budget bound (Theorem 3) and exact T_H = 0 formula
  4. Baseline concise bound (constant 33) and baseline unrelaxed polynomial bound

Outputs:
  - data/query_thresholds_exact.csv
  - data/concrete_security_bounds.csv
"""
from __future__ import annotations

import argparse
import csv
import math
import pathlib
from fractions import Fraction

Q_SECP256K1 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

B_SPECS: list[tuple[str, int | None]] = [
    ("1", 1),
    ("2", 2),
    ("4", 4),
    ("8", 8),
    ("16", 16),
    ("32", 32),
    ("64", 64),
    ("256", 256),
    ("2^16", 1 << 16),
    ("2^32", 1 << 32),
    ("2^64", 1 << 64),
    ("uncapped", None),
]

EPS_SPECS: list[tuple[str, Fraction]] = [
    ("1/72", Fraction(1, 72)),
    ("2^-32", Fraction(1, 1 << 32)),
    ("2^-64", Fraction(1, 1 << 64)),
    ("2^-80", Fraction(1, 1 << 80)),
]


def _eff_d(b: int | None, T: int) -> int:
    return T if b is None else min(b, T)


def bound_new_c22(b: int | None, T: int, q: int = Q_SECP256K1) -> Fraction:
    """Concise total-budget bound: min(1, 22*(1 + min(b, T))*(T + 1)^2 / q)."""
    assert T >= 0
    d = _eff_d(b, T)
    val = Fraction(22 * (1 + d) * (T + 1) * (T + 1), q)
    return val if val < 1 else Fraction(1, 1)


def bound_new_poly(b: int | None, T: int, q: int = Q_SECP256K1) -> Fraction:
    """Unrelaxed total-budget bound: min(1, (39T^2 + 69T + 37 + d*(4T^2 + 8T)) / (q - 1))."""
    assert T >= 0
    d = _eff_d(b, T)
    num = 39 * T * T + 69 * T + 37 + d * (4 * T * T + 8 * T)
    val = Fraction(num, q - 1)
    return val if val < 1 else Fraction(1, 1)


def bound_v10_c33(b: int | None, T: int, q: int = Q_SECP256K1) -> Fraction:
    """Baseline concise bound: min(1, 33*(1 + min(b, T))*(T + 1)^2 / q)."""
    assert T >= 0
    d = _eff_d(b, T)
    val = Fraction(33 * (1 + d) * (T + 1) * (T + 1), q)
    return val if val < 1 else Fraction(1, 1)


def bound_v10_poly(b: int | None, T: int, q: int = Q_SECP256K1) -> Fraction:
    """Baseline unrelaxed bound: min(1, (53T^2 + 89T + 43 + d*(12T^2 + 35T + 18)) / (q - 1))."""
    assert T >= 0
    d = _eff_d(b, T)
    num = 53 * T * T + 89 * T + 43 + d * (12 * T * T + 35 * T + 18)
    val = Fraction(num, q - 1)
    return val if val < 1 else Fraction(1, 1)


def params_5d(b: int | None, TP: int, TN: int, TS: int, TG: int, TH: int, kappa_star: int = 4) -> dict:
    """Exact 5D multi-budget parameters."""
    assert min(TP, TN, TS, TG, TH) >= 0
    W = TN if b is None else min(TN, b * TP)
    J = TH + 1
    d = W if b is None else min(b, W)
    c = min(TP, W, TS)
    I1 = 1 if c >= 1 else 0
    I2 = 1 if c >= 2 else 0
    L = 2 + TP + W + TG
    L1 = TP + W + TG
    L2 = TG
    B_tab = 3 + TP + W + 3 * TG
    P_Sigma = (
        kappa_star * (L * J + 1)
        + I1 * kappa_star * L1 * d * J
        + I2 * (kappa_star * (W * (W - 1) // 2) + kappa_star * L2 * d + L2)
    )
    P_dist = (2 + I1) * B_tab * B_tab - B_tab + 2 * W * B_tab
    return {
        "W": W, "J": J, "d": d, "c": c, "I1": I1, "I2": I2,
        "L": L, "L1": L1, "L2": L2, "B_tab": B_tab,
        "P_Sigma": P_Sigma, "P_dist": P_dist,
    }


def bound_new_5d(b: int | None, TP: int, TN: int, TS: int, TG: int, TH: int,
                 q: int = Q_SECP256K1, kappa_star: int = 4) -> Fraction:
    """5D multi-budget bound: min(1, J/q + (P_Sigma + P_dist)/(q - 1))."""
    p = params_5d(b, TP, TN, TS, TG, TH, kappa_star)
    val = Fraction(p["J"], q) + Fraction(p["P_Sigma"] + p["P_dist"], q - 1)
    return val if val < 1 else Fraction(1, 1)


def exact_th0_bound(q: int = Q_SECP256K1, kappa_plus: int = 4) -> Fraction:
    """Exact T_H = 0 bound: kappa_+ / q."""
    return Fraction(kappa_plus, q)


def exact_thresholds(bound_fn, b: int | None, eps: Fraction, q: int = Q_SECP256K1) -> dict:
    """Exact integer binary search for T_max_le and T_min_ge using Fraction arithmetic."""
    u0 = bound_fn(b, 0, q)
    hi = 1
    while bound_fn(b, hi, q) <= eps:
        hi *= 2
        if hi > (1 << 260):
            raise RuntimeError("Upper bracket overflow")

    if u0 > eps:
        t_max_le = -1
    else:
        lo, r = 0, hi
        while lo < r:
            mid = (lo + r + 1) // 2
            if bound_fn(b, mid, q) <= eps:
                lo = mid
            else:
                r = mid - 1
        t_max_le = lo
        assert bound_fn(b, t_max_le, q) <= eps
        assert bound_fn(b, t_max_le + 1, q) > eps

    if u0 >= eps:
        t_min_ge = 0
        assert bound_fn(b, 0, q) >= eps
    else:
        lo, r = 0, hi
        while lo < r:
            mid = (lo + r) // 2
            if bound_fn(b, mid, q) >= eps:
                r = mid
            else:
                lo = mid + 1
        t_min_ge = lo
        assert bound_fn(b, t_min_ge, q) >= eps
        assert bound_fn(b, t_min_ge - 1, q) < eps

    exact_hit = (t_max_le == t_min_ge)
    if not exact_hit and t_max_le >= 0:
        assert t_min_ge == t_max_le + 1

    return {
        "T_max_le_eps": t_max_le,
        "T_min_ge_eps": t_min_ge,
        "exact_equality_hit": exact_hit,
        "U_at_T_max_le": bound_fn(b, t_max_le, q) if t_max_le >= 0 else None,
        "U_at_T_min_ge": bound_fn(b, t_min_ge, q),
    }


def frac_log2(f: Fraction) -> float:
    if f <= 0:
        return float("-inf")
    return math.log2(f.numerator) - math.log2(f.denominator)


def int_log2(n: int) -> float:
    if n <= 0:
        return float("-inf")
    return math.log2(n)


def exact_ell_brackets(b: int | None, q: int = Q_SECP256K1) -> tuple[float, float, float]:
    log2_q = math.log2(q)
    log2_q13 = log2_q / 3.0
    if b is None:
        log2_ell = log2_q13
    else:
        log2_ell = max(log2_q13, 0.5 * (log2_q - math.log2(b)))
    log2_lo = log2_ell - math.log2(24.0 * math.sqrt(22.0))
    log2_hi = log2_ell + math.log2(13.0)
    return log2_ell, log2_lo, log2_hi


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--out-dir",
        type=pathlib.Path,
        default=pathlib.Path(__file__).resolve().parent / "data",
        help="Output directory for generated bound CSVs (default: bounds/data)",
    )
    args = ap.parse_args()
    tbl_dir = args.out_dir
    tbl_dir.mkdir(parents=True, exist_ok=True)

    bound_models = [
        ("new_poly", bound_new_poly),
        ("new_c22", bound_new_c22),
        ("v10_poly", bound_v10_poly),
        ("v10_c33", bound_v10_c33),
    ]

    thresh_rows = []
    b1_ref = {}
    for mname, fn in bound_models:
        for eps_lbl, eps_val in EPS_SPECS:
            b1_ref[(mname, eps_lbl)] = exact_thresholds(fn, 1, eps_val)

    for eps_lbl, eps_val in EPS_SPECS:
        for b_lbl, b_val in B_SPECS:
            log2_ell, log2_opt_lo, log2_opt_hi = exact_ell_brackets(b_val)
            for mname, fn in bound_models:
                res = exact_thresholds(fn, b_val, eps_val)
                ref = b1_ref[(mname, eps_lbl)]
                t_le = res["T_max_le_eps"]
                t_ge = res["T_min_ge_eps"]
                l2_le = int_log2(t_le)
                l2_ge = int_log2(t_ge)
                delta_le = int_log2(ref["T_max_le_eps"]) - l2_le
                gain_vs_v10_c33 = l2_le - int_log2(exact_thresholds(bound_v10_c33, b_val, eps_val)["T_max_le_eps"])
                thresh_rows.append({
                    "epsilon": eps_lbl,
                    "b": b_lbl,
                    "bound_model": mname,
                    "T_max_le_eps_exact_int": str(t_le),
                    "T_min_ge_eps_exact_int": str(t_ge),
                    "exact_equality_hit": str(res["exact_equality_hit"]),
                    "log2_T_max_le_eps": f"{l2_le:.6f}",
                    "log2_T_min_ge_eps": f"{l2_ge:.6f}",
                    "delta_log2_vs_b1": f"{delta_le:.6f}",
                    "gain_log2_vs_v10_c33": f"{gain_vs_v10_c33:+.6f}",
                    "log2_ell_q_b": f"{log2_ell:.6f}",
                    "opt_adv_log2_lower_at_1_72": f"{log2_opt_lo:.6f}" if eps_lbl == "1/72" else "NA",
                    "opt_adv_log2_upper_at_1_72": f"{log2_opt_hi:.6f}" if eps_lbl == "1/72" else "NA",
                    "opt_adv_threshold_note": "Unknown exact int for 256-bit q; bracket applies at eps=1/72 only; NOT equal to T_max_le or T_min_ge",
                    "model_scope": "EC-GGM + ROM ideal-model query bound (NOT computational bit-security)",
                })

    with (tbl_dir / "query_thresholds_exact.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(thresh_rows[0].keys()))
        w.writeheader()
        w.writerows(thresh_rows)

    concrete_rows = []
    T_grid = [0, 1, 2, 1 << 10, 1 << 20, 1 << 30, 1 << 40, 1 << 60, 1 << 80, 1 << 100, 1 << 110, 1 << 120]
    for b_lbl, b_val in [("1", 1), ("2", 2), ("4", 4), ("8", 8), ("16", 16), ("64", 64), ("uncapped", None)]:
        for T in T_grid:
            u_np = bound_new_poly(b_val, T)
            u_n22 = bound_new_c22(b_val, T)
            u_vp = bound_v10_poly(b_val, T)
            u_v33 = bound_v10_c33(b_val, T)
            tp_bal = T // 5
            tn_bal = T // 5
            ts_bal = T // 5
            tg_bal = T // 5
            th_bal = T - 4 * (T // 5)
            u_5d_bal = bound_new_5d(b_val, tp_bal, tn_bal, ts_bal, tg_bal, th_bal)
            ratio_poly = float(u_vp / u_np) if u_np < 1 else 1.0
            concrete_rows.append({
                "b": b_lbl,
                "T_exact_int": str(T),
                "log2_T": "NA" if T == 0 else f"{math.log2(T):.1f}",
                "log2_U_new_poly": f"{frac_log2(u_np):.6f}",
                "log2_U_new_c22": f"{frac_log2(u_n22):.6f}",
                "log2_U_v10_poly": f"{frac_log2(u_vp):.6f}",
                "log2_U_v10_c33": f"{frac_log2(u_v33):.6f}",
                "log2_U_new_5d_balanced": f"{frac_log2(u_5d_bal):.6f}",
                "ratio_v10_poly_over_new_poly": f"{ratio_poly:.4f}",
                "U_new_poly_exact_frac": f"{u_np.numerator}/{u_np.denominator}" if T <= 2 else "rational_omitted_for_size",
                "model_scope": "EC-GGM + ROM ideal-model query bound (NOT computational bit-security)",
            })

    with (tbl_dir / "concrete_security_bounds.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(concrete_rows[0].keys()))
        w.writeheader()
        w.writerows(concrete_rows)

    print("=== Table 2 Summary: Exact Ideal-Model Query Bounds on secp256k1 ===")
    for b_lbl, b_val in [("1", 1), ("2", 2), ("4", 4), ("8", 8), ("uncapped", None)]:
        r_172 = next(r for r in thresh_rows if r["epsilon"] == "1/72" and r["b"] == b_lbl and r["bound_model"] == "new_poly")
        r_64 = next(r for r in thresh_rows if r["epsilon"] == "2^-64" and r["b"] == b_lbl and r["bound_model"] == "new_poly")
        u_sep = bound_new_5d(b_val, 1, 1 << 32, 1, 1 << 60, 1 << 60)
        print(
            f"  b={b_lbl:<8} log2(T_{{1/72}})={float(r_172['log2_T_max_le_eps']):6.2f} | "
            f"log2(T_{{2^-64}})={float(r_64['log2_T_max_le_eps']):5.2f} | "
            f"Separate Bound=2^{frac_log2(u_sep):.2f}"
        )


if __name__ == "__main__":
    main()
