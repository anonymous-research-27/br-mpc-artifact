#!/usr/bin/env python3
"""
Unit tests for exact_bounds.py:
  1. Algebraic polynomial verification (exact rational checks, no float).
  2. Monotonicity & strict ordering: new_poly <= new_c22 <= v10_c33 and new_poly <= v10_poly for T >= 1, q >= 256.
  3. Adjacent integer boundary tests across ALL 12 b-values x 4 epsilons x 4 bound models (192 thresholds).
  4. 5D multi-budget bound <= total-budget bound for all 5D splits summing to T across test grid.
  5. Exact T_H = 0 boundary vs general 5D bound.
"""
import pathlib
import sys
from fractions import Fraction

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from exact_bounds import (
    Q_SECP256K1, B_SPECS, EPS_SPECS,
    bound_new_c22, bound_new_poly, bound_v10_c33, bound_v10_poly,
    bound_new_5d, exact_th0_bound, exact_thresholds,
)


def test_algebra() -> None:
    for T in [0, 1, 2, 5, 17, 100, 10**6]:
        for d in [0, 1, 2, 4, min(100, T), T]:
            if d > T:
                continue
            P = 4 * ((T + 2) * (T + 1) + 1) + 4 * T * d * (T + 1) + 2 * T * (T - 1) + 4 * T * d + T + (T + 1)
            assert P == 6 * T * T + 12 * T + 13 + d * (4 * T * T + 8 * T)
            B = 3 * (T + 1)
            D = 3 * B * B - B + 2 * T * B
            assert D == 33 * T * T + 57 * T + 24
            assert P + D == 39 * T * T + 69 * T + 37 + d * (4 * T * T + 8 * T)
    assert Fraction(43, 2) * Fraction(256, 255) == Fraction(5504, 255) < 22
    assert 24 * 24 * 22 == 12672
    print("[PASS] test_algebra")


def test_bound_ordering() -> None:
    for q in [257, 293, 65537, Q_SECP256K1]:
        for b in [1, 2, 4, 8, 64, None]:
            for T in [1, 2, 5, 20, 1000, 1 << 30]:
                unp = bound_new_poly(b, T, q)
                u22 = bound_new_c22(b, T, q)
                uvp = bound_v10_poly(b, T, q)
                u33 = bound_v10_c33(b, T, q)
                assert unp <= u22, f"new_poly > new_c22 at q={q},b={b},T={T}"
                assert u22 <= u33, f"new_c22 > v10_c33 at q={q},b={b},T={T}"
                assert unp <= uvp, f"new_poly > v10_poly at q={q},b={b},T={T}"
                assert uvp <= u33, f"v10_poly > v10_c33 at q={q},b={b},T={T}"
        assert exact_th0_bound(q, 4) <= bound_new_c22(1, 0, q) <= bound_v10_c33(1, 0, q)
        assert exact_th0_bound(q, 4) <= bound_new_poly(1, 0, q) <= bound_v10_poly(1, 0, q)
    print("[PASS] test_bound_ordering")


def test_all_192_adjacent_boundaries() -> None:
    models = [bound_new_poly, bound_new_c22, bound_v10_poly, bound_v10_c33]
    cnt = 0
    for eps_lbl, eps in EPS_SPECS:
        for b_lbl, b in B_SPECS:
            for fn in models:
                res = exact_thresholds(fn, b, eps, Q_SECP256K1)
                tle = res["T_max_le_eps"]
                tge = res["T_min_ge_eps"]
                assert tle >= 0 and tge >= 0
                assert fn(b, tle, Q_SECP256K1) <= eps
                assert fn(b, tle + 1, Q_SECP256K1) > eps
                assert fn(b, tge, Q_SECP256K1) >= eps
                if tge > 0:
                    assert fn(b, tge - 1, Q_SECP256K1) < eps
                cnt += 1
    assert cnt == 192
    print(f"[PASS] test_all_192_adjacent_boundaries ({cnt} thresholds verified)")


def test_5d_dominated_by_total_budget_poly() -> None:
    checked = 0
    for T in [0, 1, 2, 3, 5, 8]:
        for b in [1, 2, 4, None]:
            u_tot = bound_new_poly(b, T, Q_SECP256K1)
            for TP in range(T + 1):
                for TN in range(T - TP + 1):
                    for TS in range(T - TP - TN + 1):
                        for TG in range(T - TP - TN - TS + 1):
                            TH = T - TP - TN - TS - TG
                            u5 = bound_new_5d(b, TP, TN, TS, TG, TH, Q_SECP256K1)
                            assert u5 <= u_tot, f"5D > total_poly at T={T}, b={b}, vec={(TP,TN,TS,TG,TH)}"
                            checked += 1
    print(f"[PASS] test_5d_dominated_by_total_budget_poly ({checked} 5D splits verified)")


def test_th0_exact_vs_general() -> None:
    for TP, TN, TS, TG in [(0, 0, 0, 0), (1, 4, 1, 10), (10, 40, 10, 100)]:
        u_ex = exact_th0_bound(Q_SECP256K1, 4)
        u_5d = bound_new_5d(4, TP, TN, TS, TG, 0, Q_SECP256K1)
        assert u_ex <= u_5d
    print("[PASS] test_th0_exact_vs_general")


if __name__ == "__main__":
    test_algebra()
    test_bound_ordering()
    test_all_192_adjacent_boundaries()
    test_5d_dominated_by_total_budget_poly()
    test_th0_exact_vs_general()
    print("ALL_EXACT_BOUNDS_UNIT_TESTS_PASS")
