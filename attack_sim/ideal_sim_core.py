#!/usr/bin/env python3
"""
Phase 4 — Module 4 Core Reference Implementations:
  1. CurveModel: Both tiny symmetric groups (q in {3, 5, 7}, model-semantics verification ONLY)
     and genuine prime-order non-singular Weierstrass elliptic curves over F_p (q >= 289).
  2. RealExperiment (R): Faithful implementation of §1.2 & §2.2 with explicit
     (x, tau, k_tape, mu_tape, h_tape), persistent D, lazy H, S_signed, and exact verify.
  3. SymbolicExperiment (Sigma): Independent implementation of §4.1 with signed affine
     table (L <-> U), FreshLabel, G unknown-label import, N modifier collision abort,
     S r=0 freezing (Z_i) and r!=0 substitution & collapse abort.
"""
import itertools
import random
from dataclasses import dataclass

# ---------------------------------------------------------------------------
# Elliptic Curve & Symmetric Label Models
# ---------------------------------------------------------------------------

def _modinv(a: int, m: int) -> int:
    return pow(a % m, m - 2, m)

class CurveModel:
    """
    Represents M = (q, P, chi, phi, neg_map) with P = {0 (O)} U {1..q-1}
    indexed canonically by integer point IDs 0..q-1 where 0 is O.
    For genuine Weierstrass curves, point IDs map 1-to-1 to affine (u, v) points
    and neg[pid] is the exact Weierstrass negation (u, -v mod p).
    """
    def __init__(self, name: str, q: int, neg_map: list[int], chi_map: list[int],
                 is_real_weierstrass: bool, p_field: int = 0, a_coeff: int = 0, b_coeff: int = 0):
        assert q >= 3 and q % 2 == 1
        assert len(neg_map) == q and len(chi_map) == q
        assert neg_map[0] == 0 and chi_map[0] == 0
        self.name = name
        self.q = q
        self.m_pm = (q - 1) // 2
        self.neg_map = neg_map
        self.chi_map = chi_map
        self.is_real_weierstrass = is_real_weierstrass
        self.p_field = p_field
        self.a_coeff = a_coeff
        self.b_coeff = b_coeff

        # Build canonical inverse pairs [(pos_id, neg_id), ...] of length m_pm
        seen = {0}
        self.inv_pairs: list[tuple[int, int]] = []
        for pid in range(1, q):
            if pid in seen:
                continue
            npid = neg_map[pid]
            assert npid != pid and neg_map[npid] == pid
            assert chi_map[pid] == chi_map[npid], "chi must be symmetric: chi(Y) == chi(-Y)"
            self.inv_pairs.append((pid, npid))
            seen.add(pid)
            seen.add(npid)
        assert len(self.inv_pairs) == self.m_pm

        # Compute exact kappa_* and kappa_+
        counts: dict[int, int] = {}
        for pid in range(1, q):
            c = chi_map[pid]
            counts[c] = counts.get(c, 0) + 1
        self.kappa_star = max(counts.values())
        self.kappa_plus = max((v for k, v in counts.items() if k != 0), default=0)

        # Public canonical isomorphism phi: Q -> P with phi(0)=0 and phi(-a) = neg(phi(a))
        self.phi = [0] * q
        for s in range(1, self.m_pm + 1):
            p_pos, p_neg = self.inv_pairs[s - 1]
            self.phi[s] = p_pos
            self.phi[q - s] = p_neg

    def chi(self, pid: int) -> int:
        return self.chi_map[pid]

    def neg(self, pid: int) -> int:
        return self.neg_map[pid]

    @classmethod
    def make_tiny_symmetric(cls, q: int, kappa_mode: str = "2") -> "CurveModel":
        """Tiny q in {3, 5, 7} symmetric model strictly for Bellman/semantics verification (q < 256)."""
        m = (q - 1) // 2
        neg_map = [0] * q
        chi_map = [0] * q
        for idx in range(m):
            p_pos = 1 + 2 * idx
            p_neg = 2 + 2 * idx
            neg_map[p_pos] = p_neg
            neg_map[p_neg] = p_pos
            if kappa_mode == "4" and q >= 5 and idx < 2:
                # Synthetic 4-point fiber at coordinate 1 to verify kappa_+ = 4
                chi_map[p_pos] = 1
                chi_map[p_neg] = 1
            else:
                chi_map[p_pos] = (idx + 1) % q
                chi_map[p_neg] = (idx + 1) % q
        return cls(f"tiny_q{q}_k{kappa_mode}", q, neg_map, chi_map, is_real_weierstrass=False)

    @classmethod
    def make_weierstrass(cls, p: int, a: int, b: int) -> "CurveModel":
        """Construct genuine prime-order Weierstrass curve E(F_p): y^2 = x^3 + a*x + b (mod p)."""
        assert (4 * a * a * a + 27 * b * b) % p != 0
        sq: dict[int, list[int]] = {}
        for y in range(p):
            sq.setdefault((y * y) % p, []).append(y)
        pts: list[tuple[int, int] | None] = [None]
        for x in range(p):
            rhs = (x * x * x + a * x + b) % p
            for y in sorted(sq.get(rhs, [])):
                pts.append((x, y))
        q = len(pts)
        pt_to_id = {pt: i for i, pt in enumerate(pts)}
        neg_map = [0] * q
        chi_map = [0] * q
        for i, pt in enumerate(pts):
            if pt is None:
                neg_map[i] = 0
                chi_map[i] = 0
            else:
                x, y = pt
                neg_pt = (x, (-y) % p)
                neg_map[i] = pt_to_id[neg_pt]
                chi_map[i] = x % q
        return cls(f"E_Fp{p}_a{a}_b{b}_q{q}", q, neg_map, chi_map,
                   is_real_weierstrass=True, p_field=p, a_coeff=a, b_coeff=b)

    def enumerate_signed_permutations(self) -> list[tuple[list[int], list[int]]]:
        """
        Enumerate ALL |T_pm| = 2^m * m! signed permutations tau: P -> P
        returning list of (e_tau_table[0..q-1], d_tau_table[0..q-1]) indexed by scalar a in Q.
        Only tractable for tiny q (q=3: 2; q=5: 8; q=7: 48).
        """
        m = self.m_pm
        out = []
        for perm in itertools.permutations(range(m)):
            for signs in itertools.product((0, 1), repeat=m):
                e_tbl = [0] * self.q
                d_tbl = [0] * self.q
                for s in range(1, m + 1):
                    p_pos, p_neg = self.inv_pairs[perm[s - 1]]
                    if signs[s - 1] == 1:
                        p_pos, p_neg = p_neg, p_pos
                    e_tbl[s] = p_pos
                    e_tbl[self.q - s] = p_neg
                    d_tbl[p_pos] = s
                    d_tbl[p_neg] = self.q - s
                out.append((e_tbl, d_tbl))
        return out

    def sample_signed_permutation(self, rng: random.Random) -> tuple[list[int], list[int]]:
        """Sample a uniformly random signed permutation tau in T_pm in O(q) time."""
        m = self.m_pm
        order = list(range(m))
        rng.shuffle(order)
        e_tbl = [0] * self.q
        d_tbl = [0] * self.q
        for s in range(1, m + 1):
            p_pos, p_neg = self.inv_pairs[order[s - 1]]
            if rng.getrandbits(1):
                p_pos, p_neg = p_neg, p_pos
            e_tbl[s] = p_pos
            e_tbl[self.q - s] = p_neg
            d_tbl[p_pos] = s
            d_tbl[p_neg] = self.q - s
        return e_tbl, d_tbl


# ---------------------------------------------------------------------------
# Real Ideal Experiment R (§1.2, §2.2)
# ---------------------------------------------------------------------------

@dataclass
class RealTape:
    x: int
    e_tbl: list[int]
    d_tbl: list[int]
    k_tape: list[int]
    mu_tape: list[int]
    h_tape: list[int]

class RealExperiment:
    """Faithful deterministic execution of the real ideal experiment R on a fixed tape omega."""
    def __init__(self, model: CurveModel, b: int | None, tape: RealTape,
                 budget_5d: tuple[int, int, int, int, int] | None = None,
                 budget_total: int | None = None):
        self.M = model
        self.q = model.q
        self.b = b
        self.tape = tape
        self.budget_5d = budget_5d
        self.budget_total = budget_total

        self.pub_G = tape.e_tbl[1]
        self.pub_X = tape.e_tbl[tape.x]

        # Dynamic state: D[R] = [k, dead, Lambda_dict{(m, iota): (mu, Y)}]
        self.D: dict[int, list] = {}
        self.H: dict[object, int] = {}
        self.S_signed: set[int] = set()

        self.k_cur = 0
        self.mu_cur = 0
        self.h_cur = 0

        self.counts = {"P": 0, "N": 0, "S": 0, "G": 0, "H": 0, "Invalid": 0}
        self.n_call = 0
        self.n_sign = 0
        self.terminated_fail = False

    def _charge(self, op: str) -> bool:
        self.n_call += 1
        self.counts[op] += 1
        if op == "S":
            self.n_sign += 1
        if self.budget_total is not None and self.n_call > self.budget_total:
            self.terminated_fail = True
            return False
        if self.budget_5d is not None:
            idx_map = {"P": 0, "N": 1, "S": 2, "G": 3, "H": 4}
            if op == "Invalid" or self.counts[op] > self.budget_5d[idx_map[op]]:
                self.terminated_fail = True
                return False
        return True

    def query_P(self) -> int | None:
        if self.terminated_fail or not self._charge("P"):
            return None
        k = self.tape.k_tape[self.k_cur]
        self.k_cur += 1
        R = self.tape.e_tbl[k]
        if R not in self.D:
            self.D[R] = [k, False, {}]
        return R

    def query_N(self, R: int, m: int, iota: object) -> tuple[int, int] | str | None:
        if self.terminated_fail or not self._charge("N"):
            return None
        if not (isinstance(R, int) and 0 <= R < self.q and isinstance(m, int) and 0 <= m < self.q):
            return "reject"
        entry = self.D.get(R)
        if entry is None or entry[1]:
            return "reject"
        lam = entry[2]
        key = (m, iota)
        if key in lam:
            mu, Y = lam[key]
            return (Y, mu)
        if self.b is not None and len(lam) >= self.b:
            return "reject"
        mu = self.tape.mu_tape[self.mu_cur]
        self.mu_cur += 1
        k = entry[0]
        Y = self.tape.e_tbl[(mu * k) % self.q]
        lam[key] = (mu, Y)
        return (Y, mu)

    def query_S(self, R: int, m: int, iota: object) -> tuple[int, int] | str | None:
        if self.terminated_fail or not self._charge("S"):
            return None
        entry = self.D.get(R)
        if entry is None or entry[1]:
            return "reject"
        lam = entry[2]
        key = (m, iota)
        if key not in lam:
            return "reject"
        k = entry[0]
        mu, Y = lam[key]
        # Permanently retire entire entry & clear bindings immediately
        entry[1] = True
        lam.clear()
        r = self.M.chi(Y)
        s = ((m + r * self.tape.x) * _modinv((k * mu) % self.q, self.q)) % self.q
        if r == 0 or s == 0:
            return "fail"
        self.S_signed.add(m)
        return (r, s)

    def query_G(self, Y1: int, Y2: int) -> int | str | None:
        if self.terminated_fail or not self._charge("G"):
            return None
        if not (isinstance(Y1, int) and 0 <= Y1 < self.q and isinstance(Y2, int) and 0 <= Y2 < self.q):
            return "reject"
        a = (self.tape.d_tbl[Y1] + self.tape.d_tbl[Y2]) % self.q
        return self.tape.e_tbl[a]

    def _eval_H(self, w: object) -> int:
        if w in self.H:
            return self.H[w]
        h = self.tape.h_tape[self.h_cur]
        self.h_cur += 1
        self.H[w] = h
        return h

    def query_H(self, w: object) -> int | None:
        if self.terminated_fail or not self._charge("H"):
            return None
        return self._eval_H(w)

    def query_Invalid(self) -> str | None:
        if self.terminated_fail or not self._charge("Invalid"):
            return None
        return "reject"

    def finish(self, w: object, f: int, sigma: int) -> bool:
        if self.terminated_fail:
            return False
        h = self._eval_H(w)  # Final evaluation does NOT charge n_call
        if not (isinstance(f, int) and isinstance(sigma, int)):
            return False
        if f <= 0 or f >= self.q or sigma <= 0 or sigma >= self.q:
            return False
        if h in self.S_signed:
            return False
        val = ((h + f * self.tape.x) * _modinv(sigma, self.q)) % self.q
        Y = self.tape.e_tbl[val]
        return self.M.chi(Y) == f


# ---------------------------------------------------------------------------
# Auxiliary Symbolic Experiment Sigma (§4.1)
# ---------------------------------------------------------------------------

def _canon_poly(q: int, const: int, x_coeff: int, vars_map: dict[tuple[str, int], int]) -> tuple:
    """Canonical representation of affine form (const, x_coeff, sorted non-zero (kind, id, coeff))."""
    c = const % q
    xc = x_coeff % q
    vm = tuple(sorted((k, v % q) for k, v in vars_map.items() if (v % q) != 0))
    return (c, xc, vm)

def _neg_poly(q: int, poly: tuple) -> tuple:
    c, xc, vm = poly
    return ((-c) % q, (-xc) % q, tuple((k, (-v) % q) for k, v in vm))

def _is_zero_poly(poly: tuple) -> bool:
    return poly[0] == 0 and poly[1] == 0 and len(poly[2]) == 0

def _add_poly(q: int, p1: tuple, p2: tuple) -> tuple:
    c = (p1[0] + p2[0]) % q
    xc = (p1[1] + p2[1]) % q
    d = dict(p1[2])
    for k, v in p2[2]:
        d[k] = (d.get(k, 0) + v) % q
    return _canon_poly(q, c, xc, d)

def _scale_poly(q: int, poly: tuple, s: int) -> tuple:
    c, xc, vm = poly
    s %= q
    if s == 0:
        return (0, 0, ())
    return ((c * s) % q, (xc * s) % q, tuple((k, (v * s) % q) for k, v in vm))

class SymbolicExperiment:
    """Independent reference simulator of auxiliary symbolic experiment Sigma (§4.1)."""
    def __init__(self, model: CurveModel, b: int | None, rng: random.Random):
        self.M = model
        self.q = model.q
        self.b = b
        self.rng = rng

        # Signed table: list of [poly, label] representing both (+poly <-> +label) and (-poly <-> -label)
        self.records: list[list] = []
        self.poly_to_label: dict[tuple, int] = {(0, 0, ()): 0}
        self.label_to_rec_idx: dict[int, tuple[int, int]] = {}  # label -> (rec_idx, sign +1/-1)

        self.aborted = False
        self.abort_reason = ""
        self.next_k_id = 0
        self.next_z_id = 0

        # D[R] = [k_id, dead, Lambda{(m, iota): (mu, Y)}]
        self.D: dict[int, list] = {}
        self.H: dict[object, int] = {}
        self.S_signed: set[int] = set()

        # Initialize 1 <-> FreshLabel(1), X <-> FreshLabel(X)
        self.pub_G = self._fresh_label((1, 0, ()))
        self.pub_X = self._fresh_label((0, 1, ()))

    def _insert_record(self, poly: tuple, label: int):
        idx = len(self.records)
        npoly = _neg_poly(self.q, poly)
        nlabel = self.M.neg(label)
        self.records.append([poly, label])
        self.poly_to_label[poly] = label
        self.poly_to_label[npoly] = nlabel
        self.label_to_rec_idx[label] = (idx, 1)
        self.label_to_rec_idx[nlabel] = (idx, -1)

    def _fresh_label(self, poly: tuple) -> int:
        if self.aborted:
            return 0
        if _is_zero_poly(poly):
            return 0
        if poly in self.poly_to_label:
            return self.poly_to_label[poly]
        U = self.rng.randrange(1, self.q)
        if U in self.label_to_rec_idx:
            self.aborted = True
            self.abort_reason = "label_collision"
            return 0
        self._insert_record(poly, U)
        return U

    def _get_or_import_poly(self, Y: int) -> tuple | None:
        if Y == 0:
            return (0, 0, ())
        if Y in self.label_to_rec_idx:
            idx, sgn = self.label_to_rec_idx[Y]
            p = self.records[idx][0]
            return p if sgn == 1 else _neg_poly(self.q, p)
        alpha = self.rng.randrange(1, self.q)
        p = (alpha, 0, ())
        if p in self.poly_to_label:
            self.aborted = True
            self.abort_reason = "import_scalar_collision"
            return None
        self._insert_record(p, Y)
        return p

    def query_P(self) -> int:
        if self.aborted:
            return 0
        kid = self.next_k_id
        self.next_k_id += 1
        p = _canon_poly(self.q, 0, 0, {("K", kid): 1})
        R = self._fresh_label(p)
        if not self.aborted and R not in self.D:
            self.D[R] = [kid, False, {}]
        return R

    def query_G(self, Y1: int, Y2: int) -> int:
        if self.aborted:
            return 0
        p1 = self._get_or_import_poly(Y1)
        if self.aborted or p1 is None:
            return 0
        p2 = self._get_or_import_poly(Y2)
        if self.aborted or p2 is None:
            return 0
        return self._fresh_label(_add_poly(self.q, p1, p2))

    def query_N(self, R: int, m: int, iota: object) -> tuple[int, int] | str:
        if self.aborted:
            return "abort"
        entry = self.D.get(R)
        if entry is None or entry[1]:
            return "reject"
        lam = entry[2]
        key = (m, iota)
        if key in lam:
            mu, Y = lam[key]
            return (Y, mu)
        if self.b is not None and len(lam) >= self.b:
            return "reject"
        mu = self.rng.randrange(1, self.q)
        kid = entry[0]
        p = _canon_poly(self.q, 0, 0, {("K", kid): mu})
        if p in self.poly_to_label:
            self.aborted = True
            self.abort_reason = "modifier_form_collision"
            return "abort"
        Y = self._fresh_label(p)
        if self.aborted:
            return "abort"
        lam[key] = (mu, Y)
        return (Y, mu)

    def query_S(self, R: int, m: int, iota: object) -> tuple[int, int] | str:
        if self.aborted:
            return "abort"
        entry = self.D.get(R)
        if entry is None or entry[1]:
            return "reject"
        lam = entry[2]
        key = (m, iota)
        if key not in lam:
            return "reject"
        kid = entry[0]
        mu, Y = lam[key]
        entry[1] = True
        lam.clear()
        r = self.M.chi(Y)
        if r == 0:
            # Rename K_kid -> Z_zid across all records (injective, never collapses)
            zid = self.next_z_id
            self.next_z_id += 1
            new_p2l = {(0, 0, ()): 0}
            for rec in self.records:
                c, xc, vm = rec[0]
                d = {}
                for vk, vv in vm:
                    if vk == ("K", kid):
                        d[("Z", zid)] = vv
                    else:
                        d[vk] = vv
                np = _canon_poly(self.q, c, xc, d)
                rec[0] = np
                new_p2l[np] = rec[1]
                new_p2l[_neg_poly(self.q, np)] = self.M.neg(rec[1])
            self.poly_to_label = new_p2l
            return "fail"
        s = self.rng.randrange(1, self.q)
        inv_ms = _modinv((mu * s) % self.q, self.q)
        sub_c = (m * inv_ms) % self.q
        sub_x = (r * inv_ms) % self.q
        new_p2l = {(0, 0, ()): 0}
        for rec in self.records:
            c, xc, vm = rec[0]
            d = dict(vm)
            coeff = d.pop(("K", kid), 0)
            if coeff != 0:
                c = (c + coeff * sub_c) % self.q
                xc = (xc + coeff * sub_x) % self.q
            np = _canon_poly(self.q, c, xc, d)
            if _is_zero_poly(np) or np in new_p2l:
                self.aborted = True
                self.abort_reason = "substitution_collapse"
                return "abort"
            rec[0] = np
            new_p2l[np] = rec[1]
            new_p2l[_neg_poly(self.q, np)] = self.M.neg(rec[1])
        self.poly_to_label = new_p2l
        self.S_signed.add(m)
        return (r, s)

    def _eval_H(self, w: object) -> int:
        if w in self.H:
            return self.H[w]
        h = self.rng.randrange(0, self.q)
        self.H[w] = h
        return h

    def query_H(self, w: object) -> int:
        if self.aborted:
            return 0
        return self._eval_H(w)

    def finish(self, w: object, f: int, sigma: int) -> bool:
        if self.aborted:
            return False
        h = self._eval_H(w)
        if f <= 0 or f >= self.q or sigma <= 0 or sigma >= self.q:
            return False
        if h in self.S_signed:
            return False
        inv_s = _modinv(sigma, self.q)
        V = _canon_poly(self.q, (h * inv_s) % self.q, (f * inv_s) % self.q, {})
        Y = self._fresh_label(V)
        if self.aborted:
            return False
        return self.M.chi(Y) == f

