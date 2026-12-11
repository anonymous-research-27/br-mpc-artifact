# Bounded-Rerandomization Threshold ECDSA Artifact

This artifact accompanies our paper on bounded-rerandomization threshold ECDSA (`JIT-NB`). It contains only the experimental code, C++ prototype source, deterministic workload fault plans, and resulting measurement CSV datasets corresponding to Section 5 of the paper:

- **`bounds/`** (Section 5.2.1, Table 2): Exact arbitrary-precision rational security bounds and secp256k1 query thresholds.
- **`attack_sim/`** (Section 5.2.2, Figure 3): Three-list matching attack simulator over prime-order Weierstrass elliptic curves $E_1, E_2, E_3$ in ideal experiment $\mathcal{R}$.
- **`prototype/`** (Section 5.3, Figure 4 & Table 3): Two-party CMP-ECDSA prototype built on Fireblocks `mpc-lib` (revision `3110a00`) with bounded multiplicative rerandomization, SQLite WAL state persistence (`br_mpc_party_release` with test hooks disabled), workload fault plans, and benchmark drivers.

---

## Repository Structure

```text
.
├── README.md
├── SHA256SUMS.txt
├── bounds/
│   ├── exact_bounds.py
│   ├── test_exact_bounds.py
│   └── data/
│       ├── concrete_security_bounds.csv
│       └── query_thresholds_exact.csv
├── attack_sim/
│   ├── ideal_sim_core.py
│   ├── run_task3_attack_scaling.py
│   ├── run_attack_scaling_unified.py
│   └── data/
│       └── attack_probability_results_unified.csv
└── prototype/
    ├── mpc-lib/                    # Patched buildable C++17 prototype source
    ├── wan_proxy_bench.cpp         # WAN RTT latency driver (bidirectional TCP delay proxy)
    ├── online_microbench.cpp       # Critical-path CPU microbenchmark driver
    ├── check_trace.py              # Standalone lifecycle trace consistency checker
    ├── run_system_eval.py          # End-to-end driver for the 4 systems experiments
    ├── fault_plans/                # Deterministic retry & abort workload schedules (.jsonl)
    │   ├── v4/
    │   └── s5/
    └── data/
        ├── system_burst_resilience.csv
        ├── system_wan_latency.csv
        ├── system_sla_goodput.csv
        └── system_critical_path_breakdown.csv
```

---

## Environment Requirements

### Python Components (`bounds/`, `attack_sim/`, `prototype/run_system_eval.py`)
- Python 3.10+ (standard library only; no third-party Python packages are required).

### C++ Prototype (`prototype/mpc-lib/`)
Tested on Ubuntu 24.04 LTS (`g++ 13.3.0`, `cmake 3.28.3`, `OpenSSL 3.0.13`, `SQLite 3.45.1`):
- CMake >= 3.13, C++17 compiler (`g++` / `clang++`)
- `libssl-dev` (OpenSSL)
- `libsqlite3-dev` (SQLite3)
- `libsecp256k1-dev`
- `uuid-dev`

Install build dependencies on Ubuntu/Debian:
```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake libssl-dev libsqlite3-dev libsecp256k1-dev uuid-dev
```

---

## Verification & Reproduction Instructions

### 0. Integrity Check
Verify all tracked files against `SHA256SUMS.txt`:
```bash
sha256sum -c SHA256SUMS.txt
```

### 1. Exact Security Bounds (`bounds/`)
Run exact-rational algebraic and boundary unit tests (192 threshold boundary checks):
```bash
python3 -B bounds/test_exact_bounds.py
```
Recompute exact secp256k1 thresholds and concrete bounds (`query_thresholds_exact.csv`, `concrete_security_bounds.csv`):
```bash
python3 -B bounds/exact_bounds.py
```

### 2. Three-List Attack Scaling (`attack_sim/`)
Run the full unified grid (216 configurations x 2,000 trials = 432,000 trials; uses multiprocessing):
```bash
python3 -B attack_sim/run_attack_scaling_unified.py
```
For a quick smoke run without overwriting `attack_sim/data/`:
```bash
python3 -B attack_sim/run_attack_scaling_unified.py --trials 20 --out /tmp/attack_smoke.csv
```

### 3. Two-Party ECDSA Prototype (`prototype/`)
Configure and build the release C++ targets (`br_mpc_party_release` compiles with `BR_MPC_ENABLE_TEST_HOOKS=0`):
```bash
cmake -S prototype/mpc-lib -B prototype/mpc-lib/build \
  -DCMAKE_BUILD_TYPE=Release \
  -DBR_MPC_ENABLE_TEST_HOOKS=OFF \
  -DMPC_LIB_SKIP_TESTS=ON
cmake --build prototype/mpc-lib/build -j
```

Run the C++ security and functional test suites (ensure `LD_LIBRARY_PATH` includes `prototype/mpc-lib/build/src/common`):
```bash
export LD_LIBRARY_PATH="$(pwd)/prototype/mpc-lib/build/src/common:${LD_LIBRARY_PATH:-}"

./prototype/mpc-lib/build/br_mpc/br_mpc_nb_auth_tests \
  --party-bin ./prototype/mpc-lib/build/br_mpc/br_mpc_party \
  --party-release-bin ./prototype/mpc-lib/build/br_mpc/br_mpc_party_release \
  --approver-bin ./prototype/mpc-lib/build/br_mpc/br_mpc_approver \
  --work-dir /tmp/br_nb_auth

./prototype/mpc-lib/build/br_mpc/br_mpc_malicious_probe \
  ./prototype/mpc-lib/build/br_mpc/br_mpc_party_release \
  /tmp/br_probe

# Optional: acceptance suite including synthetic r=0/s=0 hook test (S16) requires a test-hooks build:
cmake -S prototype/mpc-lib -B prototype/mpc-lib/build_tests \
  -DCMAKE_BUILD_TYPE=Release -DBR_MPC_ENABLE_TEST_HOOKS=ON -DMPC_LIB_SKIP_TESTS=ON
cmake --build prototype/mpc-lib/build_tests -j --target br_mpc_tests br_mpc_party
LD_LIBRARY_PATH="$(pwd)/prototype/mpc-lib/build_tests/src/common:${LD_LIBRARY_PATH:-}" \
  ./prototype/mpc-lib/build_tests/br_mpc/br_mpc_tests \
  ./prototype/mpc-lib/build_tests/br_mpc/br_mpc_party \
  /tmp/br_tests
```

*(Note: `br_mpc_v4_security_tests` passes `V4_S02`–`V4_S07` standalone; `V4_S01` additionally expects an externally launched approver via `--ext-approver-*` for OS UID isolation testing.)*

Re-run the four prototype systems evaluations (`--phase` selects `exp1`, `exp2`, `exp3`, `exp4`, or `all`):
```bash
python3 -B prototype/run_system_eval.py --phase all
```
For a fast 1-seed smoke check written to a temporary directory:
```bash
python3 -B prototype/run_system_eval.py --phase all --smoke --out-dir /tmp/sys_smoke
```
