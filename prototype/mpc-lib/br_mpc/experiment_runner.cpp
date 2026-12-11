#include "coordinator_client.hpp"
#include "cosigner/mpc_globals.h"
#include <optional>

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <uuid/uuid.h>

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <mutex>
#include <random>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using namespace fireblocks::common::cosigner;

namespace {

struct PoolSlot {
    uint64_t slot_index = 0;
    std::string R_hex;
    int bindings_used = 0;
};

struct PolicySpec {
    std::string name;
    std::string db_mode; // "native", "deferred", "bounded"
    int cap = 1;         // 0 for native
    bool precompute_pool = true;
    bool early_bind = true;
    bool on_demand = false;
    bool jit_precheck = false;
    bool nb_auth_enforced = false;
};

PolicySpec parse_policy(const std::string& p) {
    if (p == "native") return {"native", "native", 0, true, false, false, false, false};
    if (p == "deferred") return {"deferred", "deferred", 1, true, false, false, true, false};
    if (p == "strict") return {"strict", "bounded", 1, true, true, false, false, false};
    if (p == "bounded2") return {"bounded2", "bounded", 2, true, true, false, false, false};
    if (p == "bounded4") return {"bounded4", "bounded", 4, true, true, false, false, false};
    if (p == "bounded8") return {"bounded8", "bounded", 8, true, true, false, false, false};
    if (p == "bounded16") return {"bounded16", "bounded", 16, true, true, false, false, false};
    if (p == "bounded32") return {"bounded32", "bounded", 32, true, true, false, false, false};
    if (p == "on_demand") return {"on_demand", "deferred", 1, false, false, true, true, false};
    // Phase 3 hardened 3-process NB-Auth policies (F2/F3)
    if (p == "strict_nb") return {"strict_nb", "bounded", 1, true, true, false, false, true};
    if (p == "bounded_nb2") return {"bounded_nb2", "bounded", 2, true, true, false, false, true};
    if (p == "bounded_nb4") return {"bounded_nb4", "bounded", 4, true, true, false, false, true};
    if (p == "bounded_nb8") return {"bounded_nb8", "bounded", 8, true, true, false, false, true};
    if (p == "jit_nb1") return {"jit_nb1", "bounded", 1, true, true, false, true, true};
    if (p == "jit_nb2") return {"jit_nb2", "bounded", 2, true, true, false, true, true};
    if (p == "jit_nb4") return {"jit_nb4", "bounded", 4, true, true, false, true, true};
    if (p == "jit_nb8") return {"jit_nb8", "bounded", 8, true, true, false, true, true};
    if (p == "on_demand_nb1") return {"on_demand_nb1", "bounded", 1, false, true, true, true, true};
    if (p == "on_demand_nb2") return {"on_demand_nb2", "bounded", 2, false, true, true, true, true};
    if (p == "on_demand_nb4") return {"on_demand_nb4", "bounded", 4, false, true, true, true, true};
    if (p == "on_demand_nb8") return {"on_demand_nb8", "bounded", 8, false, true, true, true, true};
    throw std::runtime_error("Unknown policy: " + p);
}

std::string extract_json_str(const std::string& line, const std::string& key) {
    std::string pat = "\"" + key + "\":\"";
    auto pos = line.find(pat);
    if (pos == std::string::npos) return "";
    pos += pat.size();
    auto end = line.find('"', pos);
    if (end == std::string::npos) return "";
    return line.substr(pos, end - pos);
}

int extract_json_int(const std::string& line, const std::string& key) {
    std::string pat = "\"" + key + "\":";
    auto pos = line.find(pat);
    if (pos == std::string::npos) return -1;
    pos += pat.size();
    size_t end = pos;
    while (end < line.size() && (std::isdigit(static_cast<unsigned char>(line[end])) || line[end] == '-')) ++end;
    return std::stoi(line.substr(pos, end - pos));
}

struct AttemptRow {
    std::string request_id;
    int attempt_index = 0;
    std::string key_id;
    std::string R_hex;
    std::string sid_hex;
    std::string requested_fault;
    std::string actual_fault_stage;
    std::string outcome;
    bool bound_new = false;
    bool cached_hit = false;
    bool retired = false;
    bool honest_share_released = false;
    int64_t started_ns = 0;
    int64_t ended_ns = 0;
    int64_t cpu_h_ns = 0;
    int64_t cpu_c_ns = 0;
    uint64_t payload_bytes = 0;
    uint64_t transport_bytes = 0;
    std::string retry_class;
};

struct RequestRow {
    std::string request_id;
    int64_t offered_ns = -1;
    int64_t enqueued_ns = -1;
    int64_t worker_start_ns = -1;
    int64_t binding_start_ns = -1;
    int64_t binding_end_ns = -1;
    int64_t completion_start_ns = -1;
    int64_t finished_ns = -1;
    std::string outcome;
    bool signature_verified = false;
    int attempts = 0;
    int64_t pool_wait_ns = 0;
    int64_t binding_latency_ns = 0;
    int64_t completion_latency_ns = 0;
    bool delivered_before_deadline = false;
    std::string phase_tag;
    std::string r_precommit_satisfied; // "true", "false", "na"
};

struct PreprocRow {
    std::string generation_id;
    std::string phase;
    uint64_t requested_slots = 0;
    uint64_t ready_unique = 0;
    uint64_t duplicates = 0;
    uint64_t failed = 0;
    int64_t wall_ns = 0;
    int64_t cpu_h_ns = 0;
    int64_t cpu_c_ns = 0;
    int64_t pure_preproc_cpu_h_ns = 0;
    int64_t pure_preproc_cpu_c_ns = 0;
    int64_t state_cpu_h_ns = 0;
    int64_t state_cpu_c_ns = 0;
    uint64_t payload_bytes = 0;
    uint64_t transport_bytes = 0;
};

struct InvTraceRow {
    double elapsed_ms = 0.0;
    int live_pool = 0;
    int inflight = 0;
    uint64_t ready_unique = 0;
    uint64_t delivered = 0;
    int queue_depth = 0;
    std::string phase;
};

struct QueuedReq {
    int ridx = 0;
    int64_t offered_ns = 0;
    int64_t enqueued_ns = 0;
};

std::string to_sid_hex(const std::string& req_id, int sid_idx) {
    std::string s = req_id + "#" + std::to_string(sid_idx);
    return br_mpc::bytes_to_hex(reinterpret_cast<const uint8_t*>(s.data()), s.size());
}

std::string opt_i64(int64_t v) {
    return (v < 0) ? "" : std::to_string(v);
}

} // namespace

int main(int argc, char** argv) {
    std::string party_bin;
    std::string run_id = "run-0";
    std::string out_dir;
    std::string policy_name = "bounded4";
    std::string suite_id = "sequential";
    std::string fault_profile = "none";
    std::string fault_plan_path;
    uint64_t seed = 20261202ULL;
    int num_requests = 50;
    int max_attempts = 32;
    int pool_capacity = 16;
    int batch_size = 8;
    int concurrency = 1;
    int refill_workers = 1;
    int64_t deadline_ms = 60000;
    int64_t half_rtt_us = 0;
    int op_crash_after_req = -1;
    double arrival_rate_rps = 0.0;
    std::string workflow = "standard";      // standard | nb_auth | nb_auth_precheck | nb_auth_v3
    std::string retry_mode = "new_sid";     // new_sid | idempotent_exact | rbf_digest_change | mixed_abc | semantic_plan
    std::string crash_bind_mode = "none";   // none | after_reserve | after_commit
    std::string approver_bin;
    std::string ext_approver_port_file;
    std::string ext_approver_pubkey_file;
    std::string ext_approver_auth_key;
    std::string export_policy_only_path;
    int64_t approver_delay_us = 0;
    int max_preproc_concurrency = 0;        // 0 = unlimited; >0 enforces equal preproc concurrency across pool & on-demand

    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto next = [&](const char* name) -> std::string {
            if (i + 1 >= argc) throw std::runtime_error(std::string("Missing arg for ") + name);
            return argv[++i];
        };
        if (a == "--party-bin") party_bin = next("--party-bin");
        else if (a == "--run-id") run_id = next("--run-id");
        else if (a == "--out-dir") out_dir = next("--out-dir");
        else if (a == "--policy") policy_name = next("--policy");
        else if (a == "--suite") suite_id = next("--suite");
        else if (a == "--fault-profile") fault_profile = next("--fault-profile");
        else if (a == "--fault-plan") fault_plan_path = next("--fault-plan");
        else if (a == "--seed") seed = std::stoull(next("--seed"));
        else if (a == "--requests") num_requests = std::stoi(next("--requests"));
        else if (a == "--max-attempts") max_attempts = std::stoi(next("--max-attempts"));
        else if (a == "--pool-capacity") pool_capacity = std::stoi(next("--pool-capacity"));
        else if (a == "--batch-size") batch_size = std::stoi(next("--batch-size"));
        else if (a == "--concurrency") concurrency = std::stoi(next("--concurrency"));
        else if (a == "--refill-workers") refill_workers = std::stoi(next("--refill-workers"));
        else if (a == "--deadline-ms") deadline_ms = std::stoll(next("--deadline-ms"));
        else if (a == "--half-rtt-us") half_rtt_us = std::stoll(next("--half-rtt-us"));
        else if (a == "--op-crash-after-req") op_crash_after_req = std::stoi(next("--op-crash-after-req"));
        else if (a == "--arrival-rate-rps") arrival_rate_rps = std::stod(next("--arrival-rate-rps"));
        else if (a == "--workflow") workflow = next("--workflow");
        else if (a == "--retry-mode") retry_mode = next("--retry-mode");
        else if (a == "--crash-bind-mode") crash_bind_mode = next("--crash-bind-mode");
        else if (a == "--approver-bin") approver_bin = next("--approver-bin");
        else if (a == "--external-approver-port-file") ext_approver_port_file = next("--external-approver-port-file");
        else if (a == "--external-approver-pubkey-file") ext_approver_pubkey_file = next("--external-approver-pubkey-file");
        else if (a == "--external-approver-auth-key") ext_approver_auth_key = next("--external-approver-auth-key");
        else if (a == "--export-policy-only") export_policy_only_path = next("--export-policy-only");
        else if (a == "--approver-delay-us") approver_delay_us = std::stoll(next("--approver-delay-us"));
        else if (a == "--max-preproc-concurrency") max_preproc_concurrency = std::stoi(next("--max-preproc-concurrency"));
    }

    if (party_bin.empty() || out_dir.empty()) {
        std::cerr << "Required: --party-bin and --out-dir\n";
        return 2;
    }
    if (refill_workers < 1) refill_workers = 1;

    PolicySpec pol = parse_policy(policy_name);
    std::filesystem::remove_all(out_dir);
    std::filesystem::create_directories(out_dir);
    std::string proc_dir = out_dir + "/.proc_state";

    // Load fault plan if supplied
    std::map<std::string, std::vector<std::string>> fault_plan;
    if (!fault_plan_path.empty()) {
        std::ifstream fpf(fault_plan_path);
        if (!fpf.is_open()) throw std::runtime_error("Cannot open fault plan: " + fault_plan_path);
        std::string line;
        while (std::getline(fpf, line)) {
            if (line.empty()) continue;
            std::string rid = extract_json_str(line, "request_id");
            int idx = extract_json_int(line, "attempt_index");
            std::string flt = extract_json_str(line, "scheduled_fault");
            if (rid.empty() || idx < 0) continue;
            if (static_cast<int>(fault_plan[rid].size()) <= idx) fault_plan[rid].resize(idx + 1, "NONE");
            fault_plan[rid][idx] = flt;
        }
    }

    // Legacy in-process approver only for v2 backward compat; Phase 3 uses standalone OS process br_mpc_approver
    br_mpc::ExternalPolicyApprover approver(seed ^ 0x4E4241555448ULL);
    std::atomic<int64_t> total_approver_cpu_ns{0};
    std::atomic<uint64_t> total_approver_payload_bytes{0};
    std::atomic<uint64_t> total_approver_wire_bytes{0};
    // Build Approver-owned immutable policy rules deterministically from fault_plan
    // (V4 hardening: no policy_allow boolean is ever transmitted on the wire!)
    auto write_approver_policy_file = [&](const std::string& pf_path) {
        std::ofstream pfs(pf_path, std::ios::trunc);
        pfs << "# Approver-owned policy generated for run_id=" << run_id << "\n";
        pfs << "allow_key_prefix key-" << run_id << "\n";
        for (const auto& kv : fault_plan) {
            const std::string& rid = kv.first;
            const auto& flts = kv.second;
            bool use_exact_next = false;
            std::string exact_sid;
            std::map<std::string, uint64_t> sid_calls;
            for (size_t att = 0; att < flts.size(); ++att) {
                const std::string& rf = flts[att];
                std::string sid_h = (use_exact_next && !exact_sid.empty()) ? exact_sid : to_sid_hex(rid, static_cast<int>(att));
                use_exact_next = false;
                if (rf == "PRE_BIND" || rf == "PRECHECK_REJECT") continue;
                if (!pol.early_bind && (rf == "POST_BIND_PRE_COMPLETE" || rf == "EXACT_RETRANSMIT" ||
                                        rf == "POST_BIND_NEW_SID" || rf == "POST_BIND_RBF_DIGEST")) {
                    // Deferred pre-auth calls digest-only approver, which should allow
                    continue;
                }
                uint64_t cnum = ++sid_calls[sid_h];
                if (rf == "POST_BIND_NEW_SID" || rf == "POST_BIND_RBF_DIGEST") {
                    pfs << "deny_sid_call " << sid_h << " " << cnum << "\n";
                }
                bool do_exact = (rf == "EXACT_RETRANSMIT") || (rf == "POST_BIND_PRE_COMPLETE" && retry_mode == "idempotent_exact");
                if (do_exact) {
                    exact_sid = sid_h;
                    use_exact_next = true;
                }
            }
        }
        pfs.flush();
    };
    if (!export_policy_only_path.empty()) {
        write_approver_policy_file(export_policy_only_path);
        return 0;
    }

    bool use_external_approver = !ext_approver_port_file.empty() && !ext_approver_pubkey_file.empty() && !ext_approver_auth_key.empty();
    bool use_standalone_approver = use_external_approver || !approver_bin.empty();
    if (pol.nb_auth_enforced && !use_standalone_approver) {
        std::cerr << "Policy " << pol.name << " requires --approver-bin or --external-approver-* for hardened 3-process NB-Auth\n";
        return 2;
    }

    br_mpc::TwoProcessCluster cluster(party_bin, proc_dir, "br-mpc-exp", half_rtt_us);
    if (use_external_approver) {
        cluster.configure_external_approver(ext_approver_port_file, ext_approver_pubkey_file, ext_approver_auth_key, pol.nb_auth_enforced);
    } else if (use_standalone_approver) {
        std::string policy_path = proc_dir + "/approver_policy.conf";
        write_approver_policy_file(policy_path);
        cluster.configure_approver(approver_bin, approver_delay_us, pol.nb_auth_enforced, policy_path);
    }
    cluster.start_all();

    std::string key_id = "key-" + run_id;
    std::string epoch = "epoch-" + std::to_string(seed);
    elliptic_curve256_point_t pubkey{};
    std::array<uint8_t, 20> eth_addr{};
    int64_t kg_wall_ns = 0, kg_cpu_h_ns = 0, kg_cpu_c_ns = 0;
    uint64_t kg_pb = 0, kg_wb = 0;
    if (!cluster.setup_key(key_id, epoch, pol.db_mode, pol.cap, pubkey, eth_addr, kg_wall_ns, kg_cpu_h_ns, kg_cpu_c_ns, kg_pb, kg_wb, pol.nb_auth_enforced)) {
        std::cerr << "Keygen failed\n";
        return 1;
    }

    // Reset exact per-RPC CPU accumulators after keygen so warmup + measurement are cleanly separated
    cluster.reset_cpu_accumulators();

    std::mutex preproc_mu;
    std::vector<PreprocRow> preproc_rows;
    std::atomic<uint32_t> next_slot_idx{0};
    std::atomic<uint64_t> gen_seq{0};
    std::atomic<uint64_t> total_ready_unique{0};

    // Pool state
    std::mutex pool_mu;
    std::condition_variable pool_cv;
    std::condition_variable refill_cv;
    std::deque<PoolSlot> live_pool;
    int inflight_checked_out = 0;
    int inflight_refill_slots = 0;
    std::atomic<bool> stop_refill{false};
    int64_t pool_empty_ns_total = 0;
    int64_t pool_empty_since_ns = -1;
    uint64_t peak_queue_depth = 0;
    uint64_t requests_waited_for_pool = 0;

    // External request queue
    std::mutex req_q_mu;
    std::condition_variable req_q_cv;
    std::deque<QueuedReq> req_queue;
    bool all_offered = false;

    // Inventory trace
    std::mutex trace_mu;
    std::vector<InvTraceRow> inv_trace;
    std::atomic<int64_t> meas_start_ns_atom{0};
    std::atomic<uint64_t> total_verified_deliveries{0};
    std::atomic<uint64_t> offered_so_far{0};

    auto get_cur_phase = [&]() -> std::string {
        if (num_requests < 200) return "all";
        uint64_t o = offered_so_far.load();
        int init_n = std::max(1, pool_capacity);
        if (static_cast<int>(o) < init_n) return "initial_inventory";
        if (static_cast<int>(o) >= num_requests - 50) return "drain_down";
        return "steady_state";
    };

    auto sample_inventory_locked = [&](int lp, int infl) {
        int64_t ms0 = meas_start_ns_atom.load();
        if (ms0 <= 0) return;
        double ems = static_cast<double>(br_mpc::now_mono_ns() - ms0) / 1e6;
        int qd = 0;
        {
            std::lock_guard<std::mutex> qlg(req_q_mu);
            qd = static_cast<int>(req_queue.size());
        }
        std::lock_guard<std::mutex> tlg(trace_mu);
        inv_trace.push_back({ems, lp, infl, total_ready_unique.load(), total_verified_deliveries.load(), qd, get_cur_phase()});
    };

    std::mutex preproc_sem_mu;
    std::condition_variable preproc_sem_cv;
    int preproc_inflight_calls = 0;

    auto run_preproc = [&](uint32_t cnt, const std::string& phase) -> std::vector<PoolSlot> {
        if (max_preproc_concurrency > 0) {
            std::unique_lock<std::mutex> slk(preproc_sem_mu);
            preproc_sem_cv.wait(slk, [&]() { return preproc_inflight_calls < max_preproc_concurrency; });
            ++preproc_inflight_calls;
        }
        struct PreprocSemRelease {
            int max_c;
            std::mutex& mu;
            std::condition_variable& cv;
            int& infl;
            ~PreprocSemRelease() {
                if (max_c > 0) {
                    std::lock_guard<std::mutex> lg(mu);
                    --infl;
                    cv.notify_one();
                }
            }
        } sem_guard{max_preproc_concurrency, preproc_sem_mu, preproc_sem_cv, preproc_inflight_calls};

        uint32_t start_idx = next_slot_idx.fetch_add(cnt);
        auto b = cluster.preprocess_batch(key_id, start_idx, cnt, start_idx + cnt);
        uint64_t gid = ++gen_seq;
        {
            std::lock_guard<std::mutex> lg(preproc_mu);
            preproc_rows.push_back({
                "gen-" + std::to_string(gid),
                phase,
                b.requested,
                b.ready_unique,
                b.duplicates,
                b.failed,
                b.wall_ns,
                b.cpu_h_ns,
                b.cpu_c_ns,
                b.pure_preproc_cpu_h_ns,
                b.pure_preproc_cpu_c_ns,
                b.state_cpu_h_ns,
                b.state_cpu_c_ns,
                b.payload_bytes,
                b.wire_bytes
            });
        }
        total_ready_unique.fetch_add(b.ready_unique);
        std::vector<PoolSlot> out;
        for (const auto& [sidx, rh] : b.slots) {
            out.push_back({sidx, rh, 0});
        }
        return out;
    };

    // Warmup for pool modes (parallelized with refill_workers when > 1)
    int64_t warmup_wall_ns = 0;
    uint64_t initial_ready = 0;
    if (pol.precompute_pool && pool_capacity > 0) {
        int64_t w0 = br_mpc::now_mono_ns();
        std::atomic<int> rem_warm{pool_capacity};
        int w_threads = std::min(refill_workers, std::max(1, (pool_capacity + batch_size - 1) / batch_size));
        std::vector<std::thread> warmers;
        for (int wi = 0; wi < w_threads; ++wi) {
            warmers.emplace_back([&]() {
                while (true) {
                    int r = rem_warm.fetch_sub(batch_size);
                    if (r <= 0) break;
                    uint32_t chunk = static_cast<uint32_t>(std::min(r, batch_size));
                    auto vec = run_preproc(chunk, "warmup");
                    std::lock_guard<std::mutex> lg(pool_mu);
                    for (auto& s : vec) live_pool.push_back(std::move(s));
                    initial_ready += vec.size();
                }
            });
        }
        for (auto& t : warmers) t.join();
        warmup_wall_ns = br_mpc::now_mono_ns() - w0;
    }

    auto warmup_ccpu = cluster.get_cumulative_cpu();
    int64_t warmup_pure_preproc_cpu_ns = warmup_ccpu.pure_preproc_h_ns + warmup_ccpu.pure_preproc_c_ns;
    int64_t warmup_state_cpu_ns = warmup_ccpu.state_persist_h_ns + warmup_ccpu.state_persist_c_ns;

    // Background replenishment workers
    std::vector<std::thread> refill_threads;
    if (pol.precompute_pool && pool_capacity > 0) {
        for (int rw = 0; rw < refill_workers; ++rw) {
            refill_threads.emplace_back([&]() {
                while (!stop_refill.load()) {
                    int need = 0;
                    {
                        std::unique_lock<std::mutex> lk(pool_mu);
                        refill_cv.wait_for(lk, std::chrono::milliseconds(10), [&]() {
                            if (stop_refill.load()) return true;
                            int cur = static_cast<int>(live_pool.size()) + inflight_checked_out + inflight_refill_slots;
                            return (pool_capacity - cur >= batch_size) || (live_pool.empty() && cur < pool_capacity);
                        });
                        if (stop_refill.load()) break;
                        int cur = static_cast<int>(live_pool.size()) + inflight_checked_out + inflight_refill_slots;
                        if (pool_capacity - cur >= batch_size || (live_pool.empty() && cur < pool_capacity)) {
                            need = std::min(batch_size, pool_capacity - cur);
                            if (need > 0) inflight_refill_slots += need;
                        }
                    }
                    if (need > 0) {
                        auto vec = run_preproc(static_cast<uint32_t>(need), "replenish");
                        std::lock_guard<std::mutex> lg(pool_mu);
                        inflight_refill_slots -= need;
                        if (pool_empty_since_ns >= 0 && !vec.empty()) {
                            pool_empty_ns_total += (br_mpc::now_mono_ns() - pool_empty_since_ns);
                            pool_empty_since_ns = -1;
                        }
                        for (auto& s : vec) live_pool.push_back(std::move(s));
                        sample_inventory_locked(static_cast<int>(live_pool.size()), inflight_checked_out);
                        pool_cv.notify_all();
                    }
                }
            });
        }
    }

    auto metrics_meas_start_H = cluster.get_metrics("H", key_id);
    auto metrics_meas_start_C = cluster.get_metrics("C", key_id);
    auto metrics_meas_start_A = cluster.get_approver_metrics();
    int64_t coord_cpu_start_ns = br_mpc::now_process_cpu_ns();
    int64_t meas_start_ns = br_mpc::now_mono_ns();
    meas_start_ns_atom.store(meas_start_ns);
    {
        std::lock_guard<std::mutex> lg(pool_mu);
        sample_inventory_locked(static_cast<int>(live_pool.size()), inflight_checked_out);
    }

    // Build shared deterministic external arrival schedule
    std::vector<int64_t> offered_offset_ns(num_requests, 0);
    if (arrival_rate_rps > 0.0) {
        std::mt19937_64 rng(seed ^ 0xA221A1ULL);
        std::exponential_distribution<double> exp_dist(arrival_rate_rps);
        double cur_s = 0.0;
        for (int i = 0; i < num_requests; ++i) {
            if (i > 0) cur_s += exp_dist(rng);
            offered_offset_ns[i] = static_cast<int64_t>(cur_s * 1e9);
        }
    }

    // Output collection
    std::mutex out_mu;
    std::vector<RequestRow> request_rows(num_requests);
    std::vector<AttemptRow> attempt_rows;
    std::vector<std::string> signed_tx_samples;

    std::atomic<uint64_t> total_bind_new{0};
    std::atomic<uint64_t> total_bind_cached{0};
    std::atomic<uint64_t> total_clean_aborts{0};
    std::atomic<uint64_t> total_honest_releases{0};
    std::atomic<uint64_t> native_retired_completion{0};
    std::atomic<uint64_t> native_retired_other{0};
    std::atomic<uint64_t> total_op_crashes{0};
    std::atomic<uint64_t> total_r_precommit_ok{0};
    std::atomic<uint64_t> total_r_precommit_missing{0};
    std::atomic<bool> op_crash_done{false};
    std::mutex crash_mu;

    auto checkout_slot = [&](int64_t req_deadline_ns, int64_t& out_wait_ns, PoolSlot& out_slot) -> bool {
        if (pol.on_demand) {
            int64_t w0 = br_mpc::now_mono_ns();
            auto vec = run_preproc(1, "on_demand");
            out_wait_ns += (br_mpc::now_mono_ns() - w0);
            if (vec.empty()) return false;
            out_slot = vec[0];
            return true;
        }
        int64_t w0 = br_mpc::now_mono_ns();
        std::unique_lock<std::mutex> lk(pool_mu);
        bool waited = false;
        while (live_pool.empty()) {
            if (!waited) {
                waited = true;
                ++requests_waited_for_pool;
                if (pool_empty_since_ns < 0) pool_empty_since_ns = br_mpc::now_mono_ns();
                refill_cv.notify_all();
            }
            if (br_mpc::now_mono_ns() >= req_deadline_ns) {
                out_wait_ns += (br_mpc::now_mono_ns() - w0);
                return false;
            }
            pool_cv.wait_for(lk, std::chrono::milliseconds(10), [&]() { return !live_pool.empty(); });
        }
        out_slot = live_pool.front();
        live_pool.pop_front();
        ++inflight_checked_out;
        sample_inventory_locked(static_cast<int>(live_pool.size()), inflight_checked_out);
        refill_cv.notify_one();
        out_wait_ns += (br_mpc::now_mono_ns() - w0);
        return true;
    };

    auto return_live_slot = [&](PoolSlot slot) {
        if (pol.on_demand) {
            uint64_t rpb = 0, rwb = 0;
            cluster.retire_both(key_id, slot.R_hex, "on_demand_unconsumed_discard", rpb, rwb);
            return;
        }
        std::lock_guard<std::mutex> lg(pool_mu);
        --inflight_checked_out;
        live_pool.push_back(std::move(slot));
        sample_inventory_locked(static_cast<int>(live_pool.size()), inflight_checked_out);
        pool_cv.notify_all();
    };

    auto finish_retired_slot = [&]() {
        if (pol.on_demand) return;
        std::lock_guard<std::mutex> lg(pool_mu);
        --inflight_checked_out;
        sample_inventory_locked(static_cast<int>(live_pool.size()), inflight_checked_out);
        refill_cv.notify_all();
    };

    // Dispatcher thread (open-loop when arrival_rate_rps > 0; immediate burst when concurrency > 1 & rate==0; sequential handled inline)
    bool use_dispatcher = (arrival_rate_rps > 0.0 || concurrency > 1);
    std::thread dispatcher;
    if (use_dispatcher) {
        dispatcher = std::thread([&]() {
            for (int ridx = 0; ridx < num_requests; ++ridx) {
                int64_t target_offer_ns = meas_start_ns + offered_offset_ns[ridx];
                if (arrival_rate_rps > 0.0) {
                    while (true) {
                        int64_t now = br_mpc::now_mono_ns();
                        if (now >= target_offer_ns) break;
                        int64_t rem_us = (target_offer_ns - now) / 1000;
                        if (rem_us > 1000) std::this_thread::sleep_for(std::chrono::microseconds(rem_us / 2));
                        else std::this_thread::sleep_for(std::chrono::microseconds(100));
                    }
                }
                int64_t enq_ns = br_mpc::now_mono_ns();
                offered_so_far.store(static_cast<uint64_t>(ridx + 1));
                {
                    std::lock_guard<std::mutex> lg(req_q_mu);
                    req_queue.push_back({ridx, target_offer_ns, enq_ns});
                    if (req_queue.size() > peak_queue_depth) peak_queue_depth = req_queue.size();
                }
                req_q_cv.notify_one();
            }
            {
                std::lock_guard<std::mutex> lg(req_q_mu);
                all_offered = true;
            }
            req_q_cv.notify_all();
        });
    }

    std::atomic<int> seq_next_req{0};
    std::atomic<uint64_t> active_workers{0};
    std::vector<std::thread> workers;

    for (int wid = 0; wid < concurrency; ++wid) {
        workers.emplace_back([&]() {
            while (true) {
                QueuedReq qreq{};
                if (use_dispatcher) {
                    std::unique_lock<std::mutex> lk(req_q_mu);
                    req_q_cv.wait(lk, [&]() { return !req_queue.empty() || all_offered; });
                    if (req_queue.empty() && all_offered) break;
                    qreq = req_queue.front();
                    req_queue.pop_front();
                } else {
                    int ridx = seq_next_req.fetch_add(1);
                    if (ridx >= num_requests) break;
                    int64_t tnow = br_mpc::now_mono_ns();
                    qreq = {ridx, tnow, tnow};
                    offered_so_far.store(static_cast<uint64_t>(ridx + 1));
                }

                int ridx = qreq.ridx;
                int64_t offered_ns = qreq.offered_ns;
                int64_t enqueued_ns = qreq.enqueued_ns;
                int64_t worker_start_ns = br_mpc::now_mono_ns();

                // Operational hard crash mid-run (E03 / Task 5)
                if (op_crash_after_req >= 0 && ridx == op_crash_after_req && !op_crash_done.exchange(true)) {
                    std::lock_guard<std::mutex> clg(crash_mu);
                    cluster.kill_party_hard("H");
                    cluster.restart_party("H");
                    ++total_op_crashes;
                }

                uint64_t cur_active = ++active_workers;
                {
                    std::lock_guard<std::mutex> lg(out_mu);
                    if (cur_active > peak_queue_depth) peak_queue_depth = cur_active;
                }

                char rbuf_id[32];
                snprintf(rbuf_id, sizeof(rbuf_id), "req-%06d", ridx);
                std::string req_id(rbuf_id);

                auto base_tx = br_mpc::make_synthetic_evm_tx(seed, static_cast<uint64_t>(ridx));
                auto tx = base_tx;
                auto sighash = br_mpc::evm_tx_sighash(tx);
                elliptic_curve256_scalar_t m_sc{};
                bool reduced = false;
                br_mpc::scalar_bytes_to_mod_q(sighash.data(), m_sc, reduced);
                std::string m_hex = br_mpc::bytes_to_hex(m_sc, 32);

                int64_t req_deadline_ns = offered_ns + deadline_ms * 1000000LL;
                int64_t req_pool_wait_ns = 0;
                int64_t req_bind_start_ns = -1;
                int64_t req_bind_end_ns = -1;
                int64_t req_comp_start_ns = -1;
                int64_t req_bind_lat_ns = 0;
                int64_t req_comp_lat_ns = 0;

                bool req_delivered = false;
                bool req_verified = false;
                std::string req_outcome = "FAILED_MAX_ATTEMPTS";
                int attempts_done = 0;
                std::string r_precommit_str = (workflow == "standard") ? "na" : "false";

                std::optional<PoolSlot> retained_slot;
                std::string exact_replay_sid;
                bool use_exact_replay_next = false;
                int semantic_rbf_bumps = 0;

                int init_n = std::max(1, pool_capacity);
                std::string phase_tag = "all";
                if (num_requests >= 200) {
                    if (ridx < init_n) phase_tag = "initial_inventory";
                    else if (ridx >= num_requests - 50) phase_tag = "drain_down";
                    else phase_tag = "steady_state";
                }

                // Task 4 Scenario D: hard bind-crash points on ridx 10, 20, 30, 40
                bool is_crash_bind_req = (crash_bind_mode != "none" && pol.early_bind &&
                                          (ridx == 10 || ridx == 20 || ridx == 30 || ridx == 40));
                bool crash_bind_injected_here = false;

                for (int att = 0; att < max_attempts; ++att) {
                    if (br_mpc::now_mono_ns() >= req_deadline_ns) {
                        req_outcome = "TIMEOUT";
                        break;
                    }
                    ++attempts_done;

                    std::string req_fault = "NONE";
                    auto fp_it = fault_plan.find(req_id);
                    if (fp_it != fault_plan.end() && att < static_cast<int>(fp_it->second.size())) {
                        req_fault = fp_it->second[att];
                    }

                    // Determine Task 4 scenario class for this retry
                    bool scenario_A_retransmit = false;
                    bool scenario_C_digest_bump = false;
                    if (retry_mode == "idempotent_exact") {
                        scenario_A_retransmit = true;
                    } else if (retry_mode == "rbf_digest_change") {
                        scenario_C_digest_bump = true;
                    } else if (retry_mode == "mixed_abc") {
                        int bucket = ridx % 4;
                        if (bucket == 0 || bucket == 1) scenario_A_retransmit = true;      // 50% exact retransmit
                        else if (bucket == 3) scenario_C_digest_bump = true;               // 25% RBF gas/digest bump
                        // bucket == 2 -> 25% Scenario B new-sid re-auth
                    }

                    // Bump EIP-155 gas_price_wei (+12.5% per RBF retry) -> genuinely new sighash m'
                    int bump_n = (semantic_rbf_bumps > 0) ? semantic_rbf_bumps : (scenario_C_digest_bump ? att : 0);
                    if (bump_n > 0) {
                        tx = base_tx;
                        tx.gas_price_wei = base_tx.gas_price_wei + (base_tx.gas_price_wei * static_cast<uint64_t>(bump_n)) / 8ULL;
                        sighash = br_mpc::evm_tx_sighash(tx);
                        br_mpc::scalar_bytes_to_mod_q(sighash.data(), m_sc, reduced);
                        m_hex = br_mpc::bytes_to_hex(m_sc, 32);
                    }

                    AttemptRow ar;
                    ar.request_id = req_id;
                    ar.attempt_index = att;
                    ar.key_id = key_id;
                    if (use_exact_replay_next && !exact_replay_sid.empty()) {
                        ar.sid_hex = exact_replay_sid;
                        use_exact_replay_next = false;
                    } else {
                        ar.sid_hex = to_sid_hex(req_id, att);
                    }
                    ar.requested_fault = req_fault;
                    ar.started_ns = br_mpc::now_mono_ns();
                    int64_t op_cpu = 0;

                    // 1. PRE_BIND fault occurs before touching any slot/binding in ALL policies
                    if (req_fault == "PRE_BIND") {
                        ar.actual_fault_stage = "PRE_BIND";
                        ar.outcome = "ABORT_PRE_BIND";
                        ar.retry_class = "pre_bind";
                        ar.ended_ns = br_mpc::now_mono_ns();
                        std::lock_guard<std::mutex> lg(out_mu);
                        attempt_rows.push_back(std::move(ar));
                        continue;
                    }

                    // 1b. Semantic PRECHECK_REJECT: candidate-independent check (does NOT depend on Y/r).
                    // JIT-NB*, On-demand-NB*, and Deferred execute prechecks BEFORE acquiring/binding any slot!
                    if (req_fault == "PRECHECK_REJECT" && (pol.jit_precheck || !pol.early_bind)) {
                        ar.actual_fault_stage = "PRECHECK_BEFORE_BIND";
                        ar.outcome = "ABORT_PRECHECK_NO_SLOT";
                        ar.retry_class = "precheck_clean";
                        ar.ended_ns = br_mpc::now_mono_ns();
                        std::lock_guard<std::mutex> lg(out_mu);
                        attempt_rows.push_back(std::move(ar));
                        continue;
                    }

                    // Task 1.3 legacy nb_auth_precheck: move 50% of clean aborts (even ridx) BEFORE H_BIND
                    if (workflow == "nb_auth_precheck" && req_fault == "POST_BIND_PRE_COMPLETE" && (ridx % 2 == 0)) {
                        ar.actual_fault_stage = "PRE_BIND_PRECHECK";
                        ar.outcome = "ABORT_PRECHECK_NO_SLOT";
                        ar.retry_class = "precheck_clean";
                        ar.ended_ns = br_mpc::now_mono_ns();
                        std::lock_guard<std::mutex> lg(out_mu);
                        attempt_rows.push_back(std::move(ar));
                        continue;
                    }

                    // 2. For Deferred / Native / legacy On-demand (!pol.early_bind): pre-authorization aborts occur BEFORE H_DEFERRED_SIGN
                    bool is_semantic_post_bind = (req_fault == "POST_BIND_PRE_COMPLETE" ||
                                                  req_fault == "EXACT_RETRANSMIT" ||
                                                  req_fault == "POST_BIND_NEW_SID" ||
                                                  req_fault == "POST_BIND_RBF_DIGEST");
                    if (!pol.early_bind && is_semantic_post_bind) {
                        if (req_fault == "POST_BIND_RBF_DIGEST") {
                            ++semantic_rbf_bumps;
                        }
                        // In NB-Auth / standalone approver mode, digest-only approver inspects & handles before signing
                        if (use_standalone_approver) {
                            auto dresp = cluster.request_digest_only_ticket(
                                3, key_id, epoch, ar.sid_hex, m_hex, "tx:deferred_precheck",
                                br_mpc::now_unix_ms() + 60000);
                            total_approver_cpu_ns.fetch_add(dresp.approver_cpu_ns);
                            total_approver_payload_bytes.fetch_add(dresp.payload_bytes);
                            total_approver_wire_bytes.fetch_add(dresp.wire_bytes);
                            ar.payload_bytes += dresp.payload_bytes;
                            ar.transport_bytes += dresp.wire_bytes;
                        } else if (workflow != "standard") {
                            int64_t ac0 = br_mpc::now_thread_cpu_ns();
                            std::array<uint8_t, 64> tmp_sig{};
                            approver.issue_digest_only_ticket(key_id, m_hex, ar.sid_hex, tmp_sig);
                            total_approver_cpu_ns.fetch_add(br_mpc::now_thread_cpu_ns() - ac0);
                        }
                        ar.actual_fault_stage = "PRE_AUTHORIZATION_ABORT";
                        ar.outcome = "ABORT_PRE_AUTH_NO_SLOT";
                        ar.retry_class = (req_fault == "EXACT_RETRANSMIT") ? "exact_retransmit_no_slot" :
                                         (req_fault == "POST_BIND_RBF_DIGEST") ? "rbf_digest_no_slot" : "clean_pre_auth";
                        ar.ended_ns = br_mpc::now_mono_ns();
                        std::lock_guard<std::mutex> lg(out_mu);
                        attempt_rows.push_back(std::move(ar));
                        continue;
                    }

                    // 3. Acquire slot
                    PoolSlot slot;
                    if (retained_slot.has_value()) {
                        slot = *retained_slot;
                        retained_slot.reset();
                    } else {
                        if (!checkout_slot(req_deadline_ns, req_pool_wait_ns, slot)) {
                            ar.actual_fault_stage = "POOL_TIMEOUT";
                            ar.outcome = "TIMEOUT_POOL_WAIT";
                            ar.retry_class = "deadline";
                            ar.ended_ns = br_mpc::now_mono_ns();
                            std::lock_guard<std::mutex> lg(out_mu);
                            attempt_rows.push_back(std::move(ar));
                            req_outcome = "TIMEOUT";
                            break;
                        }
                    }
                    ar.R_hex = slot.R_hex;

                    // 4. Early-bind / JIT-NB / On-demand-NB path
                    br_mpc::BindResult br;
                    std::string expected_r_hex;
                    std::array<uint8_t, 64> nb_ticket{};
                    br_mpc::NbAuthProof nb_proof{};
                    if (pol.early_bind) {
                        // Task 4 Scenario D: hard crash injection during H_BIND
                        if (is_crash_bind_req && !crash_bind_injected_here) {
                            crash_bind_injected_here = true;
                            std::lock_guard<std::mutex> clg(crash_mu);
                            auto cp = (crash_bind_mode == "after_reserve")
                                          ? br_mpc::AuthorityCrashPoint::AFTER_RESERVE_BEFORE_COMMIT
                                          : br_mpc::AuthorityCrashPoint::AFTER_COMMIT_BEFORE_REPLY;
                            uint64_t pb = 0, wb = 0;
                            int64_t bt0 = br_mpc::now_mono_ns();
                            if (req_bind_start_ns < 0) req_bind_start_ns = bt0;
                            cluster.bind_H(key_id, epoch, pol.db_mode, slot.R_hex, m_hex, ar.sid_hex, true, pb, wb, cp, true, &op_cpu);
                            int64_t bt1 = br_mpc::now_mono_ns();
                            req_bind_end_ns = bt1;
                            req_bind_lat_ns += (bt1 - bt0);
                            cluster.restart_party("H");
                            ++total_op_crashes;
                            ar.payload_bytes += pb;
                            ar.transport_bytes += wb;

                            if (crash_bind_mode == "after_reserve") {
                                // Fail-closed on startup retired H's entry as ambiguous; mirror retire on C
                                br_mpc::BinWriter cw;
                                cw.str(key_id); cw.str(slot.R_hex); cw.str("ambiguous");
                                std::string rop; std::vector<uint8_t> rbuf; uint64_t cpb = 0, cwb = 0;
                                int64_t ccpu = 0;
                                cluster.rpc("C", "RETIRE_ENTRY", cw.buf, rop, rbuf, cpb, cwb, &ccpu);
                                ar.cpu_c_ns += ccpu;
                                ar.retired = true;
                                finish_retired_slot();
                                ar.actual_fault_stage = "CRASH_AFTER_RESERVE";
                                ar.outcome = "CRASH_FAIL_CLOSED_RETIRED";
                                ar.retry_class = "crash_fail_closed";
                            } else {
                                // AFTER_COMMIT_BEFORE_REPLY: exact idempotent retry with same (m, sid) on SAME slot!
                                retained_slot = slot;
                                exact_replay_sid = ar.sid_hex;
                                use_exact_replay_next = true;
                                ar.retired = false;
                                ar.actual_fault_stage = "CRASH_AFTER_COMMIT";
                                ar.outcome = "CRASH_IDEMPOTENT_RESUME_NEXT";
                                ar.retry_class = "crash_idempotent_resume";
                            }
                            ar.ended_ns = br_mpc::now_mono_ns();
                            std::lock_guard<std::mutex> lg(out_mu);
                            attempt_rows.push_back(std::move(ar));
                            continue;
                        }

                        uint64_t pb = 0, wb = 0;
                        op_cpu = 0;
                        int64_t bt0 = br_mpc::now_mono_ns();
                        if (req_bind_start_ns < 0) req_bind_start_ns = bt0;
                        br = cluster.bind_H(key_id, epoch, pol.db_mode, slot.R_hex, m_hex, ar.sid_hex, true, pb, wb, br_mpc::AuthorityCrashPoint::NONE, false, &op_cpu);
                        int64_t bt1 = br_mpc::now_mono_ns();
                        req_bind_end_ns = bt1;
                        req_bind_lat_ns += (bt1 - bt0);
                        ar.cpu_h_ns += op_cpu;
                        ar.payload_bytes += pb;
                        ar.transport_bytes += wb;
                        if (!br.ok) {
                            ar.actual_fault_stage = "BIND_REJECT";
                            ar.outcome = "BIND_ERR_" + br.error_code;
                            ar.retry_class = "error";
                            ar.ended_ns = br_mpc::now_mono_ns();
                            finish_retired_slot();
                            std::lock_guard<std::mutex> lg(out_mu);
                            attempt_rows.push_back(std::move(ar));
                            continue;
                        }
                        if (br.cached_hit) {
                            ++total_bind_cached;
                            ar.cached_hit = true;
                        } else {
                            ++total_bind_new;
                            ar.bound_new = true;
                            ++slot.bindings_used;
                        }

                        // NB-Auth: standalone br_mpc_approver OS process issues cryptographic ticket bound to (key_id, epoch, sid, m, R, Y, binding_id, r_exp)
                        bool is_early_abort = (req_fault == "POST_BIND_PRE_COMPLETE" ||
                                               req_fault == "PRECHECK_REJECT" ||
                                               req_fault == "EXACT_RETRANSMIT" ||
                                               req_fault == "POST_BIND_NEW_SID" ||
                                               req_fault == "POST_BIND_RBF_DIGEST");
                        if (pol.nb_auth_enforced) {
                            bool r_ok = br_mpc::compute_point_x_mod_q_hex(br.Y_hex, expected_r_hex);
                            // If PRECHECK_REJECT on naive early-bind, precheck fails before calling Approver (or Approver rejects)
                            if (req_fault != "PRECHECK_REJECT") {
                                bool expect_policy_reject = (req_fault == "POST_BIND_NEW_SID" || req_fault == "POST_BIND_RBF_DIGEST");
                                auto tk = cluster.request_nb_auth_ticket(
                                    3, key_id, epoch, ar.sid_hex, m_hex, slot.R_hex, br.Y_hex,
                                    br.binding_id, expected_r_hex, "tx:evm_nb_auth_v3",
                                    br_mpc::now_unix_ms() + 60000);
                                total_approver_cpu_ns.fetch_add(tk.approver_cpu_ns);
                                total_approver_payload_bytes.fetch_add(tk.payload_bytes);
                                total_approver_wire_bytes.fetch_add(tk.wire_bytes);
                                ar.payload_bytes += tk.payload_bytes;
                                ar.transport_bytes += tk.wire_bytes;
                                if (expect_policy_reject) {
                                    if (tk.ok) {
                                        throw std::runtime_error("Approver policy failed to reject scheduled " + req_fault + " for sid=" + ar.sid_hex);
                                    }
                                } else {
                                    if (!r_ok || !tk.ok) {
                                        ar.actual_fault_stage = "NB_AUTH_FAIL";
                                        ar.outcome = "NB_AUTH_TICKET_ERROR";
                                        ar.retry_class = "error";
                                        ar.ended_ns = br_mpc::now_mono_ns();
                                        uint64_t rpb = 0, rwb = 0;
                                        cluster.retire_both(key_id, slot.R_hex, "nb_auth_error", rpb, rwb);
                                        ar.retired = true;
                                        finish_retired_slot();
                                        std::lock_guard<std::mutex> lg(out_mu);
                                        attempt_rows.push_back(std::move(ar));
                                        continue;
                                    }
                                    nb_proof = tk.proof;
                                }
                            }
                        } else if (workflow != "standard") {
                            int64_t ac0 = br_mpc::now_thread_cpu_ns();
                            bool r_ok = br_mpc::compute_point_x_mod_q_hex(br.Y_hex, expected_r_hex);
                            bool t_ok = r_ok && approver.issue_nb_auth_ticket(key_id, m_hex, ar.sid_hex, slot.R_hex, br.Y_hex, expected_r_hex, nb_ticket);
                            bool v_ok = t_ok && approver.verify_nb_auth_ticket(key_id, m_hex, ar.sid_hex, slot.R_hex, br.Y_hex, expected_r_hex, nb_ticket);
                            total_approver_cpu_ns.fetch_add(br_mpc::now_thread_cpu_ns() - ac0);
                            if (!v_ok) {
                                ar.actual_fault_stage = "NB_AUTH_FAIL";
                                ar.outcome = "NB_AUTH_TICKET_ERROR";
                                ar.retry_class = "error";
                                ar.ended_ns = br_mpc::now_mono_ns();
                                finish_retired_slot();
                                std::lock_guard<std::mutex> lg(out_mu);
                                attempt_rows.push_back(std::move(ar));
                                continue;
                            }
                        }

                        if (is_early_abort) {
                            ar.actual_fault_stage = req_fault;
                            bool do_exact_retransmit = (req_fault == "EXACT_RETRANSMIT") ||
                                                       (req_fault == "POST_BIND_PRE_COMPLETE" && scenario_A_retransmit);
                            if (do_exact_retransmit) {
                                // Exact network retransmit -> NO CLEAN_ABORT, keep same (m, sid) & live slot!
                                retained_slot = slot;
                                exact_replay_sid = ar.sid_hex;
                                use_exact_replay_next = true;
                                ar.retired = false;
                                ar.outcome = "NET_RETRANSMIT_EXACT_RETAINED";
                                ar.retry_class = "exact_retransmit_cached";
                                ar.ended_ns = br_mpc::now_mono_ns();
                                std::lock_guard<std::mutex> lg(out_mu);
                                attempt_rows.push_back(std::move(ar));
                                continue;
                            }
                            if (req_fault == "POST_BIND_RBF_DIGEST") {
                                ++semantic_rbf_bumps;
                            }
                            uint64_t cpb = 0, cwb = 0;
                            op_cpu = 0;
                            cluster.clean_abort_H(key_id, slot.R_hex, br.binding_id, cpb, cwb, &op_cpu);
                            ar.cpu_h_ns += op_cpu;
                            ar.payload_bytes += cpb;
                            ar.transport_bytes += cwb;
                            ++total_clean_aborts;
                            bool is_rbf = (req_fault == "POST_BIND_RBF_DIGEST") || scenario_C_digest_bump;
                            bool is_prechk = (req_fault == "PRECHECK_REJECT");
                            if (slot.bindings_used < pol.cap) {
                                retained_slot = slot;
                                ar.retired = false;
                                ar.outcome = "CLEAN_ABORT_RETAINED";
                                ar.retry_class = is_prechk ? "precheck_retained" : (is_rbf ? "rbf_digest_retained" : "clean_cancel_retained");
                            } else {
                                uint64_t rpb = 0, rwb = 0;
                                int64_t rch = 0, rcc = 0;
                                std::string rsn = (pol.cap == 1) ? "clean_discard" : "quota_discard";
                                cluster.retire_both(key_id, slot.R_hex, rsn, rpb, rwb, &rch, &rcc);
                                ar.cpu_h_ns += rch;
                                ar.cpu_c_ns += rcc;
                                ar.payload_bytes += rpb;
                                ar.transport_bytes += rwb;
                                ar.retired = true;
                                finish_retired_slot();
                                ar.outcome = "CLEAN_ABORT_RETIRED";
                                ar.retry_class = is_prechk ? "precheck_retired" : (is_rbf ? "rbf_digest_retired" : "clean_cancel_retired");
                            }
                            ar.ended_ns = br_mpc::now_mono_ns();
                            std::lock_guard<std::mutex> lg(out_mu);
                            attempt_rows.push_back(std::move(ar));
                            continue;
                        }
                    } else if (use_standalone_approver) {
                        // Deferred F1 reference with standalone approver: digest-only ticket before S
                        auto dresp = cluster.request_digest_only_ticket(
                            3, key_id, epoch, ar.sid_hex, m_hex, "tx:deferred_sign",
                            br_mpc::now_unix_ms() + 60000);
                        total_approver_cpu_ns.fetch_add(dresp.approver_cpu_ns);
                        total_approver_payload_bytes.fetch_add(dresp.payload_bytes);
                        total_approver_wire_bytes.fetch_add(dresp.wire_bytes);
                        ar.payload_bytes += dresp.payload_bytes;
                        ar.transport_bytes += dresp.wire_bytes;
                    } else if (workflow != "standard") {
                        // Legacy v2 Deferred / On-demand under NB-Auth
                        int64_t ac0 = br_mpc::now_thread_cpu_ns();
                        std::array<uint8_t, 64> d_ticket{};
                        approver.issue_digest_only_ticket(key_id, m_hex, ar.sid_hex, d_ticket);
                        approver.verify_digest_only_ticket(key_id, m_hex, ar.sid_hex, d_ticket);
                        total_approver_cpu_ns.fetch_add(br_mpc::now_thread_cpu_ns() - ac0);
                    }

                    // 5. Completion phase
                    std::string txid = "tx-" + req_id + "-" + std::to_string(att);
                    int64_t ct0 = br_mpc::now_mono_ns();
                    req_comp_start_ns = ct0;

                    if (req_fault == "POST_RETIRE_PRE_RELEASE") {
                        ar.actual_fault_stage = "POST_RETIRE_PRE_RELEASE";
                        ar.retired = true;
                        ar.honest_share_released = false;
                        if (pol.db_mode == "native") {
                            br_mpc::BinWriter w;
                            w.str(key_id); w.str(txid); w.u64(slot.slot_index);
                            std::vector<uint8_t> dig(sighash.begin(), sighash.end());
                            w.bytes(dig);
                            w.u32(2); w.u64(1); w.u64(2); w.u32(MPC_PROTOCOL_VERSION);
                            std::string rop; std::vector<uint8_t> rbuf; uint64_t pb = 0, wb = 0;
                            op_cpu = 0;
                            cluster.rpc("H", "SIGN_NATIVE", w.buf, rop, rbuf, pb, wb, &op_cpu);
                            ar.cpu_h_ns += op_cpu;
                            ar.payload_bytes += pb; ar.transport_bytes += wb;
                            ++native_retired_other;
                        } else if (pol.early_bind) {
                            br_mpc::BinWriter w;
                            w.str(key_id); w.str(epoch); w.str(pol.db_mode); w.str(txid);
                            w.str(slot.R_hex); w.str(m_hex); w.str(ar.sid_hex);
                            w.str(br.binding_id); w.str(br.receipt_mac_hex);
                            w.u8(0); w.u32(2); w.u64(1); w.u64(2);
                            w.u8(static_cast<uint8_t>(br_mpc::AuthorityCrashPoint::AFTER_RETIRE_BEFORE_CONSUME));
                            w.u8(0); w.u8(0);
                            if (pol.nb_auth_enforced) {
                                w.u8(nb_proof.present ? 1 : 0);
                                if (nb_proof.present) {
                                    w.u32(nb_proof.proto_ver);
                                    w.str(nb_proof.auth_context);
                                    w.i64(nb_proof.expiry_unix_ms);
                                    w.bytes(nb_proof.sig64);
                                }
                            }
                            std::string rop; std::vector<uint8_t> rbuf; uint64_t pb = 0, wb = 0;
                            op_cpu = 0;
                            cluster.rpc("H", "H_COMPLETE", w.buf, rop, rbuf, pb, wb, &op_cpu);
                            ar.cpu_h_ns += op_cpu;
                            ar.payload_bytes += pb; ar.transport_bytes += wb;
                            uint64_t rpb = 0, rwb = 0;
                            br_mpc::BinWriter cw; cw.str(key_id); cw.str(slot.R_hex); cw.str("crash");
                            op_cpu = 0;
                            cluster.rpc("C", "RETIRE_ENTRY", cw.buf, rop, rbuf, rpb, rwb, &op_cpu);
                            ar.cpu_c_ns += op_cpu;
                            ar.payload_bytes += rpb; ar.transport_bytes += rwb;
                        } else {
                            uint64_t bpb = 0, bwb = 0;
                            op_cpu = 0;
                            auto dbr = cluster.bind_H(key_id, epoch, pol.db_mode, slot.R_hex, m_hex, ar.sid_hex, false, bpb, bwb, br_mpc::AuthorityCrashPoint::NONE, false, &op_cpu);
                            ar.cpu_h_ns += op_cpu;
                            ar.payload_bytes += bpb; ar.transport_bytes += bwb;
                            if (dbr.ok) {
                                ++total_bind_new; ar.bound_new = true;
                                br_mpc::BinWriter w;
                                w.str(key_id); w.str(epoch); w.str(pol.db_mode); w.str(txid);
                                w.str(slot.R_hex); w.str(m_hex); w.str(ar.sid_hex);
                                w.str(dbr.binding_id); w.str(dbr.receipt_mac_hex);
                                w.u8(1); w.u32(2); w.u64(1); w.u64(2);
                                w.u8(static_cast<uint8_t>(br_mpc::AuthorityCrashPoint::AFTER_RETIRE_BEFORE_CONSUME));
                                w.u8(0); w.u8(0);
                                std::string rop; std::vector<uint8_t> rbuf; uint64_t pb = 0, wb = 0;
                                op_cpu = 0;
                                cluster.rpc("H", "H_COMPLETE", w.buf, rop, rbuf, pb, wb, &op_cpu);
                                ar.cpu_h_ns += op_cpu;
                                ar.payload_bytes += pb; ar.transport_bytes += wb;
                                br_mpc::BinWriter cw; cw.str(key_id); cw.str(slot.R_hex); cw.str("crash");
                                op_cpu = 0;
                                cluster.rpc("C", "RETIRE_ENTRY", cw.buf, rop, rbuf, pb, wb, &op_cpu);
                                ar.cpu_c_ns += op_cpu;
                                ar.payload_bytes += pb; ar.transport_bytes += wb;
                            }
                        }
                        req_comp_lat_ns += (br_mpc::now_mono_ns() - ct0);
                        finish_retired_slot();
                        ar.outcome = "FAIL_POST_RETIRE_PRE_RELEASE";
                        ar.retry_class = "irreversible_spent";
                        ar.ended_ns = br_mpc::now_mono_ns();
                        std::lock_guard<std::mutex> lg(out_mu);
                        attempt_rows.push_back(std::move(ar));
                        continue;
                    }

                    // Normal completion or POST_RELEASE failure
                    recoverable_signature sig_H{}, sig_C{};
                    bool sign_ok = false;
                    std::string active_bid;

                    if (pol.db_mode == "native") {
                        std::vector<uint8_t> dig(sighash.begin(), sighash.end());
                        auto do_native = [&](const std::string& role, recoverable_signature& out_s) -> bool {
                            br_mpc::BinWriter w;
                            w.str(key_id); w.str(txid); w.u64(slot.slot_index);
                            w.bytes(dig);
                            w.u32(2); w.u64(1); w.u64(2); w.u32(MPC_PROTOCOL_VERSION);
                            std::string rop; std::vector<uint8_t> rbuf; uint64_t pb = 0, wb = 0;
                            int64_t c_ns = 0;
                            bool ok = cluster.rpc(role, "SIGN_NATIVE", w.buf, rop, rbuf, pb, wb, &c_ns) && rop == "OK";
                            if (role == "H") ar.cpu_h_ns += c_ns; else ar.cpu_c_ns += c_ns;
                            ar.payload_bytes += pb; ar.transport_bytes += wb;
                            if (!ok) return false;
                            br_mpc::BinReader rd(rbuf);
                            if (rd.u8() == 0) return false;
                            rd.raw(out_s.r, 32); rd.raw(out_s.s, 32); out_s.v = rd.u8();
                            return true;
                        };
                        bool h_ok = do_native("H", sig_H);
                        if (h_ok) {
                            ar.retired = true;
                            ar.honest_share_released = true;
                            ++total_honest_releases;
                            bool c_ok = do_native("C", sig_C);
                            if (c_ok) {
                                recoverable_signature rs{}, ns{};
                                sign_ok = br_mpc::aggregate_two_partial_sigs(pubkey, sighash.data(), sig_H, sig_C, rs, ns, true, false);
                                if (sign_ok && req_fault != "POST_RELEASE") {
                                    ++native_retired_completion;
                                    req_verified = br_mpc::verify_secp256k1_signature_independent(pubkey, sighash.data(), ns.r, ns.s, ns.v, &eth_addr);
                                    if (req_verified) {
                                        std::lock_guard<std::mutex> lg(out_mu);
                                        if (signed_tx_samples.size() < 10) {
                                            auto raw_tx = br_mpc::rlp_encode_signed_eip155(tx, ns.r, ns.s, ns.v);
                                            signed_tx_samples.push_back("{\"request_id\":\"" + req_id + "\",\"signed_tx_hex\":\"0x" + br_mpc::bytes_to_hex(raw_tx) + "\"}");
                                        }
                                    }
                                } else if (req_fault == "POST_RELEASE") {
                                    ++native_retired_completion;
                                } else {
                                    ++native_retired_other;
                                }
                            } else {
                                ++native_retired_other;
                            }
                        } else {
                            ++native_retired_other;
                        }
                    } else if (pol.early_bind) {
                        std::string mu_hex, Y_hex;
                        bool h_ok = false;
                        {
                            br_mpc::BinWriter w;
                            w.str(key_id); w.str(epoch); w.str(pol.db_mode); w.str(txid);
                            w.str(slot.R_hex); w.str(m_hex); w.str(ar.sid_hex);
                            w.str(br.binding_id); w.str(br.receipt_mac_hex);
                            w.u8(0); w.u32(2); w.u64(1); w.u64(2); w.u8(0); w.u8(0); w.u8(0);
                            if (pol.nb_auth_enforced) {
                                w.u8(nb_proof.present ? 1 : 0);
                                if (nb_proof.present) {
                                    w.u32(nb_proof.proto_ver);
                                    w.str(nb_proof.auth_context);
                                    w.i64(nb_proof.expiry_unix_ms);
                                    w.bytes(nb_proof.sig64);
                                }
                            }
                            std::string rop; std::vector<uint8_t> rbuf; uint64_t pb = 0, wb = 0;
                            op_cpu = 0;
                            if (cluster.rpc("H", "H_COMPLETE", w.buf, rop, rbuf, pb, wb, &op_cpu) && rop == "OK") {
                                br_mpc::BinReader rd(rbuf);
                                if (rd.u8() == 1) {
                                    rd.str();
                                    rd.raw(sig_H.r, 32); rd.raw(sig_H.s, 32); sig_H.v = rd.u8();
                                    active_bid = rd.str();
                                    mu_hex = rd.str();
                                    Y_hex = rd.str();
                                    h_ok = true;
                                }
                            }
                            ar.cpu_h_ns += op_cpu;
                            ar.payload_bytes += pb; ar.transport_bytes += wb;
                        }
                        if (h_ok) {
                            ar.retired = true;
                            ar.honest_share_released = true;
                            ++total_honest_releases;
                            br_mpc::BinWriter cw;
                            cw.str(key_id); cw.str(txid); cw.str(slot.R_hex); cw.str(m_hex); cw.str(mu_hex); cw.str(Y_hex);
                            cw.u32(2); cw.u64(1); cw.u64(2); cw.u8(0);
                            std::string rop; std::vector<uint8_t> rbuf; uint64_t pb = 0, wb = 0;
                            op_cpu = 0;
                            if (cluster.rpc("C", "C_COMPLETE", cw.buf, rop, rbuf, pb, wb, &op_cpu) && rop == "OK") {
                                br_mpc::BinReader rd(rbuf);
                                if (rd.u8() == 1) {
                                    rd.str();
                                    rd.raw(sig_C.r, 32); rd.raw(sig_C.s, 32); sig_C.v = rd.u8();
                                    recoverable_signature rs{}, ns{};
                                    if (br_mpc::aggregate_two_partial_sigs(pubkey, m_sc, sig_H, sig_C, rs, ns, true, false)) {
                                        bool r_match = true;
                                        if (workflow != "standard") {
                                            std::string actual_r_hex = br_mpc::bytes_to_hex(ns.r, 32);
                                            r_match = (actual_r_hex == expected_r_hex);
                                        }
                                        if (r_match && ns.v <= 1 && br_mpc::verify_secp256k1_signature_independent(pubkey, sighash.data(), ns.r, ns.s, ns.v, &eth_addr)) {
                                            sign_ok = true;
                                            if (req_fault != "POST_RELEASE") {
                                                req_verified = true;
                                                if (workflow != "standard") {
                                                    r_precommit_str = "true";
                                                    ++total_r_precommit_ok;
                                                }
                                                std::lock_guard<std::mutex> lg(out_mu);
                                                if (signed_tx_samples.size() < 10) {
                                                    auto raw_tx = br_mpc::rlp_encode_signed_eip155(tx, ns.r, ns.s, ns.v);
                                                    signed_tx_samples.push_back("{\"request_id\":\"" + req_id + "\",\"signed_tx_hex\":\"0x" + br_mpc::bytes_to_hex(raw_tx) + "\"}");
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            ar.cpu_c_ns += op_cpu;
                            ar.payload_bytes += pb; ar.transport_bytes += wb;
                        }
                    } else {
                        std::string mu_hex, Y_hex;
                        bool h_ok = false;
                        {
                            br_mpc::BinWriter w;
                            w.str(key_id); w.str(epoch); w.str(pol.db_mode); w.str(txid);
                            w.str(slot.R_hex); w.str(m_hex); w.str(ar.sid_hex);
                            w.u32(2); w.u64(1); w.u64(2);
                            std::string rop; std::vector<uint8_t> rbuf; uint64_t pb = 0, wb = 0;
                            op_cpu = 0;
                            if (cluster.rpc("H", "H_DEFERRED_SIGN", w.buf, rop, rbuf, pb, wb, &op_cpu) && rop == "OK") {
                                br_mpc::BinReader rd(rbuf);
                                if (rd.u8() == 1) {
                                    rd.str();
                                    rd.raw(sig_H.r, 32); rd.raw(sig_H.s, 32); sig_H.v = rd.u8();
                                    active_bid = rd.str();
                                    mu_hex = rd.str();
                                    Y_hex = rd.str();
                                    rd.str();
                                    h_ok = true;
                                    ++total_bind_new;
                                    ar.bound_new = true;
                                }
                            }
                            ar.cpu_h_ns += op_cpu;
                            ar.payload_bytes += pb; ar.transport_bytes += wb;
                        }
                        if (h_ok) {
                            ar.retired = true;
                            ar.honest_share_released = true;
                            ++total_honest_releases;
                            br_mpc::BinWriter cw;
                            cw.str(key_id); cw.str(txid); cw.str(slot.R_hex); cw.str(m_hex); cw.str(mu_hex); cw.str(Y_hex);
                            cw.u32(2); cw.u64(1); cw.u64(2); cw.u8(0);
                            std::string rop; std::vector<uint8_t> rbuf; uint64_t pb = 0, wb = 0;
                            op_cpu = 0;
                            if (cluster.rpc("C", "C_COMPLETE", cw.buf, rop, rbuf, pb, wb, &op_cpu) && rop == "OK") {
                                br_mpc::BinReader rd(rbuf);
                                if (rd.u8() == 1) {
                                    rd.str();
                                    rd.raw(sig_C.r, 32); rd.raw(sig_C.s, 32); sig_C.v = rd.u8();
                                    recoverable_signature rs{}, ns{};
                                    if (br_mpc::aggregate_two_partial_sigs(pubkey, m_sc, sig_H, sig_C, rs, ns, true, false)) {
                                        if (ns.v <= 1 && br_mpc::verify_secp256k1_signature_independent(pubkey, sighash.data(), ns.r, ns.s, ns.v, &eth_addr)) {
                                            sign_ok = true;
                                            if (req_fault != "POST_RELEASE") {
                                                req_verified = true;
                                                if (workflow != "standard") {
                                                    r_precommit_str = "false"; // Deferred cannot pre-commit r_exp before S
                                                    ++total_r_precommit_missing;
                                                }
                                                std::lock_guard<std::mutex> lg(out_mu);
                                                if (signed_tx_samples.size() < 10) {
                                                    auto raw_tx = br_mpc::rlp_encode_signed_eip155(tx, ns.r, ns.s, ns.v);
                                                    signed_tx_samples.push_back("{\"request_id\":\"" + req_id + "\",\"signed_tx_hex\":\"0x" + br_mpc::bytes_to_hex(raw_tx) + "\"}");
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            ar.cpu_c_ns += op_cpu;
                            ar.payload_bytes += pb; ar.transport_bytes += wb;
                        }
                    }

                    req_comp_lat_ns += (br_mpc::now_mono_ns() - ct0);
                    finish_retired_slot();

                    if (req_fault == "POST_RELEASE") {
                        ar.actual_fault_stage = "POST_RELEASE";
                        ar.outcome = "FAIL_POST_RELEASE_DROPPED";
                        ar.retry_class = "irreversible_spent";
                        ar.ended_ns = br_mpc::now_mono_ns();
                        std::lock_guard<std::mutex> lg(out_mu);
                        attempt_rows.push_back(std::move(ar));
                        continue;
                    }

                    ar.actual_fault_stage = "NONE";
                    if (sign_ok && req_verified) {
                        if (pol.db_mode != "native") {
                            uint64_t dpb = 0, dwb = 0;
                            op_cpu = 0;
                            cluster.delivered_H(key_id, slot.R_hex, active_bid, req_id, dpb, dwb, &op_cpu);
                            ar.cpu_h_ns += op_cpu;
                            ar.payload_bytes += dpb;
                            ar.transport_bytes += dwb;
                        }
                        ++total_verified_deliveries;
                        req_delivered = true;
                        ar.outcome = "DELIVERED";
                        ar.retry_class = "success";
                        ar.ended_ns = br_mpc::now_mono_ns();
                        {
                            std::lock_guard<std::mutex> lg(out_mu);
                            attempt_rows.push_back(std::move(ar));
                        }
                        req_outcome = "DELIVERED";
                        break;
                    } else {
                        ar.outcome = "VERIFY_OR_SIGN_FAIL";
                        ar.retry_class = "irreversible_spent";
                        ar.ended_ns = br_mpc::now_mono_ns();
                        std::lock_guard<std::mutex> lg(out_mu);
                        attempt_rows.push_back(std::move(ar));
                    }
                }

                if (retained_slot.has_value()) {
                    return_live_slot(*retained_slot);
                }

                int64_t fin_ns = br_mpc::now_mono_ns();
                RequestRow rr;
                rr.request_id = req_id;
                rr.offered_ns = offered_ns;
                rr.enqueued_ns = enqueued_ns;
                rr.worker_start_ns = worker_start_ns;
                rr.binding_start_ns = req_bind_start_ns;
                rr.binding_end_ns = req_bind_end_ns;
                rr.completion_start_ns = req_comp_start_ns;
                rr.finished_ns = fin_ns;
                rr.outcome = req_outcome;
                rr.signature_verified = req_verified;
                rr.attempts = attempts_done;
                rr.pool_wait_ns = req_pool_wait_ns;
                rr.binding_latency_ns = req_bind_lat_ns;
                rr.completion_latency_ns = req_comp_lat_ns;
                rr.delivered_before_deadline = (req_delivered && fin_ns <= req_deadline_ns);
                rr.phase_tag = phase_tag;
                rr.r_precommit_satisfied = r_precommit_str;
                {
                    std::lock_guard<std::mutex> lg(out_mu);
                    request_rows[ridx] = std::move(rr);
                }
                --active_workers;
            }
        });
    }

    if (dispatcher.joinable()) dispatcher.join();
    for (auto& w : workers) w.join();

    stop_refill.store(true);
    refill_cv.notify_all();
    pool_cv.notify_all();
    for (auto& rt : refill_threads) {
        if (rt.joinable()) rt.join();
    }

    int64_t meas_end_ns = br_mpc::now_mono_ns();
    if (pool_empty_since_ns >= 0) {
        pool_empty_ns_total += (meas_end_ns - pool_empty_since_ns);
        pool_empty_since_ns = -1;
    }
    {
        std::lock_guard<std::mutex> lg(pool_mu);
        sample_inventory_locked(static_cast<int>(live_pool.size()), inflight_checked_out);
    }

    auto metrics_end_H = cluster.get_metrics("H", key_id);
    auto metrics_end_C = cluster.get_metrics("C", key_id);
    auto metrics_end_A = cluster.get_approver_metrics();
    int64_t coord_meas_cpu_ns = br_mpc::now_process_cpu_ns() - coord_cpu_start_ns;
    int64_t approver_meas_process_cpu_ns = metrics_end_A.cpu_ns - metrics_meas_start_A.cpu_ns;
    auto ccpu = cluster.get_cumulative_cpu();

    if (pol.db_mode != "native") {
        cluster.export_authority_trace(out_dir + "/authority.jsonl");
    }

    // Write requests.csv (full 7 timestamps + latencies + phase + NB-Auth functional flag)
    {
        std::ofstream ofs(out_dir + "/requests.csv");
        ofs << "request_id,offered_ns,enqueued_ns,worker_start_ns,binding_start_ns,binding_end_ns,completion_start_ns,finished_ns,outcome,signature_verified,attempts,pool_wait_ns,binding_latency_ns,completion_latency_ns,delivered_before_deadline,phase_tag,r_precommit_satisfied\n";
        for (const auto& r : request_rows) {
            ofs << r.request_id << ","
                << opt_i64(r.offered_ns) << ","
                << opt_i64(r.enqueued_ns) << ","
                << opt_i64(r.worker_start_ns) << ","
                << opt_i64(r.binding_start_ns) << ","
                << opt_i64(r.binding_end_ns) << ","
                << opt_i64(r.completion_start_ns) << ","
                << opt_i64(r.finished_ns) << ","
                << r.outcome << ","
                << (r.signature_verified ? "true" : "false") << ","
                << r.attempts << ","
                << r.pool_wait_ns << ","
                << r.binding_latency_ns << ","
                << r.completion_latency_ns << ","
                << (r.delivered_before_deadline ? "true" : "false") << ","
                << r.phase_tag << ","
                << r.r_precommit_satisfied << "\n";
        }
    }

    // Write inventory_trace.csv
    {
        std::ofstream ofs(out_dir + "/inventory_trace.csv");
        ofs << "elapsed_ms,live_pool,inflight,ready_unique,delivered,queue_depth,phase\n";
        ofs << std::fixed << std::setprecision(3);
        for (const auto& r : inv_trace) {
            ofs << r.elapsed_ms << "," << r.live_pool << "," << r.inflight << ","
                << r.ready_unique << "," << r.delivered << "," << r.queue_depth << "," << r.phase << "\n";
        }
    }

    // Write attempts.csv
    {
        std::ofstream ofs(out_dir + "/attempts.csv");
        ofs << "request_id,attempt_index,key_id,R,sid,requested_fault,actual_fault_stage,outcome,bound_new,cached_hit,retired,honest_share_released,started_ns,ended_ns,cpu_ns_by_role,payload_bytes,transport_bytes,retry_class\n";
        for (const auto& a : attempt_rows) {
            ofs << a.request_id << "," << a.attempt_index << "," << a.key_id << ","
                << a.R_hex << "," << a.sid_hex << "," << a.requested_fault << ","
                << a.actual_fault_stage << "," << a.outcome << ","
                << (a.bound_new ? "true" : "false") << ","
                << (a.cached_hit ? "true" : "false") << ","
                << (a.retired ? "true" : "false") << ","
                << (a.honest_share_released ? "true" : "false") << ","
                << a.started_ns << "," << a.ended_ns << ","
                << "\"H:" << a.cpu_h_ns << ";C:" << a.cpu_c_ns << "\","
                << a.payload_bytes << "," << a.transport_bytes << "," << a.retry_class << "\n";
        }
    }

    // Write preprocessing.csv
    int64_t total_preproc_cpu_h_ns = 0, total_preproc_cpu_c_ns = 0, total_preproc_wall_ns = 0;
    int64_t total_pure_preproc_h_ns = 0, total_pure_preproc_c_ns = 0;
    int64_t total_preproc_state_h_ns = 0, total_preproc_state_c_ns = 0;
    uint64_t total_preproc_payload = 0, total_preproc_wire = 0, total_dups = 0, total_failed_prep = 0;
    {
        std::ofstream ofs(out_dir + "/preprocessing.csv");
        ofs << "generation_id,phase,requested_slots,ready_unique,duplicates,failed,wall_ns,cpu_ns_by_role,pure_preproc_cpu_ns,state_persist_cpu_ns,payload_bytes,transport_bytes\n";
        for (const auto& p : preproc_rows) {
            total_preproc_cpu_h_ns += p.cpu_h_ns;
            total_preproc_cpu_c_ns += p.cpu_c_ns;
            total_pure_preproc_h_ns += p.pure_preproc_cpu_h_ns;
            total_pure_preproc_c_ns += p.pure_preproc_cpu_c_ns;
            total_preproc_state_h_ns += p.state_cpu_h_ns;
            total_preproc_state_c_ns += p.state_cpu_c_ns;
            total_preproc_wall_ns += p.wall_ns;
            total_preproc_payload += p.payload_bytes;
            total_preproc_wire += p.transport_bytes;
            total_dups += p.duplicates;
            total_failed_prep += p.failed;
            ofs << p.generation_id << "," << p.phase << "," << p.requested_slots << ","
                << p.ready_unique << "," << p.duplicates << "," << p.failed << ","
                << p.wall_ns << ",\"H:" << p.cpu_h_ns << ";C:" << p.cpu_c_ns << "\","
                << (p.pure_preproc_cpu_h_ns + p.pure_preproc_cpu_c_ns) << ","
                << (p.state_cpu_h_ns + p.state_cpu_c_ns) << ","
                << p.payload_bytes << "," << p.transport_bytes << "\n";
        }
    }

    // Write sample signed EVM transactions
    {
        std::ofstream ofs(out_dir + "/signed_tx_samples.jsonl");
        for (const auto& s : signed_tx_samples) ofs << s << "\n";
    }

    // Inventory ledger computation
    int64_t live_end = 0, ret_without_comp = 0, ret_comp_undelivered = 0, ret_verified = total_verified_deliveries.load();
    if (pol.db_mode == "native") {
        std::lock_guard<std::mutex> lg(pool_mu);
        live_end = static_cast<int64_t>(live_pool.size());
        ret_without_comp = native_retired_other.load();
        ret_comp_undelivered = native_retired_completion.load() - ret_verified;
    } else {
        live_end = metrics_end_H.live_entries;
        ret_without_comp = metrics_end_H.retired_other;
        ret_comp_undelivered = metrics_end_H.retired_completion - ret_verified;
    }
    int64_t ledger_sum = live_end + ret_without_comp + ret_comp_undelivered + ret_verified;
    bool ledger_ok = (ledger_sum == static_cast<int64_t>(total_ready_unique.load()));

    uint64_t total_att_payload = 0, total_att_wire = 0;
    for (const auto& a : attempt_rows) {
        total_att_payload += a.payload_bytes;
        total_att_wire += a.transport_bytes;
    }

    int64_t meas_wall_ns = meas_end_ns - meas_start_ns;
    int64_t meas_cpu_h_ns = metrics_end_H.cpu_ns - metrics_meas_start_H.cpu_ns;
    int64_t meas_cpu_c_ns = metrics_end_C.cpu_ns - metrics_meas_start_C.cpu_ns;

    int64_t pure_pp_tot = ccpu.pure_preproc_h_ns + ccpu.pure_preproc_c_ns;
    int64_t online_bind_tot = ccpu.online_bind_h_ns;
    int64_t online_sign_tot = ccpu.online_sign_h_ns + ccpu.online_sign_c_ns;
    int64_t state_persist_tot = ccpu.state_persist_h_ns + ccpu.state_persist_c_ns;
    int64_t total_rpc_cpu_tot = ccpu.total_rpc_h_ns + ccpu.total_rpc_c_ns;
    bool cpu_partition_exact = (pure_pp_tot + online_bind_tot + online_sign_tot + state_persist_tot == total_rpc_cpu_tot);

    {
        std::ofstream ofs(out_dir + "/summary.json");
        ofs << "{\n"
            << "  \"run_id\": \"" << br_mpc::json_escape(run_id) << "\",\n"
            << "  \"policy\": \"" << pol.name << "\",\n"
            << "  \"cap\": " << (pol.db_mode == "native" ? "null" : std::to_string(pol.cap)) << ",\n"
            << "  \"workflow\": \"" << workflow << "\",\n"
            << "  \"retry_mode\": \"" << retry_mode << "\",\n"
            << "  \"crash_bind_mode\": \"" << crash_bind_mode << "\",\n"
            << "  \"ready_unique\": " << total_ready_unique.load() << ",\n"
            << "  \"initial_ready\": " << initial_ready << ",\n"
            << "  \"new_ready_unique\": " << (total_ready_unique.load() - initial_ready) << ",\n"
            << "  \"duplicate_R\": " << total_dups << ",\n"
            << "  \"failed_preprocessing\": " << total_failed_prep << ",\n"
            << "  \"live_held_end\": " << live_end << ",\n"
            << "  \"retired_without_completion\": " << ret_without_comp << ",\n"
            << "  \"retired_completion_undelivered\": " << ret_comp_undelivered << ",\n"
            << "  \"retired_verified_delivered\": " << ret_verified << ",\n"
            << "  \"ledger_consistent\": " << (ledger_ok ? "true" : "false") << ",\n"
            << "  \"inventory_consumed\": " << (static_cast<int64_t>(total_ready_unique.load()) - live_end) << ",\n"
            << "  \"distinct_bindings\": " << total_bind_new.load() << ",\n"
            << "  \"cached_bind_hits\": " << total_bind_cached.load() << ",\n"
            << "  \"clean_aborts\": " << total_clean_aborts.load() << ",\n"
            << "  \"honest_share_releases\": " << total_honest_releases.load() << ",\n"
            << "  \"verified_deliveries\": " << ret_verified << ",\n"
            << "  \"offered_requests\": " << num_requests << ",\n"
            << "  \"total_attempts\": " << attempt_rows.size() << ",\n"
            << "  \"op_crashes_injected\": " << total_op_crashes.load() << ",\n"
            << "  \"r_precommit_satisfied_count\": " << total_r_precommit_ok.load() << ",\n"
            << "  \"r_precommit_missing_count\": " << total_r_precommit_missing.load() << ",\n"
            << "  \"warmup_wall_ns\": " << warmup_wall_ns << ",\n"
            << "  \"measurement_wall_ns\": " << meas_wall_ns << ",\n"
            << "  \"measurement_cpu_h_ns\": " << meas_cpu_h_ns << ",\n"
            << "  \"measurement_cpu_c_ns\": " << meas_cpu_c_ns << ",\n"
            << "  \"preproc_total_wall_ns\": " << total_preproc_wall_ns << ",\n"
            << "  \"preproc_total_cpu_h_ns\": " << total_preproc_cpu_h_ns << ",\n"
            << "  \"preproc_total_cpu_c_ns\": " << total_preproc_cpu_c_ns << ",\n"
            << "  \"pure_preproc_cpu_h_ns\": " << ccpu.pure_preproc_h_ns << ",\n"
            << "  \"pure_preproc_cpu_c_ns\": " << ccpu.pure_preproc_c_ns << ",\n"
            << "  \"pure_preproc_cpu_total_ns\": " << pure_pp_tot << ",\n"
            << "  \"warmup_pure_preproc_cpu_ns\": " << warmup_pure_preproc_cpu_ns << ",\n"
            << "  \"replenish_pure_preproc_cpu_ns\": " << (pure_pp_tot - warmup_pure_preproc_cpu_ns) << ",\n"
            << "  \"warmup_state_cpu_ns\": " << warmup_state_cpu_ns << ",\n"
            << "  \"online_bind_cpu_ns\": " << online_bind_tot << ",\n"
            << "  \"online_sign_cpu_h_ns\": " << ccpu.online_sign_h_ns << ",\n"
            << "  \"online_sign_cpu_c_ns\": " << ccpu.online_sign_c_ns << ",\n"
            << "  \"online_sign_cpu_total_ns\": " << online_sign_tot << ",\n"
            << "  \"state_persist_cpu_h_ns\": " << ccpu.state_persist_h_ns << ",\n"
            << "  \"state_persist_cpu_c_ns\": " << ccpu.state_persist_c_ns << ",\n"
            << "  \"state_persist_cpu_total_ns\": " << state_persist_tot << ",\n"
            << "  \"approver_cpu_ns\": " << total_approver_cpu_ns.load() << ",\n"
            << "  \"approver_rpc_cpu_ns\": " << ccpu.approver_rpc_ns << ",\n"
            << "  \"approver_process_cpu_ns\": " << approver_meas_process_cpu_ns << ",\n"
            << "  \"approver_approved_cnt\": " << (metrics_end_A.approved_cnt - metrics_meas_start_A.approved_cnt) << ",\n"
            << "  \"approver_rejected_cnt\": " << (metrics_end_A.rejected_cnt - metrics_meas_start_A.rejected_cnt) << ",\n"
            << "  \"approver_uid\": " << metrics_end_A.uid << ",\n"
            << "  \"approver_gid\": " << metrics_end_A.gid << ",\n"
            << "  \"coordinator_uid\": " << static_cast<uint32_t>(::getuid()) << ",\n"
            << "  \"party_h_sub_P_accepted\": " << metrics_end_H.sub_P_accepted << ",\n"
            << "  \"party_h_sub_P_rejected\": " << metrics_end_H.sub_P_rejected << ",\n"
            << "  \"party_h_sub_N_new\": " << metrics_end_H.sub_N_new << ",\n"
            << "  \"party_h_sub_N_cached\": " << metrics_end_H.sub_N_cached << ",\n"
            << "  \"party_h_sub_N_rejected\": " << metrics_end_H.sub_N_rejected << ",\n"
            << "  \"party_h_sub_S_accepted\": " << metrics_end_H.sub_S_accepted << ",\n"
            << "  \"party_h_sub_S_rejected\": " << metrics_end_H.sub_S_rejected << ",\n"
            << "  \"approver_payload_bytes\": " << total_approver_payload_bytes.load() << ",\n"
            << "  \"approver_wire_bytes\": " << total_approver_wire_bytes.load() << ",\n"
            << "  \"coord_meas_cpu_ns\": " << coord_meas_cpu_ns << ",\n"
            << "  \"nb_auth_enforced\": " << (pol.nb_auth_enforced ? "true" : "false") << ",\n"
            << "  \"effective_business_deliveries\": " << ((workflow == "standard") ? total_verified_deliveries.load() : total_r_precommit_ok.load()) << ",\n"
            << "  \"total_rpc_cpu_ns\": " << total_rpc_cpu_tot << ",\n"
            << "  \"cpu_partition_exact\": " << (cpu_partition_exact ? "true" : "false") << ",\n"
            << "  \"preproc_payload_bytes\": " << total_preproc_payload << ",\n"
            << "  \"preproc_wire_bytes\": " << total_preproc_wire << ",\n"
            << "  \"attempt_payload_bytes\": " << total_att_payload << ",\n"
            << "  \"attempt_wire_bytes\": " << total_att_wire << ",\n"
            << "  \"peak_queue_depth\": " << peak_queue_depth << ",\n"
            << "  \"pool_empty_ns\": " << pool_empty_ns_total << ",\n"
            << "  \"requests_waited_for_pool\": " << requests_waited_for_pool << "\n"
            << "}\n";
    }

    {
        std::ofstream ofs(out_dir + "/manifest.json");
        ofs << "{\n"
            << "  \"run_id\": \"" << br_mpc::json_escape(run_id) << "\",\n"
            << "  \"suite\": \"" << br_mpc::json_escape(suite_id) << "\",\n"
            << "  \"policy\": \"" << pol.name << "\",\n"
            << "  \"db_mode\": \"" << pol.db_mode << "\",\n"
            << "  \"cap\": " << (pol.db_mode == "native" ? "null" : std::to_string(pol.cap)) << ",\n"
            << "  \"capped_bound_claim\": " << (pol.db_mode == "native" ? "false" : "true") << ",\n"
            << "  \"workflow\": \"" << workflow << "\",\n"
            << "  \"retry_mode\": \"" << retry_mode << "\",\n"
            << "  \"crash_bind_mode\": \"" << crash_bind_mode << "\",\n"
            << "  \"arrival_rate_rps\": " << arrival_rate_rps << ",\n"
            << "  \"refill_workers\": " << refill_workers << ",\n"
            << "  \"max_preproc_concurrency\": " << max_preproc_concurrency << ",\n"
            << "  \"approver_delay_us\": " << approver_delay_us << ",\n"
            << "  \"nb_auth_enforced\": " << (pol.nb_auth_enforced ? "true" : "false") << ",\n"
            << "  \"jit_precheck\": " << (pol.jit_precheck ? "true" : "false") << ",\n"
            << "  \"key_id\": \"" << br_mpc::json_escape(key_id) << "\",\n"
            << "  \"pubkey_compressed\": \"" << br_mpc::bytes_to_hex(pubkey, 33) << "\",\n"
            << "  \"eth_address\": \"0x" << br_mpc::bytes_to_hex(eth_addr.data(), 20) << "\",\n"
            << "  \"seed\": " << seed << ",\n"
            << "  \"requests\": " << num_requests << ",\n"
            << "  \"max_attempts\": " << max_attempts << ",\n"
            << "  \"concurrency\": " << concurrency << ",\n"
            << "  \"pool_capacity\": " << (pol.precompute_pool ? pool_capacity : 0) << ",\n"
            << "  \"batch_size\": " << batch_size << ",\n"
            << "  \"deadline_ms\": " << deadline_ms << ",\n"
            << "  \"target_half_rtt_us\": " << half_rtt_us << ",\n"
            << "  \"fault_profile\": \"" << br_mpc::json_escape(fault_profile) << "\",\n"
            << "  \"op_crash_after_req\": " << op_crash_after_req << ",\n"
            << "  \"keygen_wall_ns\": " << kg_wall_ns << ",\n"
            << "  \"keygen_cpu_ns_total\": " << (kg_cpu_h_ns + kg_cpu_c_ns) << ",\n"
            << "  \"status\": \"" << (ledger_ok ? "COMPLETED" : "LEDGER_MISMATCH") << "\"\n"
            << "}\n";
    }

    cluster.stop_all();
    {
        std::ofstream ofs(out_dir + "/parties.jsonl");
        for (const auto& p : {proc_dir + "/party_H.jsonl", proc_dir + "/party_C.jsonl"}) {
            std::ifstream ifs(p);
            std::string line;
            while (std::getline(ifs, line)) ofs << line << "\n";
        }
    }
    std::filesystem::remove_all(proc_dir);

    if (!ledger_ok) {
        std::cerr << "LEDGER MISMATCH in " << run_id << ": sum=" << ledger_sum << " ready=" << total_ready_unique.load() << "\n";
        return 1;
    }
    return 0;
}

