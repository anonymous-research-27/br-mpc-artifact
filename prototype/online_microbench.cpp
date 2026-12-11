#include "coordinator_client.hpp"
#include "crypto_utils.hpp"
#include "wire_ipc.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <mutex>
#include <random>
#include <string>
#include <thread>
#include <vector>

using namespace br_mpc;
using namespace fireblocks::common::cosigner;

namespace {

std::string to_sid_hex(const std::string& req_id, int att) {
    std::string s = req_id + "#" + std::to_string(att);
    return bytes_to_hex(reinterpret_cast<const uint8_t*>(s.data()), s.size());
}

struct PoolSlot {
    uint64_t slot_index = 0;
    std::string R_hex;
    int bindings_used = 0;
};

struct MicroRow {
    std::string request_id;
    int attempts = 0;
    int post_bind_retries = 0;
    int64_t pool_wait_ns = 0;
    int64_t online_total_wall_ns = 0;
    // Summed across all attempts on this completed request
    int64_t h_bind_wall_ns = 0;
    int64_t h_bind_state_cpu_ns = 0;
    int64_t h_bind_crypto_cpu_ns = 0;
    int64_t approver_ipc_wall_ns = 0;
    int64_t approver_cpu_ns = 0;
    int64_t clean_abort_wall_ns = 0;
    int64_t clean_abort_state_cpu_ns = 0;
    int64_t ticket_verify_cpu_ns = 0;
    int64_t h_complete_wall_ns = 0;
    int64_t h_complete_state_cpu_ns = 0;
    int64_t h_complete_sign_crypto_cpu_ns = 0;
    int64_t c_complete_wall_ns = 0;
    int64_t c_complete_state_cpu_ns = 0;
    int64_t c_complete_sign_crypto_cpu_ns = 0;
    int64_t coord_agg_verify_wall_ns = 0;
    // Final successful signing attempt alone (pure single-attempt critical path)
    int64_t fin_h_bind_wall_ns = 0;
    int64_t fin_h_bind_state_cpu_ns = 0;
    int64_t fin_h_bind_crypto_cpu_ns = 0;
    int64_t fin_approver_ipc_wall_ns = 0;
    int64_t fin_approver_cpu_ns = 0;
};

struct FaultEntry {
    std::vector<std::string> faults;
};

} // namespace

int main(int argc, char** argv) {
    std::string party_bin, out_dir, run_id = "microbench";
    std::string ext_port_file, ext_pubkey_file, ext_auth_key, export_policy_only;
    std::string fault_plan_path;
    int num_requests = 1000;
    int cap = 4;
    int pool_capacity = 64;
    int batch_size = 4;
    int concurrency = 24;
    int refill_workers = 16;
    uint64_t seed = 20261202;
    double arrival_rate_rps = 32.0;

    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto next = [&](const char* n) -> std::string {
            if (i + 1 >= argc) throw std::runtime_error(std::string("Missing ") + n);
            return argv[++i];
        };
        if (a == "--party-bin") party_bin = next("--party-bin");
        else if (a == "--out-dir") out_dir = next("--out-dir");
        else if (a == "--run-id") run_id = next("--run-id");
        else if (a == "--fault-plan") fault_plan_path = next("--fault-plan");
        else if (a == "--requests") num_requests = std::stoi(next("--requests"));
        else if (a == "--cap") cap = std::stoi(next("--cap"));
        else if (a == "--pool-capacity") pool_capacity = std::stoi(next("--pool-capacity"));
        else if (a == "--batch-size") batch_size = std::stoi(next("--batch-size"));
        else if (a == "--concurrency") concurrency = std::stoi(next("--concurrency"));
        else if (a == "--refill-workers") refill_workers = std::stoi(next("--refill-workers"));
        else if (a == "--seed") seed = std::stoull(next("--seed"));
        else if (a == "--arrival-rate-rps") arrival_rate_rps = std::stod(next("--arrival-rate-rps"));
        else if (a == "--external-approver-port-file") ext_port_file = next("--external-approver-port-file");
        else if (a == "--external-approver-pubkey-file") ext_pubkey_file = next("--external-approver-pubkey-file");
        else if (a == "--external-approver-auth-key") ext_auth_key = next("--external-approver-auth-key");
        else if (a == "--export-policy-only") export_policy_only = next("--export-policy-only");
    }

    // Load fault plan jsonl
    std::map<std::string, std::vector<std::string>> fault_plan;
    if (!fault_plan_path.empty()) {
        std::ifstream ifs(fault_plan_path);
        std::string line;
        auto get_str = [](const std::string& l, const std::string& k) -> std::string {
            std::string pat = "\"" + k + "\":\"";
            auto p = l.find(pat);
            if (p == std::string::npos) return "";
            p += pat.size();
            auto e = l.find('"', p);
            return (e == std::string::npos) ? "" : l.substr(p, e - p);
        };
        auto get_int = [](const std::string& l, const std::string& k) -> int {
            std::string pat = "\"" + k + "\":";
            auto p = l.find(pat);
            if (p == std::string::npos) return 0;
            p += pat.size();
            auto e = l.find_first_of(",}", p);
            return std::stoi(l.substr(p, e - p));
        };
        while (std::getline(ifs, line)) {
            if (line.empty()) continue;
            std::string rid = get_str(line, "request_id");
            int idx = get_int(line, "attempt_index");
            std::string flt = get_str(line, "scheduled_fault");
            if (static_cast<int>(fault_plan[rid].size()) <= idx) fault_plan[rid].resize(idx + 1, "NONE");
            fault_plan[rid][idx] = flt;
        }
    }

    if (!export_policy_only.empty()) {
        std::ofstream pfs(export_policy_only, std::ios::trunc);
        pfs << "# Approver policy for microbench run_id=" << run_id << "\n";
        pfs << "allow_key_prefix key-" << run_id << "\n";
        for (const auto& kv : fault_plan) {
            const std::string& rid = kv.first;
            const auto& flts = kv.second;
            bool use_exact_next = false;
            std::string exact_sid;
            std::map<std::string, uint64_t> sid_calls;
            for (size_t att = 0; att < flts.size(); ++att) {
                const std::string& rf = flts[att];
                if (rf == "PRE_BIND" || rf == "PRECHECK_REJECT") continue;
                std::string sid_h = (use_exact_next && !exact_sid.empty()) ? exact_sid : to_sid_hex(rid, static_cast<int>(att));
                use_exact_next = false;
                uint64_t cnum = ++sid_calls[sid_h];
                if (rf == "POST_BIND_NEW_SID" || rf == "POST_BIND_RBF_DIGEST") {
                    pfs << "deny_sid_call " << sid_h << " " << cnum << "\n";
                }
                if (rf == "EXACT_RETRANSMIT") {
                    exact_sid = sid_h;
                    use_exact_next = true;
                }
            }
        }
        pfs.flush();
        return 0;
    }

    std::filesystem::create_directories(out_dir);
    std::string proc_dir = out_dir + "/.proc_state";
    std::filesystem::remove_all(proc_dir);
    std::filesystem::create_directories(proc_dir);

    TwoProcessCluster cluster(party_bin, proc_dir, "br-mpc-micro", 0);
    cluster.configure_external_approver(ext_port_file, ext_pubkey_file, ext_auth_key, true);
    cluster.start_all();

    std::string key_id = "key-" + run_id;
    std::string epoch = "epoch-" + std::to_string(seed);
    elliptic_curve256_point_t pubkey{};
    std::array<uint8_t, 20> eth_addr{};
    int64_t kgw = 0, kgh = 0, kgc = 0;
    uint64_t kgpb = 0, kgwb = 0;
    if (!cluster.setup_key(key_id, epoch, "bounded", cap, pubkey, eth_addr, kgw, kgh, kgc, kgpb, kgwb, true)) {
        std::cerr << "Keygen failed\n";
        return 1;
    }
    cluster.reset_cpu_accumulators();
    const std::string approver_pk = cluster.approver_pubkey_hex();

    // Pool + refill threads
    std::mutex pool_mu;
    std::condition_variable pool_cv, refill_cv;
    std::deque<PoolSlot> live_pool;
    std::atomic<uint32_t> next_slot_idx{0};
    std::atomic<bool> stop_refill{false};
    int inflight_refill = 0;
    std::atomic<int64_t> total_preproc_wall_ns{0};
    std::atomic<uint64_t> total_ready_slots{0};

    auto run_preproc_batch = [&](uint32_t count) {
        uint32_t start = next_slot_idx.fetch_add(count);
        auto b = cluster.preprocess_batch(key_id, start, count, count);
        if (!b.ok) throw std::runtime_error("preproc failed: " + b.error);
        total_preproc_wall_ns.fetch_add(b.wall_ns);
        total_ready_slots.fetch_add(b.slots.size());
        std::lock_guard<std::mutex> lg(pool_mu);
        for (const auto& sl : b.slots) {
            live_pool.push_back(PoolSlot{sl.first, sl.second, 0});
        }
        pool_cv.notify_all();
    };

    // Warmup pool_capacity slots
    {
        int n_batches = (pool_capacity + batch_size - 1) / batch_size;
        std::vector<std::thread> wt;
        for (int i = 0; i < n_batches; ++i) {
            int cnt = std::min(batch_size, pool_capacity - i * batch_size);
            wt.emplace_back([&, cnt]() { run_preproc_batch(static_cast<uint32_t>(cnt)); });
        }
        for (auto& t : wt) t.join();
    }

    std::vector<std::thread> refill_threads;
    for (int w = 0; w < refill_workers; ++w) {
        refill_threads.emplace_back([&]() {
            while (true) {
                int cnt = 0;
                {
                    std::unique_lock<std::mutex> ul(pool_mu);
                    refill_cv.wait(ul, [&]() {
                        return stop_refill.load() ||
                               (static_cast<int>(live_pool.size()) + inflight_refill < pool_capacity);
                    });
                    if (stop_refill.load()) break;
                    int deficit = pool_capacity - (static_cast<int>(live_pool.size()) + inflight_refill);
                    cnt = std::min(batch_size, deficit);
                    if (cnt <= 0) continue;
                    inflight_refill += cnt;
                }
                try {
                    run_preproc_batch(static_cast<uint32_t>(cnt));
                } catch (...) {}
                {
                    std::lock_guard<std::mutex> lg(pool_mu);
                    inflight_refill -= cnt;
                }
                refill_cv.notify_all();
            }
        });
    }

    // Request queue & pacing
    std::mutex q_mu;
    std::condition_variable q_cv;
    std::deque<int> req_q;
    bool all_offered = false;
    std::vector<MicroRow> rows(num_requests);

    std::atomic<bool> fatal_err{false};
    std::mutex err_mu;
    std::string fatal_msg;

    std::thread producer([&]() {
        int64_t t0 = now_mono_ns();
        for (int i = 0; i < num_requests && !fatal_err.load(); ++i) {
            if (arrival_rate_rps > 0.0 && i > 0) {
                int64_t target = t0 + static_cast<int64_t>((static_cast<double>(i) / arrival_rate_rps) * 1e9);
                int64_t now = now_mono_ns();
                if (target > now) {
                    std::this_thread::sleep_for(std::chrono::nanoseconds(target - now));
                }
            }
            {
                std::lock_guard<std::mutex> lg(q_mu);
                req_q.push_back(i);
            }
            q_cv.notify_one();
        }
        {
            std::lock_guard<std::mutex> lg(q_mu);
            all_offered = true;
        }
        q_cv.notify_all();
    });

    std::vector<std::thread> workers;
    for (int w = 0; w < concurrency; ++w) {
        workers.emplace_back([&]() {
            try {
            while (!fatal_err.load()) {
                int ridx = -1;
                {
                    std::unique_lock<std::mutex> ul(q_mu);
                    q_cv.wait(ul, [&]() { return !req_q.empty() || all_offered; });
                    if (req_q.empty()) break;
                    ridx = req_q.front();
                    req_q.pop_front();
                }

                char rbuf_id[32];
                std::snprintf(rbuf_id, sizeof(rbuf_id), "req-%06d", ridx);
                std::string req_id(rbuf_id);
                const auto& flts = fault_plan[req_id];

                EvmTxParams base_tx{};
                base_tx.nonce = static_cast<uint64_t>(ridx);
                base_tx.gas_price_wei = 20000000000ULL;
                base_tx.gas_limit = 21000ULL;
                base_tx.to.fill(0x11);
                base_tx.value_wei = 1000000000000000ULL;
                base_tx.chain_id = 11155111ULL;

                MicroRow mr;
                mr.request_id = req_id;
                bool has_slot = false;
                PoolSlot slot{};
                bool use_exact_next = false;
                std::string exact_sid;
                int rbf_bumps = 0;

                for (int att = 0; att < 32; ++att) {
                    std::string rf = (att < static_cast<int>(flts.size())) ? flts[att] : "NONE";
                    if (rf == "PRE_BIND" || rf == "PRECHECK_REJECT") {
                        // JIT-NB precheck filters before slot acquisition
                        continue;
                    }
                    ++mr.attempts;
                    std::string sid_hex = (use_exact_next && !exact_sid.empty()) ? exact_sid : to_sid_hex(req_id, att);
                    use_exact_next = false;

                    EvmTxParams tx = base_tx;
                    if (rbf_bumps > 0) {
                        tx.gas_price_wei = base_tx.gas_price_wei + (base_tx.gas_price_wei * static_cast<uint64_t>(rbf_bumps)) / 8ULL;
                    }
                    auto sighash = evm_tx_sighash(tx);
                    elliptic_curve256_scalar_t m_sc{};
                    bool reduced = false;
                    scalar_bytes_to_mod_q(sighash.data(), m_sc, reduced);
                    std::string m_hex = bytes_to_hex(m_sc, 32);

                    if (!has_slot) {
                        int64_t pw0 = now_mono_ns();
                        std::unique_lock<std::mutex> ul(pool_mu);
                        pool_cv.wait(ul, [&]() { return !live_pool.empty(); });
                        slot = live_pool.front();
                        live_pool.pop_front();
                        has_slot = true;
                        ul.unlock();
                        refill_cv.notify_one();
                        mr.pool_wait_ns += (now_mono_ns() - pw0);
                    }

                    int64_t att_on0 = now_mono_ns();

                    // 1. H_BIND (raw rpc to extract exact RpcCpuBreakdown!)
                    BinWriter bw;
                    bw.str(key_id); bw.str(epoch); bw.str("bounded");
                    bw.str(slot.R_hex); bw.str(m_hex); bw.str(sid_hex);
                    bw.u8(1); bw.u8(0); bw.u8(0);
                    std::string brop;
                    std::vector<uint8_t> brbuf;
                    uint64_t pb = 0, wb = 0;
                    int64_t b_hcpu = 0;
                    RpcCpuBreakdown b_bd{};
                    int64_t t_b0 = now_mono_ns();
                    bool b_rpc_ok = cluster.rpc("H", "H_BIND", bw.buf, brop, brbuf, pb, wb, &b_hcpu, &b_bd);
                    int64_t t_b_wall = now_mono_ns() - t_b0;
                    if (!b_rpc_ok || brop != "OK") throw std::runtime_error("H_BIND rpc err");
                    BinReader brd(brbuf);
                    bool b_ok = brd.u8() != 0;
                    std::string b_err = brd.str();
                    if (!b_ok) {
                        // Quota exhausted -> retire & get new slot
                        cluster.retire_both(key_id, slot.R_hex, "quota_discard", pb, wb);
                        has_slot = false;
                        mr.online_total_wall_ns += (now_mono_ns() - att_on0);
                        continue;
                    }
                    std::string binding_id = brd.str();
                    std::string mu_hex = brd.str();
                    std::string Y_hex = brd.str();
                    std::string mac_hex = brd.str();
                    bool cached_hit = brd.u8() != 0;
                    if (!cached_hit) ++slot.bindings_used;

                    mr.h_bind_wall_ns += t_b_wall;
                    mr.h_bind_state_cpu_ns += b_bd.state_cpu_ns;
                    mr.h_bind_crypto_cpu_ns += b_bd.bind_crypto_cpu_ns;

                    // 2. External Approver (nobody UID) NB-Auth ticket request
                    std::string r_exp_hex;
                    compute_point_x_mod_q_hex(Y_hex, r_exp_hex);
                    int64_t exp_ms = now_unix_ms() + 60000;
                    int64_t t_a0 = now_mono_ns();
                    auto tk = cluster.request_nb_auth_ticket(
                        3, key_id, epoch, sid_hex, m_hex, slot.R_hex, Y_hex,
                        binding_id, r_exp_hex, "tx:evm_nb_auth_v3", exp_ms);
                    int64_t t_a_wall = now_mono_ns() - t_a0;
                    mr.approver_ipc_wall_ns += t_a_wall;
                    mr.approver_cpu_ns += tk.approver_cpu_ns;

                    if (rf == "EXACT_RETRANSMIT") {
                        exact_sid = sid_hex;
                        use_exact_next = true;
                        mr.online_total_wall_ns += (now_mono_ns() - att_on0);
                        continue;
                    }
                    if (rf == "POST_BIND_NEW_SID" || rf == "POST_BIND_RBF_DIGEST") {
                        if (tk.ok) throw std::runtime_error("Approver failed to reject " + rf);
                        ++mr.post_bind_retries;
                        if (rf == "POST_BIND_RBF_DIGEST") ++rbf_bumps;
                        // Clean abort
                        BinWriter aw;
                        aw.str(key_id); aw.str(slot.R_hex); aw.str(binding_id);
                        std::string arop;
                        std::vector<uint8_t> arbuf;
                        RpcCpuBreakdown a_bd{};
                        int64_t t_ab0 = now_mono_ns();
                        cluster.rpc("H", "H_CLEAN_ABORT", aw.buf, arop, arbuf, pb, wb, nullptr, &a_bd);
                        mr.clean_abort_wall_ns += (now_mono_ns() - t_ab0);
                        mr.clean_abort_state_cpu_ns += a_bd.state_cpu_ns;
                        if (slot.bindings_used >= cap) {
                            cluster.retire_both(key_id, slot.R_hex, "quota_discard", pb, wb);
                            has_slot = false;
                        }
                        mr.online_total_wall_ns += (now_mono_ns() - att_on0);
                        continue;
                    }
                    if (!tk.ok) throw std::runtime_error("Unexpected approver reject: " + tk.error_code);

                    // Record final attempt's H_BIND and Approver costs separately
                    mr.fin_h_bind_wall_ns = t_b_wall;
                    mr.fin_h_bind_state_cpu_ns = b_bd.state_cpu_ns;
                    mr.fin_h_bind_crypto_cpu_ns = b_bd.bind_crypto_cpu_ns;
                    mr.fin_approver_ipc_wall_ns = t_a_wall;
                    mr.fin_approver_cpu_ns = tk.approver_cpu_ns;

                    // Measure exact isolated NB-Auth ticket verification CPU (identical function called inside Party H)
                    int64_t tv0 = now_thread_cpu_ns();
                    bool tv_ok = verify_nb_auth_ticket_v3(
                        approver_pk, tk.proof.proto_ver, key_id, epoch, sid_hex, m_hex,
                        slot.R_hex, Y_hex, binding_id, r_exp_hex, tk.proof.auth_context,
                        tk.proof.expiry_unix_ms, tk.proof.sig64);
                    mr.ticket_verify_cpu_ns = now_thread_cpu_ns() - tv0;
                    if (!tv_ok) throw std::runtime_error("Local ticket verify failed");

                    // 3. H_COMPLETE (raw rpc to capture exact RpcCpuBreakdown!)
                    std::string txid = req_id + "-att" + std::to_string(att);
                    BinWriter hw;
                    hw.str(key_id); hw.str(epoch); hw.str("bounded"); hw.str(txid);
                    hw.str(slot.R_hex); hw.str(m_hex); hw.str(sid_hex); hw.str(binding_id); hw.str(mac_hex);
                    hw.u8(0); hw.u32(2); hw.u64(1); hw.u64(2);
                    hw.u8(0); hw.u8(0); hw.u8(0);
                    hw.u8(1); hw.u32(tk.proof.proto_ver); hw.str(tk.proof.auth_context);
                    hw.i64(tk.proof.expiry_unix_ms); hw.bytes(tk.proof.sig64);
                    std::string hrop;
                    std::vector<uint8_t> hrbuf;
                    RpcCpuBreakdown h_bd{};
                    int64_t t_h0 = now_mono_ns();
                    bool h_rpc_ok = cluster.rpc("H", "H_COMPLETE", hw.buf, hrop, hrbuf, pb, wb, nullptr, &h_bd);
                    mr.h_complete_wall_ns = now_mono_ns() - t_h0;
                    if (!h_rpc_ok || hrop != "OK") throw std::runtime_error("H_COMPLETE rpc err");
                    BinReader hrd(hrbuf);
                    if (hrd.u8() == 0) throw std::runtime_error("H_COMPLETE err: " + hrd.str());
                    (void)hrd.str();
                    recoverable_signature psig_h{};
                    hrd.raw(psig_h.r, 32); hrd.raw(psig_h.s, 32); psig_h.v = hrd.u8();
                    mr.h_complete_state_cpu_ns = h_bd.state_cpu_ns;
                    mr.h_complete_sign_crypto_cpu_ns = h_bd.sign_crypto_cpu_ns;

                    // 4. C_COMPLETE
                    BinWriter cw;
                    cw.str(key_id); cw.str(txid); cw.str(slot.R_hex); cw.str(m_hex); cw.str(mu_hex); cw.str(Y_hex);
                    cw.u32(2); cw.u64(1); cw.u64(2); cw.u8(0);
                    std::string crop;
                    std::vector<uint8_t> crbuf;
                    RpcCpuBreakdown c_bd{};
                    int64_t t_c0 = now_mono_ns();
                    bool c_rpc_ok = cluster.rpc("C", "C_COMPLETE", cw.buf, crop, crbuf, pb, wb, nullptr, &c_bd);
                    mr.c_complete_wall_ns = now_mono_ns() - t_c0;
                    if (!c_rpc_ok || crop != "OK") throw std::runtime_error("C_COMPLETE rpc err");
                    BinReader crd(crbuf);
                    if (crd.u8() == 0) throw std::runtime_error("C_COMPLETE err: " + crd.str());
                    (void)crd.str();
                    recoverable_signature psig_c{};
                    crd.raw(psig_c.r, 32); crd.raw(psig_c.s, 32); psig_c.v = crd.u8();
                    mr.c_complete_state_cpu_ns = c_bd.state_cpu_ns;
                    mr.c_complete_sign_crypto_cpu_ns = c_bd.sign_crypto_cpu_ns;

                    // 5. Coordinator 2-of-2 partial signature aggregation + low-S + independent secp256k1 verify
                    recoverable_signature raw_sig{}, norm_sig{};
                    int64_t t_agg0 = now_mono_ns();
                    bool agg_ok = aggregate_two_partial_sigs(pubkey, m_sc, psig_h, psig_c, raw_sig, norm_sig, true, false);
                    bool ver_ok = agg_ok && norm_sig.v <= 1 &&
                                  verify_secp256k1_signature_independent(pubkey, sighash.data(), norm_sig.r, norm_sig.s, norm_sig.v, &eth_addr);
                    mr.coord_agg_verify_wall_ns = now_mono_ns() - t_agg0;
                    if (!ver_ok) throw std::runtime_error("aggregate/verify failed");

                    cluster.delivered_H(key_id, slot.R_hex, binding_id, req_id, pb, wb);
                    mr.online_total_wall_ns += (now_mono_ns() - att_on0);
                    has_slot = false;
                    break;
                }
                rows[ridx] = mr;
            }
            } catch (const std::exception& ex) {
                std::lock_guard<std::mutex> lg(err_mu);
                if (!fatal_err.exchange(true)) {
                    fatal_msg = ex.what();
                    std::cerr << "WORKER_FATAL: " << fatal_msg << "\n";
                }
            }
        });
    }

    producer.join();
    for (auto& t : workers) t.join();
    stop_refill.store(true);
    refill_cv.notify_all();
    for (auto& t : refill_threads) t.join();

    if (fatal_err.load()) {
        cluster.stop_all();
        std::filesystem::remove_all(proc_dir);
        std::cerr << "MICROBENCH_FAIL: " << fatal_msg << "\n";
        return 1;
    }

    auto ccpu = cluster.get_cumulative_cpu();
    auto am = cluster.get_approver_metrics();
    uint64_t ready_n = total_ready_slots.load();
    double preproc_cpu_per_slot_ms = (ready_n > 0)
        ? (static_cast<double>(ccpu.pure_preproc_h_ns + ccpu.pure_preproc_c_ns) / static_cast<double>(ready_n) / 1e6)
        : 0.0;
    double preproc_wall_per_slot_ms = (ready_n > 0)
        ? (static_cast<double>(total_preproc_wall_ns.load()) / static_cast<double>(ready_n) / 1e6)
        : 0.0;

    {
        std::ofstream ofs(out_dir + "/microbench_requests.csv");
        ofs << "request_id,attempts,post_bind_retries,pool_wait_ns,online_total_wall_ns,"
            << "h_bind_wall_ns,h_bind_state_cpu_ns,h_bind_crypto_cpu_ns,"
            << "approver_ipc_wall_ns,approver_cpu_ns,"
            << "clean_abort_wall_ns,clean_abort_state_cpu_ns,"
            << "ticket_verify_cpu_ns,"
            << "h_complete_wall_ns,h_complete_state_cpu_ns,h_complete_sign_crypto_cpu_ns,"
            << "c_complete_wall_ns,c_complete_state_cpu_ns,c_complete_sign_crypto_cpu_ns,"
            << "coord_agg_verify_wall_ns,"
            << "fin_h_bind_wall_ns,fin_h_bind_state_cpu_ns,fin_h_bind_crypto_cpu_ns,"
            << "fin_approver_ipc_wall_ns,fin_approver_cpu_ns\n";
        for (const auto& r : rows) {
            ofs << r.request_id << "," << r.attempts << "," << r.post_bind_retries << ","
                << r.pool_wait_ns << "," << r.online_total_wall_ns << ","
                << r.h_bind_wall_ns << "," << r.h_bind_state_cpu_ns << "," << r.h_bind_crypto_cpu_ns << ","
                << r.approver_ipc_wall_ns << "," << r.approver_cpu_ns << ","
                << r.clean_abort_wall_ns << "," << r.clean_abort_state_cpu_ns << ","
                << r.ticket_verify_cpu_ns << ","
                << r.h_complete_wall_ns << "," << r.h_complete_state_cpu_ns << "," << r.h_complete_sign_crypto_cpu_ns << ","
                << r.c_complete_wall_ns << "," << r.c_complete_state_cpu_ns << "," << r.c_complete_sign_crypto_cpu_ns << ","
                << r.coord_agg_verify_wall_ns << ","
                << r.fin_h_bind_wall_ns << "," << r.fin_h_bind_state_cpu_ns << "," << r.fin_h_bind_crypto_cpu_ns << ","
                << r.fin_approver_ipc_wall_ns << "," << r.fin_approver_cpu_ns << "\n";
        }
    }
    {
        std::ofstream ofs(out_dir + "/microbench_summary.json");
        ofs << "{\n"
            << "  \"run_id\": \"" << run_id << "\",\n"
            << "  \"requests\": " << num_requests << ",\n"
            << "  \"cap\": " << cap << ",\n"
            << "  \"arrival_rate_rps\": " << arrival_rate_rps << ",\n"
            << "  \"approver_uid\": " << am.uid << ",\n"
            << "  \"coordinator_uid\": " << static_cast<uint32_t>(::getuid()) << ",\n"
            << "  \"ready_slots\": " << ready_n << ",\n"
            << "  \"preproc_cpu_per_slot_ms\": " << preproc_cpu_per_slot_ms << ",\n"
            << "  \"preproc_wall_per_slot_ms\": " << preproc_wall_per_slot_ms << "\n"
            << "}\n";
    }

    cluster.stop_all();
    std::filesystem::remove_all(proc_dir);
    std::cout << "MICROBENCH_OK run_id=" << run_id << " requests=" << num_requests
              << " preproc_cpu_per_slot_ms=" << preproc_cpu_per_slot_ms << "\n";
    return 0;
}
