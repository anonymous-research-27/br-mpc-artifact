#include "coordinator_client.hpp"
#include "crypto_utils.hpp"
#include "wire_ipc.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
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

struct PolicyCfg {
    std::string name;
    std::string db_mode;
    int cap = 1;
    bool precompute_pool = true;
    bool early_bind = true;
    bool on_demand = false;
    bool jit_precheck = false;
    bool nb_auth_enforced = false;
};

PolicyCfg parse_pol(const std::string& p) {
    if (p == "deferred")      return {"deferred", "deferred", 1, true, false, false, true, false};
    if (p == "strict_nb")     return {"strict_nb", "bounded", 1, true, true, false, false, true};
    if (p == "jit_nb1")       return {"jit_nb1", "bounded", 1, true, true, false, true, true};
    if (p == "jit_nb4")       return {"jit_nb4", "bounded", 4, true, true, false, true, true};
    if (p == "on_demand_nb4") return {"on_demand_nb4", "bounded", 4, false, true, true, true, true};
    throw std::runtime_error("Unknown policy: " + p);
}

struct PoolSlot {
    uint64_t slot_index = 0;
    std::string R_hex;
    int bindings_used = 0;
};

class TcpDelayProxy {
public:
    TcpDelayProxy(std::string target_host, uint16_t target_port, int64_t one_way_delay_us)
        : _target_host(std::move(target_host)),
          _target_port(target_port),
          _one_way_us(one_way_delay_us) {
        _listen_fd = create_listen_socket("127.0.0.1", 0, _listen_port);
        _accept_thread = std::thread([this]() { accept_loop(); });
    }

    ~TcpDelayProxy() {
        stop();
    }

    uint16_t listen_port() const { return _listen_port; }

    void stop() {
        if (_stopping.exchange(true)) return;
        if (_accept_thread.joinable()) _accept_thread.join();
        if (_listen_fd >= 0) {
            ::close(_listen_fd);
            _listen_fd = -1;
        }
        {
            std::lock_guard<std::mutex> lg(_conns_mu);
            for (auto& c : _conns) {
                c->stop();
            }
        }
        std::lock_guard<std::mutex> lg(_conns_mu);
        _conns.clear();
    }

private:
    struct Chunk {
        std::chrono::steady_clock::time_point release_tp;
        std::vector<uint8_t> data;
        bool eof = false;
    };

    struct RelayPair {
        int client_fd = -1;
        int upstream_fd = -1;
        int64_t one_way_us = 0;
        std::atomic<bool> closed{false};
        std::thread r_c2u, w_c2u, r_u2c, w_u2c;

        void stop() {
            if (closed.exchange(true)) return;
            if (client_fd >= 0) ::shutdown(client_fd, SHUT_RDWR);
            if (upstream_fd >= 0) ::shutdown(upstream_fd, SHUT_RDWR);
        }

        ~RelayPair() {
            stop();
            if (r_c2u.joinable()) r_c2u.join();
            if (w_c2u.joinable()) w_c2u.join();
            if (r_u2c.joinable()) r_u2c.join();
            if (w_u2c.joinable()) w_u2c.join();
            if (client_fd >= 0) ::close(client_fd);
            if (upstream_fd >= 0) ::close(upstream_fd);
        }
    };

    static bool write_exact(int fd, const uint8_t* p, size_t n) {
        size_t sent = 0;
        while (sent < n) {
            ssize_t w = ::send(fd, p + sent, n - sent, MSG_NOSIGNAL);
            if (w < 0) {
                if (errno == EINTR) continue;
                return false;
            }
            if (w == 0) return false;
            sent += static_cast<size_t>(w);
        }
        return true;
    }

    static void start_direction(int src_fd, int dst_fd, int64_t one_way_us,
                                std::atomic<bool>& closed,
                                std::thread& reader, std::thread& writer) {
        auto mu = std::make_shared<std::mutex>();
        auto cv = std::make_shared<std::condition_variable>();
        auto q = std::make_shared<std::deque<Chunk>>();

        reader = std::thread([src_fd, one_way_us, &closed, mu, cv, q]() {
            std::vector<uint8_t> buf(65536);
            while (!closed.load()) {
                ssize_t n = ::recv(src_fd, buf.data(), buf.size(), 0);
                if (n < 0 && errno == EINTR) continue;
                if (n <= 0) {
                    std::lock_guard<std::mutex> lg(*mu);
                    q->push_back(Chunk{std::chrono::steady_clock::now(), {}, true});
                    cv->notify_all();
                    break;
                }
                auto tp = std::chrono::steady_clock::now() + std::chrono::microseconds(one_way_us);
                std::vector<uint8_t> copy(buf.begin(), buf.begin() + n);
                {
                    std::lock_guard<std::mutex> lg(*mu);
                    q->push_back(Chunk{tp, std::move(copy), false});
                }
                cv->notify_one();
            }
        });

        writer = std::thread([dst_fd, one_way_us, &closed, mu, cv, q]() {
            while (true) {
                Chunk ch;
                {
                    std::unique_lock<std::mutex> ul(*mu);
                    cv->wait(ul, [&]() { return !q->empty() || closed.load(); });
                    if (q->empty() && closed.load()) break;
                    ch = std::move(q->front());
                    q->pop_front();
                }
                if (ch.eof) {
                    ::shutdown(dst_fd, SHUT_WR);
                    break;
                }
                if (one_way_us > 0) {
                    std::this_thread::sleep_until(ch.release_tp);
                }
                if (closed.load()) break;
                if (!write_exact(dst_fd, ch.data.data(), ch.data.size())) {
                    closed.store(true);
                    break;
                }
            }
        });
    }

    int connect_upstream() {
        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) return -1;
        int yes = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &yes, sizeof(yes));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(_target_port);
        inet_pton(AF_INET, _target_host.c_str(), &addr.sin_addr);
        if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
            ::close(fd);
            return -1;
        }
        return fd;
    }

    void accept_loop() {
        while (!_stopping.load()) {
            pollfd pfd{};
            pfd.fd = _listen_fd;
            pfd.events = POLLIN;
            int pr = ::poll(&pfd, 1, 20);
            if (pr < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (pr == 0) continue;
            sockaddr_in cli{};
            socklen_t len = sizeof(cli);
            int cfd = ::accept(_listen_fd, reinterpret_cast<sockaddr*>(&cli), &len);
            if (cfd < 0) {
                if (errno == EINTR && !_stopping.load()) continue;
                break;
            }
            int yes = 1;
            setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &yes, sizeof(yes));
            int ufd = connect_upstream();
            if (ufd < 0) {
                ::close(cfd);
                continue;
            }
            auto pair = std::make_unique<RelayPair>();
            pair->client_fd = cfd;
            pair->upstream_fd = ufd;
            pair->one_way_us = _one_way_us;
            start_direction(cfd, ufd, _one_way_us, pair->closed, pair->r_c2u, pair->w_c2u);
            start_direction(ufd, cfd, _one_way_us, pair->closed, pair->r_u2c, pair->w_u2c);
            std::lock_guard<std::mutex> lg(_conns_mu);
            _conns.push_back(std::move(pair));
        }
    }

    std::string _target_host;
    uint16_t _target_port = 0;
    int64_t _one_way_us = 0;
    int _listen_fd = -1;
    uint16_t _listen_port = 0;
    std::atomic<bool> _stopping{false};
    std::thread _accept_thread;
    std::mutex _conns_mu;
    std::vector<std::unique_ptr<RelayPair>> _conns;
};

} // namespace

int main(int argc, char** argv) {
    std::string party_bin, approver_bin, out_dir, run_id = "wan";
    std::string policy_name = "jit_nb4", fault_plan_path;
    int num_requests = 60;
    int pool_capacity = 64;
    int batch_size = 4;
    int concurrency = 24;
    int refill_workers = 16;
    uint64_t seed = 20261202;
    double arrival_rate_rps = 10.0;
    int64_t wan_rtt_ms = 0;

    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto next = [&](const char* n) -> std::string {
            if (i + 1 >= argc) throw std::runtime_error(std::string("Missing ") + n);
            return argv[++i];
        };
        if (a == "--party-bin") party_bin = next("--party-bin");
        else if (a == "--approver-bin") approver_bin = next("--approver-bin");
        else if (a == "--out-dir") out_dir = next("--out-dir");
        else if (a == "--run-id") run_id = next("--run-id");
        else if (a == "--policy") policy_name = next("--policy");
        else if (a == "--fault-plan") fault_plan_path = next("--fault-plan");
        else if (a == "--requests") num_requests = std::stoi(next("--requests"));
        else if (a == "--pool-capacity") pool_capacity = std::stoi(next("--pool-capacity"));
        else if (a == "--batch-size") batch_size = std::stoi(next("--batch-size"));
        else if (a == "--concurrency") concurrency = std::stoi(next("--concurrency"));
        else if (a == "--refill-workers") refill_workers = std::stoi(next("--refill-workers"));
        else if (a == "--seed") seed = std::stoull(next("--seed"));
        else if (a == "--arrival-rate-rps") arrival_rate_rps = std::stod(next("--arrival-rate-rps"));
        else if (a == "--wan-rtt-ms") wan_rtt_ms = std::stoll(next("--wan-rtt-ms"));
    }

    PolicyCfg pol = parse_pol(policy_name);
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

    std::filesystem::remove_all(out_dir);
    std::filesystem::create_directories(out_dir);
    std::string proc_dir = out_dir + "/.proc_state";
    std::filesystem::create_directories(proc_dir);

    std::string policy_path = proc_dir + "/approver_policy.conf";
    {
        std::ofstream pfs(policy_path, std::ios::trunc);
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
                if (!pol.early_bind && (rf == "POST_BIND_PRE_COMPLETE" || rf == "EXACT_RETRANSMIT" ||
                                        rf == "POST_BIND_NEW_SID" || rf == "POST_BIND_RBF_DIGEST")) {
                    continue;
                }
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
    }

    TwoProcessCluster cluster(party_bin, proc_dir, "br-mpc-wan", 0);
    cluster.configure_approver(approver_bin, 0, pol.nb_auth_enforced, policy_path);
    cluster.start_all();

    std::string key_id = "key-" + run_id;
    std::string epoch = "epoch-" + std::to_string(seed);
    elliptic_curve256_point_t pubkey{};
    std::array<uint8_t, 20> eth_addr{};
    int64_t kgw = 0, kgh = 0, kgc = 0;
    uint64_t kgpb = 0, kgwb = 0;
    if (!cluster.setup_key(key_id, epoch, pol.db_mode, pol.cap, pubkey, eth_addr, kgw, kgh, kgc, kgpb, kgwb, pol.nb_auth_enforced)) {
        std::cerr << "Keygen failed\n";
        return 1;
    }

    // Warm up pool BEFORE mounting WAN delay proxy
    std::mutex pool_mu;
    std::condition_variable pool_cv, refill_cv;
    std::deque<PoolSlot> live_pool;
    std::atomic<uint32_t> next_slot_idx{0};
    std::atomic<bool> stop_refill{false};
    int inflight_refill = 0;

    auto run_preproc_batch = [&](uint32_t count) {
        uint32_t start = next_slot_idx.fetch_add(count);
        auto b = cluster.preprocess_batch(key_id, start, count, count);
        if (!b.ok) throw std::runtime_error("preproc failed: " + b.error);
        std::lock_guard<std::mutex> lg(pool_mu);
        for (const auto& sl : b.slots) live_pool.push_back(PoolSlot{sl.first, sl.second, 0});
        pool_cv.notify_all();
    };

    if (pol.precompute_pool && pool_capacity > 0) {
        int n_batches = (pool_capacity + batch_size - 1) / batch_size;
        std::vector<std::thread> wt;
        for (int i = 0; i < n_batches; ++i) {
            int cnt = std::min(batch_size, pool_capacity - i * batch_size);
            wt.emplace_back([&, cnt]() { run_preproc_batch(static_cast<uint32_t>(cnt)); });
        }
        for (auto& t : wt) t.join();
    }

    // Mount user-space bidirectional TCP delay proxies on Party H and Party C TCP links
    const uint16_t real_H_port = cluster._H.port;
    const uint16_t real_C_port = cluster._C.port;
    const int64_t one_way_us = (wan_rtt_ms * 1000LL) / 2;
    auto proxy_H = std::make_unique<TcpDelayProxy>("127.0.0.1", real_H_port, one_way_us);
    auto proxy_C = std::make_unique<TcpDelayProxy>("127.0.0.1", real_C_port, one_way_us);
    cluster._H.pool.clear();
    cluster._C.pool.clear();
    cluster._H.port = proxy_H->listen_port();
    cluster._C.port = proxy_C->listen_port();

    std::vector<std::thread> refill_threads;
    if (pol.precompute_pool && pool_capacity > 0) {
        for (int w = 0; w < refill_workers; ++w) {
            refill_threads.emplace_back([&]() {
                while (!stop_refill.load()) {
                    int cnt = 0;
                    {
                        std::unique_lock<std::mutex> ul(pool_mu);
                        refill_cv.wait_for(ul, std::chrono::milliseconds(10), [&]() {
                            return stop_refill.load() ||
                                   (static_cast<int>(live_pool.size()) + inflight_refill < pool_capacity);
                        });
                        if (stop_refill.load()) break;
                        int deficit = pool_capacity - (static_cast<int>(live_pool.size()) + inflight_refill);
                        cnt = std::min(batch_size, deficit);
                        if (cnt <= 0) continue;
                        inflight_refill += cnt;
                    }
                    try { run_preproc_batch(static_cast<uint32_t>(cnt)); } catch (...) {}
                    {
                        std::lock_guard<std::mutex> lg(pool_mu);
                        inflight_refill -= cnt;
                    }
                    refill_cv.notify_all();
                }
            });
        }
    }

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

    struct Queued { int ridx; int64_t offered_ns; };
    std::mutex q_mu;
    std::condition_variable q_cv;
    std::deque<Queued> req_q;
    bool all_offered = false;
    std::vector<double> lat_ms(num_requests, 0.0);
    std::atomic<int> ok_count{0};
    std::atomic<bool> fatal_err{false};

    int64_t meas_start_ns = now_mono_ns();
    std::thread producer([&]() {
        for (int i = 0; i < num_requests && !fatal_err.load(); ++i) {
            int64_t target = meas_start_ns + offered_offset_ns[i];
            if (arrival_rate_rps > 0.0) {
                while (true) {
                    int64_t now = now_mono_ns();
                    if (now >= target) break;
                    int64_t rem_us = (target - now) / 1000;
                    if (rem_us > 1000) std::this_thread::sleep_for(std::chrono::microseconds(rem_us / 2));
                    else std::this_thread::sleep_for(std::chrono::microseconds(100));
                }
            }
            {
                std::lock_guard<std::mutex> lg(q_mu);
                req_q.push_back({i, target});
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
                    Queued qr{};
                    {
                        std::unique_lock<std::mutex> ul(q_mu);
                        q_cv.wait(ul, [&]() { return !req_q.empty() || all_offered; });
                        if (req_q.empty()) break;
                        qr = req_q.front();
                        req_q.pop_front();
                    }
                    int ridx = qr.ridx;
                    char rbuf_id[32];
                    std::snprintf(rbuf_id, sizeof(rbuf_id), "req-%06d", ridx);
                    std::string req_id(rbuf_id);
                    const auto& flts = fault_plan[req_id];

                    auto base_tx = make_synthetic_evm_tx(seed, static_cast<uint64_t>(ridx));
                    std::optional<PoolSlot> retained;
                    bool use_exact_next = false;
                    std::string exact_sid;
                    int rbf_bumps = 0;

                    for (int att = 0; att < 32; ++att) {
                        std::string rf = (att < static_cast<int>(flts.size())) ? flts[att] : "NONE";
                        if (rf == "PRE_BIND") continue;
                        if (rf == "PRECHECK_REJECT" && (pol.jit_precheck || !pol.early_bind)) continue;
                        if (!pol.early_bind && (rf == "POST_BIND_PRE_COMPLETE" || rf == "EXACT_RETRANSMIT" ||
                                                rf == "POST_BIND_NEW_SID" || rf == "POST_BIND_RBF_DIGEST")) {
                            if (rf == "POST_BIND_RBF_DIGEST") ++rbf_bumps;
                            std::string sid_h = (use_exact_next && !exact_sid.empty()) ? exact_sid : to_sid_hex(req_id, att);
                            use_exact_next = false;
                            auto tx = base_tx;
                            if (rbf_bumps > 0) tx.gas_price_wei += (base_tx.gas_price_wei * static_cast<uint64_t>(rbf_bumps)) / 8ULL;
                            auto sh = evm_tx_sighash(tx);
                            elliptic_curve256_scalar_t m_sc{};
                            bool red = false;
                            scalar_bytes_to_mod_q(sh.data(), m_sc, red);
                            cluster.request_digest_only_ticket(3, key_id, epoch, sid_h, bytes_to_hex(m_sc, 32), "tx:def", now_unix_ms() + 60000);
                            if (rf == "EXACT_RETRANSMIT") { exact_sid = sid_h; use_exact_next = true; }
                            continue;
                        }

                        PoolSlot slot{};
                        if (retained.has_value()) {
                            slot = *retained;
                            retained.reset();
                        } else if (pol.on_demand) {
                            uint32_t sidx = next_slot_idx.fetch_add(1);
                            auto b = cluster.preprocess_batch(key_id, sidx, 1, 1);
                            if (!b.ok || b.slots.empty()) throw std::runtime_error("on-demand preproc failed");
                            slot = PoolSlot{b.slots[0].first, b.slots[0].second, 0};
                        } else {
                            std::unique_lock<std::mutex> ul(pool_mu);
                            pool_cv.wait(ul, [&]() { return !live_pool.empty(); });
                            slot = live_pool.front();
                            live_pool.pop_front();
                            ul.unlock();
                            refill_cv.notify_one();
                        }

                        auto tx = base_tx;
                        if (rbf_bumps > 0) tx.gas_price_wei += (base_tx.gas_price_wei * static_cast<uint64_t>(rbf_bumps)) / 8ULL;
                        auto sh = evm_tx_sighash(tx);
                        elliptic_curve256_scalar_t m_sc{};
                        bool red = false;
                        scalar_bytes_to_mod_q(sh.data(), m_sc, red);
                        std::string m_hex = bytes_to_hex(m_sc, 32);
                        std::string sid_hex = (use_exact_next && !exact_sid.empty()) ? exact_sid : to_sid_hex(req_id, att);
                        use_exact_next = false;
                        std::string txid = "tx-" + req_id + "-" + std::to_string(att);
                        uint64_t pb = 0, wb = 0;

                        if (pol.early_bind) {
                            auto br = cluster.bind_H(key_id, epoch, pol.db_mode, slot.R_hex, m_hex, sid_hex, true, pb, wb);
                            if (!br.ok) {
                                cluster.retire_both(key_id, slot.R_hex, "bind_err", pb, wb);
                                continue;
                            }
                            if (!br.cached_hit) ++slot.bindings_used;
                            std::string r_exp_hex;
                            compute_point_x_mod_q_hex(br.Y_hex, r_exp_hex);
                            NbAuthProof proof{};
                            if (rf != "PRECHECK_REJECT") {
                                auto tk = cluster.request_nb_auth_ticket(
                                    3, key_id, epoch, sid_hex, m_hex, slot.R_hex, br.Y_hex,
                                    br.binding_id, r_exp_hex, "tx:evm_nb_auth_v3", now_unix_ms() + 60000);
                                if (tk.ok) proof = tk.proof;
                            }
                            bool is_early = (rf == "PRECHECK_REJECT" || rf == "EXACT_RETRANSMIT" ||
                                             rf == "POST_BIND_NEW_SID" || rf == "POST_BIND_RBF_DIGEST" ||
                                             rf == "POST_BIND_PRE_COMPLETE");
                            if (is_early) {
                                if (rf == "EXACT_RETRANSMIT") {
                                    retained = slot;
                                    exact_sid = sid_hex;
                                    use_exact_next = true;
                                    continue;
                                }
                                if (rf == "POST_BIND_RBF_DIGEST") ++rbf_bumps;
                                cluster.clean_abort_H(key_id, slot.R_hex, br.binding_id, pb, wb);
                                if (slot.bindings_used < pol.cap) {
                                    retained = slot;
                                } else {
                                    cluster.retire_both(key_id, slot.R_hex, pol.cap == 1 ? "clean_discard" : "quota_discard", pb, wb);
                                }
                                continue;
                            }

                            // H_COMPLETE + C_COMPLETE
                            BinWriter hw;
                            hw.str(key_id); hw.str(epoch); hw.str(pol.db_mode); hw.str(txid);
                            hw.str(slot.R_hex); hw.str(m_hex); hw.str(sid_hex); hw.str(br.binding_id); hw.str(br.receipt_mac_hex);
                            hw.u8(0); hw.u32(2); hw.u64(1); hw.u64(2); hw.u8(0); hw.u8(0); hw.u8(0);
                            hw.u8(proof.present ? 1 : 0);
                            if (proof.present) {
                                hw.u32(proof.proto_ver); hw.str(proof.auth_context);
                                hw.i64(proof.expiry_unix_ms); hw.bytes(proof.sig64);
                            }
                            std::string hrop; std::vector<uint8_t> hrbuf;
                            if (!cluster.rpc("H", "H_COMPLETE", hw.buf, hrop, hrbuf, pb, wb) || hrop != "OK") {
                                throw std::runtime_error("H_COMPLETE failed");
                            }
                            BinReader hrd(hrbuf);
                            if (hrd.u8() == 0) throw std::runtime_error("H_COMPLETE err: " + hrd.str());
                            hrd.str();
                            recoverable_signature sig_H{}, sig_C{};
                            hrd.raw(sig_H.r, 32); hrd.raw(sig_H.s, 32); sig_H.v = hrd.u8();

                            BinWriter cw;
                            cw.str(key_id); cw.str(txid); cw.str(slot.R_hex); cw.str(m_hex); cw.str(br.mu_hex); cw.str(br.Y_hex);
                            cw.u32(2); cw.u64(1); cw.u64(2); cw.u8(0);
                            std::string crop; std::vector<uint8_t> crbuf;
                            if (!cluster.rpc("C", "C_COMPLETE", cw.buf, crop, crbuf, pb, wb) || crop != "OK") {
                                throw std::runtime_error("C_COMPLETE failed");
                            }
                            BinReader crd(crbuf);
                            if (crd.u8() == 0) throw std::runtime_error("C_COMPLETE err: " + crd.str());
                            crd.str();
                            crd.raw(sig_C.r, 32); crd.raw(sig_C.s, 32); sig_C.v = crd.u8();

                            recoverable_signature rs{}, ns{};
                            if (!aggregate_two_partial_sigs(pubkey, m_sc, sig_H, sig_C, rs, ns, true, false) ||
                                !verify_secp256k1_signature_independent(pubkey, sh.data(), ns.r, ns.s, ns.v, &eth_addr)) {
                                throw std::runtime_error("verify failed");
                            }
                            cluster.delivered_H(key_id, slot.R_hex, br.binding_id, req_id, pb, wb);
                        } else {
                            // Deferred F1: digest-only ticket + H_DEFERRED_SIGN + C_COMPLETE + delivered_H
                            cluster.request_digest_only_ticket(3, key_id, epoch, sid_hex, m_hex, "tx:def", now_unix_ms() + 60000);
                            BinWriter hw;
                            hw.str(key_id); hw.str(epoch); hw.str(pol.db_mode); hw.str(txid);
                            hw.str(slot.R_hex); hw.str(m_hex); hw.str(sid_hex);
                            hw.u32(2); hw.u64(1); hw.u64(2);
                            std::string hrop; std::vector<uint8_t> hrbuf;
                            if (!cluster.rpc("H", "H_DEFERRED_SIGN", hw.buf, hrop, hrbuf, pb, wb) || hrop != "OK") {
                                throw std::runtime_error("H_DEFERRED_SIGN failed");
                            }
                            BinReader hrd(hrbuf);
                            if (hrd.u8() == 0) throw std::runtime_error("H_DEFERRED_SIGN err: " + hrd.str());
                            hrd.str();
                            recoverable_signature sig_H{}, sig_C{};
                            hrd.raw(sig_H.r, 32); hrd.raw(sig_H.s, 32); sig_H.v = hrd.u8();
                            std::string bid = hrd.str();
                            std::string mu_hex = hrd.str();
                            std::string Y_hex = hrd.str();

                            BinWriter cw;
                            cw.str(key_id); cw.str(txid); cw.str(slot.R_hex); cw.str(m_hex); cw.str(mu_hex); cw.str(Y_hex);
                            cw.u32(2); cw.u64(1); cw.u64(2); cw.u8(0);
                            std::string crop; std::vector<uint8_t> crbuf;
                            if (!cluster.rpc("C", "C_COMPLETE", cw.buf, crop, crbuf, pb, wb) || crop != "OK") {
                                throw std::runtime_error("C_COMPLETE failed");
                            }
                            BinReader crd(crbuf);
                            if (crd.u8() == 0) throw std::runtime_error("C_COMPLETE err: " + crd.str());
                            crd.str();
                            crd.raw(sig_C.r, 32); crd.raw(sig_C.s, 32); sig_C.v = crd.u8();

                            recoverable_signature rs{}, ns{};
                            if (!aggregate_two_partial_sigs(pubkey, m_sc, sig_H, sig_C, rs, ns, true, false) ||
                                !verify_secp256k1_signature_independent(pubkey, sh.data(), ns.r, ns.s, ns.v, &eth_addr)) {
                                throw std::runtime_error("verify failed");
                            }
                            cluster.delivered_H(key_id, slot.R_hex, bid, req_id, pb, wb);
                        }

                        if (rf == "POST_RETIRE_PRE_RELEASE" || rf == "POST_RELEASE") continue;
                        lat_ms[ridx] = static_cast<double>(now_mono_ns() - qr.offered_ns) / 1e6;
                        ++ok_count;
                        break;
                    }
                }
            } catch (const std::exception& ex) {
                fatal_err.store(true);
                std::cerr << "WAN_WORKER_ERR: " << ex.what() << "\n";
            }
        });
    }

    producer.join();
    for (auto& t : workers) t.join();
    stop_refill.store(true);
    refill_cv.notify_all();
    for (auto& t : refill_threads) t.join();

    // Restore direct port, verify pool connections, and stop proxies + cluster cleanly
    cluster._H.pool.clear();
    cluster._C.pool.clear();
    cluster._H.port = real_H_port;
    cluster._C.port = real_C_port;
    proxy_H->stop();
    proxy_C->stop();
    try {
        (void)cluster.get_metrics("H", key_id);
        (void)cluster.get_metrics("C", key_id);
    } catch (...) {}
    cluster.stop_all();
    std::filesystem::remove_all(proc_dir);

    if (fatal_err.load() || ok_count.load() != num_requests) {
        std::cerr << "WAN_BENCH_FAIL ok=" << ok_count.load() << "/" << num_requests << "\n";
        return 1;
    }

    {
        std::ofstream ofs(out_dir + "/wan_latencies.csv");
        ofs << "request_id,e2e_latency_ms\n";
        for (int i = 0; i < num_requests; ++i) {
            ofs << "req-" << i << "," << lat_ms[i] << "\n";
        }
    }
    return 0;
}
