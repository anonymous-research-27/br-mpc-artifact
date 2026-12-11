#pragma once

#include <uuid/uuid.h>
#include "crypto_utils.hpp"
#include "sqlite_store.hpp"
#include "wire_ipc.hpp"
#include "cosigner/mpc_globals.h"

#include <sys/types.h>
#include <sys/wait.h>
#include <signal.h>
#include <unistd.h>

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <openssl/rand.h>

#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace br_mpc {

struct PartyProc {
    std::string role;
    uint64_t player_id = 1;
    std::string db_path;
    std::string port_file;
    std::string party_log;
    pid_t pid = -1;
    uint16_t port = 0;
    std::vector<std::unique_ptr<TcpClient>> pool;
};

struct PreprocBatchResult {
    bool ok = false;
    std::string error;
    uint64_t requested = 0;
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
    uint64_t wire_bytes = 0;
    std::vector<std::pair<uint64_t, std::string>> slots; // (slot_index, R_hex)
};

struct PartyMetrics {
    int64_t cpu_ns = 0;
    int64_t live_entries = 0;
    int64_t retired_entries = 0;
    int64_t retired_completion = 0;
    int64_t retired_other = 0;
    int64_t total_bindings = 0;
    int64_t duplicate_r_rejects = 0;
    int64_t sub_P_accepted = 0;
    int64_t sub_P_rejected = 0;
    int64_t sub_N_new = 0;
    int64_t sub_N_cached = 0;
    int64_t sub_N_rejected = 0;
    int64_t sub_S_accepted = 0;
    int64_t sub_S_rejected = 0;
};

struct ApproverProc {
    std::string bin_path;
    std::string key_file;
    std::string pubkey_file;
    std::string port_file;
    std::string policy_file;
    std::string log_file;
    std::string pubkey_hex;
    int64_t delay_us = 0;
    bool external = false;
    pid_t pid = -1;
    uint16_t port = 0;
    std::vector<std::unique_ptr<TcpClient>> pool;
};

struct ApproverMetrics {
    int64_t cpu_ns = 0;
    uint64_t approved_cnt = 0;
    uint64_t rejected_cnt = 0;
    uint32_t uid = 0;
    uint32_t gid = 0;
    uint64_t policy_rules = 0;
};

struct ApproverTicketResponse {
    bool ok = false;
    std::string error_code;
    NbAuthProof proof;
    uint64_t payload_bytes = 0;
    uint64_t wire_bytes = 0;
    int64_t approver_cpu_ns = 0;
};

inline bool aggregate_two_partial_sigs(const elliptic_curve256_point_t& pubkey33,
                                       const uint8_t m32[32],
                                       const fireblocks::common::cosigner::recoverable_signature& s1,
                                       const fireblocks::common::cosigner::recoverable_signature& s2,
                                       fireblocks::common::cosigner::recoverable_signature& out_raw,
                                       fireblocks::common::cosigner::recoverable_signature& out_norm,
                                       bool apply_low_s = true,
                                       bool force_zero_s_test_only = false) {
    if (std::memcmp(s1.r, s2.r, 32) != 0 || s1.v != s2.v) return false;
    EC_GROUP* grp = EC_GROUP_new_by_curve_name(NID_secp256k1);
    const BIGNUM* order = EC_GROUP_get0_order(grp);
    BN_CTX* ctx = BN_CTX_new();
    BIGNUM* b1 = BN_bin2bn(s1.s, 32, nullptr);
    BIGNUM* b2 = BN_bin2bn(s2.s, 32, nullptr);
    BIGNUM* sum = BN_new();
    BIGNUM* half_n = BN_new();

    std::memcpy(out_raw.r, s1.r, 32);
    out_raw.v = s1.v;
    bool ok = false;

    if (grp && order && ctx && b1 && b2 && sum && half_n) {
        BN_mod_add(sum, b1, b2, order, ctx);
        if (force_zero_s_test_only) {
            BN_zero(sum);
        }
        bool r_zero = true;
        for (int i = 0; i < 32; ++i) if (out_raw.r[i] != 0) { r_zero = false; break; }
        if (!r_zero && !BN_is_zero(sum)) {
            BN_bn2binpad(sum, out_raw.s, 32);
            out_norm = out_raw;
            if (apply_low_s) {
                BN_rshift1(half_n, order);
                if (BN_cmp(sum, half_n) > 0) {
                    BN_sub(sum, order, sum);
                    out_norm.v ^= 1;
                    BN_bn2binpad(sum, out_norm.s, 32);
                }
            }
            if (verify_secp256k1_signature_independent(pubkey33, m32, out_norm.r, out_norm.s, out_norm.v, nullptr)) {
                ok = true;
            }
        }
    }

    if (b1) BN_clear_free(b1);
    if (b2) BN_clear_free(b2);
    if (sum) BN_clear_free(sum);
    if (half_n) BN_free(half_n);
    if (ctx) BN_CTX_free(ctx);
    if (grp) EC_GROUP_free(grp);
    return ok;
}

class TwoProcessCluster {
public:
    TwoProcessCluster(std::string party_bin,
                      std::string work_dir,
                      std::string tenant_id,
                      int64_t half_rtt_us = 0)
        : _party_bin(std::move(party_bin)),
          _work_dir(std::move(work_dir)),
          _tenant_id(std::move(tenant_id)),
          _half_rtt_us(half_rtt_us) {
        std::filesystem::create_directories(_work_dir);
        _auth_key.resize(32);
        _receipt_key.resize(32);
        RAND_bytes(_auth_key.data(), 32);
        RAND_bytes(_receipt_key.data(), 32);
        _auth_key_hex = bytes_to_hex(_auth_key);
        _receipt_key_hex = bytes_to_hex(_receipt_key);

        _approver_auth_key.resize(32);
        RAND_bytes(_approver_auth_key.data(), 32);
        _approver_auth_key_hex = bytes_to_hex(_approver_auth_key);

        _H.role = "H";
        _H.player_id = 1;
        _H.db_path = _work_dir + "/party_H.db";
        _H.port_file = _work_dir + "/party_H.port";
        _H.party_log = _work_dir + "/party_H.jsonl";

        _C.role = "C";
        _C.player_id = 2;
        _C.db_path = _work_dir + "/party_C.db";
        _C.port_file = _work_dir + "/party_C.port";
        _C.party_log = _work_dir + "/party_C.jsonl";
    }

    void configure_approver(const std::string& approver_bin,
                            int64_t delay_us = 0,
                            bool pin_to_party_h = true,
                            const std::string& policy_file = "") {
        std::filesystem::create_directories(_work_dir + "/approver_state");
        _approver.bin_path = approver_bin;
        _approver.key_file = _work_dir + "/approver_state/approver_sk.bin";
        _approver.pubkey_file = _work_dir + "/approver_pk.hex";
        _approver.port_file = _work_dir + "/approver.port";
        _approver.policy_file = policy_file;
        _approver.log_file = _work_dir + "/approver.jsonl";
        _approver.delay_us = delay_us;
        _approver.external = false;
        _approver_enabled = true;
        _pin_approver_to_h = pin_to_party_h;
    }

    void configure_external_approver(const std::string& port_file,
                                     const std::string& pubkey_file,
                                     const std::string& auth_key_hex,
                                     bool pin_to_party_h = true) {
        std::vector<uint8_t> ak;
        if (!hex_to_bytes(auth_key_hex, ak) || ak.empty()) {
            throw std::runtime_error("Invalid external approver auth_key_hex");
        }
        _approver_auth_key = std::move(ak);
        _approver_auth_key_hex = auth_key_hex;
        _approver.port_file = port_file;
        _approver.pubkey_file = pubkey_file;
        _approver.external = true;
        _approver.pid = -1;
        _approver_enabled = true;
        _pin_approver_to_h = pin_to_party_h;
    }

    void start_approver() {
        if (!_approver_enabled) return;
        if (!_approver.external) {
            std::filesystem::remove(_approver.port_file);
            pid_t child = ::fork();
            if (child < 0) throw std::runtime_error("fork() approver failed");
            if (child == 0) {
                std::string d_s = std::to_string(_approver.delay_us);
                std::vector<const char*> argv = {
                    _approver.bin_path.c_str(),
                    "--key-file", _approver.key_file.c_str(),
                    "--pubkey-file", _approver.pubkey_file.c_str(),
                    "--port-file", _approver.port_file.c_str(),
                    "--host", "127.0.0.1",
                    "--port", "0",
                    "--auth-key", _approver_auth_key_hex.c_str(),
                    "--approver-log", _approver.log_file.c_str(),
                    "--delay-us", d_s.c_str(),
                };
                if (!_approver.policy_file.empty()) {
                    argv.push_back("--policy-file");
                    argv.push_back(_approver.policy_file.c_str());
                }
                argv.push_back(nullptr);
                ::execv(_approver.bin_path.c_str(), const_cast<char* const*>(argv.data()));
                ::_exit(127);
            }
            _approver.pid = child;
        }
        uint16_t port = 0;
        for (int i = 0; i < 200; ++i) {
            if (std::filesystem::exists(_approver.port_file) && std::filesystem::exists(_approver.pubkey_file)) {
                std::ifstream ifs(_approver.port_file);
                if (ifs >> port && port > 0) break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
        }
        if (port == 0) throw std::runtime_error("Timed out waiting for approver port");
        std::ifstream pkf(_approver.pubkey_file);
        if (!(pkf >> _approver.pubkey_hex) || _approver.pubkey_hex.size() != 66) {
            throw std::runtime_error("Failed to read approver pubkey file");
        }
        _approver.port = port;
        _approver.pool.clear();
        _approver.pool.push_back(std::make_unique<TcpClient>("127.0.0.1", port, _approver_auth_key, _half_rtt_us));
    }

    void kill_approver_hard() {
        std::lock_guard<std::mutex> lg(_rpc_mu_A);
        _approver.pool.clear();
        _approver.port = 0;
        if (_approver.pid > 0) {
            ::kill(_approver.pid, SIGKILL);
            int st = 0;
            ::waitpid(_approver.pid, &st, 0);
            _approver.pid = -1;
        }
    }

    void restart_approver() {
        std::lock_guard<std::mutex> lg(_rpc_mu_A);
        if (_approver.pid > 0) {
            int st = 0;
            ::waitpid(_approver.pid, &st, WNOHANG);
            _approver.pid = -1;
        }
        _approver.pool.clear();
        _approver.port = 0;
        start_approver();
    }

    void stop_approver() {
        std::unique_ptr<TcpClient> c;
        {
            std::lock_guard<std::mutex> lg(_rpc_mu_A);
            if (!_approver.pool.empty()) {
                c = std::move(_approver.pool.back());
                _approver.pool.pop_back();
            }
            _approver.pool.clear();
            _approver.port = 0;
        }
        if (c && !_approver.external) {
            try {
                std::string rop;
                std::vector<uint8_t> rbuf;
                uint64_t pb = 0, wb = 0;
                c->call("SHUTDOWN", {}, rop, rbuf, pb, wb);
            } catch (...) {}
            c.reset();
        }
        if (_approver.pid > 0) {
            int st = 0;
            if (::waitpid(_approver.pid, &st, 0) < 0 || (!WIFEXITED(st) && !WIFSIGNALED(st))) {
                ::kill(_approver.pid, SIGKILL);
                ::waitpid(_approver.pid, &st, 0);
            }
            _approver.pid = -1;
        }
    }

    const std::string& approver_pubkey_hex() const { return _approver.pubkey_hex; }

    ~TwoProcessCluster() {
        stop_all();
    }

    void start_party(PartyProc& p) {
        std::filesystem::remove(p.port_file);
        pid_t child = ::fork();
        if (child < 0) throw std::runtime_error("fork() failed");
        if (child == 0) {
            std::string pid_s = std::to_string(p.player_id);
            const char* rk = (p.role == "H") ? _receipt_key_hex.c_str() : _auth_key_hex.c_str();
            std::vector<const char*> args = {
                _party_bin.c_str(),
                "--role", p.role.c_str(),
                "--player-id", pid_s.c_str(),
                "--db", p.db_path.c_str(),
                "--host", "127.0.0.1",
                "--port", "0",
                "--port-file", p.port_file.c_str(),
                "--auth-key", _auth_key_hex.c_str(),
                "--receipt-key", rk,
                "--tenant", _tenant_id.c_str(),
                "--party-log", p.party_log.c_str()
            };
            if (p.role == "H" && _approver_enabled && _pin_approver_to_h && !_approver.pubkey_file.empty()) {
                args.push_back("--trusted-approver-pk-file");
                args.push_back(_approver.pubkey_file.c_str());
            }
            args.push_back(nullptr);
            ::execv(_party_bin.c_str(), const_cast<char* const*>(args.data()));
            ::_exit(127);
        }
        p.pid = child;
        uint16_t port = 0;
        for (int i = 0; i < 200; ++i) {
            if (std::filesystem::exists(p.port_file)) {
                std::ifstream ifs(p.port_file);
                if (ifs >> port && port > 0) break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
        }
        if (port == 0) throw std::runtime_error("Timed out waiting for party " + p.role + " port");
        p.port = port;
        p.pool.clear();
        p.pool.push_back(std::make_unique<TcpClient>("127.0.0.1", port, _auth_key, _half_rtt_us));
    }

    void start_all() {
        if (_approver_enabled) start_approver();
        start_party(_H);
        start_party(_C);
    }

    void kill_party_hard(const std::string& role) {
        std::mutex& m = (role == "H") ? _rpc_mu_H : _rpc_mu_C;
        std::lock_guard<std::mutex> lg(m);
        PartyProc& p = (role == "H") ? _H : _C;
        p.pool.clear();
        p.port = 0;
        if (p.pid > 0) {
            ::kill(p.pid, SIGKILL);
            int st = 0;
            ::waitpid(p.pid, &st, 0);
            p.pid = -1;
        }
    }

    void restart_party(const std::string& role) {
        std::mutex& m = (role == "H") ? _rpc_mu_H : _rpc_mu_C;
        std::lock_guard<std::mutex> lg(m);
        PartyProc& p = (role == "H") ? _H : _C;
        if (p.pid > 0) {
            int st = 0;
            ::waitpid(p.pid, &st, WNOHANG);
            p.pid = -1;
        }
        p.pool.clear();
        p.port = 0;
        start_party(p);
    }

    void stop_party(PartyProc& p) {
        std::mutex& m = (p.role == "H") ? _rpc_mu_H : _rpc_mu_C;
        std::unique_ptr<TcpClient> c;
        {
            std::lock_guard<std::mutex> lg(m);
            if (!p.pool.empty()) {
                c = std::move(p.pool.back());
                p.pool.pop_back();
            }
            p.pool.clear();
            p.port = 0;
        }
        if (c) {
            try {
                std::string rop;
                std::vector<uint8_t> rbuf;
                uint64_t pb = 0, wb = 0;
                c->call("SHUTDOWN", {}, rop, rbuf, pb, wb);
            } catch (...) {}
            c.reset();
        }
        if (p.pid > 0) {
            int st = 0;
            if (::waitpid(p.pid, &st, 0) < 0 || (!WIFEXITED(st) && !WIFSIGNALED(st))) {
                ::kill(p.pid, SIGKILL);
                ::waitpid(p.pid, &st, 0);
            }
            p.pid = -1;
        }
    }

    void stop_all() {
        stop_party(_H);
        stop_party(_C);
        stop_approver();
    }

    struct CumulativeCpu {
        int64_t pure_preproc_h_ns = 0;
        int64_t pure_preproc_c_ns = 0;
        int64_t online_bind_h_ns = 0;
        int64_t online_sign_h_ns = 0;
        int64_t online_sign_c_ns = 0;
        int64_t state_persist_h_ns = 0;
        int64_t state_persist_c_ns = 0;
        int64_t total_rpc_h_ns = 0;
        int64_t total_rpc_c_ns = 0;
        int64_t approver_rpc_ns = 0;
    };

    void reset_cpu_accumulators() {
        _acc_pure_preproc_h_ns.store(0);
        _acc_pure_preproc_c_ns.store(0);
        _acc_online_bind_h_ns.store(0);
        _acc_online_sign_h_ns.store(0);
        _acc_online_sign_c_ns.store(0);
        _acc_state_persist_h_ns.store(0);
        _acc_state_persist_c_ns.store(0);
        _acc_total_rpc_h_ns.store(0);
        _acc_total_rpc_c_ns.store(0);
        _acc_approver_rpc_ns.store(0);
    }

    CumulativeCpu get_cumulative_cpu() const {
        return {
            _acc_pure_preproc_h_ns.load(),
            _acc_pure_preproc_c_ns.load(),
            _acc_online_bind_h_ns.load(),
            _acc_online_sign_h_ns.load(),
            _acc_online_sign_c_ns.load(),
            _acc_state_persist_h_ns.load(),
            _acc_state_persist_c_ns.load(),
            _acc_total_rpc_h_ns.load(),
            _acc_total_rpc_c_ns.load(),
            _acc_approver_rpc_ns.load()
        };
    }

    bool approver_rpc(const std::string& op,
                      const std::vector<uint8_t>& req,
                      std::string& resp_op,
                      std::vector<uint8_t>& resp,
                      uint64_t& payload_bytes,
                      uint64_t& wire_bytes,
                      int64_t* out_handler_cpu_ns = nullptr) {
        std::unique_ptr<TcpClient> client;
        uint16_t port = 0;
        {
            std::lock_guard<std::mutex> lg(_rpc_mu_A);
            if ((!_approver.external && _approver.pid <= 0) || _approver.port == 0) return false;
            port = _approver.port;
            if (!_approver.pool.empty()) {
                client = std::move(_approver.pool.back());
                _approver.pool.pop_back();
            }
        }
        if (!client) {
            try {
                client = std::make_unique<TcpClient>("127.0.0.1", port, _approver_auth_key, _half_rtt_us);
            } catch (...) {
                return false;
            }
        }
        RpcCpuBreakdown bd{};
        bool ok = client->call(op, req, resp_op, resp, payload_bytes, wire_bytes, out_handler_cpu_ns, &bd);
        if (ok) {
            if (op == "APPROVE_NB_TICKET" || op == "APPROVE_DIGEST_ONLY") {
                _acc_approver_rpc_ns.fetch_add(std::max<int64_t>(0, bd.handler_cpu_ns));
            }
            std::lock_guard<std::mutex> lg(_rpc_mu_A);
            if (_approver.port == port && _approver.pool.size() < 64) {
                _approver.pool.push_back(std::move(client));
            }
        }
        return ok;
    }

    ApproverMetrics get_approver_metrics() {
        ApproverMetrics am{};
        if (!_approver_enabled) return am;
        std::string rop;
        std::vector<uint8_t> rbuf;
        uint64_t pb = 0, wb = 0;
        if (!approver_rpc("GET_METRICS", {}, rop, rbuf, pb, wb) || rop != "OK") {
            throw std::runtime_error("GET_METRICS failed on approver");
        }
        BinReader r(rbuf);
        am.cpu_ns = r.i64();
        am.approved_cnt = r.u64();
        am.rejected_cnt = r.u64();
        if (!r.at_end()) {
            am.uid = r.u32();
            am.gid = r.u32();
            am.policy_rules = r.u64();
        }
        return am;
    }

    ApproverTicketResponse request_nb_auth_ticket(uint32_t proto_ver,
                                                  const std::string& key_id,
                                                  const std::string& epoch,
                                                  const std::string& sid_hex,
                                                  const std::string& m_hex,
                                                  const std::string& R_hex,
                                                  const std::string& Y_hex,
                                                  const std::string& binding_id,
                                                  const std::string& r_exp_hex,
                                                  const std::string& auth_context,
                                                  int64_t expiry_unix_ms) {
        ApproverTicketResponse out{};
        BinWriter w;
        w.u32(proto_ver);
        w.str(key_id);
        w.str(epoch);
        w.str(sid_hex);
        w.str(m_hex);
        w.str(R_hex);
        w.str(Y_hex);
        w.str(binding_id);
        w.str(r_exp_hex);
        w.str(auth_context);
        w.i64(expiry_unix_ms);
        std::string rop;
        std::vector<uint8_t> rbuf;
        if (!approver_rpc("APPROVE_NB_TICKET", w.buf, rop, rbuf, out.payload_bytes, out.wire_bytes, &out.approver_cpu_ns)) {
            out.error_code = "APPROVER_IPC_DISCONNECT";
            return out;
        }
        if (rop != "OK") {
            out.error_code = std::string(rbuf.begin(), rbuf.end());
            return out;
        }
        BinReader r(rbuf);
        out.ok = r.u8() != 0;
        out.error_code = r.str();
        if (out.ok) {
            out.proof.present = true;
            out.proof.proto_ver = proto_ver;
            out.proof.auth_context = auth_context;
            out.proof.expiry_unix_ms = expiry_unix_ms;
            out.proof.sig64.resize(64);
            r.raw(out.proof.sig64.data(), 64);
        }
        return out;
    }

    ApproverTicketResponse request_digest_only_ticket(uint32_t proto_ver,
                                                      const std::string& key_id,
                                                      const std::string& epoch,
                                                      const std::string& sid_hex,
                                                      const std::string& m_hex,
                                                      const std::string& auth_context,
                                                      int64_t expiry_unix_ms) {
        ApproverTicketResponse out{};
        BinWriter w;
        w.u32(proto_ver);
        w.str(key_id);
        w.str(epoch);
        w.str(sid_hex);
        w.str(m_hex);
        w.str(auth_context);
        w.i64(expiry_unix_ms);
        std::string rop;
        std::vector<uint8_t> rbuf;
        if (!approver_rpc("APPROVE_DIGEST_ONLY", w.buf, rop, rbuf, out.payload_bytes, out.wire_bytes, &out.approver_cpu_ns)) {
            out.error_code = "APPROVER_IPC_DISCONNECT";
            return out;
        }
        if (rop != "OK") {
            out.error_code = std::string(rbuf.begin(), rbuf.end());
            return out;
        }
        BinReader r(rbuf);
        out.ok = r.u8() != 0;
        out.error_code = r.str();
        if (out.ok) {
            out.proof.present = true;
            out.proof.proto_ver = proto_ver;
            out.proof.auth_context = auth_context;
            out.proof.expiry_unix_ms = expiry_unix_ms;
            out.proof.sig64.resize(64);
            r.raw(out.proof.sig64.data(), 64);
        }
        return out;
    }

    bool rpc(const std::string& role,
             const std::string& op,
             const std::vector<uint8_t>& req,
             std::string& resp_op,
             std::vector<uint8_t>& resp,
             uint64_t& payload_bytes,
             uint64_t& wire_bytes,
             int64_t* out_handler_cpu_ns = nullptr,
             RpcCpuBreakdown* out_cpu_bd = nullptr) {
        std::mutex& m = (role == "H") ? _rpc_mu_H : _rpc_mu_C;
        PartyProc& p = (role == "H") ? _H : _C;
        std::unique_ptr<TcpClient> client;
        uint16_t port = 0;
        {
            std::lock_guard<std::mutex> lg(m);
            if (p.pid <= 0 || p.port == 0) return false;
            port = p.port;
            if (!p.pool.empty()) {
                client = std::move(p.pool.back());
                p.pool.pop_back();
            }
        }
        if (!client) {
            try {
                client = std::make_unique<TcpClient>("127.0.0.1", port, _auth_key, _half_rtt_us);
            } catch (...) {
                return false;
            }
        }
        RpcCpuBreakdown bd{};
        bool ok = client->call(op, req, resp_op, resp, payload_bytes, wire_bytes, out_handler_cpu_ns, &bd);
        if (out_cpu_bd) *out_cpu_bd = bd;
        if (ok) {
            // Partition bd.handler_cpu_ns into mutually exclusive buckets summing exactly to handler_cpu_ns
            int64_t tot = std::max<int64_t>(0, bd.handler_cpu_ns);
            int64_t st = std::min(tot, std::max<int64_t>(0, bd.state_cpu_ns));
            int64_t rem = tot - st;
            int64_t bc = std::min(rem, std::max<int64_t>(0, bd.bind_crypto_cpu_ns));
            rem -= bc;
            int64_t sc = std::min(rem, std::max<int64_t>(0, bd.sign_crypto_cpu_ns));
            rem -= sc;

            bool is_preproc = (op == "PREPROC_R1" || op == "PREPROC_R2" || op == "PREPROC_R3" || op == "PREPROC_R4");
            bool is_bind = (op == "H_BIND");
            bool is_sign = (op == "H_COMPLETE" || op == "H_DEFERRED_SIGN" || op == "C_COMPLETE" || op == "SIGN_NATIVE");
            bool is_state_only = (op == "H_CLEAN_ABORT" || op == "RETIRE_ENTRY" || op == "H_DELIVERED");

            if (is_preproc || is_bind || is_sign || is_state_only) {
                int64_t pp = 0;
                if (is_preproc) { pp = rem + bc + sc; bc = 0; sc = 0; }
                else if (is_bind) { bc += rem; }
                else if (is_sign) { sc += rem; }
                else { st += rem; }

                if (role == "H") {
                    _acc_pure_preproc_h_ns.fetch_add(pp);
                    _acc_online_bind_h_ns.fetch_add(bc);
                    _acc_online_sign_h_ns.fetch_add(sc);
                    _acc_state_persist_h_ns.fetch_add(st);
                    _acc_total_rpc_h_ns.fetch_add(tot);
                } else {
                    _acc_pure_preproc_c_ns.fetch_add(pp);
                    _acc_online_sign_c_ns.fetch_add(sc);
                    _acc_state_persist_c_ns.fetch_add(st);
                    _acc_total_rpc_c_ns.fetch_add(tot);
                }
            }
            std::lock_guard<std::mutex> lg(m);
            if (p.port == port && p.pool.size() < 64) {
                p.pool.push_back(std::move(client));
            }
        }
        return ok;
    }

    PartyMetrics get_metrics(const std::string& role, const std::string& key_id) {
        BinWriter w;
        w.str(key_id);
        std::string rop;
        std::vector<uint8_t> rbuf;
        uint64_t pb = 0, wb = 0;
        if (!rpc(role, "GET_METRICS", w.buf, rop, rbuf, pb, wb) || rop != "OK") {
            throw std::runtime_error("GET_METRICS failed on " + role);
        }
        BinReader r(rbuf);
        PartyMetrics pm;
        pm.cpu_ns = r.i64();
        pm.live_entries = r.i64();
        pm.retired_entries = r.i64();
        pm.retired_completion = r.i64();
        pm.retired_other = r.i64();
        pm.total_bindings = r.i64();
        pm.duplicate_r_rejects = r.i64();
        if (!r.at_end()) {
            pm.sub_P_accepted = r.i64();
            pm.sub_P_rejected = r.i64();
            pm.sub_N_new = r.i64();
            pm.sub_N_cached = r.i64();
            pm.sub_N_rejected = r.i64();
            pm.sub_S_accepted = r.i64();
            pm.sub_S_rejected = r.i64();
        }
        return pm;
    }

    bool export_authority_trace(const std::string& out_path) {
        BinWriter w;
        w.str(out_path);
        std::string rop;
        std::vector<uint8_t> rbuf;
        uint64_t pb = 0, wb = 0;
        if (!rpc("H", "EXPORT_TRACE", w.buf, rop, rbuf, pb, wb) || rop != "OK") return false;
        BinReader r(rbuf);
        return r.u8() != 0;
    }

    bool setup_key(const std::string& key_id,
                   const std::string& epoch,
                   const std::string& mode,
                   int cap,
                   elliptic_curve256_point_t& out_pubkey,
                   std::array<uint8_t, 20>& out_eth_addr,
                   int64_t& out_wall_ns,
                   int64_t& out_cpu_h_ns,
                   int64_t& out_cpu_c_ns,
                   uint64_t& out_payload_bytes,
                   uint64_t& out_wire_bytes,
                   bool nb_auth_required = false,
                   const std::string& approver_pk_hex = "") {
        int64_t cpu_h0 = get_metrics("H", key_id).cpu_ns;
        int64_t cpu_c0 = get_metrics("C", key_id).cpu_ns;
        int64_t t0 = now_mono_ns();
        out_payload_bytes = 0;
        out_wire_bytes = 0;

        auto do_policy = [&](const std::string& role) {
            BinWriter w;
            w.str(key_id);
            w.str(epoch);
            w.str(mode);
            w.u32(static_cast<uint32_t>(cap));
            if (nb_auth_required) {
                w.u8(1);
                w.str(approver_pk_hex.empty() ? _approver.pubkey_hex : approver_pk_hex);
            }
            std::string rop;
            std::vector<uint8_t> rbuf;
            uint64_t pb = 0, wb = 0;
            if (!rpc(role, "SET_KEY_POLICY", w.buf, rop, rbuf, pb, wb) || rop != "OK") {
                throw std::runtime_error("SET_KEY_POLICY failed");
            }
            out_payload_bytes += pb;
            out_wire_bytes += wb;
        };
        do_policy("H");
        do_policy("C");

        std::vector<uint64_t> pids = {1, 2};
        std::map<uint64_t, std::vector<uint8_t>> r1_commits;
        for (uint64_t pid : pids) {
            std::string role = (pid == 1) ? "H" : "C";
            BinWriter w;
            w.str(key_id);
            w.str(_tenant_id);
            w.u32(2);
            w.u64(1);
            w.u64(2);
            std::string rop;
            std::vector<uint8_t> rbuf;
            uint64_t pb = 0, wb = 0;
            if (!rpc(role, "KEYGEN_R1", w.buf, rop, rbuf, pb, wb) || rop != "OK") return false;
            out_payload_bytes += pb;
            out_wire_bytes += wb;
            r1_commits[pid] = std::move(rbuf);
        }

        std::map<uint64_t, std::vector<uint8_t>> r2_decommits;
        for (uint64_t pid : pids) {
            std::string role = (pid == 1) ? "H" : "C";
            BinWriter w;
            w.str(key_id);
            w.u32(2);
            for (const auto& [k, v] : r1_commits) {
                w.u64(k);
                w.raw(v.data(), v.size());
            }
            w.u32(fireblocks::common::cosigner::MPC_PROTOCOL_VERSION);
            std::string rop;
            std::vector<uint8_t> rbuf;
            uint64_t pb = 0, wb = 0;
            if (!rpc(role, "KEYGEN_R2", w.buf, rop, rbuf, pb, wb) || rop != "OK") return false;
            out_payload_bytes += pb;
            out_wire_bytes += wb;
            r2_decommits[pid] = std::move(rbuf);
        }

        std::map<uint64_t, std::vector<uint8_t>> r3_proofs;
        for (uint64_t pid : pids) {
            std::string role = (pid == 1) ? "H" : "C";
            BinWriter w;
            w.str(key_id);
            w.u32(2);
            for (const auto& [k, v] : r2_decommits) {
                w.u64(k);
                w.raw(v.data(), v.size());
            }
            std::string rop;
            std::vector<uint8_t> rbuf;
            uint64_t pb = 0, wb = 0;
            if (!rpc(role, "KEYGEN_R3", w.buf, rop, rbuf, pb, wb) || rop != "OK") return false;
            out_payload_bytes += pb;
            out_wire_bytes += wb;
            r3_proofs[pid] = std::move(rbuf);
        }

        std::map<uint64_t, std::vector<uint8_t>> r4_lfp;
        for (uint64_t pid : pids) {
            std::string role = (pid == 1) ? "H" : "C";
            BinWriter w;
            w.str(key_id);
            w.u32(2);
            for (const auto& [k, v] : r3_proofs) {
                w.u64(k);
                w.raw(v.data(), v.size());
            }
            std::string rop;
            std::vector<uint8_t> rbuf;
            uint64_t pb = 0, wb = 0;
            if (!rpc(role, "KEYGEN_R4", w.buf, rop, rbuf, pb, wb) || rop != "OK") return false;
            out_payload_bytes += pb;
            out_wire_bytes += wb;
            r4_lfp[pid] = std::move(rbuf);
        }

        std::string pub_h, pub_c;
        for (uint64_t pid : pids) {
            std::string role = (pid == 1) ? "H" : "C";
            BinWriter w;
            w.str(key_id);
            w.u32(2);
            for (const auto& [k, v] : r4_lfp) {
                w.u64(k);
                w.raw(v.data(), v.size());
            }
            std::string rop;
            std::vector<uint8_t> rbuf;
            uint64_t pb = 0, wb = 0;
            if (!rpc(role, "KEYGEN_R5", w.buf, rop, rbuf, pb, wb) || rop != "OK") return false;
            out_payload_bytes += pb;
            out_wire_bytes += wb;
            BinReader rd(rbuf);
            std::string pk_hex = rd.str();
            if (pid == 1) pub_h = pk_hex;
            else pub_c = pk_hex;
        }
        if (pub_h != pub_c || !validate_secp256k1_point_hex(pub_h, out_pubkey)) return false;
        if (!pubkey33_to_eth_address(out_pubkey, out_eth_addr)) return false;

        out_wall_ns = now_mono_ns() - t0;
        out_cpu_h_ns = get_metrics("H", key_id).cpu_ns - cpu_h0;
        out_cpu_c_ns = get_metrics("C", key_id).cpu_ns - cpu_c0;
        return true;
    }

    PreprocBatchResult preprocess_batch(const std::string& key_id,
                                        uint32_t start_index,
                                        uint32_t count,
                                        uint32_t total_count) {
        PreprocBatchResult res;
        res.requested = count;

        int64_t t0 = now_mono_ns();

        uuid_t u;
        char req_buf[37] = {0};
        uuid_generate_random(u);
        uuid_unparse_lower(u, req_buf);
        std::string req_id(req_buf);

        auto add_cpu = [&](const std::string& role, const RpcCpuBreakdown& bd) {
            int64_t tot = std::max<int64_t>(0, bd.handler_cpu_ns);
            int64_t st = std::min(tot, std::max<int64_t>(0, bd.state_cpu_ns));
            int64_t pp = tot - st;
            if (role == "H") {
                res.cpu_h_ns += tot;
                res.pure_preproc_cpu_h_ns += pp;
                res.state_cpu_h_ns += st;
            } else {
                res.cpu_c_ns += tot;
                res.pure_preproc_cpu_c_ns += pp;
                res.state_cpu_c_ns += st;
            }
        };

        std::map<uint64_t, std::vector<uint8_t>> mta_reqs;
        for (uint64_t pid : {1ULL, 2ULL}) {
            std::string role = (pid == 1) ? "H" : "C";
            BinWriter w;
            w.str(_tenant_id);
            w.str(key_id);
            w.str(req_id);
            w.u32(start_index);
            w.u32(count);
            w.u32(total_count);
            w.u32(2);
            w.u64(1);
            w.u64(2);
            std::string rop;
            std::vector<uint8_t> rbuf;
            uint64_t pb = 0, wb = 0;
            RpcCpuBreakdown cbd{};
            if (!rpc(role, "PREPROC_R1", w.buf, rop, rbuf, pb, wb, nullptr, &cbd) || rop != "OK") {
                res.failed = count;
                res.error = "PREPROC_R1:" + rop;
                return res;
            }
            add_cpu(role, cbd);
            res.payload_bytes += pb;
            res.wire_bytes += wb;
            mta_reqs[pid] = std::move(rbuf);
        }

        std::map<uint64_t, std::vector<uint8_t>> mta_resps;
        for (uint64_t pid : {1ULL, 2ULL}) {
            std::string role = (pid == 1) ? "H" : "C";
            BinWriter w;
            w.str(req_id);
            w.u32(2);
            for (const auto& [k, v] : mta_reqs) {
                w.u64(k);
                w.raw(v.data(), v.size());
            }
            w.u32(fireblocks::common::cosigner::MPC_PROTOCOL_VERSION);
            std::string rop;
            std::vector<uint8_t> rbuf;
            uint64_t pb = 0, wb = 0;
            RpcCpuBreakdown cbd{};
            if (!rpc(role, "PREPROC_R2", w.buf, rop, rbuf, pb, wb, nullptr, &cbd) || rop != "OK") {
                res.failed = count;
                res.error = "PREPROC_R2:" + rop;
                return res;
            }
            add_cpu(role, cbd);
            res.payload_bytes += pb;
            res.wire_bytes += wb;
            mta_resps[pid] = std::move(rbuf);
        }

        std::map<uint64_t, std::vector<uint8_t>> deltas;
        for (uint64_t pid : {1ULL, 2ULL}) {
            std::string role = (pid == 1) ? "H" : "C";
            BinWriter w;
            w.str(req_id);
            w.u32(2);
            for (const auto& [k, v] : mta_resps) {
                w.u64(k);
                w.raw(v.data(), v.size());
            }
            std::string rop;
            std::vector<uint8_t> rbuf;
            uint64_t pb = 0, wb = 0;
            RpcCpuBreakdown cbd{};
            if (!rpc(role, "PREPROC_R3", w.buf, rop, rbuf, pb, wb, nullptr, &cbd) || rop != "OK") {
                res.failed = count;
                res.error = "PREPROC_R3:" + rop;
                return res;
            }
            add_cpu(role, cbd);
            res.payload_bytes += pb;
            res.wire_bytes += wb;
            deltas[pid] = std::move(rbuf);
        }

        std::map<uint64_t, std::string> slots_H, slots_C;
        uint64_t dup_H = 0;
        for (uint64_t pid : {1ULL, 2ULL}) {
            std::string role = (pid == 1) ? "H" : "C";
            BinWriter w;
            w.str(req_id);
            w.u32(start_index);
            w.u32(count);
            w.u32(2);
            for (const auto& [k, v] : deltas) {
                w.u64(k);
                w.raw(v.data(), v.size());
            }
            std::string rop;
            std::vector<uint8_t> rbuf;
            uint64_t pb = 0, wb = 0;
            RpcCpuBreakdown cbd{};
            if (!rpc(role, "PREPROC_R4", w.buf, rop, rbuf, pb, wb, nullptr, &cbd) || rop != "OK") {
                res.failed = count;
                res.error = "PREPROC_R4:" + rop;
                return res;
            }
            add_cpu(role, cbd);
            res.payload_bytes += pb;
            res.wire_bytes += wb;
            BinReader rd(rbuf);
            rd.str(); // key_id
            uint64_t dups = rd.u64();
            if (pid == 1) dup_H = dups;
            uint32_t scnt = rd.u32();
            for (uint32_t i = 0; i < scnt; ++i) {
                uint64_t idx = rd.u64();
                std::string rhex = rd.str();
                if (pid == 1) slots_H[idx] = rhex;
                else slots_C[idx] = rhex;
            }
        }

        for (const auto& [idx, rh] : slots_H) {
            auto it = slots_C.find(idx);
            if (it != slots_C.end() && it->second == rh) {
                res.slots.emplace_back(idx, rh);
            } else {
                ++res.failed;
            }
        }
        res.duplicates = dup_H;
        res.ready_unique = res.slots.size();
        res.wall_ns = now_mono_ns() - t0;
        res.ok = true;
        return res;
    }

    BindResult bind_H(const std::string& key_id,
                      const std::string& epoch,
                      const std::string& mode,
                      const std::string& R_hex,
                      const std::string& m_hex,
                      const std::string& sid_hex,
                      bool early_reveal,
                      uint64_t& out_pb,
                      uint64_t& out_wb,
                      AuthorityCrashPoint cp = AuthorityCrashPoint::NONE,
                      bool hard_exit = false,
                      int64_t* out_cpu_h_ns = nullptr) {
        BinWriter w;
        w.str(key_id);
        w.str(epoch);
        w.str(mode);
        w.str(R_hex);
        w.str(m_hex);
        w.str(sid_hex);
        w.u8(early_reveal ? 1 : 0);
        w.u8(static_cast<uint8_t>(cp));
        w.u8(hard_exit ? 1 : 0);
        std::string rop;
        std::vector<uint8_t> rbuf;
        BindResult res;
        if (!rpc("H", "H_BIND", w.buf, rop, rbuf, out_pb, out_wb, out_cpu_h_ns)) {
            res.error_code = "IPC_DISCONNECT";
            return res;
        }
        if (rop != "OK") {
            res.error_code = std::string(rbuf.begin(), rbuf.end());
            return res;
        }
        BinReader rd(rbuf);
        res.ok = rd.u8() != 0;
        res.error_code = rd.str();
        res.binding_id = rd.str();
        res.R_hex = R_hex;
        res.m_hex = m_hex;
        res.sid_hex = sid_hex;
        res.mu_hex = rd.str();
        res.Y_hex = rd.str();
        res.receipt_mac_hex = rd.str();
        res.cached_hit = rd.u8() != 0;
        return res;
    }

    bool clean_abort_H(const std::string& key_id,
                       const std::string& R_hex,
                       const std::string& binding_id,
                       uint64_t& out_pb,
                       uint64_t& out_wb,
                       int64_t* out_cpu_h_ns = nullptr) {
        BinWriter w;
        w.str(key_id);
        w.str(R_hex);
        w.str(binding_id);
        std::string rop;
        std::vector<uint8_t> rbuf;
        if (!rpc("H", "H_CLEAN_ABORT", w.buf, rop, rbuf, out_pb, out_wb, out_cpu_h_ns) || rop != "OK") return false;
        BinReader rd(rbuf);
        return rd.u8() != 0;
    }

    bool retire_both(const std::string& key_id,
                     const std::string& R_hex,
                     const std::string& reason,
                     uint64_t& out_pb,
                     uint64_t& out_wb,
                     int64_t* out_cpu_h_ns = nullptr,
                     int64_t* out_cpu_c_ns = nullptr) {
        out_pb = 0; out_wb = 0;
        bool ok_h = false;
        for (const auto& role : {"H", "C"}) {
            BinWriter w;
            w.str(key_id);
            w.str(R_hex);
            w.str(reason);
            std::string rop;
            std::vector<uint8_t> rbuf;
            uint64_t pb = 0, wb = 0;
            int64_t* cptr = (role == std::string("H")) ? out_cpu_h_ns : out_cpu_c_ns;
            if (rpc(role, "RETIRE_ENTRY", w.buf, rop, rbuf, pb, wb, cptr) && rop == "OK") {
                BinReader rd(rbuf);
                bool ok = rd.u8() != 0;
                if (role == std::string("H")) ok_h = ok;
            }
            out_pb += pb;
            out_wb += wb;
        }
        return ok_h;
    }

    bool delivered_H(const std::string& key_id,
                     const std::string& R_hex,
                     const std::string& binding_id,
                     const std::string& request_id,
                     uint64_t& out_pb,
                     uint64_t& out_wb,
                     int64_t* out_cpu_h_ns = nullptr) {
        BinWriter w;
        w.str(key_id);
        w.str(R_hex);
        w.str(binding_id);
        w.str(request_id);
        std::string rop;
        std::vector<uint8_t> rbuf;
        return rpc("H", "H_DELIVERED", w.buf, rop, rbuf, out_pb, out_wb, out_cpu_h_ns) && rop == "OK";
    }

    PartyProc _H;
    PartyProc _C;
    ApproverProc _approver;

private:
    bool _approver_enabled = false;
    bool _pin_approver_to_h = true;
    std::vector<uint8_t> _approver_auth_key;
    std::string _approver_auth_key_hex;
    std::mutex _rpc_mu_A;
    std::atomic<int64_t> _acc_approver_rpc_ns{0};
    std::string _party_bin;
    std::string _work_dir;
    std::string _tenant_id;
    int64_t _half_rtt_us;
    std::vector<uint8_t> _auth_key;
    std::vector<uint8_t> _receipt_key;
    std::string _auth_key_hex;
    std::string _receipt_key_hex;
    std::mutex _rpc_mu_H;
    std::mutex _rpc_mu_C;
    std::atomic<int64_t> _acc_pure_preproc_h_ns{0};
    std::atomic<int64_t> _acc_pure_preproc_c_ns{0};
    std::atomic<int64_t> _acc_online_bind_h_ns{0};
    std::atomic<int64_t> _acc_online_sign_h_ns{0};
    std::atomic<int64_t> _acc_online_sign_c_ns{0};
    std::atomic<int64_t> _acc_state_persist_h_ns{0};
    std::atomic<int64_t> _acc_state_persist_c_ns{0};
    std::atomic<int64_t> _acc_total_rpc_h_ns{0};
    std::atomic<int64_t> _acc_total_rpc_c_ns{0};
};

} // namespace br_mpc

