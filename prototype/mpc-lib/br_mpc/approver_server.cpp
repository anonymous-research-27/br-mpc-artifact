#include "crypto_utils.hpp"
#include "wire_ipc.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <secp256k1.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace {

bool load_or_create_csprng_key(const std::string& key_file,
                               std::array<uint8_t, 32>& out_sk,
                               std::array<uint8_t, 33>& out_pk33) {
    secp256k1_context* ctx = secp256k1_context_create(SECP256K1_CONTEXT_SIGN | SECP256K1_CONTEXT_VERIFY);
    if (!ctx) return false;

    std::error_code ec;
    auto parent = std::filesystem::path(key_file).parent_path();
    if (!parent.empty()) {
        std::filesystem::create_directories(parent, ec);
        ::chmod(parent.c_str(), 0700);
    }

    bool loaded = false;
    {
        std::ifstream ifs(key_file, std::ios::binary);
        if (ifs.good()) {
            ifs.read(reinterpret_cast<char*>(out_sk.data()), 32);
            if (ifs.gcount() == 32 && secp256k1_ec_seckey_verify(ctx, out_sk.data()) == 1) {
                loaded = true;
            }
        }
    }
    if (!loaded) {
        // Strictly OS CSPRNG (RAND_bytes), never derived from any experiment seed
        do {
            if (RAND_bytes(out_sk.data(), 32) != 1) {
                secp256k1_context_destroy(ctx);
                return false;
            }
        } while (secp256k1_ec_seckey_verify(ctx, out_sk.data()) != 1);

        ::umask(0077);
        std::ofstream ofs(key_file, std::ios::binary | std::ios::trunc);
        if (!ofs.is_open()) {
            secp256k1_context_destroy(ctx);
            return false;
        }
        ofs.write(reinterpret_cast<const char*>(out_sk.data()), 32);
        ofs.flush();
        ofs.close();
        ::chmod(key_file.c_str(), 0600);
    }

    secp256k1_pubkey pk{};
    size_t clen = 33;
    bool ok = secp256k1_ec_pubkey_create(ctx, &pk, out_sk.data()) == 1 &&
              secp256k1_ec_pubkey_serialize(ctx, out_pk33.data(), &clen, &pk, SECP256K1_EC_COMPRESSED) == 1 &&
              clen == 33;
    secp256k1_context_destroy(ctx);
    return ok;
}

struct ApproverPolicy {
    std::vector<std::string> allow_key_prefixes;
    std::vector<std::string> deny_context_substrs;
    std::unordered_set<std::string> deny_epochs;
    std::unordered_set<std::string> deny_sids;
    std::unordered_set<std::string> deny_ms;
    std::unordered_map<std::string, std::unordered_set<uint64_t>> deny_sid_calls;
    uint64_t rule_count = 0;

    mutable std::mutex state_mu;
    mutable std::unordered_map<std::string, uint64_t> sid_call_counts;

    bool load_from_file(const std::string& path, std::string& err) {
        std::ifstream ifs(path);
        if (!ifs.is_open()) {
            err = "Cannot open policy file: " + path;
            return false;
        }
        std::string line;
        int lineno = 0;
        while (std::getline(ifs, line)) {
            ++lineno;
            // Strip CR and leading/trailing whitespace
            while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t')) line.pop_back();
            size_t pos = line.find_first_not_of(" \t");
            if (pos == std::string::npos) continue;
            line = line.substr(pos);
            if (line.empty() || line[0] == '#') continue;

            std::istringstream iss(line);
            std::string cmd;
            iss >> cmd;
            if (cmd == "allow_key_prefix") {
                std::string p;
                if (!(iss >> p)) { err = "Bad allow_key_prefix at line " + std::to_string(lineno); return false; }
                allow_key_prefixes.push_back(p);
                ++rule_count;
            } else if (cmd == "deny_context_substr") {
                std::string s;
                if (!(iss >> s)) { err = "Bad deny_context_substr at line " + std::to_string(lineno); return false; }
                deny_context_substrs.push_back(s);
                ++rule_count;
            } else if (cmd == "deny_epoch") {
                std::string e;
                if (!(iss >> e)) { err = "Bad deny_epoch at line " + std::to_string(lineno); return false; }
                deny_epochs.insert(e);
                ++rule_count;
            } else if (cmd == "deny_sid") {
                std::string s;
                if (!(iss >> s)) { err = "Bad deny_sid at line " + std::to_string(lineno); return false; }
                deny_sids.insert(s);
                ++rule_count;
            } else if (cmd == "deny_m") {
                std::string m;
                if (!(iss >> m)) { err = "Bad deny_m at line " + std::to_string(lineno); return false; }
                deny_ms.insert(m);
                ++rule_count;
            } else if (cmd == "deny_sid_call") {
                std::string s;
                uint64_t call_idx = 0;
                if (!(iss >> s >> call_idx) || call_idx == 0) {
                    err = "Bad deny_sid_call at line " + std::to_string(lineno);
                    return false;
                }
                deny_sid_calls[s].insert(call_idx);
                ++rule_count;
            } else {
                err = "Unknown policy directive '" + cmd + "' at line " + std::to_string(lineno);
                return false;
            }
        }
        return true;
    }

    // Policy evaluation is strictly internal to br_mpc_approver; caller cannot pass policy_allow.
    bool evaluate(const std::string& key_id,
                  const std::string& epoch,
                  const std::string& sid_hex,
                  const std::string& m_hex,
                  const std::string& auth_context,
                  std::string& out_reason) const {
        if (auth_context.find("DENY") != std::string::npos) {
            out_reason = "POLICY_REJECTED";
            return false;
        }
        for (const auto& sub : deny_context_substrs) {
            if (!sub.empty() && auth_context.find(sub) != std::string::npos) {
                out_reason = "POLICY_REJECTED";
                return false;
            }
        }
        if (!allow_key_prefixes.empty()) {
            bool matched = false;
            for (const auto& pfx : allow_key_prefixes) {
                if (key_id.rfind(pfx, 0) == 0) {
                    matched = true;
                    break;
                }
            }
            if (!matched) {
                out_reason = "POLICY_REJECTED";
                return false;
            }
        }
        if (deny_epochs.count(epoch) > 0) {
            out_reason = "POLICY_REJECTED";
            return false;
        }
        if (deny_sids.count(sid_hex) > 0) {
            out_reason = "POLICY_REJECTED";
            return false;
        }
        if (deny_ms.count(m_hex) > 0) {
            out_reason = "POLICY_REJECTED";
            return false;
        }
        auto it = deny_sid_calls.find(sid_hex);
        if (it != deny_sid_calls.end()) {
            uint64_t cnum = 0;
            {
                std::lock_guard<std::mutex> lg(state_mu);
                cnum = ++sid_call_counts[sid_hex];
            }
            if (it->second.count(cnum) > 0) {
                out_reason = "POLICY_REJECTED";
                return false;
            }
        }
        return true;
    }
};

} // namespace

int main(int argc, char** argv) {
    std::string key_file = "/tmp/br_mpc_approver_sk.bin";
    std::string pubkey_file;
    std::string port_file;
    std::string policy_file;
    std::string listen_host = "127.0.0.1";
    uint16_t port = 0;
    std::string auth_key_hex;
    std::string log_path;
    int64_t approval_delay_us = 0;

    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto next = [&](const char* name) -> std::string {
            if (i + 1 >= argc) throw std::runtime_error(std::string("Missing arg for ") + name);
            return argv[++i];
        };
        if (a == "--key-file") key_file = next("--key-file");
        else if (a == "--pubkey-file") pubkey_file = next("--pubkey-file");
        else if (a == "--port-file") port_file = next("--port-file");
        else if (a == "--policy-file") policy_file = next("--policy-file");
        else if (a == "--host") listen_host = next("--host");
        else if (a == "--port") port = static_cast<uint16_t>(std::stoi(next("--port")));
        else if (a == "--auth-key") auth_key_hex = next("--auth-key");
        else if (a == "--approver-log") log_path = next("--approver-log");
        else if (a == "--delay-us") approval_delay_us = std::stoll(next("--delay-us"));
    }

    std::vector<uint8_t> auth_key;
    if (!br_mpc::hex_to_bytes(auth_key_hex, auth_key) || auth_key.empty()) {
        std::cerr << "Invalid --auth-key hex\n";
        return 2;
    }

    ApproverPolicy policy;
    if (!policy_file.empty()) {
        std::string perr;
        if (!policy.load_from_file(policy_file, perr)) {
            std::cerr << "Failed to load --policy-file: " << perr << "\n";
            return 4;
        }
    }

    std::array<uint8_t, 32> sk{};
    std::array<uint8_t, 33> pk33{};
    if (!load_or_create_csprng_key(key_file, sk, pk33)) {
        std::cerr << "Failed to initialize CSPRNG approver key at " << key_file << "\n";
        return 3;
    }
    std::string pk_hex = br_mpc::bytes_to_hex(pk33.data(), 33);

    if (!pubkey_file.empty()) {
        std::ofstream pko(pubkey_file, std::ios::trunc);
        pko << pk_hex << "\n";
        pko.flush();
        pko.close();
        ::chmod(pubkey_file.c_str(), 0644);
    }

    std::mutex log_mu;
    auto emit_log = [&](const std::string& ev, const std::string& detail) {
        if (log_path.empty()) return;
        std::lock_guard<std::mutex> lg(log_mu);
        std::ofstream ofs(log_path, std::ios::app);
        ofs << "{\"mono_ns\":" << br_mpc::now_mono_ns()
            << ",\"cpu_ns\":" << br_mpc::now_process_cpu_ns()
            << ",\"pid\":" << ::getpid()
            << ",\"uid\":" << ::getuid()
            << ",\"gid\":" << ::getgid()
            << ",\"role\":\"APPROVER\",\"event\":\"" << br_mpc::json_escape(ev)
            << "\",\"detail\":\"" << br_mpc::json_escape(detail) << "\"}\n";
    };

    uint16_t bound_port = 0;
    int listen_fd = br_mpc::create_listen_socket(listen_host, port, bound_port);
    if (!port_file.empty()) {
        std::ofstream pfo(port_file, std::ios::trunc);
        pfo << bound_port << "\n";
        pfo.flush();
        pfo.close();
        ::chmod(port_file.c_str(), 0644);
    }
    emit_log("STARTUP", "pk=" + pk_hex + ",port=" + std::to_string(bound_port) +
             ",uid=" + std::to_string(::getuid()) +
             ",policy_rules=" + std::to_string(policy.rule_count));

    std::atomic<bool> stop_requested{false};
    std::atomic<uint64_t> approved_cnt{0};
    std::atomic<uint64_t> rejected_cnt{0};

    auto handle_op = [&](const std::string& op,
                         const std::vector<uint8_t>& req_buf,
                         std::string& resp_op,
                         std::vector<uint8_t>& resp_buf) {
        br_mpc::BinReader r(req_buf);
        br_mpc::BinWriter w;
        if (op == "GET_PUBKEY") {
            w.str(pk_hex);
            resp_op = "OK";
            resp_buf = std::move(w.buf);
        } else if (op == "APPROVE_NB_TICKET") {
            uint32_t proto_ver = r.u32();
            std::string key_id = r.str();
            std::string epoch = r.str();
            std::string sid_hex = r.str();
            std::string m_hex = r.str();
            std::string R_hex = r.str();
            std::string Y_hex = r.str();
            std::string binding_id = r.str();
            std::string r_exp_hex = r.str();
            std::string auth_context = r.str();
            int64_t expiry_unix_ms = r.i64();

            // V4 Hardening: strict canonical frame termination; no caller-supplied policy_allow field exists!
            if (!r.at_end()) {
                ++rejected_cnt;
                emit_log("REJECT", "TRAILING_WIRE_BYTES");
                w.u8(0);
                w.str("MALFORMED_REQUEST_TRAILING_BYTES");
                resp_op = "OK";
                resp_buf = std::move(w.buf);
                return;
            }

            if (approval_delay_us > 0) {
                std::this_thread::sleep_for(std::chrono::microseconds(approval_delay_us));
            }

            std::string pol_reason;
            if (!policy.evaluate(key_id, epoch, sid_hex, m_hex, auth_context, pol_reason)) {
                ++rejected_cnt;
                emit_log("REJECT", pol_reason);
                w.u8(0);
                w.str(pol_reason);
                resp_op = "OK";
                resp_buf = std::move(w.buf);
                return;
            }
            if (proto_ver != 3) {
                ++rejected_cnt;
                emit_log("REJECT", "UNSUPPORTED_PROTOCOL_VERSION");
                w.u8(0);
                w.str("UNSUPPORTED_PROTOCOL_VERSION");
                resp_op = "OK";
                resp_buf = std::move(w.buf);
                return;
            }
            if (expiry_unix_ms <= br_mpc::now_unix_ms()) {
                ++rejected_cnt;
                emit_log("REJECT", "EXPIRED_REQUEST");
                w.u8(0);
                w.str("EXPIRED_REQUEST");
                resp_op = "OK";
                resp_buf = std::move(w.buf);
                return;
            }
            elliptic_curve256_point_t R_pt{}, Y_pt{};
            elliptic_curve256_scalar_t m_sc{};
            std::string computed_r;
            if (!br_mpc::validate_secp256k1_point_hex(R_hex, R_pt) ||
                !br_mpc::validate_secp256k1_point_hex(Y_hex, Y_pt) ||
                !br_mpc::validate_secp256k1_scalar_hex(m_hex, false, m_sc) ||
                !br_mpc::is_lowercase_hex(sid_hex) ||
                !br_mpc::is_lowercase_hex(r_exp_hex) ||
                binding_id.empty() ||
                !br_mpc::compute_point_x_mod_q_hex(Y_hex, computed_r) ||
                computed_r != r_exp_hex) {
                ++rejected_cnt;
                emit_log("REJECT", "INVALID_TICKET_FIELDS");
                w.u8(0);
                w.str("INVALID_TICKET_FIELDS");
                resp_op = "OK";
                resp_buf = std::move(w.buf);
                return;
            }

            auto digest = br_mpc::compute_nb_auth_ticket_hash_v3(
                proto_ver, key_id, epoch, sid_hex, m_hex, R_hex, Y_hex,
                binding_id, r_exp_hex, auth_context, expiry_unix_ms);

            thread_local struct SignCtx {
                secp256k1_context* ctx = secp256k1_context_create(SECP256K1_CONTEXT_SIGN);
                ~SignCtx() { if (ctx) secp256k1_context_destroy(ctx); }
            } sctx;
            secp256k1_ecdsa_signature sig{};
            std::array<uint8_t, 64> sig64{};
            bool ok = secp256k1_ecdsa_sign(sctx.ctx, &sig, digest.data(), sk.data(), nullptr, nullptr) == 1 &&
                      secp256k1_ecdsa_signature_serialize_compact(sctx.ctx, sig64.data(), &sig) == 1;
            if (!ok) {
                ++rejected_cnt;
                w.u8(0);
                w.str("APPROVER_SIGN_ERROR");
                resp_op = "OK";
                resp_buf = std::move(w.buf);
                return;
            }
            ++approved_cnt;
            w.u8(1);
            w.str("");
            w.raw(sig64.data(), 64);
            resp_op = "OK";
            resp_buf = std::move(w.buf);
        } else if (op == "APPROVE_DIGEST_ONLY") {
            uint32_t proto_ver = r.u32();
            std::string key_id = r.str();
            std::string epoch = r.str();
            std::string sid_hex = r.str();
            std::string m_hex = r.str();
            std::string auth_context = r.str();
            int64_t expiry_unix_ms = r.i64();

            if (!r.at_end()) {
                ++rejected_cnt;
                emit_log("REJECT", "TRAILING_WIRE_BYTES");
                w.u8(0);
                w.str("MALFORMED_REQUEST_TRAILING_BYTES");
                resp_op = "OK";
                resp_buf = std::move(w.buf);
                return;
            }

            if (approval_delay_us > 0) {
                std::this_thread::sleep_for(std::chrono::microseconds(approval_delay_us));
            }
            std::string pol_reason;
            if (!policy.evaluate(key_id, epoch, sid_hex, m_hex, auth_context, pol_reason) ||
                proto_ver != 3 || expiry_unix_ms <= br_mpc::now_unix_ms()) {
                ++rejected_cnt;
                w.u8(0);
                w.str("POLICY_REJECTED");
                resp_op = "OK";
                resp_buf = std::move(w.buf);
                return;
            }
            auto digest = br_mpc::compute_digest_only_ticket_hash_v3(
                proto_ver, key_id, epoch, sid_hex, m_hex, auth_context, expiry_unix_ms);
            thread_local struct SignCtx2 {
                secp256k1_context* ctx = secp256k1_context_create(SECP256K1_CONTEXT_SIGN);
                ~SignCtx2() { if (ctx) secp256k1_context_destroy(ctx); }
            } sctx2;
            secp256k1_ecdsa_signature sig{};
            std::array<uint8_t, 64> sig64{};
            bool ok = secp256k1_ecdsa_sign(sctx2.ctx, &sig, digest.data(), sk.data(), nullptr, nullptr) == 1 &&
                      secp256k1_ecdsa_signature_serialize_compact(sctx2.ctx, sig64.data(), &sig) == 1;
            if (!ok) {
                ++rejected_cnt;
                w.u8(0);
                w.str("APPROVER_SIGN_ERROR");
            } else {
                ++approved_cnt;
                w.u8(1);
                w.str("");
                w.raw(sig64.data(), 64);
            }
            resp_op = "OK";
            resp_buf = std::move(w.buf);
        } else if (op == "GET_METRICS") {
            w.i64(br_mpc::now_process_cpu_ns());
            w.u64(approved_cnt.load());
            w.u64(rejected_cnt.load());
            w.u32(static_cast<uint32_t>(::getuid()));
            w.u32(static_cast<uint32_t>(::getgid()));
            w.u64(policy.rule_count);
            resp_op = "OK";
            resp_buf = std::move(w.buf);
        } else if (op == "SHUTDOWN") {
            emit_log("SHUTDOWN", "clean");
            stop_requested = true;
            resp_op = "OK";
        } else {
            resp_op = "ERR";
            std::string msg = "UNKNOWN_OP:" + op;
            resp_buf.assign(msg.begin(), msg.end());
        }
    };

    while (!stop_requested) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(listen_fd, &rfds);
        timeval tv{0, 200000};
        if (::select(listen_fd + 1, &rfds, nullptr, nullptr, &tv) <= 0) continue;

        sockaddr_in cli{};
        socklen_t clen = sizeof(cli);
        int cfd = ::accept(listen_fd, reinterpret_cast<sockaddr*>(&cli), &clen);
        if (cfd < 0) continue;
        int yes = 1;
        setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &yes, sizeof(yes));

        std::thread([cfd, &auth_key, &handle_op, &stop_requested]() {
            while (!stop_requested) {
                uint64_t seq = 0;
                std::string op, resp_op;
                std::vector<uint8_t> req_buf, resp_buf;
                if (!br_mpc::recv_auth_frame(cfd, auth_key, seq, op, req_buf)) break;
                int64_t c0 = br_mpc::now_thread_cpu_ns();
                handle_op(op, req_buf, resp_op, resp_buf);
                int64_t op_cpu = br_mpc::now_thread_cpu_ns() - c0;
                br_mpc::RpcCpuBreakdown bd{};
                bd.handler_cpu_ns = op_cpu;
                if (!br_mpc::send_auth_frame(cfd, auth_key, seq, resp_op, resp_buf, nullptr, bd)) break;
                if (op == "SHUTDOWN") break;
            }
            ::close(cfd);
        }).detach();
    }

    ::close(listen_fd);
    OPENSSL_cleanse(sk.data(), sk.size());
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    return 0;
}
