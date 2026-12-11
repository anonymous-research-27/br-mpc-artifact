#include "party_runtime.hpp"
#include "cosigner/mpc_globals.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <mutex>
#include <sstream>
#include <thread>
#include <vector>

using namespace fireblocks::common::cosigner;

namespace {

void write_commitment(br_mpc::BinWriter& w, const commitment& c) {
    w.raw(&c.data, sizeof(commitments_commitment_t));
}
commitment read_commitment(br_mpc::BinReader& r) {
    commitment c;
    r.raw(&c.data, sizeof(commitments_commitment_t));
    return c;
}

void write_setup_decommit(br_mpc::BinWriter& w, const setup_decommitment& d) {
    w.raw(d.ack, sizeof(commitments_sha256_t));
    w.raw(d.seed, sizeof(commitments_sha256_t));
    w.raw(d.share.X.data, sizeof(elliptic_curve256_point_t));
    w.raw(d.share.schnorr_R.data, sizeof(elliptic_curve256_point_t));
    w.bytes(d.paillier_public_key);
    w.bytes(d.ring_pedersen_public_key);
}
setup_decommitment read_setup_decommit(br_mpc::BinReader& r) {
    setup_decommitment d;
    r.raw(d.ack, sizeof(commitments_sha256_t));
    r.raw(d.seed, sizeof(commitments_sha256_t));
    r.raw(d.share.X.data, sizeof(elliptic_curve256_point_t));
    r.raw(d.share.schnorr_R.data, sizeof(elliptic_curve256_point_t));
    d.paillier_public_key = r.bytes();
    d.ring_pedersen_public_key = r.bytes();
    return d;
}

void write_setup_proofs(br_mpc::BinWriter& w, const setup_zk_proofs& p) {
    w.raw(p.schnorr_s.data, sizeof(elliptic_curve256_scalar_t));
    w.bytes(p.paillier_blum_zkp);
    w.bytes(p.ring_pedersen_param_zkp);
}
setup_zk_proofs read_setup_proofs(br_mpc::BinReader& r) {
    setup_zk_proofs p;
    r.raw(p.schnorr_s.data, sizeof(elliptic_curve256_scalar_t));
    p.paillier_blum_zkp = r.bytes();
    p.ring_pedersen_param_zkp = r.bytes();
    return p;
}

br_mpc::AuthorityCrashPoint parse_crash_point(uint8_t code) {
    if (code > static_cast<uint8_t>(br_mpc::AuthorityCrashPoint::AFTER_AUTH_VERIFY_BEFORE_RETIRE)) {
        return br_mpc::AuthorityCrashPoint::NONE;
    }
    return static_cast<br_mpc::AuthorityCrashPoint>(code);
}

bool test_hooks_enabled() {
#if defined(BR_MPC_ENABLE_TEST_HOOKS) && (BR_MPC_ENABLE_TEST_HOOKS == 0)
    return false;
#else
    return true;
#endif
}

std::string make_err_payload(const std::string& msg) {
    return msg;
}

} // namespace

int main(int argc, char** argv) {
    std::string role = "H";
    uint64_t player_id = 1;
    std::string db_path = "/tmp/party_H.db";
    std::string listen_host = "127.0.0.1";
    uint16_t port = 0;
    std::string port_file;
    std::string auth_key_hex;
    std::string receipt_key_hex;
    std::string tenant_id = "br-mpc-tenant";
    std::string party_log_path;
    std::string trusted_approver_pk_file;
    std::string pinned_approver_pk_hex;

    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto next = [&](const char* name) -> std::string {
            if (i + 1 >= argc) throw std::runtime_error(std::string("Missing arg for ") + name);
            return argv[++i];
        };
        if (a == "--role") role = next("--role");
        else if (a == "--player-id") player_id = std::stoull(next("--player-id"));
        else if (a == "--db") db_path = next("--db");
        else if (a == "--host") listen_host = next("--host");
        else if (a == "--port") port = static_cast<uint16_t>(std::stoi(next("--port")));
        else if (a == "--port-file") port_file = next("--port-file");
        else if (a == "--auth-key") auth_key_hex = next("--auth-key");
        else if (a == "--receipt-key") receipt_key_hex = next("--receipt-key");
        else if (a == "--tenant") tenant_id = next("--tenant");
        else if (a == "--party-log") party_log_path = next("--party-log");
        else if (a == "--trusted-approver-pk-file") trusted_approver_pk_file = next("--trusted-approver-pk-file");
        else if (a == "--trusted-approver-pk") pinned_approver_pk_hex = next("--trusted-approver-pk");
    }

    if (!trusted_approver_pk_file.empty()) {
        std::ifstream pki(trusted_approver_pk_file);
        if (!(pki >> pinned_approver_pk_hex)) {
            std::cerr << "Failed to read --trusted-approver-pk-file " << trusted_approver_pk_file << "\n";
            return 2;
        }
    }
    if (!pinned_approver_pk_hex.empty()) {
        elliptic_curve256_point_t chk_pt{};
        if (!br_mpc::validate_secp256k1_point_hex(pinned_approver_pk_hex, chk_pt)) {
            std::cerr << "Invalid trusted approver pubkey hex\n";
            return 2;
        }
    }

    std::vector<uint8_t> auth_key, receipt_key;
    if (!br_mpc::hex_to_bytes(auth_key_hex, auth_key) || auth_key.empty()) {
        std::cerr << "Invalid --auth-key hex\n";
        return 2;
    }
    if (!receipt_key_hex.empty()) {
        if (!br_mpc::hex_to_bytes(receipt_key_hex, receipt_key)) {
            std::cerr << "Invalid --receipt-key hex\n";
            return 2;
        }
    } else {
        receipt_key = auth_key;
    }

    br_mpc::PartyNode node(player_id, role, db_path, tenant_id, receipt_key);

    std::mutex log_mu;
    std::ofstream party_log;
    if (!party_log_path.empty()) {
        party_log.open(party_log_path, std::ios::app);
    }
    auto emit_party_log = [&](const std::string& event_name, const std::string& detail) {
        if (!party_log.is_open()) return;
        std::lock_guard<std::mutex> lg(log_mu);
        party_log << "{\"mono_ns\":" << br_mpc::now_mono_ns()
                  << ",\"cpu_ns\":" << br_mpc::now_process_cpu_ns()
                  << ",\"pid\":" << ::getpid()
                  << ",\"role\":\"" << br_mpc::json_escape(role)
                  << "\",\"event\":\"" << br_mpc::json_escape(event_name)
                  << "\",\"detail\":\"" << br_mpc::json_escape(detail) << "\"}\n";
        party_log.flush();
    };
    emit_party_log("STARTUP", "db=" + db_path);

    uint16_t bound_port = 0;
    int listen_fd = br_mpc::create_listen_socket(listen_host, port, bound_port);
    if (!port_file.empty()) {
        std::ofstream pf(port_file, std::ios::trunc);
        pf << bound_port << "\n";
        pf.flush();
    }

    std::atomic<bool> stop_requested{false};

    auto handle_op = [&](const std::string& op, const std::vector<uint8_t>& req, std::string& resp_op, std::vector<uint8_t>& resp_buf) {
        try {
            br_mpc::BinReader r(req);
            br_mpc::BinWriter w;
            if (op == "PING") {
                w.i64(br_mpc::now_process_cpu_ns());
                w.u64(static_cast<uint64_t>(::getpid()));
                resp_op = "OK";
                resp_buf = std::move(w.buf);
            } else if (op == "SET_KEY_POLICY") {
                std::string key_id = r.str();
                std::string epoch = r.str();
                std::string mode = r.str();
                int cap = static_cast<int>(r.u32());
                bool nb_auth_req = false;
                std::string approver_pk_hex;
                if (!r.at_end()) {
                    nb_auth_req = r.u8() != 0;
                    approver_pk_hex = r.str();
                }
                if (role == "H" && !pinned_approver_pk_hex.empty()) {
                    if (!nb_auth_req || approver_pk_hex != pinned_approver_pk_hex) {
                        throw std::runtime_error("PINNED_APPROVER_POLICY_VIOLATION");
                    }
                }
                node.store.set_key_policy(key_id, epoch, mode, cap, nb_auth_req, approver_pk_hex);
                resp_op = "OK";
            } else if (op == "KEYGEN_R1") {
                std::string key_id = r.str();
                std::string t_id = r.str();
                uint32_t cnt = r.u32();
                std::vector<uint64_t> pids(cnt);
                for (uint32_t i = 0; i < cnt; ++i) pids[i] = r.u64();
                commitment c;
                node.setup_svc.generate_setup_commitments(key_id, t_id, ECDSA_SECP256K1, pids, static_cast<uint8_t>(pids.size()), 0, {}, c);
                write_commitment(w, c);
                resp_op = "OK";
                resp_buf = std::move(w.buf);
            } else if (op == "KEYGEN_R2") {
                std::string key_id = r.str();
                uint32_t cnt = r.u32();
                std::map<uint64_t, commitment> cm;
                for (uint32_t i = 0; i < cnt; ++i) {
                    uint64_t pid = r.u64();
                    cm[pid] = read_commitment(r);
                }
                uint32_t ver = r.u32();
                setup_decommitment dec;
                node.setup_svc.store_setup_commitments(key_id, cm, ver, dec);
                write_setup_decommit(w, dec);
                resp_op = "OK";
                resp_buf = std::move(w.buf);
            } else if (op == "KEYGEN_R3") {
                std::string key_id = r.str();
                uint32_t cnt = r.u32();
                std::map<uint64_t, setup_decommitment> decs;
                for (uint32_t i = 0; i < cnt; ++i) {
                    uint64_t pid = r.u64();
                    decs[pid] = read_setup_decommit(r);
                }
                setup_zk_proofs prf;
                node.setup_svc.generate_setup_proofs(key_id, decs, prf);
                write_setup_proofs(w, prf);
                resp_op = "OK";
                resp_buf = std::move(w.buf);
            } else if (op == "KEYGEN_R4") {
                std::string key_id = r.str();
                uint32_t cnt = r.u32();
                std::map<uint64_t, setup_zk_proofs> prfs;
                for (uint32_t i = 0; i < cnt; ++i) {
                    uint64_t pid = r.u64();
                    prfs[pid] = read_setup_proofs(r);
                }
                std::map<uint64_t, byte_vector_t> lfp;
                node.setup_svc.verify_setup_proofs(key_id, prfs, lfp);
                w.u32(static_cast<uint32_t>(lfp.size()));
                for (const auto& [pid, bv] : lfp) {
                    w.u64(pid);
                    w.bytes(bv);
                }
                resp_op = "OK";
                resp_buf = std::move(w.buf);
            } else if (op == "KEYGEN_R5") {
                std::string key_id = r.str();
                uint32_t cnt = r.u32();
                std::map<uint64_t, std::map<uint64_t, byte_vector_t>> all_lfp;
                for (uint32_t i = 0; i < cnt; ++i) {
                    uint64_t pid = r.u64();
                    uint32_t mcnt = r.u32();
                    for (uint32_t j = 0; j < mcnt; ++j) {
                        uint64_t target = r.u64();
                        all_lfp[pid][target] = r.bytes();
                    }
                }
                std::string pubkey;
                cosigner_sign_algorithm algo;
                node.setup_svc.create_secret(key_id, all_lfp, pubkey, algo);
                w.str(br_mpc::bytes_to_hex(reinterpret_cast<const uint8_t*>(pubkey.data()), pubkey.size()));
                w.u32(static_cast<uint32_t>(algo));
                emit_party_log("KEYGEN_COMPLETE", "key_id=" + key_id);
                resp_op = "OK";
                resp_buf = std::move(w.buf);
            } else if (op == "PREPROC_R1") {
                std::string t_id = r.str();
                std::string key_id = r.str();
                std::string req_id = r.str();
                uint32_t start_idx = r.u32();
                uint32_t count = r.u32();
                uint32_t total = r.u32();
                uint32_t pcnt = r.u32();
                std::set<uint64_t> pids;
                for (uint32_t i = 0; i < pcnt; ++i) pids.insert(r.u64());
                std::vector<cmp_mta_request> reqs;
                node.offline_svc.start_ecdsa_signature_preprocessing(t_id, key_id, req_id, start_idx, count, total, pids, reqs);
                br_mpc::write_mta_requests(w, reqs);
                resp_op = "OK";
                resp_buf = std::move(w.buf);
            } else if (op == "PREPROC_R2") {
                std::string req_id = r.str();
                uint32_t cnt = r.u32();
                std::map<uint64_t, std::vector<cmp_mta_request>> reqs;
                for (uint32_t i = 0; i < cnt; ++i) {
                    uint64_t pid = r.u64();
                    reqs[pid] = br_mpc::read_mta_requests(r);
                }
                uint32_t ver = r.u32();
                cmp_mta_responses resp;
                node.offline_svc.offline_mta_response(req_id, reqs, ver, resp);
                br_mpc::write_mta_responses(w, resp);
                resp_op = "OK";
                resp_buf = std::move(w.buf);
            } else if (op == "PREPROC_R3") {
                std::string req_id = r.str();
                uint32_t cnt = r.u32();
                std::map<uint64_t, cmp_mta_responses> resps;
                for (uint32_t i = 0; i < cnt; ++i) {
                    uint64_t pid = r.u64();
                    resps[pid] = br_mpc::read_mta_responses(r);
                }
                std::vector<cmp_mta_deltas> deltas;
                node.offline_svc.offline_mta_verify(req_id, resps, deltas);
                br_mpc::write_mta_deltas(w, deltas);
                resp_op = "OK";
                resp_buf = std::move(w.buf);
            } else if (op == "PREPROC_R4") {
                std::string req_id = r.str();
                uint32_t start_idx = r.u32();
                uint32_t count = r.u32();
                uint32_t cnt = r.u32();
                std::map<uint64_t, std::vector<cmp_mta_deltas>> deltas;
                for (uint32_t i = 0; i < cnt; ++i) {
                    uint64_t pid = r.u64();
                    deltas[pid] = br_mpc::read_mta_deltas(r);
                }
                uint64_t dup_before = node.store.last_stored_slot_duplicates();
                std::string key_id;
                node.offline_svc.store_presigning_data(req_id, deltas, key_id);
                uint64_t dup_after = node.store.last_stored_slot_duplicates();
                w.str(key_id);
                w.u64(dup_after - dup_before);
                std::vector<std::pair<uint64_t, std::string>> stored;
                for (uint32_t i = 0; i < count; ++i) {
                    std::string rhex;
                    uint64_t idx = static_cast<uint64_t>(start_idx) + i;
                    try {
                        elliptic_curve_point pt;
                        node.store.load_preprocessed_public_point(key_id, idx, pt);
                        rhex = br_mpc::bytes_to_hex(pt.data, sizeof(elliptic_curve256_point_t));
                        stored.emplace_back(idx, rhex);
                    } catch (...) {
                    }
                }
                w.u32(static_cast<uint32_t>(stored.size()));
                for (const auto& [idx, rhex] : stored) {
                    w.u64(idx);
                    w.str(rhex);
                }
                emit_party_log("PREPROC_DONE", "key_id=" + key_id + ",slots=" + std::to_string(stored.size()));
                resp_op = "OK";
                resp_buf = std::move(w.buf);
            } else if (op == "H_BIND") {
                std::string key_id = r.str();
                std::string epoch = r.str();
                std::string mode = r.str();
                std::string R_hex = r.str();
                std::string m_hex = r.str();
                std::string sid_hex = r.str();
                bool early_reveal = r.u8() != 0;
                auto cp = parse_crash_point(r.u8());
                bool hard_exit = r.u8() != 0;
                if (!test_hooks_enabled() && (cp != br_mpc::AuthorityCrashPoint::NONE || hard_exit)) {
                    throw std::runtime_error("TEST_HOOKS_DISABLED_IN_RELEASE");
                }
                auto br = node.store.bind_request(key_id, epoch, mode, R_hex, m_hex, sid_hex, early_reveal, cp, false);
                if (hard_exit && (cp == br_mpc::AuthorityCrashPoint::AFTER_RESERVE_BEFORE_COMMIT ||
                                  cp == br_mpc::AuthorityCrashPoint::AFTER_COMMIT_BEFORE_REVEAL ||
                                  cp == br_mpc::AuthorityCrashPoint::AFTER_COMMIT_BEFORE_REPLY)) {
                    emit_party_log("HARD_CRASH_EXIT", br.error_code);
                    std::_Exit(99);
                }
                w.u8(br.ok ? 1 : 0);
                w.str(br.error_code);
                w.str(br.binding_id);
                w.str(br.mu_hex);
                w.str(br.Y_hex);
                w.str(br.receipt_mac_hex);
                w.u8(br.cached_hit ? 1 : 0);
                resp_op = "OK";
                resp_buf = std::move(w.buf);
            } else if (op == "H_CLEAN_ABORT") {
                std::string key_id = r.str();
                std::string R_hex = r.str();
                std::string binding_id = r.str();
                std::string err;
                bool ok = node.store.clean_abort(key_id, R_hex, binding_id, err);
                w.u8(ok ? 1 : 0);
                w.str(err);
                resp_op = "OK";
                resp_buf = std::move(w.buf);
            } else if (op == "RETIRE_ENTRY") {
                std::string key_id = r.str();
                std::string R_hex = r.str();
                std::string reason = r.str();
                std::string err;
                bool ok = node.store.retire_entry(key_id, R_hex, reason, err);
                w.u8(ok ? 1 : 0);
                w.str(err);
                resp_op = "OK";
                resp_buf = std::move(w.buf);
            } else if (op == "H_COMPLETE") {
                std::string key_id = r.str();
                std::string epoch = r.str();
                std::string mode = r.str();
                std::string txid = r.str();
                std::string R_hex = r.str();
                std::string m_hex = r.str();
                std::string sid_hex = r.str();
                std::string binding_id = r.str();
                std::string receipt_mac_hex = r.str();
                bool allow_deferred = r.u8() != 0;
                uint32_t pcnt = r.u32();
                std::set<uint64_t> pids;
                std::set<std::string> pstrs;
                for (uint32_t i = 0; i < pcnt; ++i) {
                    uint64_t p = r.u64();
                    pids.insert(p);
                    pstrs.insert(std::to_string(p));
                }
                auto cp = parse_crash_point(r.u8());
                bool hard_exit = r.u8() != 0;
                bool force_zero_r = r.u8() != 0;
                br_mpc::NbAuthProof nb_proof{};
                if (!r.at_end()) {
                    nb_proof.present = r.u8() != 0;
                    if (nb_proof.present) {
                        nb_proof.proto_ver = r.u32();
                        nb_proof.auth_context = r.str();
                        nb_proof.expiry_unix_ms = r.i64();
                        nb_proof.sig64 = r.bytes();
                    }
                }
                if (!test_hooks_enabled() && (cp != br_mpc::AuthorityCrashPoint::NONE || hard_exit || force_zero_r)) {
                    throw std::runtime_error("TEST_HOOKS_DISABLED_IN_RELEASE");
                }

                auto auth = node.store.authorize_completion(
                    key_id, epoch, mode, R_hex, m_hex, sid_hex, binding_id, receipt_mac_hex,
                    allow_deferred, cp, &nb_proof, (role == "H") ? pinned_approver_pk_hex : "");
                if (hard_exit && cp == br_mpc::AuthorityCrashPoint::AFTER_AUTH_VERIFY_BEFORE_RETIRE &&
                    auth.error_code == "INJECTED_CRASH_AFTER_AUTH_VERIFY_BEFORE_RETIRE") {
                    emit_party_log("HARD_CRASH_EXIT", "AFTER_AUTH_VERIFY_BEFORE_RETIRE");
                    std::_Exit(99);
                }
                if (hard_exit && cp == br_mpc::AuthorityCrashPoint::AFTER_RETIRE_BEFORE_CONSUME &&
                    auth.error_code == "INJECTED_CRASH_AFTER_RETIRE") {
                    emit_party_log("HARD_CRASH_EXIT", "AFTER_RETIRE_BEFORE_CONSUME");
                    std::_Exit(99);
                }
                if (!auth.ok) {
                    w.u8(0);
                    w.str(auth.error_code);
                    resp_op = "OK";
                    resp_buf = std::move(w.buf);
                    return;
                }

                elliptic_curve256_point_t R_pt{}, Y_pt{};
                elliptic_curve256_scalar_t m_sc{}, mu_sc{};
                if (!br_mpc::validate_secp256k1_point_hex(R_hex, R_pt) ||
                    !br_mpc::validate_secp256k1_point_hex(auth.Y_hex, Y_pt) ||
                    !br_mpc::validate_secp256k1_scalar_hex(m_hex, false, m_sc) ||
                    !br_mpc::validate_secp256k1_scalar_hex(auth.mu_hex, true, mu_sc)) {
                    w.u8(0);
                    w.str("INTERNAL_VALIDATION_ERROR");
                    resp_op = "OK";
                    resp_buf = std::move(w.buf);
                    return;
                }

                recoverable_signature psig{};
                {
                    br_mpc::ScopedSignCryptoCpu sign_cpu_guard;
                    node.offline_svc.ecdsa_sign_bounded_authorized(key_id, txid, m_sc, pstrs, pids, auth.slot_index, R_pt, mu_sc, Y_pt, auth.consume_permit, psig, force_zero_r);
                }

                if (hard_exit && cp == br_mpc::AuthorityCrashPoint::AFTER_CONSUME_BEFORE_RELEASE) {
                    emit_party_log("HARD_CRASH_EXIT", "AFTER_CONSUME_BEFORE_RELEASE");
                    std::_Exit(99);
                }

                if (allow_deferred) {
                    node.store.record_completion_receipt(key_id, R_hex, auth.binding_id, auth.mu_hex, auth.Y_hex);
                }
                node.store.record_honest_share_release(key_id, R_hex, auth.binding_id);

                w.u8(1);
                w.str("");
                w.raw(psig.r, sizeof(psig.r));
                w.raw(psig.s, sizeof(psig.s));
                w.u8(psig.v);
                w.str(auth.binding_id);
                w.str(auth.mu_hex);
                w.str(auth.Y_hex);
                resp_op = "OK";
                resp_buf = std::move(w.buf);
            } else if (op == "H_DEFERRED_SIGN") {
                std::string key_id = r.str();
                std::string epoch = r.str();
                std::string mode = r.str();
                std::string txid = r.str();
                std::string R_hex = r.str();
                std::string m_hex = r.str();
                std::string sid_hex = r.str();
                {
                    std::string p_ep, p_md, p_pk;
                    int p_cap = 0;
                    bool p_nb = false;
                    if (!pinned_approver_pk_hex.empty() ||
                        (node.store.get_key_nb_auth_policy(key_id, p_ep, p_md, p_cap, p_nb, p_pk) && p_nb)) {
                        w.u8(0);
                        w.str("NB_AUTH_BYPASS_DEFERRED_REJECTED");
                        resp_op = "OK";
                        resp_buf = std::move(w.buf);
                        return;
                    }
                }
                uint32_t pcnt = r.u32();
                std::set<uint64_t> pids;
                std::set<std::string> pstrs;
                for (uint32_t i = 0; i < pcnt; ++i) {
                    uint64_t p = r.u64();
                    pids.insert(p);
                    pstrs.insert(std::to_string(p));
                }
                auto br = node.store.bind_request(key_id, epoch, mode, R_hex, m_hex, sid_hex, false);
                if (!br.ok) {
                    w.u8(0);
                    w.str(br.error_code);
                    resp_op = "OK";
                    resp_buf = std::move(w.buf);
                    return;
                }
                auto auth = node.store.authorize_completion(key_id, epoch, mode, R_hex, m_hex, sid_hex, br.binding_id, br.receipt_mac_hex, true);
                if (!auth.ok) {
                    w.u8(0);
                    w.str(auth.error_code);
                    resp_op = "OK";
                    resp_buf = std::move(w.buf);
                    return;
                }
                elliptic_curve256_point_t R_pt{}, Y_pt{};
                elliptic_curve256_scalar_t m_sc{}, mu_sc{};
                br_mpc::validate_secp256k1_point_hex(R_hex, R_pt);
                br_mpc::validate_secp256k1_point_hex(auth.Y_hex, Y_pt);
                br_mpc::validate_secp256k1_scalar_hex(m_hex, false, m_sc);
                br_mpc::validate_secp256k1_scalar_hex(auth.mu_hex, true, mu_sc);

                recoverable_signature psig{};
                {
                    br_mpc::ScopedSignCryptoCpu sign_cpu_guard;
                    node.offline_svc.ecdsa_sign_bounded_authorized(key_id, txid, m_sc, pstrs, pids, auth.slot_index, R_pt, mu_sc, Y_pt, auth.consume_permit, psig, false);
                }
                node.store.record_completion_receipt(key_id, R_hex, auth.binding_id, auth.mu_hex, auth.Y_hex);
                node.store.record_honest_share_release(key_id, R_hex, auth.binding_id);

                w.u8(1);
                w.str("");
                w.raw(psig.r, sizeof(psig.r));
                w.raw(psig.s, sizeof(psig.s));
                w.u8(psig.v);
                w.str(auth.binding_id);
                w.str(auth.mu_hex);
                w.str(auth.Y_hex);
                w.str(br.receipt_mac_hex);
                resp_op = "OK";
                resp_buf = std::move(w.buf);
            } else if (op == "C_COMPLETE") {
                if (role != "C") {
                    resp_op = "ERR";
                    auto msg = make_err_payload("NOT_PARTY_C");
                    resp_buf.assign(msg.begin(), msg.end());
                    return;
                }
                std::string key_id = r.str();
                std::string txid = r.str();
                std::string R_hex = r.str();
                std::string m_hex = r.str();
                std::string mu_hex = r.str();
                std::string Y_hex = r.str();
                uint32_t pcnt = r.u32();
                std::set<uint64_t> pids;
                std::set<std::string> pstrs;
                for (uint32_t i = 0; i < pcnt; ++i) {
                    uint64_t p = r.u64();
                    pids.insert(p);
                    pstrs.insert(std::to_string(p));
                }
                bool force_zero_r = r.u8() != 0;
                if (!test_hooks_enabled() && force_zero_r) {
                    throw std::runtime_error("TEST_HOOKS_DISABLED_IN_RELEASE");
                }

                uint64_t slot_idx = 0;
                std::string c_permit, err;
                if (!node.store.consume_party_c_presig(key_id, R_hex, slot_idx, c_permit, err)) {
                    w.u8(0);
                    w.str(err);
                    resp_op = "OK";
                    resp_buf = std::move(w.buf);
                    return;
                }
                elliptic_curve256_point_t R_pt{}, Y_pt{};
                elliptic_curve256_scalar_t m_sc{}, mu_sc{};
                if (!br_mpc::validate_secp256k1_point_hex(R_hex, R_pt) ||
                    !br_mpc::validate_secp256k1_point_hex(Y_hex, Y_pt) ||
                    !br_mpc::validate_secp256k1_scalar_hex(m_hex, false, m_sc) ||
                    !br_mpc::validate_secp256k1_scalar_hex(mu_hex, true, mu_sc)) {
                    w.u8(0);
                    w.str("INVALID_INPUT");
                    resp_op = "OK";
                    resp_buf = std::move(w.buf);
                    return;
                }
                recoverable_signature psig{};
                {
                    br_mpc::ScopedSignCryptoCpu sign_cpu_guard;
                    node.offline_svc.ecdsa_sign_bounded_authorized(key_id, txid, m_sc, pstrs, pids, slot_idx, R_pt, mu_sc, Y_pt, c_permit, psig, force_zero_r);
                }

                w.u8(1);
                w.str("");
                w.raw(psig.r, sizeof(psig.r));
                w.raw(psig.s, sizeof(psig.s));
                w.u8(psig.v);
                resp_op = "OK";
                resp_buf = std::move(w.buf);
            } else if (op == "SIGN_NATIVE") {
                std::string key_id = r.str();
                {
                    std::string p_ep, p_md, p_pk;
                    int p_cap = 0;
                    bool p_nb = false;
                    bool has_pol = node.store.get_key_nb_auth_policy(key_id, p_ep, p_md, p_cap, p_nb, p_pk);
                    if (!pinned_approver_pk_hex.empty() || (has_pol && p_nb)) {
                        throw std::runtime_error("NB_AUTH_BYPASS_NATIVE_REJECTED");
                    }
                }
                std::string txid = r.str();
                uint64_t slot_idx = r.u64();
                auto digest = r.bytes();
                uint32_t pcnt = r.u32();
                std::set<uint64_t> pids;
                std::set<std::string> pstrs;
                for (uint32_t i = 0; i < pcnt; ++i) {
                    uint64_t p = r.u64();
                    pids.insert(p);
                    pstrs.insert(std::to_string(p));
                }
                int proto_ver = static_cast<int>(r.u32());
                signing_data sdata;
                std::memset(sdata.chaincode, 0, sizeof(HDChaincode));
                signing_block_data blk;
                blk.data = digest;
                sdata.blocks.push_back(std::move(blk));
                std::vector<recoverable_signature> psigs;
                {
                    br_mpc::ScopedSignCryptoCpu sign_cpu_guard;
                    node.offline_svc.ecdsa_sign(key_id, txid, sdata, "", pstrs, pids, slot_idx, proto_ver, psigs);
                }
                w.u8(1);
                w.raw(psigs[0].r, sizeof(psigs[0].r));
                w.raw(psigs[0].s, sizeof(psigs[0].s));
                w.u8(psigs[0].v);
                resp_op = "OK";
                resp_buf = std::move(w.buf);
            } else if (op == "H_DELIVERED") {
                std::string key_id = r.str();
                std::string R_hex = r.str();
                std::string binding_id = r.str();
                std::string request_id = r.str();
                node.store.record_delivered(key_id, R_hex, binding_id, request_id);
                resp_op = "OK";
            } else if (op == "GET_METRICS") {
                std::string key_id = r.str();
                auto lc = node.store.get_ledger_counts(key_id);
                w.i64(br_mpc::now_process_cpu_ns());
                w.i64(lc.live_entries);
                w.i64(lc.retired_entries);
                w.i64(lc.retired_completion);
                w.i64(lc.retired_other);
                w.i64(lc.total_bindings);
                w.i64(lc.duplicate_r_rejects);
                w.i64(lc.sub_P_accepted);
                w.i64(lc.sub_P_rejected);
                w.i64(lc.sub_N_new);
                w.i64(lc.sub_N_cached);
                w.i64(lc.sub_N_rejected);
                w.i64(lc.sub_S_accepted);
                w.i64(lc.sub_S_rejected);
                resp_op = "OK";
                resp_buf = std::move(w.buf);
            } else if (op == "EXPORT_TRACE") {
                std::string out_path = r.str();
                bool ok = node.store.export_authority_trace(out_path);
                w.u8(ok ? 1 : 0);
                resp_op = "OK";
                resp_buf = std::move(w.buf);
            } else if (op == "SHUTDOWN") {
                emit_party_log("SHUTDOWN", "clean");
                stop_requested = true;
                resp_op = "OK";
            } else {
                resp_op = "ERR";
                auto msg = make_err_payload("UNKNOWN_OP:" + op);
                resp_buf.assign(msg.begin(), msg.end());
            }
        } catch (const cosigner_exception& e) {
            resp_op = "ERR";
            std::string msg = std::string("COSIGNER_ERR:") + std::to_string(static_cast<int>(e.error_code())) + ":" + e.what();
            resp_buf.assign(msg.begin(), msg.end());
        } catch (const std::exception& e) {
            resp_op = "ERR";
            std::string msg = std::string("STD_ERR:") + e.what();
            resp_buf.assign(msg.begin(), msg.end());
        }
    };

    while (!stop_requested) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(listen_fd, &rfds);
        timeval tv{0, 200000};
        int sr = ::select(listen_fd + 1, &rfds, nullptr, nullptr, &tv);
        if (sr <= 0) continue;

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
                if (!br_mpc::recv_auth_frame(cfd, auth_key, seq, op, req_buf)) {
                    break;
                }
                br_mpc::reset_rpc_cpu_counters();
                int64_t c0 = br_mpc::now_thread_cpu_ns();
                handle_op(op, req_buf, resp_op, resp_buf);
                int64_t op_cpu = br_mpc::now_thread_cpu_ns() - c0;
                auto cpu_bd = br_mpc::get_rpc_cpu_counters();
                cpu_bd.handler_cpu_ns = op_cpu;
                if (!br_mpc::send_auth_frame(cfd, auth_key, seq, resp_op, resp_buf, nullptr, cpu_bd)) {
                    break;
                }
                if (op == "SHUTDOWN") break;
            }
            ::close(cfd);
        }).detach();
    }

    ::close(listen_fd);
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    return 0;
}

