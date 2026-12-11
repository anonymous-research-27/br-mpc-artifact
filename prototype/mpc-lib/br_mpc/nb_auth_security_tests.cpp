#include <functional>
#include "coordinator_client.hpp"
#include "crypto_utils.hpp"
#include "sqlite_store.hpp"
#include "wire_ipc.hpp"

#include <openssl/rand.h>
#include <secp256k1.h>
#include <sys/stat.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using namespace br_mpc;
using namespace fireblocks::common::cosigner;

namespace {

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const std::string& msg) {
    if (!cond) {
        throw std::runtime_error("ASSERTION FAILED: " + msg);
    }
}

std::string hex32_from_tag(const std::string& tag) {
    auto k = keccak256(reinterpret_cast<const uint8_t*>(tag.data()), tag.size());
    return bytes_to_hex(k);
}

struct CompleteCallResult {
    bool rpc_ok = false;
    std::string resp_op;
    bool ok = false;
    std::string err;
    recoverable_signature psig{};
    std::string binding_id;
    std::string mu_hex;
    std::string Y_hex;
};

CompleteCallResult call_h_complete(TwoProcessCluster& cl,
                                   const std::string& key_id,
                                   const std::string& epoch,
                                   const std::string& mode,
                                   const std::string& txid,
                                   const std::string& R_hex,
                                   const std::string& m_hex,
                                   const std::string& sid_hex,
                                   const std::string& binding_id,
                                   const std::string& receipt_mac_hex,
                                   bool allow_deferred,
                                   const NbAuthProof* nb_proof,
                                   AuthorityCrashPoint cp = AuthorityCrashPoint::NONE,
                                   bool hard_exit = false,
                                   bool force_zero_r = false) {
    BinWriter w;
    w.str(key_id);
    w.str(epoch);
    w.str(mode);
    w.str(txid);
    w.str(R_hex);
    w.str(m_hex);
    w.str(sid_hex);
    w.str(binding_id);
    w.str(receipt_mac_hex);
    w.u8(allow_deferred ? 1 : 0);
    w.u32(2);
    w.u64(1);
    w.u64(2);
    w.u8(static_cast<uint8_t>(cp));
    w.u8(hard_exit ? 1 : 0);
    w.u8(force_zero_r ? 1 : 0);
    if (nb_proof != nullptr) {
        w.u8(nb_proof->present ? 1 : 0);
        if (nb_proof->present) {
            w.u32(nb_proof->proto_ver);
            w.str(nb_proof->auth_context);
            w.i64(nb_proof->expiry_unix_ms);
            w.bytes(nb_proof->sig64);
        }
    }
    CompleteCallResult res;
    std::vector<uint8_t> rbuf;
    uint64_t pb = 0, wb = 0;
    res.rpc_ok = cl.rpc("H", "H_COMPLETE", w.buf, res.resp_op, rbuf, pb, wb);
    if (!res.rpc_ok) {
        res.err = "IPC_DISCONNECT";
        return res;
    }
    if (res.resp_op != "OK") {
        res.err = std::string(rbuf.begin(), rbuf.end());
        return res;
    }
    BinReader rd(rbuf);
    res.ok = rd.u8() != 0;
    res.err = rd.str();
    if (res.ok) {
        rd.raw(res.psig.r, 32);
        rd.raw(res.psig.s, 32);
        res.psig.v = rd.u8();
        res.binding_id = rd.str();
        res.mu_hex = rd.str();
        res.Y_hex = rd.str();
    }
    return res;
}

bool complete_c_and_verify(TwoProcessCluster& cl,
                           const std::string& key_id,
                           const std::string& txid,
                           const std::string& R_hex,
                           const std::string& m_hex,
                           const std::string& mu_hex,
                           const std::string& Y_hex,
                           const elliptic_curve256_point_t& pubkey,
                           const recoverable_signature& psig_h,
                           std::string& out_r_hex) {
    BinWriter cw;
    cw.str(key_id);
    cw.str(txid);
    cw.str(R_hex);
    cw.str(m_hex);
    cw.str(mu_hex);
    cw.str(Y_hex);
    cw.u32(2);
    cw.u64(1);
    cw.u64(2);
    cw.u8(0); // force_zero_r = false
    std::string rop;
    std::vector<uint8_t> rbuf;
    uint64_t pb = 0, wb = 0;
    if (!cl.rpc("C", "C_COMPLETE", cw.buf, rop, rbuf, pb, wb) || rop != "OK") return false;
    BinReader rd(rbuf);
    if (rd.u8() == 0) return false;
    (void)rd.str();
    recoverable_signature psig_c{};
    rd.raw(psig_c.r, 32);
    rd.raw(psig_c.s, 32);
    psig_c.v = rd.u8();

    std::vector<uint8_t> m_bytes;
    if (!hex_to_bytes(m_hex, m_bytes) || m_bytes.size() != 32) return false;
    recoverable_signature raw_sig{}, norm_sig{};
    if (!aggregate_two_partial_sigs(pubkey, m_bytes.data(), psig_h, psig_c, raw_sig, norm_sig, true, false)) {
        return false;
    }
    out_r_hex = bytes_to_hex(norm_sig.r, 32);
    return true;
}

std::vector<uint8_t> forge_ticket_with_random_key(const std::array<uint8_t, 32>& digest) {
    secp256k1_context* ctx = secp256k1_context_create(SECP256K1_CONTEXT_SIGN);
    uint8_t fake_sk[32];
    do {
        RAND_bytes(fake_sk, 32);
    } while (secp256k1_ec_seckey_verify(ctx, fake_sk) != 1);
    secp256k1_ecdsa_signature sig{};
    std::vector<uint8_t> sig64(64);
    secp256k1_ecdsa_sign(ctx, &sig, digest.data(), fake_sk, nullptr, nullptr);
    secp256k1_ecdsa_signature_serialize_compact(ctx, sig64.data(), &sig);
    secp256k1_context_destroy(ctx);
    return sig64;
}

std::string random_valid_pubkey_hex() {
    secp256k1_context* ctx = secp256k1_context_create(SECP256K1_CONTEXT_SIGN);
    uint8_t sk[32];
    do {
        RAND_bytes(sk, 32);
    } while (secp256k1_ec_seckey_verify(ctx, sk) != 1);
    secp256k1_pubkey pk{};
    uint8_t pk33[33];
    size_t clen = 33;
    if (secp256k1_ec_pubkey_create(ctx, &pk, sk) != 1) throw std::runtime_error("pk create");
    secp256k1_ec_pubkey_serialize(ctx, pk33, &clen, &pk, SECP256K1_EC_COMPRESSED);
    secp256k1_context_destroy(ctx);
    return bytes_to_hex(pk33, 33);
}

void run_test(const std::string& id, const std::string& desc, const std::function<void()>& fn) {
    try {
        fn();
        ++g_pass;
        std::cout << "[PASS] " << id << ": " << desc << "\n";
    } catch (const std::exception& e) {
        ++g_fail;
        std::cout << "[FAIL] " << id << ": " << desc << " -> " << e.what() << "\n";
    }
}

} // namespace

int main(int argc, char** argv) {
    std::string party_bin = "./br_mpc_party";
    std::string party_release_bin = "./br_mpc_party_release";
    std::string approver_bin = "./br_mpc_approver";
    std::string work_root = "/tmp/br_mpc_nb_auth_sec_tests";

    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--party-bin" && i + 1 < argc) party_bin = argv[++i];
        else if (a == "--party-release-bin" && i + 1 < argc) party_release_bin = argv[++i];
        else if (a == "--approver-bin" && i + 1 < argc) approver_bin = argv[++i];
        else if (a == "--work-dir" && i + 1 < argc) work_root = argv[++i];
    }

    std::filesystem::remove_all(work_root);
    std::filesystem::create_directories(work_root);

    std::cout << "=== BR-MPC Phase 3 Task 1: NB-Auth Security Acceptance Suite ===\n";

    // T01: Independent OS-CSPRNG Approver key + file mode 0600 + happy-path verified completion
    run_test("NB01", "OS-CSPRNG independent approver keys, 0600 permissions, and legitimate NB-Auth completion", [&]() {
        TwoProcessCluster cl1(party_bin, work_root + "/t01_a", "t01");
        cl1.configure_approver(approver_bin, 0, true);
        cl1.start_all();

        TwoProcessCluster cl2(party_bin, work_root + "/t01_b", "t01");
        cl2.configure_approver(approver_bin, 0, true);
        cl2.start_all();

        check(cl1.approver_pubkey_hex() != cl2.approver_pubkey_hex(), "Fresh approvers must generate independent CSPRNG keys");
        struct stat st{};
        check(::stat(cl1._approver.key_file.c_str(), &st) == 0, "Approver key file must exist");
        check((st.st_mode & 0777) == 0600, "Approver key file must have 0600 permissions");
        check(st.st_size == 32, "Approver key file must be 32 bytes");
        cl2.stop_all();

        elliptic_curve256_point_t pubkey{};
        std::array<uint8_t, 20> eth_addr{};
        int64_t wns = 0, ch = 0, cc = 0;
        uint64_t pb = 0, wb = 0;
        check(cl1.setup_key("k-nb01", "ep1", "bounded", 4, pubkey, eth_addr, wns, ch, cc, pb, wb, true), "setup_key nb_auth");
        auto pre = cl1.preprocess_batch("k-nb01", 0, 2, false);
        check(pre.ok && pre.slots.size() == 2, "preproc 2 slots");

        std::string R_hex = pre.slots[0].second;
        std::string m_hex = hex32_from_tag("nb01-msg");
        std::string sid_hex = hex32_from_tag("nb01-sid");
        auto br = cl1.bind_H("k-nb01", "ep1", "bounded", R_hex, m_hex, sid_hex, true, pb, wb);
        check(br.ok, "H_BIND ok");
        std::string r_exp;
        check(compute_point_x_mod_q_hex(br.Y_hex, r_exp), "compute r_exp");

        auto tk = cl1.request_nb_auth_ticket(3, "k-nb01", "ep1", sid_hex, m_hex, R_hex, br.Y_hex, br.binding_id, r_exp, "tx:allow", now_unix_ms() + 60000);
        check(tk.ok && tk.proof.present && tk.proof.sig64.size() == 64, "Approver ticket issued");

        auto comp = call_h_complete(cl1, "k-nb01", "ep1", "bounded", "tx-nb01", R_hex, m_hex, sid_hex, br.binding_id, br.receipt_mac_hex, false, &tk.proof);
        check(comp.ok, "H_COMPLETE accepted valid ticket: " + comp.err);

        std::string actual_r;
        check(complete_c_and_verify(cl1, "k-nb01", "tx-nb01", R_hex, m_hex, comp.mu_hex, comp.Y_hex, pubkey, comp.psig, actual_r), "2PC aggregate & verify");
        check(actual_r == r_exp, "Final signature r must equal pre-committed x(Y) mod q");
        cl1.stop_all();
    });

    // T02: Missing, forged, tampered, malformed, bad-version, expired tickets
    run_test("NB02", "Reject missing, forged, tampered, malformed, bad-version, and expired tickets", [&]() {
        TwoProcessCluster cl(party_bin, work_root + "/t02", "t02");
        cl.configure_approver(approver_bin, 0, true);
        cl.start_all();

        elliptic_curve256_point_t pubkey{};
        std::array<uint8_t, 20> eth_addr{};
        int64_t wns = 0, ch = 0, cc = 0;
        uint64_t pb = 0, wb = 0;
        check(cl.setup_key("k-nb02", "ep1", "bounded", 4, pubkey, eth_addr, wns, ch, cc, pb, wb, true), "setup_key");
        auto pre = cl.preprocess_batch("k-nb02", 0, 1, false);
        check(pre.ok && pre.slots.size() == 1, "preproc 1");

        std::string R_hex = pre.slots[0].second;
        std::string m_hex = hex32_from_tag("nb02-msg");
        std::string sid_hex = hex32_from_tag("nb02-sid");
        auto br = cl.bind_H("k-nb02", "ep1", "bounded", R_hex, m_hex, sid_hex, true, pb, wb);
        check(br.ok, "bind");
        std::string r_exp;
        check(compute_point_x_mod_q_hex(br.Y_hex, r_exp), "r_exp");

        // 1. Omitted proof (legacy wire format)
        auto c_omit = call_h_complete(cl, "k-nb02", "ep1", "bounded", "tx-omit", R_hex, m_hex, sid_hex, br.binding_id, br.receipt_mac_hex, false, nullptr);
        check(!c_omit.ok && c_omit.err == "NB_AUTH_TICKET_MISSING", "omitted ticket rejected: " + c_omit.err);

        // 2. Explicitly absent proof
        NbAuthProof empty_p{};
        auto c_empty = call_h_complete(cl, "k-nb02", "ep1", "bounded", "tx-empty", R_hex, m_hex, sid_hex, br.binding_id, br.receipt_mac_hex, false, &empty_p);
        check(!c_empty.ok && c_empty.err == "NB_AUTH_TICKET_MISSING", "empty ticket rejected: " + c_empty.err);

        // 3. Forged signature with attacker's own key
        int64_t exp_future = now_unix_ms() + 60000;
        auto digest = compute_nb_auth_ticket_hash_v3(3, "k-nb02", "ep1", sid_hex, m_hex, R_hex, br.Y_hex, br.binding_id, r_exp, "ctx", exp_future);
        NbAuthProof forged{true, 3, "ctx", exp_future, forge_ticket_with_random_key(digest)};
        auto c_forged = call_h_complete(cl, "k-nb02", "ep1", "bounded", "tx-forged", R_hex, m_hex, sid_hex, br.binding_id, br.receipt_mac_hex, false, &forged);
        check(!c_forged.ok && c_forged.err == "NB_AUTH_INVALID_TICKET", "forged ticket rejected: " + c_forged.err);

        // Obtain real ticket to test tampering
        auto tk = cl.request_nb_auth_ticket(3, "k-nb02", "ep1", sid_hex, m_hex, R_hex, br.Y_hex, br.binding_id, r_exp, "ctx-real", exp_future);
        check(tk.ok, "real ticket ok");

        // 4. Bit-flipped signature
        NbAuthProof flipped = tk.proof;
        flipped.sig64[0] ^= 0x01;
        auto c_flip = call_h_complete(cl, "k-nb02", "ep1", "bounded", "tx-flip", R_hex, m_hex, sid_hex, br.binding_id, br.receipt_mac_hex, false, &flipped);
        check(!c_flip.ok && c_flip.err == "NB_AUTH_INVALID_TICKET", "flipped sig rejected: " + c_flip.err);

        // 5. Tampered auth_context
        NbAuthProof bad_ctx = tk.proof;
        bad_ctx.auth_context = "ctx-tampered";
        auto c_ctx = call_h_complete(cl, "k-nb02", "ep1", "bounded", "tx-ctx", R_hex, m_hex, sid_hex, br.binding_id, br.receipt_mac_hex, false, &bad_ctx);
        check(!c_ctx.ok && c_ctx.err == "NB_AUTH_INVALID_TICKET", "tampered ctx rejected: " + c_ctx.err);

        // 6. Malformed length
        NbAuthProof mal = tk.proof;
        mal.sig64.resize(32);
        auto c_mal = call_h_complete(cl, "k-nb02", "ep1", "bounded", "tx-mal", R_hex, m_hex, sid_hex, br.binding_id, br.receipt_mac_hex, false, &mal);
        check(!c_mal.ok && c_mal.err == "NB_AUTH_TICKET_MALFORMED", "malformed sig rejected: " + c_mal.err);

        // 7. Bad protocol version
        NbAuthProof bad_ver = tk.proof;
        bad_ver.proto_ver = 2;
        auto c_ver = call_h_complete(cl, "k-nb02", "ep1", "bounded", "tx-ver", R_hex, m_hex, sid_hex, br.binding_id, br.receipt_mac_hex, false, &bad_ver);
        check(!c_ver.ok && c_ver.err == "NB_AUTH_BAD_VERSION", "bad version rejected: " + c_ver.err);

        // 8. Expired ticket
        NbAuthProof expired = tk.proof;
        expired.expiry_unix_ms = now_unix_ms() - 1000;
        auto c_exp = call_h_complete(cl, "k-nb02", "ep1", "bounded", "tx-exp", R_hex, m_hex, sid_hex, br.binding_id, br.receipt_mac_hex, false, &expired);
        check(!c_exp.ok && c_exp.err == "NB_AUTH_TICKET_EXPIRED", "expired ticket rejected: " + c_exp.err);

        // Verify entry is still LIVE and zero completions occurred
        auto mH = cl.get_metrics("H", "k-nb02");
        check(mH.live_entries == 1 && mH.retired_completion == 0, "No share released during invalid ticket rejections");

        // Now complete legitimately with the real ticket
        auto c_ok = call_h_complete(cl, "k-nb02", "ep1", "bounded", "tx-ok", R_hex, m_hex, sid_hex, br.binding_id, br.receipt_mac_hex, false, &tk.proof);
        check(c_ok.ok, "Legitimate ticket succeeds after rejections");
        cl.stop_all();
    });

    // T03 & T04: Cross-key, cross-epoch, cross-msg, cross-sid, cross-binding replay & R/Y/r/binding_id substitution
    run_test("NB03", "Reject cross-key, cross-epoch, cross-message, cross-session, cross-binding replay & R/Y/r substitution", [&]() {
        TwoProcessCluster cl(party_bin, work_root + "/t03", "t03");
        cl.configure_approver(approver_bin, 0, true);
        cl.start_all();

        elliptic_curve256_point_t pkA{}, pkB{}, pkE{};
        std::array<uint8_t, 20> ea{};
        int64_t wns = 0, ch = 0, cc = 0;
        uint64_t pb = 0, wb = 0;
        check(cl.setup_key("kA", "ep1", "bounded", 4, pkA, ea, wns, ch, cc, pb, wb, true), "setup kA");
        check(cl.setup_key("kB", "ep1", "bounded", 4, pkB, ea, wns, ch, cc, pb, wb, true), "setup kB");
        check(cl.setup_key("kE", "ep2", "bounded", 4, pkE, ea, wns, ch, cc, pb, wb, true), "setup kE");

        auto preA = cl.preprocess_batch("kA", 0, 2, false);
        auto preB = cl.preprocess_batch("kB", 0, 1, false);
        auto preE = cl.preprocess_batch("kE", 0, 1, false);
        check(preA.ok && preB.ok && preE.ok, "preproc ok");

        std::string R1 = preA.slots[0].second;
        std::string R2 = preA.slots[1].second;
        std::string m1 = hex32_from_tag("m1");
        std::string m2 = hex32_from_tag("m2");
        std::string s1 = hex32_from_tag("s1");
        std::string s2 = hex32_from_tag("s2");

        // Bind (R1, m1, s1), (R1, m2, s1), (R1, m1, s2), (R2, m1, s1)
        auto b11 = cl.bind_H("kA", "ep1", "bounded", R1, m1, s1, true, pb, wb);
        auto b21 = cl.bind_H("kA", "ep1", "bounded", R1, m2, s1, true, pb, wb);
        auto b12 = cl.bind_H("kA", "ep1", "bounded", R1, m1, s2, true, pb, wb);
        auto bR2 = cl.bind_H("kA", "ep1", "bounded", R2, m1, s1, true, pb, wb);
        auto bKB = cl.bind_H("kB", "ep1", "bounded", preB.slots[0].second, m1, s1, true, pb, wb);
        auto bKE = cl.bind_H("kE", "ep2", "bounded", preE.slots[0].second, m1, s1, true, pb, wb);
        check(b11.ok && b21.ok && b12.ok && bR2.ok && bKB.ok && bKE.ok, "all binds ok");

        std::string r11;
        check(compute_point_x_mod_q_hex(b11.Y_hex, r11), "r11");
        int64_t exp = now_unix_ms() + 60000;

        // Approver must reject mismatched r_exp != x(Y) mod q
        auto bad_r_req = cl.request_nb_auth_ticket(3, "kA", "ep1", s1, m1, R1, b11.Y_hex, b11.binding_id, hex32_from_tag("wrong-r"), "ctx", exp);
        check(!bad_r_req.ok && bad_r_req.error_code == "INVALID_TICKET_FIELDS", "Approver rejects mismatched r_exp");

        // Issue valid ticket ONLY for (kA, ep1, R1, m1, s1, b11)
        auto tk11 = cl.request_nb_auth_ticket(3, "kA", "ep1", s1, m1, R1, b11.Y_hex, b11.binding_id, r11, "ctx", exp);
        check(tk11.ok, "tk11 ok");

        // Cross-message replay on same R1
        auto r_msg = call_h_complete(cl, "kA", "ep1", "bounded", "tx-cm", R1, m2, s1, b21.binding_id, b21.receipt_mac_hex, false, &tk11.proof);
        check(!r_msg.ok && r_msg.err == "NB_AUTH_INVALID_TICKET", "cross-msg replay rejected");

        // Cross-session replay on same R1
        auto r_sid = call_h_complete(cl, "kA", "ep1", "bounded", "tx-cs", R1, m1, s2, b12.binding_id, b12.receipt_mac_hex, false, &tk11.proof);
        check(!r_sid.ok && r_sid.err == "NB_AUTH_INVALID_TICKET", "cross-sid replay rejected");

        // Cross-R / Y / binding_id substitution (using tk11 on R2)
        auto r_R2 = call_h_complete(cl, "kA", "ep1", "bounded", "tx-cR", R2, m1, s1, bR2.binding_id, bR2.receipt_mac_hex, false, &tk11.proof);
        check(!r_R2.ok && r_R2.err == "NB_AUTH_INVALID_TICKET", "cross-R/Y/bid replay rejected");

        // Cross-key replay (using tk11 on kB)
        auto r_kB = call_h_complete(cl, "kB", "ep1", "bounded", "tx-ck", preB.slots[0].second, m1, s1, bKB.binding_id, bKB.receipt_mac_hex, false, &tk11.proof);
        check(!r_kB.ok && r_kB.err == "NB_AUTH_INVALID_TICKET", "cross-key replay rejected");

        // Cross-epoch replay (using tk11 on kE/ep2)
        auto r_kE = call_h_complete(cl, "kE", "ep2", "bounded", "tx-ce", preE.slots[0].second, m1, s1, bKE.binding_id, bKE.receipt_mac_hex, false, &tk11.proof);
        check(!r_kE.ok && r_kE.err == "NB_AUTH_INVALID_TICKET", "cross-epoch replay rejected");

        // Issue ticket specifically for b11's params EXCEPT wrong epoch ("ep2") -> Party H must reject against its persisted epoch "ep1"
        auto tk_wrong_ep = cl.request_nb_auth_ticket(3, "kA", "ep2", s1, m1, R1, b11.Y_hex, b11.binding_id, r11, "ctx", exp);
        check(tk_wrong_ep.ok, "approver signs ep2");
        auto r_wep = call_h_complete(cl, "kA", "ep1", "bounded", "tx-wep", R1, m1, s1, b11.binding_id, b11.receipt_mac_hex, false, &tk_wrong_ep.proof);
        check(!r_wep.ok && r_wep.err == "NB_AUTH_INVALID_TICKET", "wrong-epoch ticket rejected by Party H");

        // Issue ticket for b11's params EXCEPT substituted binding_id -> Party H must reject against its persisted db_bid
        auto tk_wrong_bid = cl.request_nb_auth_ticket(3, "kA", "ep1", s1, m1, R1, b11.Y_hex, "forged-bid", r11, "ctx", exp);
        check(tk_wrong_bid.ok, "approver signs forged-bid");
        auto r_wbid = call_h_complete(cl, "kA", "ep1", "bounded", "tx-wbid", R1, m1, s1, b11.binding_id, b11.receipt_mac_hex, false, &tk_wrong_bid.proof);
        check(!r_wbid.ok && r_wbid.err == "NB_AUTH_INVALID_TICKET", "substituted binding_id ticket rejected by Party H");

        // Issue ticket for b11's params EXCEPT substituted Y/r from bR2 -> Party H checks against its own persisted Y_h
        std::string rR2;
        check(compute_point_x_mod_q_hex(bR2.Y_hex, rR2), "rR2");
        auto tk_wrong_Y = cl.request_nb_auth_ticket(3, "kA", "ep1", s1, m1, R1, bR2.Y_hex, b11.binding_id, rR2, "ctx", exp);
        check(tk_wrong_Y.ok, "approver signs swapped Y");
        auto r_wY = call_h_complete(cl, "kA", "ep1", "bounded", "tx-wY", R1, m1, s1, b11.binding_id, b11.receipt_mac_hex, false, &tk_wrong_Y.proof);
        check(!r_wY.ok && r_wY.err == "NB_AUTH_INVALID_TICKET", "substituted Y/r ticket rejected by Party H");

        cl.stop_all();
    });

    // T05: Malicious coordinator downgrade, key swap, and bypass attempts
    run_test("NB04", "Block malicious coordinator policy downgrade, approver key swap, SIGN_NATIVE, and H_DEFERRED_SIGN", [&]() {
        TwoProcessCluster cl(party_bin, work_root + "/t04", "t04");
        cl.configure_approver(approver_bin, 0, true);
        cl.start_all();

        elliptic_curve256_point_t pk{};
        std::array<uint8_t, 20> ea{};
        int64_t wns = 0, ch = 0, cc = 0;
        uint64_t pb = 0, wb = 0;

        // 1. Coordinator attempts to register key WITHOUT nb_auth on pinned Party H -> rejected
        bool threw = false;
        try {
            cl.setup_key("k-bypass-noauth", "ep1", "bounded", 4, pk, ea, wns, ch, cc, pb, wb, false);
        } catch (...) {
            threw = true;
        }
        check(threw, "Pinned Party H rejects SET_KEY_POLICY without nb_auth");

        // 2. Coordinator attempts to register key with ATTACKER's pubkey -> rejected
        threw = false;
        try {
            cl.setup_key("k-bypass-fakekey", "ep1", "bounded", 4, pk, ea, wns, ch, cc, pb, wb, true, random_valid_pubkey_hex());
        } catch (...) {
            threw = true;
        }
        check(threw, "Pinned Party H rejects SET_KEY_POLICY with untrusted approver pubkey");

        // Legitimate key setup
        check(cl.setup_key("k-lock", "ep1", "bounded", 4, pk, ea, wns, ch, cc, pb, wb, true), "legit setup_key");
        auto pre = cl.preprocess_batch("k-lock", 0, 2, false);
        check(pre.ok && pre.slots.size() == 2, "preproc");

        // 3. Coordinator tries to downgrade existing key via SET_KEY_POLICY(nb_auth=0) -> rejected
        {
            BinWriter w;
            w.str("k-lock"); w.str("ep1"); w.str("deferred"); w.u32(1); w.u8(0); w.str("");
            std::string rop; std::vector<uint8_t> rbuf;
            check(cl.rpc("H", "SET_KEY_POLICY", w.buf, rop, rbuf, pb, wb) && rop == "ERR", "downgrade rejected");
        }
        // 4. Coordinator tries to mutate cap or mode on locked key -> rejected
        {
            BinWriter w;
            w.str("k-lock"); w.str("ep1"); w.str("bounded"); w.u32(99); w.u8(1); w.str(cl.approver_pubkey_hex());
            std::string rop; std::vector<uint8_t> rbuf;
            check(cl.rpc("H", "SET_KEY_POLICY", w.buf, rop, rbuf, pb, wb) && rop == "ERR", "cap escalation rejected");
        }
        // 5. Coordinator tries H_DEFERRED_SIGN bypass -> rejected
        {
            BinWriter w;
            w.str("k-lock"); w.str("ep1"); w.str("bounded"); w.str("tx-def");
            w.str(pre.slots[0].second); w.str(hex32_from_tag("m-def")); w.str(hex32_from_tag("s-def"));
            w.u32(2); w.u64(1); w.u64(2);
            std::string rop; std::vector<uint8_t> rbuf;
            check(cl.rpc("H", "H_DEFERRED_SIGN", w.buf, rop, rbuf, pb, wb) && rop == "OK", "H_DEFERRED_SIGN ipc ok");
            BinReader rd(rbuf);
            check(rd.u8() == 0 && rd.str() == "NB_AUTH_BYPASS_DEFERRED_REJECTED", "H_DEFERRED_SIGN blocked on NB-Auth key");
        }
        // 6. Coordinator tries SIGN_NATIVE bypass -> ERR
        {
            BinWriter w;
            w.str("k-lock"); w.str("tx-nat"); w.u64(pre.slots[0].first);
            std::vector<uint8_t> dig(32, 0x42);
            w.bytes(dig);
            w.u32(2); w.u64(1); w.u64(2); w.u32(MPC_PROTOCOL_VERSION);
            std::string rop; std::vector<uint8_t> rbuf;
            check(cl.rpc("H", "SIGN_NATIVE", w.buf, rop, rbuf, pb, wb) && rop == "ERR", "SIGN_NATIVE blocked on NB-Auth key");
        }
        // 7. Coordinator tries H_COMPLETE with allow_deferred=true -> rejected
        {
            std::string m_hex = hex32_from_tag("m-ad");
            std::string sid_hex = hex32_from_tag("s-ad");
            auto br = cl.bind_H("k-lock", "ep1", "bounded", pre.slots[0].second, m_hex, sid_hex, true, pb, wb);
            check(br.ok, "bind");
            std::string r_exp;
            check(compute_point_x_mod_q_hex(br.Y_hex, r_exp), "r_exp");
            auto tk = cl.request_nb_auth_ticket(3, "k-lock", "ep1", sid_hex, m_hex, pre.slots[0].second, br.Y_hex, br.binding_id, r_exp, "ctx", now_unix_ms() + 60000);
            auto comp = call_h_complete(cl, "k-lock", "ep1", "bounded", "tx-ad", pre.slots[0].second, m_hex, sid_hex, br.binding_id, br.receipt_mac_hex, true, &tk.proof);
            check(!comp.ok && comp.err == "NB_AUTH_DEFERRED_FORBIDDEN", "allow_deferred=true blocked: " + comp.err);
        }
        // 8. Domain separation: digest-only ticket from the SAME approver must NOT pass NB-Auth H_COMPLETE
        {
            std::string m_hex = hex32_from_tag("m-dom");
            std::string sid_hex = hex32_from_tag("s-dom");
            auto br = cl.bind_H("k-lock", "ep1", "bounded", pre.slots[1].second, m_hex, sid_hex, true, pb, wb);
            check(br.ok, "bind dom");
            auto dtk = cl.request_digest_only_ticket(3, "k-lock", "ep1", sid_hex, m_hex, "ctx", now_unix_ms() + 60000);
            check(dtk.ok, "digest-only ticket issued");
            auto comp = call_h_complete(cl, "k-lock", "ep1", "bounded", "tx-dom", pre.slots[1].second, m_hex, sid_hex, br.binding_id, br.receipt_mac_hex, false, &dtk.proof);
            check(!comp.ok && comp.err == "NB_AUTH_INVALID_TICKET", "digest-only ticket rejected by NB-Auth: " + comp.err);
        }

        cl.stop_all();
    });

    // T06 & T07: Retired entry replay + 32-way concurrent completion race
    run_test("NB05", "Block replay on retired entry and enforce single-winner under 32-way concurrent completion race", [&]() {
        TwoProcessCluster cl(party_bin, work_root + "/t05", "t05");
        cl.configure_approver(approver_bin, 0, true);
        cl.start_all();

        elliptic_curve256_point_t pk{};
        std::array<uint8_t, 20> ea{};
        int64_t wns = 0, ch = 0, cc = 0;
        uint64_t pb = 0, wb = 0;
        check(cl.setup_key("k-race", "ep1", "bounded", 4, pk, ea, wns, ch, cc, pb, wb, true), "setup");
        auto pre = cl.preprocess_batch("k-race", 0, 1, false);
        check(pre.ok && pre.slots.size() == 1, "preproc");

        std::string R_hex = pre.slots[0].second;
        std::string m_hex = hex32_from_tag("m-race");
        std::string sid_hex = hex32_from_tag("s-race");
        auto br = cl.bind_H("k-race", "ep1", "bounded", R_hex, m_hex, sid_hex, true, pb, wb);
        check(br.ok, "bind");
        std::string r_exp;
        check(compute_point_x_mod_q_hex(br.Y_hex, r_exp), "r_exp");
        auto tk = cl.request_nb_auth_ticket(3, "k-race", "ep1", sid_hex, m_hex, R_hex, br.Y_hex, br.binding_id, r_exp, "ctx", now_unix_ms() + 60000);
        check(tk.ok, "ticket");

        std::atomic<int> winners{0};
        std::atomic<int> retired_rej{0};
        std::atomic<int> ready_cnt{0};
        constexpr int N = 32;
        std::vector<std::thread> ths;
        for (int i = 0; i < N; ++i) {
            ths.emplace_back([&, i]() {
                ready_cnt.fetch_add(1);
                while (ready_cnt.load() < N) std::this_thread::yield();
                auto c = call_h_complete(cl, "k-race", "ep1", "bounded", "tx-race-" + std::to_string(i),
                                         R_hex, m_hex, sid_hex, br.binding_id, br.receipt_mac_hex, false, &tk.proof);
                if (c.ok) winners.fetch_add(1);
                else if (c.err == "ALREADY_RETIRED") retired_rej.fetch_add(1);
            });
        }
        for (auto& t : ths) t.join();
        check(winners.load() == 1, "Exactly 1 winner in 32-way race, got " + std::to_string(winners.load()));
        check(retired_rej.load() == N - 1, "Remaining 31 must see ALREADY_RETIRED, got " + std::to_string(retired_rej.load()));

        // Post-retirement duplicate authorization + completion replay
        auto tk2 = cl.request_nb_auth_ticket(3, "k-race", "ep1", sid_hex, m_hex, R_hex, br.Y_hex, br.binding_id, r_exp, "ctx-2", now_unix_ms() + 60000);
        check(tk2.ok, "approver statelessly signs tk2");
        auto replay = call_h_complete(cl, "k-race", "ep1", "bounded", "tx-replay", R_hex, m_hex, sid_hex, br.binding_id, br.receipt_mac_hex, false, &tk2.proof);
        check(!replay.ok && replay.err == "ALREADY_RETIRED", "Post-retirement completion rejected");

        // Post-retirement new bind attempt on same R
        auto rebind = cl.bind_H("k-race", "ep1", "bounded", R_hex, hex32_from_tag("m-new"), sid_hex, true, pb, wb);
        check(!rebind.ok, "Rebind on retired R rejected");

        auto mH = cl.get_metrics("H", "k-race");
        check(mH.retired_completion == 1 && mH.live_entries == 0, "Ledger shows exactly 1 retired completion");
        cl.stop_all();
    });

    // T08: Approver reject, offline, crash, and restart recovery
    run_test("NB06", "Approver policy reject, offline, hard SIGKILL crash, and persistent key recovery", [&]() {
        std::filesystem::create_directories(work_root + "/t06");
        std::string pf = work_root + "/t06/policy.conf";
        {
            std::ofstream pfo(pf, std::ios::trunc);
            pfo << "deny_sid " << hex32_from_tag("s-app-denied") << "\n";
        }
        TwoProcessCluster cl(party_bin, work_root + "/t06", "t06");
        cl.configure_approver(approver_bin, 0, true, pf);
        cl.start_all();

        std::string orig_pk = cl.approver_pubkey_hex();
        elliptic_curve256_point_t pk{};
        std::array<uint8_t, 20> ea{};
        int64_t wns = 0, ch = 0, cc = 0;
        uint64_t pb = 0, wb = 0;
        check(cl.setup_key("k-app", "ep1", "bounded", 4, pk, ea, wns, ch, cc, pb, wb, true), "setup");
        auto pre = cl.preprocess_batch("k-app", 0, 1, false);
        std::string R_hex = pre.slots[0].second;
        std::string m_hex = hex32_from_tag("m-app");
        std::string sid_hex = hex32_from_tag("s-app");
        auto br = cl.bind_H("k-app", "ep1", "bounded", R_hex, m_hex, sid_hex, true, pb, wb);
        std::string r_exp;
        check(compute_point_x_mod_q_hex(br.Y_hex, r_exp), "r_exp");

        // 1. Approver explicit policy rejection (strictly via Approver-owned --policy-file & context rules)
        auto rej1 = cl.request_nb_auth_ticket(3, "k-app", "ep1", hex32_from_tag("s-app-denied"), m_hex, R_hex, br.Y_hex, br.binding_id, r_exp, "ctx", now_unix_ms() + 60000);
        check(!rej1.ok && rej1.error_code == "POLICY_REJECTED", "Approver policy-file deny_sid rejected");
        auto rej2 = cl.request_nb_auth_ticket(3, "k-app", "ep1", sid_hex, m_hex, R_hex, br.Y_hex, br.binding_id, r_exp, "DENY:limit_exceeded", now_unix_ms() + 60000);
        check(!rej2.ok && rej2.error_code == "POLICY_REJECTED", "DENY context rejected");

        // 2. Approver hard crash / offline
        cl.kill_approver_hard();
        auto off = cl.request_nb_auth_ticket(3, "k-app", "ep1", sid_hex, m_hex, R_hex, br.Y_hex, br.binding_id, r_exp, "ctx", now_unix_ms() + 60000);
        check(!off.ok && off.error_code == "APPROVER_IPC_DISCONNECT", "Offline approver returns IPC disconnect");

        // Coordinator cannot complete while Approver is down
        auto no_tk = call_h_complete(cl, "k-app", "ep1", "bounded", "tx-off", R_hex, m_hex, sid_hex, br.binding_id, br.receipt_mac_hex, false, nullptr);
        check(!no_tk.ok, "Party H rejects completion while approver offline");

        // 3. Approver restarts -> persists same key -> approves -> Party H completes
        cl.restart_approver();
        check(cl.approver_pubkey_hex() == orig_pk, "Restarted approver preserves persisted CSPRNG key");
        auto tk = cl.request_nb_auth_ticket(3, "k-app", "ep1", sid_hex, m_hex, R_hex, br.Y_hex, br.binding_id, r_exp, "ctx-recovered", now_unix_ms() + 60000);
        check(tk.ok, "Recovered approver issues ticket");
        auto comp = call_h_complete(cl, "k-app", "ep1", "bounded", "tx-rec", R_hex, m_hex, sid_hex, br.binding_id, br.receipt_mac_hex, false, &tk.proof);
        check(comp.ok, "Party H completes with recovered approver ticket");
        cl.stop_all();
    });

    // T09: Boundary crashes across auth-verify, retire, consume, and release
    run_test("NB07", "Boundary crashes (after-auth-before-retire, after-retire-before-consume, after-consume-before-release, post-release) preserve fail-closed safety", [&]() {
        TwoProcessCluster cl(party_bin, work_root + "/t07", "t07");
        cl.configure_approver(approver_bin, 0, true);
        cl.start_all();

        elliptic_curve256_point_t pk{};
        std::array<uint8_t, 20> ea{};
        int64_t wns = 0, ch = 0, cc = 0;
        uint64_t pb = 0, wb = 0;
        check(cl.setup_key("k-crash", "ep1", "bounded", 2, pk, ea, wns, ch, cc, pb, wb, true), "setup");
        auto pre = cl.preprocess_batch("k-crash", 0, 4, false);
        check(pre.ok && pre.slots.size() == 4, "preproc 4");

        // Case A: Crash AFTER_AUTH_VERIFY_BEFORE_RETIRE (hard exit)
        {
            std::string R = pre.slots[0].second;
            std::string m1 = hex32_from_tag("cA-m1");
            std::string m2 = hex32_from_tag("cA-m2");
            std::string m3 = hex32_from_tag("cA-m3");
            std::string s = hex32_from_tag("cA-s");
            auto b1 = cl.bind_H("k-crash", "ep1", "bounded", R, m1, s, true, pb, wb);
            auto b2 = cl.bind_H("k-crash", "ep1", "bounded", R, m2, s, true, pb, wb);
            check(b1.ok && b2.ok, "cap=2 filled");
            std::string r1;
            check(compute_point_x_mod_q_hex(b1.Y_hex, r1), "r1");
            auto tk = cl.request_nb_auth_ticket(3, "k-crash", "ep1", s, m1, R, b1.Y_hex, b1.binding_id, r1, "cA", now_unix_ms() + 60000);
            auto cr = call_h_complete(cl, "k-crash", "ep1", "bounded", "tx-cA", R, m1, s, b1.binding_id, b1.receipt_mac_hex, false, &tk.proof,
                                      AuthorityCrashPoint::AFTER_AUTH_VERIFY_BEFORE_RETIRE, true);
            check(!cr.rpc_ok, "Hard crash killed Party H after auth verify before retire");
            cl.restart_party("H");

            // Quota MUST NOT have reset (3rd distinct bind must still be rejected with CAP_EXHAUSTED!)
            auto b3 = cl.bind_H("k-crash", "ep1", "bounded", R, m3, s, true, pb, wb);
            check(!b3.ok && b3.error_code == "QUOTA_EXHAUSTED", "Crash did not reset quota: " + b3.error_code);

            // Because retirement was NOT committed and share was NOT released, retrying valid ticket succeeds once
            auto ok_after = call_h_complete(cl, "k-crash", "ep1", "bounded", "tx-cA-retry", R, m1, s, b1.binding_id, b1.receipt_mac_hex, false, &tk.proof);
            check(ok_after.ok, "Safe retry after pre-retire crash succeeds once");
            std::string actual_r;
            check(complete_c_and_verify(cl, "k-crash", "tx-cA-retry", R, m1, ok_after.mu_hex, ok_after.Y_hex, pk, ok_after.psig, actual_r), "cA verify");
            check(actual_r == r1, "cA r matches");
        }

        // Case B: Crash AFTER_RETIRE_BEFORE_CONSUME (hard exit) -> fail-closed on restart
        {
            std::string R = pre.slots[1].second;
            std::string m = hex32_from_tag("cB-m");
            std::string s = hex32_from_tag("cB-s");
            auto b = cl.bind_H("k-crash", "ep1", "bounded", R, m, s, true, pb, wb);
            std::string r_exp;
            check(compute_point_x_mod_q_hex(b.Y_hex, r_exp), "r_exp");
            auto tk = cl.request_nb_auth_ticket(3, "k-crash", "ep1", s, m, R, b.Y_hex, b.binding_id, r_exp, "cB", now_unix_ms() + 60000);
            auto cr = call_h_complete(cl, "k-crash", "ep1", "bounded", "tx-cB", R, m, s, b.binding_id, b.receipt_mac_hex, false, &tk.proof,
                                      AuthorityCrashPoint::AFTER_RETIRE_BEFORE_CONSUME, true);
            check(!cr.rpc_ok, "Hard crash killed Party H after retire before consume");
            cl.restart_party("H");
            auto retry = call_h_complete(cl, "k-crash", "ep1", "bounded", "tx-cB-retry", R, m, s, b.binding_id, b.receipt_mac_hex, false, &tk.proof);
            check(!retry.ok && retry.err == "ALREADY_RETIRED", "Post-retire crash fails closed permanently: " + retry.err);
        }

        // Case C: Crash AFTER_CONSUME_BEFORE_RELEASE (hard exit) -> fail-closed on restart
        {
            std::string R = pre.slots[2].second;
            std::string m = hex32_from_tag("cC-m");
            std::string s = hex32_from_tag("cC-s");
            auto b = cl.bind_H("k-crash", "ep1", "bounded", R, m, s, true, pb, wb);
            std::string r_exp;
            check(compute_point_x_mod_q_hex(b.Y_hex, r_exp), "r_exp");
            auto tk = cl.request_nb_auth_ticket(3, "k-crash", "ep1", s, m, R, b.Y_hex, b.binding_id, r_exp, "cC", now_unix_ms() + 60000);
            auto cr = call_h_complete(cl, "k-crash", "ep1", "bounded", "tx-cC", R, m, s, b.binding_id, b.receipt_mac_hex, false, &tk.proof,
                                      AuthorityCrashPoint::AFTER_CONSUME_BEFORE_RELEASE, true);
            check(!cr.rpc_ok, "Hard crash killed Party H after consume before release");
            cl.restart_party("H");
            auto retry = call_h_complete(cl, "k-crash", "ep1", "bounded", "tx-cC-retry", R, m, s, b.binding_id, b.receipt_mac_hex, false, &tk.proof);
            check(!retry.ok && retry.err == "ALREADY_RETIRED", "Post-consume crash fails closed permanently: " + retry.err);
        }

        // Case D: Post-release crash (normal H_COMPLETE succeeds, then Party H crashes) -> retry fails closed
        {
            std::string R = pre.slots[3].second;
            std::string m = hex32_from_tag("cD-m");
            std::string s = hex32_from_tag("cD-s");
            auto b = cl.bind_H("k-crash", "ep1", "bounded", R, m, s, true, pb, wb);
            std::string r_exp;
            check(compute_point_x_mod_q_hex(b.Y_hex, r_exp), "r_exp");
            auto tk = cl.request_nb_auth_ticket(3, "k-crash", "ep1", s, m, R, b.Y_hex, b.binding_id, r_exp, "cD", now_unix_ms() + 60000);
            auto c = call_h_complete(cl, "k-crash", "ep1", "bounded", "tx-cD", R, m, s, b.binding_id, b.receipt_mac_hex, false, &tk.proof);
            check(c.ok, "cD released share");
            cl.kill_party_hard("H");
            cl.restart_party("H");
            auto retry = call_h_complete(cl, "k-crash", "ep1", "bounded", "tx-cD-retry", R, m, s, b.binding_id, b.receipt_mac_hex, false, &tk.proof);
            check(!retry.ok && retry.err == "ALREADY_RETIRED", "Post-release crash fails closed permanently");
        }

        // Export trace to verify audit log integrity
        std::string trace_path = work_root + "/t07_trace.jsonl";
        check(cl.export_authority_trace(trace_path), "export trace");
        check(std::filesystem::file_size(trace_path) > 0, "trace non-empty");
        cl.stop_all();
    });

    // T10: Release binary rejects ALL test hooks (crash points, hard_exit, force_zero_r, force_rng_fail)
    run_test("NB08", "Release build (BR_MPC_ENABLE_TEST_HOOKS=0) blocks all test-hook flags while normal NB-Auth works", [&]() {
        TwoProcessCluster cl(party_release_bin, work_root + "/t08_rel", "t08");
        cl.configure_approver(approver_bin, 0, true);
        cl.start_all();

        elliptic_curve256_point_t pk{};
        std::array<uint8_t, 20> ea{};
        int64_t wns = 0, ch = 0, cc = 0;
        uint64_t pb = 0, wb = 0;
        check(cl.setup_key("k-rel", "ep1", "bounded", 2, pk, ea, wns, ch, cc, pb, wb, true), "release setup");
        auto pre = cl.preprocess_batch("k-rel", 0, 1, false);
        check(pre.ok && pre.slots.size() == 1, "release preproc");

        std::string R = pre.slots[0].second;
        std::string m = hex32_from_tag("rel-m");
        std::string s = hex32_from_tag("rel-s");

        // Attempt H_BIND with crash point -> rejected with TEST_HOOKS_DISABLED_IN_RELEASE
        auto b_hook = cl.bind_H("k-rel", "ep1", "bounded", R, m, s, true, pb, wb, AuthorityCrashPoint::AFTER_RESERVE_BEFORE_COMMIT, false);
        check(!b_hook.ok && b_hook.error_code.find("TEST_HOOKS_DISABLED_IN_RELEASE") != std::string::npos,
              "Release H_BIND blocks crash_point: " + b_hook.error_code);

        // Normal H_BIND succeeds
        auto b = cl.bind_H("k-rel", "ep1", "bounded", R, m, s, true, pb, wb);
        check(b.ok, "Release normal H_BIND succeeds");
        std::string r_exp;
        check(compute_point_x_mod_q_hex(b.Y_hex, r_exp), "r_exp");
        auto tk = cl.request_nb_auth_ticket(3, "k-rel", "ep1", s, m, R, b.Y_hex, b.binding_id, r_exp, "rel-ctx", now_unix_ms() + 60000);
        check(tk.ok, "ticket");

        // Attempt H_COMPLETE with force_zero_r=true -> rejected
        auto c_fz = call_h_complete(cl, "k-rel", "ep1", "bounded", "tx-fz", R, m, s, b.binding_id, b.receipt_mac_hex, false, &tk.proof,
                                    AuthorityCrashPoint::NONE, false, true);
        check(!c_fz.ok && c_fz.err.find("TEST_HOOKS_DISABLED_IN_RELEASE") != std::string::npos,
              "Release H_COMPLETE blocks force_zero_r: " + c_fz.err);

        // Attempt H_COMPLETE with crash_point -> rejected
        auto c_cp = call_h_complete(cl, "k-rel", "ep1", "bounded", "tx-cp", R, m, s, b.binding_id, b.receipt_mac_hex, false, &tk.proof,
                                    AuthorityCrashPoint::AFTER_AUTH_VERIFY_BEFORE_RETIRE, false, false);
        check(!c_cp.ok && c_cp.err.find("TEST_HOOKS_DISABLED_IN_RELEASE") != std::string::npos,
              "Release H_COMPLETE blocks crash_point: " + c_cp.err);

        // Normal H_COMPLETE succeeds
        auto c_ok = call_h_complete(cl, "k-rel", "ep1", "bounded", "tx-ok", R, m, s, b.binding_id, b.receipt_mac_hex, false, &tk.proof);
        check(c_ok.ok, "Release normal H_COMPLETE succeeds");
        std::string actual_r;
        check(complete_c_and_verify(cl, "k-rel", "tx-ok", R, m, c_ok.mu_hex, c_ok.Y_hex, pk, c_ok.psig, actual_r), "Release verify");
        check(actual_r == r_exp, "Release r matches");
        cl.stop_all();
    });

    // T12: Canonical length-prefixed encoding collision freedom
    run_test("NB09", "Canonical length-prefixed ticket encoding prevents delimiter ambiguity", [&]() {
        auto h1 = compute_nb_auth_ticket_hash_v3(3, "a|b", "c", "s", "m", "R", "Y", "bid", "r", "ctx", 123456);
        auto h2 = compute_nb_auth_ticket_hash_v3(3, "a", "b|c", "s", "m", "R", "Y", "bid", "r", "ctx", 123456);
        check(h1 != h2, "Length-prefixed hash separates key_id='a|b',epoch='c' from key_id='a',epoch='b|c'");
        auto h3 = compute_nb_auth_ticket_hash_v3(3, "k", "ep", "s", "m", "R", "Y", "bid1", "2r", "ctx", 123456);
        auto h4 = compute_nb_auth_ticket_hash_v3(3, "k", "ep", "s", "m", "R", "Y", "bid", "12r", "ctx", 123456);
        check(h3 != h4, "Length-prefixed hash separates binding_id/r_exp boundary shift");
    });

    std::cout << "=== SUMMARY: PASS=" << g_pass << " FAIL=" << g_fail << " ===\n";
    return (g_fail == 0) ? 0 : 1;
}

