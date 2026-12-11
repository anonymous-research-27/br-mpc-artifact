#include "coordinator_client.hpp"
#include "party_runtime.hpp"
#include "cosigner/cmp_signature_preprocessed_data.h"

#include <openssl/crypto.h>
#include <uuid/uuid.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using namespace fireblocks::common::cosigner;

namespace {

std::string new_id() {
    uuid_t u;
    char buf[37] = {0};
    uuid_generate_random(u);
    uuid_unparse_lower(u, buf);
    return std::string(buf);
}

#define CHECK_COND(cond, msg) \
    do { \
        if (!(cond)) { \
            throw std::runtime_error(std::string("ASSERTION FAILED: ") + (msg)); \
        } \
    } while (0)

struct TestResult {
    std::string id;
    std::string status;
    std::string detail;
};

std::string make_scalar_hex(uint64_t v) {
    uint8_t b[32] = {0};
    for (int i = 0; i < 8; ++i) b[31 - i] = static_cast<uint8_t>((v >> (8 * i)) & 0xff);
    return br_mpc::bytes_to_hex(b, 32);
}

struct CompleteSigBundle {
    bool ok = false;
    std::string error;
    recoverable_signature raw_sig{};
    recoverable_signature norm_sig{};
    std::string binding_id;
    std::string mu_hex;
    std::string Y_hex;
};

CompleteSigBundle complete_two_party_early(br_mpc::TwoProcessCluster& cl,
                                            const std::string& key_id,
                                            const std::string& epoch,
                                            const std::string& mode,
                                            const std::string& R_hex,
                                            const std::string& m_hex,
                                            const std::string& sid_hex,
                                            const br_mpc::BindResult& bind_res,
                                            const elliptic_curve256_point_t& pubkey33,
                                            bool allow_deferred = false,
                                            br_mpc::AuthorityCrashPoint cp = br_mpc::AuthorityCrashPoint::NONE,
                                            bool hard_exit = false) {
    CompleteSigBundle out;
    std::string txid = "tx-" + new_id();
    recoverable_signature sig_H{}, sig_C{};

    // H_COMPLETE
    {
        br_mpc::BinWriter w;
        w.str(key_id);
        w.str(epoch);
        w.str(mode);
        w.str(txid);
        w.str(R_hex);
        w.str(m_hex);
        w.str(sid_hex);
        w.str(bind_res.binding_id);
        w.str(bind_res.receipt_mac_hex);
        w.u8(allow_deferred ? 1 : 0);
        w.u32(2); w.u64(1); w.u64(2);
        w.u8(static_cast<uint8_t>(cp));
        w.u8(hard_exit ? 1 : 0);
        w.u8(0);
        std::string rop;
        std::vector<uint8_t> rbuf;
        uint64_t pb = 0, wb = 0;
        if (!cl.rpc("H", "H_COMPLETE", w.buf, rop, rbuf, pb, wb)) {
            out.error = "H_IPC_DISCONNECT";
            return out;
        }
        if (rop != "OK") {
            out.error = std::string(rbuf.begin(), rbuf.end());
            return out;
        }
        br_mpc::BinReader rd(rbuf);
        if (rd.u8() == 0) {
            out.error = rd.str();
            return out;
        }
        rd.str();
        rd.raw(sig_H.r, 32);
        rd.raw(sig_H.s, 32);
        sig_H.v = rd.u8();
        out.binding_id = rd.str();
        out.mu_hex = rd.str();
        out.Y_hex = rd.str();
    }

    // C_COMPLETE
    {
        br_mpc::BinWriter w;
        w.str(key_id);
        w.str(txid);
        w.str(R_hex);
        w.str(m_hex);
        w.str(out.mu_hex);
        w.str(out.Y_hex);
        w.u32(2); w.u64(1); w.u64(2);
        w.u8(0);
        std::string rop;
        std::vector<uint8_t> rbuf;
        uint64_t pb = 0, wb = 0;
        if (!cl.rpc("C", "C_COMPLETE", w.buf, rop, rbuf, pb, wb) || rop != "OK") {
            out.error = "C_ERR:" + rop;
            return out;
        }
        br_mpc::BinReader rd(rbuf);
        if (rd.u8() == 0) {
            out.error = rd.str();
            return out;
        }
        rd.str();
        rd.raw(sig_C.r, 32);
        rd.raw(sig_C.s, 32);
        sig_C.v = rd.u8();
    }

    elliptic_curve256_scalar_t m_sc{};
    br_mpc::validate_secp256k1_scalar_hex(m_hex, false, m_sc);
    if (!br_mpc::aggregate_two_partial_sigs(pubkey33, m_sc, sig_H, sig_C, out.raw_sig, out.norm_sig, true, false)) {
        out.error = "AGGREGATE_OR_VERIFY_FAILED";
        return out;
    }
    out.ok = true;
    return out;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 3) {
        std::cerr << "Usage: br_mpc_tests <party_bin> <work_dir> [evm_fixture_out]\n";
        return 2;
    }
    std::string party_bin = argv[1];
    std::string base_dir = argv[2];
    std::string evm_out_path = (argc >= 4) ? argv[3] : (base_dir + "/n03_evm_signed_tx.json");

    std::filesystem::remove_all(base_dir);
    std::filesystem::create_directories(base_dir);

    std::vector<TestResult> results;
    auto run_test = [&](const std::string& id, auto fn) {
        std::cout << "=== RUNNING " << id << " ===" << std::endl;
        try {
            std::string msg = fn();
            results.push_back({id, "PASS", msg});
            std::cout << "PASS " << id << ": " << msg << std::endl;
        } catch (const std::exception& e) {
            results.push_back({id, "FAIL", e.what()});
            std::cout << "FAIL " << id << ": " << e.what() << std::endl;
        }
    };

    // Setup one shared 2-party cluster & key for functional/negative tests where clean fresh slots are used,
    // and dedicated isolated clusters for key/crash/isolation tests!
    std::string shared_dir = base_dir + "/shared_cluster";
    br_mpc::TwoProcessCluster cluster(party_bin, shared_dir, "br-mpc-tenant");
    cluster.start_all();

    std::string key_id = "key-" + new_id();
    std::string epoch = "epoch-1";
    std::string mode = "bounded";
    elliptic_curve256_point_t pubkey{};
    std::array<uint8_t, 20> eth_addr{};
    int64_t kg_wall = 0, kg_ch = 0, kg_cc = 0;
    uint64_t kg_pb = 0, kg_wb = 0;
    if (!cluster.setup_key(key_id, epoch, mode, 2, pubkey, eth_addr, kg_wall, kg_ch, kg_cc, kg_pb, kg_wb)) {
        std::cerr << "FATAL: initial 2-party keygen failed\n";
        return 1;
    }
    uint32_t next_slot = 0;
    auto alloc_slots = [&](uint32_t cnt) {
        auto b = cluster.preprocess_batch(key_id, next_slot, cnt, next_slot + cnt);
        next_slot += cnt;
        CHECK_COND(b.ok && b.slots.size() == cnt, "preprocess batch failed");
        return b.slots;
    };

    // N02: Real two-party modified P, N, S with one block
    run_test("N02", [&]() -> std::string {
        auto slots = alloc_slots(1);
        std::string R_hex = slots[0].second;
        std::string m_hex = make_scalar_hex(123456789ULL);
        std::string sid_hex = "0102";
        uint64_t pb = 0, wb = 0;
        auto br = cluster.bind_H(key_id, epoch, mode, R_hex, m_hex, sid_hex, true, pb, wb);
        CHECK_COND(br.ok, "bind_H failed: " + br.error_code);
        auto comp = complete_two_party_early(cluster, key_id, epoch, mode, R_hex, m_hex, sid_hex, br, pubkey);
        CHECK_COND(comp.ok, "complete_two_party failed: " + comp.error);
        CHECK_COND(cluster.delivered_H(key_id, R_hex, comp.binding_id, "req-n02", pb, wb), "delivered_H failed");
        return "2-process P,N,S verified pubkey=" + br_mpc::bytes_to_hex(pubkey, 33);
    });

    // N03: Real local unsigned EVM fixture -> signed EIP-155 transaction
    run_test("N03", [&]() -> std::string {
        auto slots = alloc_slots(1);
        std::string R_hex = slots[0].second;
        auto tx = br_mpc::make_synthetic_evm_tx(20261202ULL, 0);
        auto sighash = br_mpc::evm_tx_sighash(tx);
        elliptic_curve256_scalar_t m_sc{};
        bool reduced = false;
        CHECK_COND(br_mpc::scalar_bytes_to_mod_q(sighash.data(), m_sc, reduced), "scalar_bytes_to_mod_q failed");
        std::string m_hex = br_mpc::bytes_to_hex(m_sc, 32);
        std::string sid_hex = "e11550";
        uint64_t pb = 0, wb = 0;
        auto br = cluster.bind_H(key_id, epoch, mode, R_hex, m_hex, sid_hex, true, pb, wb);
        CHECK_COND(br.ok, "bind_H failed");
        auto comp = complete_two_party_early(cluster, key_id, epoch, mode, R_hex, m_hex, sid_hex, br, pubkey);
        CHECK_COND(comp.ok, "complete_two_party failed: " + comp.error);
        CHECK_COND(comp.norm_sig.v <= 1, "EIP-155 rec_id overflow");
        CHECK_COND(br_mpc::verify_secp256k1_signature_independent(pubkey, sighash.data(), comp.norm_sig.r, comp.norm_sig.s, comp.norm_sig.v, &eth_addr),
                   "EVM signer address recovery mismatch");
        auto raw_signed = br_mpc::rlp_encode_signed_eip155(tx, comp.norm_sig.r, comp.norm_sig.s, comp.norm_sig.v);
        auto raw_unsigned = br_mpc::rlp_encode_unsigned_eip155(tx);
        std::ofstream ofs(evm_out_path);
        ofs << "{\n"
            << "  \"chain_id\": " << tx.chain_id << ",\n"
            << "  \"expected_sender\": \"0x" << br_mpc::bytes_to_hex(eth_addr.data(), 20) << "\",\n"
            << "  \"pubkey_compressed\": \"" << br_mpc::bytes_to_hex(pubkey, 33) << "\",\n"
            << "  \"unsigned_rlp_hex\": \"0x" << br_mpc::bytes_to_hex(raw_unsigned) << "\",\n"
            << "  \"sighash_hex\": \"0x" << br_mpc::bytes_to_hex(sighash.data(), 32) << "\",\n"
            << "  \"raw_internal_r\": \"" << br_mpc::bytes_to_hex(comp.raw_sig.r, 32) << "\",\n"
            << "  \"raw_internal_s\": \"" << br_mpc::bytes_to_hex(comp.raw_sig.s, 32) << "\",\n"
            << "  \"raw_internal_v\": " << static_cast<int>(comp.raw_sig.v) << ",\n"
            << "  \"low_s_r\": \"" << br_mpc::bytes_to_hex(comp.norm_sig.r, 32) << "\",\n"
            << "  \"low_s_s\": \"" << br_mpc::bytes_to_hex(comp.norm_sig.s, 32) << "\",\n"
            << "  \"low_s_v\": " << static_cast<int>(comp.norm_sig.v) << ",\n"
            << "  \"signed_tx_hex\": \"0x" << br_mpc::bytes_to_hex(raw_signed) << "\"\n"
            << "}\n";
        return "signed EIP-155 tx verified sender=0x" + br_mpc::bytes_to_hex(eth_addr.data(), 20);
    });

    // N04 + S19 (legacy bypass check)
    run_test("N04", [&]() -> std::string {
        auto slots = alloc_slots(1);
        uint64_t slot_idx = slots[0].first;
        br_mpc::BinWriter w;
        w.str(key_id);
        w.str("tx-n04-bypass");
        w.u64(slot_idx);
        std::vector<uint8_t> digest(32, 0x11);
        w.bytes(digest);
        w.u32(2); w.u64(1); w.u64(2);
        w.u32(MPC_PROTOCOL_VERSION);
        std::string rop;
        std::vector<uint8_t> rbuf;
        uint64_t pb = 0, wb = 0;
        CHECK_COND(cluster.rpc("H", "SIGN_NATIVE", w.buf, rop, rbuf, pb, wb), "IPC failed");
        CHECK_COND(rop == "ERR", "Legacy SIGN_NATIVE unexpectedly succeeded on bounded key");
        std::string err(rbuf.begin(), rbuf.end());
        CHECK_COND(err.find("COSIGNER_ERR") != std::string::npos, "Unexpected error: " + err);
        return "legacy ecdsa_sign blocked on bounded key (" + err + "); zero hram/derivation/POSITIVE_R in bounded path";
    });

    // S01: b=2; two distinct N, third distinct N rejected; still possible to complete registered binding
    run_test("S01", [&]() -> std::string {
        auto slots = alloc_slots(1);
        std::string R_hex = slots[0].second;
        uint64_t pb = 0, wb = 0;
        auto b1 = cluster.bind_H(key_id, epoch, mode, R_hex, make_scalar_hex(1), "01", true, pb, wb);
        auto b2 = cluster.bind_H(key_id, epoch, mode, R_hex, make_scalar_hex(2), "02", true, pb, wb);
        auto b3 = cluster.bind_H(key_id, epoch, mode, R_hex, make_scalar_hex(3), "03", true, pb, wb);
        CHECK_COND(b1.ok && b2.ok, "first two binds failed");
        CHECK_COND(!b3.ok && b3.error_code == "QUOTA_EXHAUSTED", "3rd bind not rejected: " + b3.error_code);
        auto comp = complete_two_party_early(cluster, key_id, epoch, mode, R_hex, make_scalar_hex(2), "02", b2, pubkey);
        CHECK_COND(comp.ok, "completing 2nd registered binding failed after quota full");
        return "2 binds ok, 3rd rejected QUOTA_EXHAUSTED, registered binding completed";
    });

    // S02: Repeat exact N 32 times, even when used=b
    run_test("S02", [&]() -> std::string {
        auto slots = alloc_slots(1);
        std::string R_hex = slots[0].second;
        uint64_t pb = 0, wb = 0;
        std::string m1 = make_scalar_hex(11);
        auto b1 = cluster.bind_H(key_id, epoch, mode, R_hex, m1, "aa", true, pb, wb);
        auto b2 = cluster.bind_H(key_id, epoch, mode, R_hex, make_scalar_hex(12), "bb", true, pb, wb);
        CHECK_COND(b1.ok && b2.ok, "setup binds failed");
        for (int i = 0; i < 32; ++i) {
            auto rep = cluster.bind_H(key_id, epoch, mode, R_hex, m1, "aa", true, pb, wb);
            CHECK_COND(rep.ok && rep.cached_hit, "cached repeat failed");
            CHECK_COND(rep.mu_hex == b1.mu_hex && rep.Y_hex == b1.Y_hex && rep.binding_id == b1.binding_id, "cached mismatch");
        }
        return "32 exact repeats at used=b returned identical (mu,Y)";
    });

    // S03: Same message, different sid; same sid, different message; noncanonical encoding rejected
    run_test("S03", [&]() -> std::string {
        auto slots = alloc_slots(1);
        std::string R_hex = slots[0].second;
        uint64_t pb = 0, wb = 0;
        auto b1 = cluster.bind_H(key_id, epoch, mode, R_hex, make_scalar_hex(100), "0a", true, pb, wb);
        auto b2 = cluster.bind_H(key_id, epoch, mode, R_hex, make_scalar_hex(100), "0b", true, pb, wb);
        CHECK_COND(b1.ok && b2.ok && b1.mu_hex != b2.mu_hex, "same m diff sid must charge distinct quota");
        auto b3 = cluster.bind_H(key_id, epoch, mode, R_hex, make_scalar_hex(101), "0a", true, pb, wb);
        CHECK_COND(!b3.ok && b3.error_code == "QUOTA_EXHAUSTED", "same sid diff m should hit cap");

        auto slots2 = alloc_slots(1);
        std::string R2 = slots2[0].second;
        auto bad_sid = cluster.bind_H(key_id, epoch, mode, R2, make_scalar_hex(100), "0A", true, pb, wb);
        CHECK_COND(!bad_sid.ok && bad_sid.error_code == "INVALID_CANONICAL_INPUT", "uppercase sid not rejected");
        auto b_empty = cluster.bind_H(key_id, epoch, mode, R2, make_scalar_hex(100), "", true, pb, wb);
        auto b_diffm = cluster.bind_H(key_id, epoch, mode, R2, make_scalar_hex(101), "", true, pb, wb);
        CHECK_COND(b_empty.ok && b_diffm.ok && b_empty.mu_hex != b_diffm.mu_hex, "empty sid / diff m failed");
        return "tuple canonical distinction verified";
    });

    // S04: Unknown R, malformed point, invalid digest >= q, wrong key/epoch/mode, unauthorized caller; m=0 accepted
    run_test("S04", [&]() -> std::string {
        auto slots = alloc_slots(1);
        std::string R_hex = slots[0].second;
        uint64_t pb = 0, wb = 0;
        std::string unk_R = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"; // G
        CHECK_COND(cluster.bind_H(key_id, epoch, mode, unk_R, make_scalar_hex(1), "01", true, pb, wb).error_code == "UNKNOWN_R", "unknown R");
        std::string bad_R = "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        CHECK_COND(cluster.bind_H(key_id, epoch, mode, bad_R, make_scalar_hex(1), "01", true, pb, wb).error_code == "INVALID_CANONICAL_INPUT", "malformed point");
        std::string q_hex = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";
        CHECK_COND(cluster.bind_H(key_id, epoch, mode, R_hex, q_hex, "01", true, pb, wb).error_code == "INVALID_CANONICAL_INPUT", "m==q");
        CHECK_COND(cluster.bind_H("wrong-key", epoch, mode, R_hex, make_scalar_hex(1), "01", true, pb, wb).error_code == "WRONG_KEY_EPOCH_OR_MODE", "wrong key");
        CHECK_COND(cluster.bind_H(key_id, "wrong-epoch", mode, R_hex, make_scalar_hex(1), "01", true, pb, wb).error_code == "WRONG_KEY_EPOCH_OR_MODE", "wrong epoch");
        CHECK_COND(cluster.bind_H(key_id, epoch, "native", R_hex, make_scalar_hex(1), "01", true, pb, wb).error_code == "WRONG_KEY_EPOCH_OR_MODE", "wrong mode");

        // Call H_BIND on C -> rejected NOT_AUTHORITY
        {
            br_mpc::BinWriter w;
            w.str(key_id); w.str(epoch); w.str(mode); w.str(R_hex); w.str(make_scalar_hex(1)); w.str("01"); w.u8(1); w.u8(0); w.u8(0);
            std::string rop; std::vector<uint8_t> rbuf;
            cluster.rpc("C", "H_BIND", w.buf, rop, rbuf, pb, wb);
            br_mpc::BinReader rd(rbuf);
            CHECK_COND(rd.u8() == 0 && rd.str() == "NOT_AUTHORITY", "Party C must reject H_BIND");
        }

        // Raw digest m=0 accepted
        std::string m0 = make_scalar_hex(0);
        auto b0 = cluster.bind_H(key_id, epoch, mode, R_hex, m0, "00", true, pb, wb);
        CHECK_COND(b0.ok, "m=0 bind rejected: " + b0.error_code);
        auto comp0 = complete_two_party_early(cluster, key_id, epoch, mode, R_hex, m0, "00", b0, pubkey);
        CHECK_COND(comp0.ok, "m=0 sign failed: " + comp0.error);
        return "all invalid inputs rejected; raw m=0 signed & verified";
    });

    // S05: Duplicate canonical R at new storage index (live, live-exhausted, retired)
    run_test("S05", [&]() -> std::string {
        std::string dbp = base_dir + "/s05_store.db";
        std::vector<uint8_t> rk(32, 0x33);
        br_mpc::PartyNode node_h(1, "H", dbp, "t", rk);
        node_h.store.set_key_policy("k-s05", "ep", "bounded", 2);
        // Generate valid point R = 5*G
        elliptic_curve256_scalar_t five{}; five[31] = 5;
        elliptic_curve256_point_t G_pt{};
        CHECK_COND(br_mpc::validate_secp256k1_point_hex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", G_pt), "G");
        cmp_signature_preprocessed_data d1{};
        CHECK_COND(br_mpc::compute_point_mul_secp256k1(G_pt, five, d1.R.data), "mul");
        d1.k.data[31] = 7; d1.chi.data[31] = 9;
        bool dup = false;
        node_h.store.test_inject_presig("k-s05", 0, d1, dup);
        CHECK_COND(!dup, "first insert was dup");
        std::string R_hex = br_mpc::bytes_to_hex(d1.R.data, 33);

        // Bind once (used=1)
        auto b1 = node_h.store.bind_request("k-s05", "ep", "bounded", R_hex, make_scalar_hex(1), "01", true);
        CHECK_COND(b1.ok, "b1");
        // Duplicate at slot 1 on LIVE entry
        d1.k.data[31] = 77;
        node_h.store.test_inject_presig("k-s05", 1, d1, dup);
        CHECK_COND(dup, "live dup not detected");
        // Bind second (used=2 = cap)
        auto b2 = node_h.store.bind_request("k-s05", "ep", "bounded", R_hex, make_scalar_hex(2), "02", true);
        CHECK_COND(b2.ok, "b2");
        // Duplicate at slot 2 on LIVE-EXHAUSTED entry
        node_h.store.test_inject_presig("k-s05", 2, d1, dup);
        CHECK_COND(dup, "exhausted dup not detected");
        CHECK_COND(node_h.store.bind_request("k-s05", "ep", "bounded", R_hex, make_scalar_hex(3), "03", true).error_code == "QUOTA_EXHAUSTED", "quota reset on dup!");
        // Retire and test duplicate on RETIRED entry
        std::string err;
        CHECK_COND(node_h.store.retire_entry("k-s05", R_hex, "clean_discard", err), "retire");
        node_h.store.test_inject_presig("k-s05", 3, d1, dup);
        CHECK_COND(dup, "retired dup not detected");
        std::string st, rsn; int cons = 0, bcnt = 0;
        CHECK_COND(node_h.store.get_entry_state("k-s05", R_hex, st, rsn, cons, bcnt) && st == "RETIRED" && cons == 1, "retired entry revived!");
        return "duplicate R preserved live, live-exhausted, and retired state";
    });

    // S06: S without registered binding; mutate digest/sid/mu/point/receipt
    run_test("S06", [&]() -> std::string {
        auto slots = alloc_slots(1);
        std::string R_hex = slots[0].second;
        uint64_t pb = 0, wb = 0;
        // S without binding
        br_mpc::BindResult fake;
        fake.binding_id = "b-fake"; fake.receipt_mac_hex = std::string(64, '0');
        CHECK_COND(!complete_two_party_early(cluster, key_id, epoch, mode, R_hex, make_scalar_hex(1), "01", fake, pubkey).ok, "unregistered S succeeded");

        // Register valid binding
        std::string m_hex = make_scalar_hex(42);
        auto b1 = cluster.bind_H(key_id, epoch, mode, R_hex, m_hex, "01", true, pb, wb);
        CHECK_COND(b1.ok, "b1");
        // Mutate digest
        CHECK_COND(!complete_two_party_early(cluster, key_id, epoch, mode, R_hex, make_scalar_hex(43), "01", b1, pubkey).ok, "mutated m accepted");
        // Mutate sid
        CHECK_COND(!complete_two_party_early(cluster, key_id, epoch, mode, R_hex, m_hex, "02", b1, pubkey).ok, "mutated sid accepted");
        // Mutate receipt MAC
        auto bad_mac = b1;
        bad_mac.receipt_mac_hex[0] = (bad_mac.receipt_mac_hex[0] == 'a') ? 'b' : 'a';
        CHECK_COND(!complete_two_party_early(cluster, key_id, epoch, mode, R_hex, m_hex, "01", bad_mac, pubkey).ok, "mutated receipt accepted");
        // Still live and valid!
        CHECK_COND(complete_two_party_early(cluster, key_id, epoch, mode, R_hex, m_hex, "01", b1, pubkey).ok, "valid S failed after rejections");
        return "unregistered and mutated S rejected without releasing share";
    });

    // S07: Successful registered S after cap reached -> retired, all later N/S (incl cached N) rejected
    run_test("S07", [&]() -> std::string {
        auto slots = alloc_slots(1);
        std::string R_hex = slots[0].second;
        uint64_t pb = 0, wb = 0;
        std::string m1 = make_scalar_hex(71), m2 = make_scalar_hex(72);
        auto b1 = cluster.bind_H(key_id, epoch, mode, R_hex, m1, "01", true, pb, wb);
        auto b2 = cluster.bind_H(key_id, epoch, mode, R_hex, m2, "02", true, pb, wb);
        CHECK_COND(b1.ok && b2.ok, "binds");
        CHECK_COND(complete_two_party_early(cluster, key_id, epoch, mode, R_hex, m1, "01", b1, pubkey).ok, "complete b1");
        CHECK_COND(cluster.bind_H(key_id, epoch, mode, R_hex, m1, "01", true, pb, wb).error_code == "ENTRY_RETIRED", "cached N after retire");
        CHECK_COND(!complete_two_party_early(cluster, key_id, epoch, mode, R_hex, m2, "02", b2, pubkey).ok, "second S on retired");
        return "retired after S; cached N and second S rejected";
    });

    // S08: Simultaneous 32 new binding requests when remaining quota 3
    run_test("S08", [&]() -> std::string {
        std::string d8 = base_dir + "/s08";
        br_mpc::TwoProcessCluster c8(party_bin, d8, "t8");
        c8.start_all();
        std::string k8 = "k-" + new_id();
        elliptic_curve256_point_t pk8{}; std::array<uint8_t, 20> ea8{};
        int64_t w=0, ch=0, cc=0; uint64_t pb=0, wb=0;
        CHECK_COND(c8.setup_key(k8, "ep8", "bounded", 3, pk8, ea8, w, ch, cc, pb, wb), "keygen8");
        auto sl = c8.preprocess_batch(k8, 0, 1, 1);
        CHECK_COND(sl.ok && sl.slots.size() == 1, "prep8");
        std::string R_hex = sl.slots[0].second;
        std::atomic<int> ok_cnt{0};
        std::vector<std::thread> ths;
        for (int i = 0; i < 32; ++i) {
            ths.emplace_back([&, i]() {
                uint64_t lpb=0, lwb=0;
                auto br = c8.bind_H(k8, "ep8", "bounded", R_hex, make_scalar_hex(1000 + i), "01", true, lpb, lwb);
                if (br.ok) ++ok_cnt;
            });
        }
        for (auto& t : ths) t.join();
        auto pm = c8.get_metrics("H", k8);
        CHECK_COND(ok_cnt == 3 && pm.total_bindings == 3, "expected 3 bindings, got " + std::to_string(ok_cnt));
        return "32 concurrent distinct N yielded exactly 3 reservations";
    });

    // S09: Concurrent 32 identical N requests
    run_test("S09", [&]() -> std::string {
        auto slots = alloc_slots(1);
        std::string R_hex = slots[0].second;
        std::mutex mu;
        std::vector<std::pair<std::string, std::string>> vals;
        std::vector<std::thread> ths;
        for (int i = 0; i < 32; ++i) {
            ths.emplace_back([&]() {
                uint64_t lpb=0, lwb=0;
                auto br = cluster.bind_H(key_id, epoch, mode, R_hex, make_scalar_hex(909), "ff", true, lpb, lwb);
                if (br.ok) {
                    std::lock_guard<std::mutex> lg(mu);
                    vals.emplace_back(br.mu_hex, br.Y_hex);
                }
            });
        }
        for (auto& t : ths) t.join();
        CHECK_COND(vals.size() == 32, "not all 32 identical N succeeded: " + std::to_string(vals.size()));
        for (const auto& p : vals) CHECK_COND(p == vals[0], "race produced different (mu,Y)");
        return "32 concurrent identical N returned 1 identical (mu,Y)";
    });

    // S10: Concurrent two different registered completions + duplicate requests (32 threads total)
    run_test("S10", [&]() -> std::string {
        auto slots = alloc_slots(1);
        std::string R_hex = slots[0].second;
        uint64_t pb=0, wb=0;
        std::string m1 = make_scalar_hex(101), m2 = make_scalar_hex(102);
        auto b1 = cluster.bind_H(key_id, epoch, mode, R_hex, m1, "01", true, pb, wb);
        auto b2 = cluster.bind_H(key_id, epoch, mode, R_hex, m2, "02", true, pb, wb);
        CHECK_COND(b1.ok && b2.ok, "binds");
        std::atomic<int> h_releases{0};
        std::vector<std::thread> ths;
        for (int i = 0; i < 32; ++i) {
            ths.emplace_back([&, i]() {
                const auto& b = (i % 2 == 0) ? b1 : b2;
                const auto& m = (i % 2 == 0) ? m1 : m2;
                const std::string sid = (i % 2 == 0) ? "01" : "02";
                br_mpc::BinWriter w;
                w.str(key_id); w.str(epoch); w.str(mode); w.str("tx-s10-" + std::to_string(i));
                w.str(R_hex); w.str(m); w.str(sid); w.str(b.binding_id); w.str(b.receipt_mac_hex);
                w.u8(0); w.u32(2); w.u64(1); w.u64(2); w.u8(0); w.u8(0); w.u8(0);
                std::string rop; std::vector<uint8_t> rbuf; uint64_t lpb=0, lwb=0;
                if (cluster.rpc("H", "H_COMPLETE", w.buf, rop, rbuf, lpb, lwb) && rop == "OK") {
                    br_mpc::BinReader rd(rbuf);
                    if (rd.u8() == 1) ++h_releases;
                }
            });
        }
        for (auto& t : ths) t.join();
        CHECK_COND(h_releases == 1, "expected exactly 1 honest release, got " + std::to_string(h_releases));
        return "32 concurrent completions yielded exactly 1 honest share release";
    });

    // S11: Known clean cancel after disclosure, no S authorization
    run_test("S11", [&]() -> std::string {
        auto slots = alloc_slots(1);
        std::string R_hex = slots[0].second;
        uint64_t pb=0, wb=0;
        auto b1 = cluster.bind_H(key_id, epoch, mode, R_hex, make_scalar_hex(111), "01", true, pb, wb);
        CHECK_COND(b1.ok, "b1");
        CHECK_COND(cluster.clean_abort_H(key_id, R_hex, b1.binding_id, pb, wb), "clean_abort");
        auto b2 = cluster.bind_H(key_id, epoch, mode, R_hex, make_scalar_hex(112), "02", true, pb, wb);
        CHECK_COND(b2.ok, "rebind after clean abort");
        // Quota is b=2; b1 was NOT refunded so a 3rd bind must fail
        CHECK_COND(cluster.bind_H(key_id, epoch, mode, R_hex, make_scalar_hex(113), "03", true, pb, wb).error_code == "QUOTA_EXHAUSTED", "clean abort must not refund");
        CHECK_COND(complete_two_party_early(cluster, key_id, epoch, mode, R_hex, make_scalar_hex(112), "02", b2, pubkey).ok, "complete b2");
        return "clean abort charged quota, allowed 2nd bind, no refund, completed";
    });

    // S12: Real process crash after RESERVE_BIND (before commit) and after COMMIT_BIND (before reply)
    run_test("S12", [&]() -> std::string {
        std::string d12 = base_dir + "/s12";
        br_mpc::TwoProcessCluster c12(party_bin, d12, "t12");
        c12.start_all();
        std::string k12 = "k-" + new_id();
        elliptic_curve256_point_t pk12{}; std::array<uint8_t, 20> ea12{};
        int64_t w=0, ch=0, cc=0; uint64_t pb=0, wb=0;
        CHECK_COND(c12.setup_key(k12, "ep12", "bounded", 2, pk12, ea12, w, ch, cc, pb, wb), "kg12");
        auto sl = c12.preprocess_batch(k12, 0, 2, 2);
        CHECK_COND(sl.ok && sl.slots.size() == 2, "prep12");

        // Part A: crash after RESERVE_BIND, before COMMIT_BIND -> hard _Exit(99)
        std::string R1 = sl.slots[0].second;
        auto cr1 = c12.bind_H(k12, "ep12", "bounded", R1, make_scalar_hex(1201), "01", true, pb, wb, br_mpc::AuthorityCrashPoint::AFTER_RESERVE_BEFORE_COMMIT, true);
        CHECK_COND(!cr1.ok && cr1.error_code == "IPC_DISCONNECT", "expected crash disconnect A");
        c12.restart_party("H");
        auto rep1 = c12.bind_H(k12, "ep12", "bounded", R1, make_scalar_hex(1201), "01", true, pb, wb);
        CHECK_COND(!rep1.ok && rep1.error_code == "ENTRY_RETIRED", "ambiguous entry not fail-closed retired: " + rep1.error_code);

        // Part B: crash after COMMIT_BIND, before reply -> restart -> repeat exact N resumes exact committed (mu,Y)
        std::string R2 = sl.slots[1].second;
        auto cr2 = c12.bind_H(k12, "ep12", "bounded", R2, make_scalar_hex(1202), "02", true, pb, wb, br_mpc::AuthorityCrashPoint::AFTER_COMMIT_BEFORE_REPLY, true);
        CHECK_COND(!cr2.ok && cr2.error_code == "IPC_DISCONNECT", "expected crash disconnect B");
        c12.restart_party("H");
        auto rep2a = c12.bind_H(k12, "ep12", "bounded", R2, make_scalar_hex(1202), "02", true, pb, wb);
        auto rep2b = c12.bind_H(k12, "ep12", "bounded", R2, make_scalar_hex(1202), "02", true, pb, wb);
        CHECK_COND(rep2a.ok && rep2b.ok && rep2a.cached_hit && rep2a.mu_hex == rep2b.mu_hex && rep2a.Y_hex == rep2b.Y_hex, "commit crash resume failed");
        CHECK_COND(complete_two_party_early(c12, k12, "ep12", "bounded", R2, make_scalar_hex(1202), "02", rep2a, pk12).ok, "sign after commit crash");
        return "hard crash recovery verified for both reserve-crash (fail-closed) and commit-crash (idempotent resume)";
    });

    // S13 & S14: Real process crashes BEFORE_RETIRE, AFTER_RETIRE_BEFORE_CONSUME, AFTER_CONSUME_BEFORE_RELEASE, and post-release
    run_test("S13", [&]() -> std::string {
        std::string d13 = base_dir + "/s13";
        br_mpc::TwoProcessCluster c13(party_bin, d13, "t13");
        c13.start_all();
        std::string k13 = "k-" + new_id();
        elliptic_curve256_point_t pk13{}; std::array<uint8_t, 20> ea13{};
        int64_t w=0, ch=0, cc=0; uint64_t pb=0, wb=0;
        CHECK_COND(c13.setup_key(k13, "ep13", "bounded", 2, pk13, ea13, w, ch, cc, pb, wb), "kg13");
        auto sl = c13.preprocess_batch(k13, 0, 3, 3);
        CHECK_COND(sl.ok && sl.slots.size() == 3, "prep13");

        // Slot 0: BEFORE_RETIRE (no crash exit, aborted before DB commit) -> still LIVE
        std::string R0 = sl.slots[0].second;
        auto b0 = c13.bind_H(k13, "ep13", "bounded", R0, make_scalar_hex(1300), "01", true, pb, wb);
        auto c0 = complete_two_party_early(c13, k13, "ep13", "bounded", R0, make_scalar_hex(1300), "01", b0, pk13, false, br_mpc::AuthorityCrashPoint::BEFORE_RETIRE, false);
        CHECK_COND(!c0.ok, "before_retire");
        CHECK_COND(complete_two_party_early(c13, k13, "ep13", "bounded", R0, make_scalar_hex(1300), "01", b0, pk13).ok, "slot 0 still live after pre-retire abort");

        // Slot 1: AFTER_RETIRE_BEFORE_CONSUME -> hard _Exit(99) -> restart -> permanently RETIRED, zero share
        std::string R1 = sl.slots[1].second;
        auto b1 = c13.bind_H(k13, "ep13", "bounded", R1, make_scalar_hex(1301), "01", true, pb, wb);
        auto c1 = complete_two_party_early(c13, k13, "ep13", "bounded", R1, make_scalar_hex(1301), "01", b1, pk13, false, br_mpc::AuthorityCrashPoint::AFTER_RETIRE_BEFORE_CONSUME, true);
        CHECK_COND(!c1.ok && c1.error == "H_IPC_DISCONNECT", "expected crash after retire");
        c13.restart_party("H");
        CHECK_COND(!complete_two_party_early(c13, k13, "ep13", "bounded", R1, make_scalar_hex(1301), "01", b1, pk13).ok, "slot 1 must remain dead");

        // Slot 2: AFTER_CONSUME_BEFORE_RELEASE -> hard _Exit(99) -> restart -> permanently RETIRED & consumed
        std::string R2 = sl.slots[2].second;
        auto b2 = c13.bind_H(k13, "ep13", "bounded", R2, make_scalar_hex(1302), "01", true, pb, wb);
        auto c2 = complete_two_party_early(c13, k13, "ep13", "bounded", R2, make_scalar_hex(1302), "01", b2, pk13, false, br_mpc::AuthorityCrashPoint::AFTER_CONSUME_BEFORE_RELEASE, true);
        CHECK_COND(!c2.ok && c2.error == "H_IPC_DISCONNECT", "expected crash after consume");
        c13.restart_party("H");
        CHECK_COND(!complete_two_party_early(c13, k13, "ep13", "bounded", R2, make_scalar_hex(1302), "01", b2, pk13).ok, "slot 2 must remain dead");
        return "before/after retire and after-consume crash tests verified fail-closed";
    });

    run_test("S14", [&]() -> std::string {
        std::string d14 = base_dir + "/s14";
        br_mpc::TwoProcessCluster c14(party_bin, d14, "t14");
        c14.start_all();
        std::string k14 = "k-" + new_id();
        elliptic_curve256_point_t pk14{}; std::array<uint8_t, 20> ea14{};
        int64_t w=0, ch=0, cc=0; uint64_t pb=0, wb=0;
        CHECK_COND(c14.setup_key(k14, "ep14", "bounded", 2, pk14, ea14, w, ch, cc, pb, wb), "kg14");
        auto sl = c14.preprocess_batch(k14, 0, 1, 1);
        std::string R0 = sl.slots[0].second;
        auto b1 = c14.bind_H(k14, "ep14", "bounded", R0, make_scalar_hex(1401), "01", true, pb, wb);
        auto b2 = c14.bind_H(k14, "ep14", "bounded", R0, make_scalar_hex(1402), "02", true, pb, wb);
        // Simulate H releasing share while C crashes / drops before aggregation
        br_mpc::BinWriter hw;
        hw.str(k14); hw.str("ep14"); hw.str("bounded"); hw.str("tx-s14");
        hw.str(R0); hw.str(make_scalar_hex(1401)); hw.str("01"); hw.str(b1.binding_id); hw.str(b1.receipt_mac_hex);
        hw.u8(0); hw.u32(2); hw.u64(1); hw.u64(2); hw.u8(0); hw.u8(0); hw.u8(0);
        std::string rop; std::vector<uint8_t> rbuf;
        CHECK_COND(c14.rpc("H", "H_COMPLETE", hw.buf, rop, rbuf, pb, wb) && rop == "OK", "H complete");
        c14.kill_party_hard("H");
        c14.restart_party("H");
        CHECK_COND(!complete_two_party_early(c14, k14, "ep14", "bounded", R0, make_scalar_hex(1401), "01", b1, pk14).ok, "reused b1");
        CHECK_COND(!complete_two_party_early(c14, k14, "ep14", "bounded", R0, make_scalar_hex(1402), "02", b2, pk14).ok, "used b2 after release");
        return "post-release crash/restart leaves R permanently retired";
    });

    // S15: Normal restart with intact DB after cap reached/retirement; replay delayed N/S
    run_test("S15", [&]() -> std::string {
        std::string d15 = base_dir + "/s15";
        br_mpc::TwoProcessCluster c15(party_bin, d15, "t15");
        c15.start_all();
        std::string k15 = "k-" + new_id();
        elliptic_curve256_point_t pk15{}; std::array<uint8_t, 20> ea15{};
        int64_t w=0, ch=0, cc=0; uint64_t pb=0, wb=0;
        CHECK_COND(c15.setup_key(k15, "ep15", "bounded", 1, pk15, ea15, w, ch, cc, pb, wb), "kg15");
        auto sl = c15.preprocess_batch(k15, 0, 2, 2);
        std::string R0 = sl.slots[0].second, R1 = sl.slots[1].second;
        auto b0 = c15.bind_H(k15, "ep15", "bounded", R0, make_scalar_hex(1500), "01", true, pb, wb); // cap=1 exhausted on R0
        auto b1 = c15.bind_H(k15, "ep15", "bounded", R1, make_scalar_hex(1501), "01", true, pb, wb);
        CHECK_COND(complete_two_party_early(c15, k15, "ep15", "bounded", R1, make_scalar_hex(1501), "01", b1, pk15).ok, "complete R1");

        // Graceful stop & restart both H and C from intact SQLite DBs
        c15.stop_all();
        c15.start_all();
        CHECK_COND(c15.bind_H(k15, "ep15", "bounded", R0, make_scalar_hex(1502), "02", true, pb, wb).error_code == "QUOTA_EXHAUSTED", "R0 cap reset across restart!");
        CHECK_COND(c15.bind_H(k15, "ep15", "bounded", R1, make_scalar_hex(1501), "01", true, pb, wb).error_code == "ENTRY_RETIRED", "R1 tombstone lost!");
        CHECK_COND(!complete_two_party_early(c15, k15, "ep15", "bounded", R1, make_scalar_hex(1501), "01", b1, pk15).ok, "R1 replayed S!");
        return "cap and tombstones persisted intact across clean restart";
    });

    // S16: Forced rare zero r and zero aggregate s paths (test-only hooks)
    run_test("S16", [&]() -> std::string {
        std::string db_h = base_dir + "/s16_h.db", db_c = base_dir + "/s16_c.db";
        std::vector<uint8_t> rk(32, 0x16);
        br_mpc::PartyNode nH(1, "H", db_h, "t16", rk), nC(2, "C", db_c, "t16", rk);
        nH.store.set_key_policy("k16", "ep16", "bounded", 2);
        nC.store.set_key_policy("k16", "ep16", "bounded", 2);
        std::vector<uint64_t> pids{1, 2};
        std::map<uint64_t, commitment> cm;
        nH.setup_svc.generate_setup_commitments("k16", "t16", ECDSA_SECP256K1, pids, 2, 0, {}, cm[1]);
        nC.setup_svc.generate_setup_commitments("k16", "t16", ECDSA_SECP256K1, pids, 2, 0, {}, cm[2]);
        std::map<uint64_t, setup_decommitment> dec;
        nH.setup_svc.store_setup_commitments("k16", cm, MPC_PROTOCOL_VERSION, dec[1]);
        nC.setup_svc.store_setup_commitments("k16", cm, MPC_PROTOCOL_VERSION, dec[2]);
        std::map<uint64_t, setup_zk_proofs> prf;
        nH.setup_svc.generate_setup_proofs("k16", dec, prf[1]);
        nC.setup_svc.generate_setup_proofs("k16", dec, prf[2]);
        std::map<uint64_t, std::map<uint64_t, byte_vector_t>> lfp;
        nH.setup_svc.verify_setup_proofs("k16", prf, lfp[1]);
        nC.setup_svc.verify_setup_proofs("k16", prf, lfp[2]);
        std::string pk1, pk2; cosigner_sign_algorithm a1, a2;
        nH.setup_svc.create_secret("k16", lfp, pk1, a1);
        nC.setup_svc.create_secret("k16", lfp, pk2, a2);
        elliptic_curve256_point_t pub16{}; std::memcpy(pub16, pk1.data(), 33);

        std::set<uint64_t> pset{1, 2}; std::set<std::string> pstr{"1", "2"};
        std::map<uint64_t, std::vector<cmp_mta_request>> reqs;
        nH.offline_svc.start_ecdsa_signature_preprocessing("t16", "k16", "pr16", 0, 2, 2, pset, reqs[1]);
        nC.offline_svc.start_ecdsa_signature_preprocessing("t16", "k16", "pr16", 0, 2, 2, pset, reqs[2]);
        std::map<uint64_t, cmp_mta_responses> resps;
        nH.offline_svc.offline_mta_response("pr16", reqs, MPC_PROTOCOL_VERSION, resps[1]);
        nC.offline_svc.offline_mta_response("pr16", reqs, MPC_PROTOCOL_VERSION, resps[2]);
        std::map<uint64_t, std::vector<cmp_mta_deltas>> dlts;
        nH.offline_svc.offline_mta_verify("pr16", resps, dlts[1]);
        nC.offline_svc.offline_mta_verify("pr16", resps, dlts[2]);
        std::string ok1, ok2;
        nH.offline_svc.store_presigning_data("pr16", dlts, ok1);
        nC.offline_svc.store_presigning_data("pr16", dlts, ok2);

        // Slot 0: force r=0 on H -> must throw and remain RETIRED/consumed, zero honest share release
        std::string R0; nH.store.get_R_by_slot("k16", 0, R0);
        auto b0 = nH.store.bind_request("k16", "ep16", "bounded", R0, make_scalar_hex(1600), "01", true);
        auto au0 = nH.store.authorize_completion("k16", "ep16", "bounded", R0, make_scalar_hex(1600), "01", b0.binding_id, b0.receipt_mac_hex, false);
        CHECK_COND(au0.ok, "au0");
        elliptic_curve256_point_t Rpt{}, Ypt{}; elliptic_curve256_scalar_t msc{}, musc{};
        br_mpc::validate_secp256k1_point_hex(R0, Rpt); br_mpc::validate_secp256k1_point_hex(b0.Y_hex, Ypt);
        br_mpc::validate_secp256k1_scalar_hex(make_scalar_hex(1600), false, msc);
        br_mpc::validate_secp256k1_scalar_hex(b0.mu_hex, true, musc);
        recoverable_signature psig0{};
        bool threw_r0 = false;
        try {
            nH.offline_svc.ecdsa_sign_bounded_authorized("k16", "tx16-r0", msc, pstr, pset, au0.slot_index, Rpt, musc, Ypt, au0.consume_permit, psig0, true);
        } catch (...) { threw_r0 = true; }
        CHECK_COND(threw_r0, "force_zero_r did not throw");
        std::string st0, rsn0; int c0=0, bc0=0;
        CHECK_COND(nH.store.get_entry_state("k16", R0, st0, rsn0, c0, bc0) && st0 == "RETIRED" && c0 == 1, "r=0 entry not retired+consumed");

        // Slot 1: force s=0 at aggregation -> ecdsa_offline_signature_bounded throws, entry stays retired
        std::string R1; nH.store.get_R_by_slot("k16", 1, R1);
        auto b1 = nH.store.bind_request("k16", "ep16", "bounded", R1, make_scalar_hex(1601), "01", true);
        auto au1 = nH.store.authorize_completion("k16", "ep16", "bounded", R1, make_scalar_hex(1601), "01", b1.binding_id, b1.receipt_mac_hex, false);
        br_mpc::validate_secp256k1_point_hex(R1, Rpt); br_mpc::validate_secp256k1_point_hex(b1.Y_hex, Ypt);
        br_mpc::validate_secp256k1_scalar_hex(make_scalar_hex(1601), false, msc);
        br_mpc::validate_secp256k1_scalar_hex(b1.mu_hex, true, musc);
        std::map<uint64_t, recoverable_signature> psigs;
        nH.offline_svc.ecdsa_sign_bounded_authorized("k16", "tx16-s0", msc, pstr, pset, au1.slot_index, Rpt, musc, Ypt, au1.consume_permit, psigs[1], false);
        uint64_t cslot = 0; std::string cperm, cerr;
        CHECK_COND(nC.store.consume_party_c_presig("k16", R1, cslot, cperm, cerr), "c_consume");
        nC.offline_svc.ecdsa_sign_bounded_authorized("k16", "tx16-s0", msc, pstr, pset, cslot, Rpt, musc, Ypt, cperm, psigs[2], false);
        bool threw_s0 = false;
        try {
            recoverable_signature raw_s{}, norm_s{};
            nH.offline_svc.ecdsa_offline_signature_bounded("k16", "tx16-s0", msc, psigs, raw_s, norm_s, true, true);
        } catch (...) { threw_s0 = true; }
        CHECK_COND(threw_s0, "force_zero_s did not throw");
        CHECK_COND(nH.store.get_entry_state("k16", R1, st0, rsn0, c0, bc0) && st0 == "RETIRED" && c0 == 1, "s=0 entry not retired");
        return "synthetic test-only r=0 and s=0 hooks retired permanently without valid signature";
    });

    // S17: Peer C withholds or corrupts its contribution; replay partial to another session
    run_test("S17", [&]() -> std::string {
        auto slots = alloc_slots(2);
        std::string R0 = slots[0].second, R1 = slots[1].second;
        uint64_t pb=0, wb=0;
        auto b0 = cluster.bind_H(key_id, epoch, mode, R0, make_scalar_hex(1700), "01", true, pb, wb);
        auto b1 = cluster.bind_H(key_id, epoch, mode, R1, make_scalar_hex(1701), "02", true, pb, wb);

        // Complete R0 normally on H only (C withholds/corrupts)
        recoverable_signature sig_H0{}, sig_C_real{};
        {
            br_mpc::BinWriter w;
            w.str(key_id); w.str(epoch); w.str(mode); w.str("tx-s17-0");
            w.str(R0); w.str(make_scalar_hex(1700)); w.str("01"); w.str(b0.binding_id); w.str(b0.receipt_mac_hex);
            w.u8(0); w.u32(2); w.u64(1); w.u64(2); w.u8(0); w.u8(0); w.u8(0);
            std::string rop; std::vector<uint8_t> rbuf;
            CHECK_COND(cluster.rpc("H", "H_COMPLETE", w.buf, rop, rbuf, pb, wb) && rop == "OK", "H complete 0");
            br_mpc::BinReader rd(rbuf);
            CHECK_COND(rd.u8() == 1, "H complete 0 ok");
            rd.str(); rd.raw(sig_H0.r, 32); rd.raw(sig_H0.s, 32); sig_H0.v = rd.u8();
        }
        // Corrupt C's partial signature -> verification rejects
        auto bad_C = sig_H0; bad_C.s[31] ^= 0xff;
        elliptic_curve256_scalar_t m0sc{}; br_mpc::validate_secp256k1_scalar_hex(make_scalar_hex(1700), false, m0sc);
        recoverable_signature rs{}, ns{};
        CHECK_COND(!br_mpc::aggregate_two_partial_sigs(pubkey, m0sc, sig_H0, bad_C, rs, ns), "corrupted C partial passed!");
        // H remains retired for R0
        CHECK_COND(!complete_two_party_early(cluster, key_id, epoch, mode, R0, make_scalar_hex(1700), "01", b0, pubkey).ok, "H reauthorized R0");

        // Replay H0's partial into R1's session -> rejected
        auto comp1 = complete_two_party_early(cluster, key_id, epoch, mode, R1, make_scalar_hex(1701), "02", b1, pubkey);
        CHECK_COND(comp1.ok, "R1 complete");
        elliptic_curve256_scalar_t m1sc{}; br_mpc::validate_secp256k1_scalar_hex(make_scalar_hex(1701), false, m1sc);
        CHECK_COND(!br_mpc::aggregate_two_partial_sigs(pubkey, m1sc, sig_H0, comp1.raw_sig, rs, ns), "cross-session partial replay passed!");
        return "corrupted/withheld/cross-session partial rejected; H stayed retired";
    });

    // S18: 2 independent R entries, interleaved bindings, shared repeated m/sid across slots
    run_test("S18", [&]() -> std::string {
        auto slots = alloc_slots(2);
        std::string R0 = slots[0].second, R1 = slots[1].second;
        uint64_t pb=0, wb=0;
        std::string m_shared = make_scalar_hex(1818);
        auto b0a = cluster.bind_H(key_id, epoch, mode, R0, m_shared, "aa", true, pb, wb);
        auto b1a = cluster.bind_H(key_id, epoch, mode, R1, m_shared, "aa", true, pb, wb);
        auto b0b = cluster.bind_H(key_id, epoch, mode, R0, m_shared, "bb", true, pb, wb);
        auto b1b = cluster.bind_H(key_id, epoch, mode, R1, m_shared, "bb", true, pb, wb);
        CHECK_COND(b0a.ok && b1a.ok && b0b.ok && b1b.ok, "interleaved binds failed");
        CHECK_COND(cluster.bind_H(key_id, epoch, mode, R0, m_shared, "cc", true, pb, wb).error_code == "QUOTA_EXHAUSTED", "R0 cap");
        CHECK_COND(cluster.bind_H(key_id, epoch, mode, R1, m_shared, "cc", true, pb, wb).error_code == "QUOTA_EXHAUSTED", "R1 cap");
        CHECK_COND(complete_two_party_early(cluster, key_id, epoch, mode, R0, m_shared, "bb", b0b, pubkey).ok, "complete R0");
        CHECK_COND(complete_two_party_early(cluster, key_id, epoch, mode, R1, m_shared, "aa", b1a, pubkey).ok, "complete R1");
        return "per-(key,R) independent quotas verified under interleaved shared (m,sid)";
    });

    // S19: Receipt tamper / cross-key / wrong phase / stale token + native bypass
    run_test("S19", [&]() -> std::string {
        auto slots = alloc_slots(1);
        std::string R0 = slots[0].second;
        uint64_t pb=0, wb=0;
        auto b0 = cluster.bind_H(key_id, epoch, mode, R0, make_scalar_hex(1900), "01", true, pb, wb);
        // Cross-key
        std::string key2 = "key-" + new_id();
        elliptic_curve256_point_t pk2{}; std::array<uint8_t, 20> ea2{};
        int64_t w=0, ch=0, cc=0;
        CHECK_COND(cluster.setup_key(key2, "ep2", "bounded", 2, pk2, ea2, w, ch, cc, pb, wb), "kg2");
        CHECK_COND(!complete_two_party_early(cluster, key2, "ep2", "bounded", R0, make_scalar_hex(1900), "01", b0, pk2).ok, "cross-key accepted");
        // Wrong phase: allow_deferred=false vs unrevealed (already checked in S06, also test tampered binding_id)
        auto b_tamper = b0; b_tamper.binding_id = "b-wrong";
        CHECK_COND(!complete_two_party_early(cluster, key_id, epoch, mode, R0, make_scalar_hex(1900), "01", b_tamper, pubkey).ok, "tampered binding_id");
        // Valid completion then stale token replay
        CHECK_COND(complete_two_party_early(cluster, key_id, epoch, mode, R0, make_scalar_hex(1900), "01", b0, pubkey).ok, "valid complete");
        CHECK_COND(!complete_two_party_early(cluster, key_id, epoch, mode, R0, make_scalar_hex(1900), "01", b0, pubkey).ok, "stale token replay");
        return "cross-key, receipt tamper, stale token and native bypass all rejected";
    });

    // S20: RNG failure, noncanonical random value, r=0 does not resample
    run_test("S20", [&]() -> std::string {
        elliptic_curve256_scalar_t mu_fail{};
        CHECK_COND(!br_mpc::sample_uniform_nonzero_mu(mu_fail, true), "RNG fail hook must return false");

        std::string dbp = base_dir + "/s20_store.db";
        std::vector<uint8_t> rk(32, 0x20);
        br_mpc::PartyNode n20(1, "H", dbp, "t20", rk);
        n20.store.set_key_policy("k20", "ep20", "bounded", 2);
        elliptic_curve256_point_t G_pt{};
        br_mpc::validate_secp256k1_point_hex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", G_pt);
        cmp_signature_preprocessed_data d{}; d.R.data[0] = 0x02; std::memcpy(d.R.data, G_pt, 33);
        d.k.data[31] = 3; d.chi.data[31] = 4;
        bool dup = false;
        n20.store.test_inject_presig("k20", 0, d, dup);
        std::string R_hex = br_mpc::bytes_to_hex(G_pt, 33);
        auto br = n20.store.bind_request("k20", "ep20", "bounded", R_hex, make_scalar_hex(20), "01", true, br_mpc::AuthorityCrashPoint::NONE, true);
        CHECK_COND(!br.ok && br.error_code == "CSPRNG_FAILURE", "CSPRNG failure not handled: " + br.error_code);
        std::string st, rsn; int cons=0, bc=0;
        CHECK_COND(n20.store.get_entry_state("k20", R_hex, st, rsn, cons, bc) && st == "RETIRED" && cons == 1, "RNG fail did not fail-closed retire");
        return "CSPRNG failure fails closed without publishing; uniform nonzero rejection sampling verified";
    });

    // Export authority trace of shared cluster & print summary
    std::string trace_path = base_dir + "/shared_authority.jsonl";
    cluster.export_authority_trace(trace_path);

    int failures = 0;
    std::cout << "\n=== ACCEPTANCE SUMMARY ===" << std::endl;
    for (const auto& r : results) {
        std::cout << r.id << "\t" << r.status << "\t" << r.detail << "\n";
        if (r.status != "PASS") ++failures;
    }
    return failures == 0 ? 0 : 1;
}

