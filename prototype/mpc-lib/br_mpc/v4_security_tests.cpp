#include "coordinator_client.hpp"
#include "crypto_utils.hpp"
#include "sqlite_store.hpp"
#include "cosigner/cmp_signature_preprocessed_data.h"
#include "wire_ipc.hpp"

#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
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
                                   const NbAuthProof* nb_proof) {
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
    w.u8(static_cast<uint8_t>(AuthorityCrashPoint::NONE));
    w.u8(0);
    w.u8(0);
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
    cw.u8(0);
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
    hex_to_bytes(m_hex, m_bytes);
    if (m_bytes.size() != 32) return false;
    recoverable_signature raw{}, norm{};
    if (!aggregate_two_partial_sigs(pubkey, m_bytes.data(), psig_h, psig_c, raw, norm, true)) return false;
    out_r_hex = bytes_to_hex(norm.r, 32);
    return true;
}

void run_test(const std::string& id, const std::string& desc, const std::function<void()>& fn) {
    try {
        fn();
        ++g_pass;
        std::cout << "[PASS] " << id << " - " << desc << "\n";
    } catch (const std::exception& e) {
        ++g_fail;
        std::cout << "[FAIL] " << id << " - " << desc << " | " << e.what() << "\n";
    }
}

} // namespace

int main(int argc, char** argv) {
    std::string party_bin;
    std::string approver_bin;
    std::string work_root = "/tmp/br_mpc_v4_sec_tests";
    std::string ext_port_file;
    std::string ext_pubkey_file;
    std::string ext_auth_key_hex;
    std::string ext_sk_path;
    std::string ext_denied_sid;
    std::string ext_denied_m;

    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto next = [&](const char* name) -> std::string {
            if (i + 1 >= argc) throw std::runtime_error(std::string("Missing arg ") + name);
            return argv[++i];
        };
        if (a == "--party-bin") party_bin = next("--party-bin");
        else if (a == "--approver-bin") approver_bin = next("--approver-bin");
        else if (a == "--work-dir") work_root = next("--work-dir");
        else if (a == "--ext-approver-port-file") ext_port_file = next("--ext-approver-port-file");
        else if (a == "--ext-approver-pubkey-file") ext_pubkey_file = next("--ext-approver-pubkey-file");
        else if (a == "--ext-approver-auth-key") ext_auth_key_hex = next("--ext-approver-auth-key");
        else if (a == "--ext-approver-sk-path") ext_sk_path = next("--ext-approver-sk-path");
        else if (a == "--ext-approver-denied-sid") ext_denied_sid = next("--ext-approver-denied-sid");
        else if (a == "--ext-approver-denied-m") ext_denied_m = next("--ext-approver-denied-m");
    }
    if (party_bin.empty() || approver_bin.empty()) {
        std::cerr << "Usage: br_mpc_v4_security_tests --party-bin <path> --approver-bin <path> "
                     "[--work-dir <dir>] [--ext-approver-port-file <p> --ext-approver-pubkey-file <p> "
                     "--ext-approver-auth-key <hex> --ext-approver-sk-path <p> "
                     "--ext-approver-denied-sid <hex> --ext-approver-denied-m <hex>]\n";
        return 2;
    }

    std::filesystem::remove_all(work_root);
    std::filesystem::create_directories(work_root);

    // V4_S01: Distinct OS UID privilege isolation + kernel EACCES on approver_sk.bin + Approver-owned policy enforcement (no wire policy_allow)
    run_test("V4_S01", "Approver OS UID isolation (kernel EACCES on sk), Approver-owned policy file, and wire smuggling rejection", [&]() {
        check(!ext_port_file.empty() && !ext_pubkey_file.empty() && !ext_auth_key_hex.empty() && !ext_sk_path.empty(),
              "V4_S01 requires externally launched distinct-UID approver (--ext-approver-*)");

        TwoProcessCluster cl(party_bin, work_root + "/v4_s01", "v4_s01");
        cl.configure_external_approver(ext_port_file, ext_pubkey_file, ext_auth_key_hex, true);
        cl.start_all();

        auto am = cl.get_approver_metrics();
        uint32_t my_uid = static_cast<uint32_t>(::getuid());
        std::cout << "  [V4_S01] Coordinator UID=" << my_uid << ", Approver UID=" << am.uid
                  << ", GID=" << am.gid << ", policy_rules=" << am.policy_rules << "\n";
        check(am.uid != my_uid, "Approver must run under a distinct OS UID from Coordinator");
        check(am.policy_rules >= 3, "Approver policy file must be loaded with >=3 rules");

        // Verify OS kernel denies Coordinator opening approver_sk.bin with EACCES
        errno = 0;
        int fd = ::open(ext_sk_path.c_str(), O_RDONLY);
        int open_err = errno;
        if (fd >= 0) ::close(fd);
        std::cout << "  [V4_S01] open(approver_sk.bin, O_RDONLY) fd=" << fd
                  << " errno=" << open_err << " (" << std::strerror(open_err) << ")\n";
        check(fd < 0 && open_err == EACCES, "Kernel must reject Coordinator reading approver_sk.bin with EACCES");

        elliptic_curve256_point_t pk{};
        std::array<uint8_t, 20> ea{};
        int64_t wns = 0, ch = 0, cc = 0;
        uint64_t pb = 0, wb = 0;
        // Key matching allow_key_prefix "k-v4-"
        check(cl.setup_key("k-v4-allow", "ep1", "bounded", 4, pk, ea, wns, ch, cc, pb, wb, true), "setup k-v4-allow");
        auto pre = cl.preprocess_batch("k-v4-allow", 0, 2, false);
        check(pre.ok && pre.slots.size() == 2, "preproc 2 slots");
        std::string R0 = pre.slots[0].second;
        std::string R1 = pre.slots[1].second;

        std::string m_ok = hex32_from_tag("v4-m-ok");
        std::string sid_ok = hex32_from_tag("v4-sid-ok");
        std::string sid_deny = ext_denied_sid.empty() ? hex32_from_tag("v4-sid-deny") : ext_denied_sid;
        std::string m_deny = ext_denied_m.empty() ? hex32_from_tag("v4-m-deny") : ext_denied_m;

        // 1. Denied SID rejected by Approver's own policy file
        auto b_deny_sid = cl.bind_H("k-v4-allow", "ep1", "bounded", R0, m_ok, sid_deny, true, pb, wb);
        check(b_deny_sid.ok, "bind denied sid");
        std::string r_ds;
        check(compute_point_x_mod_q_hex(b_deny_sid.Y_hex, r_ds), "r_ds");
        auto tk_ds = cl.request_nb_auth_ticket(3, "k-v4-allow", "ep1", sid_deny, m_ok, R0, b_deny_sid.Y_hex,
                                               b_deny_sid.binding_id, r_ds, "tx:normal", now_unix_ms() + 60000);
        check(!tk_ds.ok && tk_ds.error_code == "POLICY_REJECTED", "Approver policy rejects denied sid");

        // 2. Denied message digest rejected by Approver's own policy file
        auto b_deny_m = cl.bind_H("k-v4-allow", "ep1", "bounded", R0, m_deny, sid_ok, true, pb, wb);
        check(b_deny_m.ok, "bind denied m");
        std::string r_dm;
        check(compute_point_x_mod_q_hex(b_deny_m.Y_hex, r_dm), "r_dm");
        auto tk_dm = cl.request_nb_auth_ticket(3, "k-v4-allow", "ep1", sid_ok, m_deny, R0, b_deny_m.Y_hex,
                                               b_deny_m.binding_id, r_dm, "tx:normal", now_unix_ms() + 60000);
        check(!tk_dm.ok && tk_dm.error_code == "POLICY_REJECTED", "Approver policy rejects denied m");

        // 3. Disallowed key prefix rejected by Approver's own policy file
        auto tk_badkey = cl.request_nb_auth_ticket(3, "k-rogue-key", "ep1", sid_ok, m_ok, R0, b_deny_sid.Y_hex,
                                                   b_deny_sid.binding_id, r_ds, "tx:normal", now_unix_ms() + 60000);
        check(!tk_badkey.ok && tk_badkey.error_code == "POLICY_REJECTED", "Approver policy rejects disallowed key prefix");

        // 4. Malicious Coordinator attempts legacy trailing policy_allow=1 byte smuggling -> rejected
        BinWriter raw_w;
        raw_w.u32(3);
        raw_w.str("k-v4-allow");
        raw_w.str("ep1");
        raw_w.str(sid_deny);
        raw_w.str(m_ok);
        raw_w.str(R0);
        raw_w.str(b_deny_sid.Y_hex);
        raw_w.str(b_deny_sid.binding_id);
        raw_w.str(r_ds);
        raw_w.str("tx:normal");
        raw_w.i64(now_unix_ms() + 60000);
        raw_w.u8(1); // Attempted legacy policy_allow=1 override!
        std::string rop;
        std::vector<uint8_t> rbuf;
        uint64_t apb = 0, awb = 0;
        check(cl.approver_rpc("APPROVE_NB_TICKET", raw_w.buf, rop, rbuf, apb, awb) && rop == "OK", "raw rpc ok");
        BinReader rr(rbuf);
        bool smuggle_ok = rr.u8() != 0;
        std::string smuggle_err = rr.str();
        check(!smuggle_ok && smuggle_err == "MALFORMED_REQUEST_TRAILING_BYTES",
              "Smuggled trailing policy_allow byte must be rejected: " + smuggle_err);

        // 5. Malicious Coordinator asks Approver for allowed sid_ok using denied binding's (R0, Y, binding_id) and presents to Party H for sid_deny -> Party H rejects!
        auto tk_sub = cl.request_nb_auth_ticket(3, "k-v4-allow", "ep1", sid_ok, m_ok, R0, b_deny_sid.Y_hex,
                                                b_deny_sid.binding_id, r_ds, "tx:normal", now_unix_ms() + 60000);
        check(tk_sub.ok, "Approver signs syntactically valid allowed sid_ok");
        auto h_sub = call_h_complete(cl, "k-v4-allow", "ep1", "bounded", "tx-sub", R0, m_ok, sid_deny,
                                     b_deny_sid.binding_id, b_deny_sid.receipt_mac_hex, false, &tk_sub.proof);
        check(!h_sub.ok && h_sub.err == "NB_AUTH_INVALID_TICKET",
              "Party H rejects sid-substituted ticket against persisted binding: " + h_sub.err);

        // 6. Legitimate allowed request succeeds end-to-end with verified secp256k1 signature
        auto b_ok = cl.bind_H("k-v4-allow", "ep1", "bounded", R1, m_ok, sid_ok, true, pb, wb);
        check(b_ok.ok, "bind ok");
        std::string r_ok;
        check(compute_point_x_mod_q_hex(b_ok.Y_hex, r_ok), "r_ok");
        auto tk_ok = cl.request_nb_auth_ticket(3, "k-v4-allow", "ep1", sid_ok, m_ok, R1, b_ok.Y_hex,
                                               b_ok.binding_id, r_ok, "tx:normal", now_unix_ms() + 60000);
        check(tk_ok.ok, "legitimate ticket approved by isolated UID approver");
        auto h_ok = call_h_complete(cl, "k-v4-allow", "ep1", "bounded", "tx-ok", R1, m_ok, sid_ok,
                                    b_ok.binding_id, b_ok.receipt_mac_hex, false, &tk_ok.proof);
        check(h_ok.ok, "Party H completes legitimate isolated NB-Auth");
        std::string actual_r;
        check(complete_c_and_verify(cl, "k-v4-allow", "tx-ok", R1, m_ok, h_ok.mu_hex, h_ok.Y_hex, pk, h_ok.psig, actual_r),
              "Full 2-of-2 signature verified");
        check(actual_r == r_ok, "Actual ECDSA r matches committed x(Y) mod q");

        cl.stop_all();
    });

    // V4_S02: Cross-session and cross-digest ticket replay rejected by Party H
    run_test("V4_S02", "Cross-session and cross-digest NB-Auth ticket replay rejected by Party H", [&]() {
        TwoProcessCluster cl(party_bin, work_root + "/v4_s02", "v4_s02");
        cl.configure_approver(approver_bin, 0, true);
        cl.start_all();

        elliptic_curve256_point_t pk{};
        std::array<uint8_t, 20> ea{};
        int64_t wns = 0, ch = 0, cc = 0;
        uint64_t pb = 0, wb = 0;
        check(cl.setup_key("k-s02", "ep1", "bounded", 4, pk, ea, wns, ch, cc, pb, wb, true), "setup");
        auto pre = cl.preprocess_batch("k-s02", 0, 1, false);
        std::string R = pre.slots[0].second;
        std::string m1 = hex32_from_tag("s02-m1");
        std::string m2 = hex32_from_tag("s02-m2");
        std::string s1 = hex32_from_tag("s02-s1");
        std::string s2 = hex32_from_tag("s02-s2");

        auto b11 = cl.bind_H("k-s02", "ep1", "bounded", R, m1, s1, true, pb, wb);
        auto b12 = cl.bind_H("k-s02", "ep1", "bounded", R, m1, s2, true, pb, wb);
        auto b21 = cl.bind_H("k-s02", "ep1", "bounded", R, m2, s1, true, pb, wb);
        check(b11.ok && b12.ok && b21.ok, "3 distinct binds");

        std::string r11;
        check(compute_point_x_mod_q_hex(b11.Y_hex, r11), "r11");
        auto tk11 = cl.request_nb_auth_ticket(3, "k-s02", "ep1", s1, m1, R, b11.Y_hex,
                                              b11.binding_id, r11, "ctx", now_unix_ms() + 60000);
        check(tk11.ok, "tk11 ok");

        auto c_xsid = call_h_complete(cl, "k-s02", "ep1", "bounded", "tx-xsid", R, m1, s2,
                                      b12.binding_id, b12.receipt_mac_hex, false, &tk11.proof);
        check(!c_xsid.ok && c_xsid.err == "NB_AUTH_INVALID_TICKET", "cross-session replay rejected: " + c_xsid.err);

        auto c_xmsg = call_h_complete(cl, "k-s02", "ep1", "bounded", "tx-xmsg", R, m2, s1,
                                      b21.binding_id, b21.receipt_mac_hex, false, &tk11.proof);
        check(!c_xmsg.ok && c_xmsg.err == "NB_AUTH_INVALID_TICKET", "cross-digest replay rejected: " + c_xmsg.err);

        // Original bound tuple still completes cleanly
        auto c_ok = call_h_complete(cl, "k-s02", "ep1", "bounded", "tx-ok", R, m1, s1,
                                    b11.binding_id, b11.receipt_mac_hex, false, &tk11.proof);
        check(c_ok.ok, "legitimate tuple completes after rejected replays");
        cl.stop_all();
    });

    // V4_S03: 32-way concurrent distinct H_BIND race strictly enforces quota b=4
    run_test("V4_S03", "32-way concurrent distinct H_BIND race strictly enforces quota b=4", [&]() {
        TwoProcessCluster cl(party_bin, work_root + "/v4_s03", "v4_s03");
        cl.configure_approver(approver_bin, 0, true);
        cl.start_all();

        elliptic_curve256_point_t pk{};
        std::array<uint8_t, 20> ea{};
        int64_t wns = 0, ch = 0, cc = 0;
        uint64_t pb = 0, wb = 0;
        check(cl.setup_key("k-s03", "ep1", "bounded", 4, pk, ea, wns, ch, cc, pb, wb, true), "setup cap=4");
        auto pre = cl.preprocess_batch("k-s03", 0, 1, false);
        std::string R = pre.slots[0].second;
        std::string m = hex32_from_tag("s03-m");

        constexpr int N = 32;
        std::atomic<int> ready{0};
        std::atomic<bool> go{false};
        std::atomic<int> ok_cnt{0};
        std::atomic<int> quota_rej_cnt{0};
        std::atomic<int> other_err_cnt{0};

        std::vector<std::thread> threads;
        threads.reserve(N);
        for (int i = 0; i < N; ++i) {
            threads.emplace_back([&, i]() {
                std::string sid = hex32_from_tag("s03-race-" + std::to_string(i));
                ++ready;
                while (!go.load()) std::this_thread::yield();
                uint64_t lpb = 0, lwb = 0;
                auto br = cl.bind_H("k-s03", "ep1", "bounded", R, m, sid, true, lpb, lwb);
                if (br.ok && !br.cached_hit) ++ok_cnt;
                else if (br.error_code == "QUOTA_EXHAUSTED") ++quota_rej_cnt;
                else ++other_err_cnt;
            });
        }
        while (ready.load() < N) std::this_thread::yield();
        go.store(true);
        for (auto& t : threads) t.join();

        auto pm = cl.get_metrics("H", "k-s03");
        std::cout << "  [V4_S03] ok=" << ok_cnt.load() << " quota_rej=" << quota_rej_cnt.load()
                  << " other=" << other_err_cnt.load()
                  << " | sub_N_new=" << pm.sub_N_new << " sub_N_rejected=" << pm.sub_N_rejected << "\n";
        check(ok_cnt.load() == 4, "Exactly 4 distinct bindings must succeed under cap=4");
        check(quota_rej_cnt.load() == N - 4, "Remaining 28 must fail with QUOTA_EXHAUSTED");
        check(other_err_cnt.load() == 0, "Zero unexpected errors");
        check(pm.total_bindings == 4 && pm.sub_N_new == 4 && pm.sub_N_rejected == N - 4,
              "DB counters must match 32-way race outcome");
        cl.stop_all();
    });

    // V4_S04: Exact retransmit at used==b returns cached (mu, Y) without consuming quota
    run_test("V4_S04", "Exact retransmit (R,m,sid) at used==b returns identical (mu,Y) without consuming quota", [&]() {
        TwoProcessCluster cl(party_bin, work_root + "/v4_s04", "v4_s04");
        cl.configure_approver(approver_bin, 0, true);
        cl.start_all();

        elliptic_curve256_point_t pk{};
        std::array<uint8_t, 20> ea{};
        int64_t wns = 0, ch = 0, cc = 0;
        uint64_t pb = 0, wb = 0;
        check(cl.setup_key("k-s04", "ep1", "bounded", 2, pk, ea, wns, ch, cc, pb, wb, true), "setup cap=2");
        auto pre = cl.preprocess_batch("k-s04", 0, 1, false);
        std::string R = pre.slots[0].second;
        std::string m1 = hex32_from_tag("s04-m1");
        std::string s1 = hex32_from_tag("s04-s1");
        std::string s2 = hex32_from_tag("s04-s2");
        std::string s3 = hex32_from_tag("s04-s3");

        auto b1 = cl.bind_H("k-s04", "ep1", "bounded", R, m1, s1, true, pb, wb);
        auto b2 = cl.bind_H("k-s04", "ep1", "bounded", R, m1, s2, true, pb, wb);
        check(b1.ok && !b1.cached_hit && b2.ok && !b2.cached_hit, "2 distinct binds fill cap=2");

        // 3rd distinct binding must be rejected
        auto b3_new = cl.bind_H("k-s04", "ep1", "bounded", R, m1, s3, true, pb, wb);
        check(!b3_new.ok && b3_new.error_code == "QUOTA_EXHAUSTED", "3rd distinct bind rejected");

        // Exact retransmit of (R, m1, s1) at used==b must succeed from cache and return identical (mu, Y, binding_id)
        auto b1_rep = cl.bind_H("k-s04", "ep1", "bounded", R, m1, s1, true, pb, wb);
        check(b1_rep.ok && b1_rep.cached_hit, "Exact retransmit at used==b hits cache");
        check(b1_rep.binding_id == b1.binding_id && b1_rep.mu_hex == b1.mu_hex &&
              b1_rep.Y_hex == b1.Y_hex && b1_rep.receipt_mac_hex == b1.receipt_mac_hex,
              "Cached retransmit returns bit-identical (binding_id, mu, Y, receipt_mac)");

        auto pm = cl.get_metrics("H", "k-s04");
        check(pm.total_bindings == 2 && pm.sub_N_new == 2 && pm.sub_N_cached == 1 && pm.sub_N_rejected == 1,
              "Exact retransmit increments sub_N_cached, not sub_N_new");
        cl.stop_all();
    });

    // V4_S05: Retired entry persists across SIGKILL hard crash + clean restart
    run_test("V4_S05", "Retired entry and oracle counters persist across SIGKILL hard crash and clean restart", [&]() {
        TwoProcessCluster cl(party_bin, work_root + "/v4_s05", "v4_s05");
        cl.configure_approver(approver_bin, 0, true);
        cl.start_all();

        elliptic_curve256_point_t pk{};
        std::array<uint8_t, 20> ea{};
        int64_t wns = 0, ch = 0, cc = 0;
        uint64_t pb = 0, wb = 0;
        check(cl.setup_key("k-s05", "ep1", "bounded", 4, pk, ea, wns, ch, cc, pb, wb, true), "setup");
        auto pre = cl.preprocess_batch("k-s05", 0, 1, false);
        std::string R = pre.slots[0].second;
        std::string m = hex32_from_tag("s05-m");
        std::string s = hex32_from_tag("s05-s");

        auto b = cl.bind_H("k-s05", "ep1", "bounded", R, m, s, true, pb, wb);
        check(b.ok, "bind");
        check(cl.retire_both("k-s05", R, "clean_discard", pb, wb), "retire");

        // Hard SIGKILL Party H and restart
        cl.kill_party_hard("H");
        cl.restart_party("H");

        // After restart, bind and complete on retired R must both be rejected
        auto b_after = cl.bind_H("k-s05", "ep1", "bounded", R, m, hex32_from_tag("s05-s2"), true, pb, wb);
        check(!b_after.ok && b_after.error_code == "ENTRY_RETIRED", "H_BIND after SIGKILL rejected as ENTRY_RETIRED");

        std::string r_exp;
        check(compute_point_x_mod_q_hex(b.Y_hex, r_exp), "r_exp");
        auto tk = cl.request_nb_auth_ticket(3, "k-s05", "ep1", s, m, R, b.Y_hex, b.binding_id, r_exp, "ctx", now_unix_ms() + 60000);
        check(tk.ok, "ticket");
        auto c_after = call_h_complete(cl, "k-s05", "ep1", "bounded", "tx-after", R, m, s, b.binding_id, b.receipt_mac_hex, false, &tk.proof);
        check(!c_after.ok && c_after.err == "ALREADY_RETIRED", "H_COMPLETE after SIGKILL rejected as ALREADY_RETIRED");

        // Also test clean stop + restart persistence
        cl.stop_party(cl._H);
        cl.start_party(cl._H);
        auto pm = cl.get_metrics("H", "k-s05");
        check(pm.live_entries == 0 && pm.retired_entries == 1 && pm.sub_P_accepted == 1 &&
              pm.sub_N_new == 1 && pm.sub_N_rejected == 1 && pm.sub_S_rejected == 1,
              "Retired state & oracle counters persist across SIGKILL and clean restart");
        cl.stop_all();
    });

    // V4_S06: Completion request after honest share release rejected (ALREADY_RETIRED)
    run_test("V4_S06", "Completion request after honest share release rejected with ALREADY_RETIRED", [&]() {
        TwoProcessCluster cl(party_bin, work_root + "/v4_s06", "v4_s06");
        cl.configure_approver(approver_bin, 0, true);
        cl.start_all();

        elliptic_curve256_point_t pk{};
        std::array<uint8_t, 20> ea{};
        int64_t wns = 0, ch = 0, cc = 0;
        uint64_t pb = 0, wb = 0;
        check(cl.setup_key("k-s06", "ep1", "bounded", 4, pk, ea, wns, ch, cc, pb, wb, true), "setup");
        auto pre = cl.preprocess_batch("k-s06", 0, 1, false);
        std::string R = pre.slots[0].second;
        std::string m1 = hex32_from_tag("s06-m1");
        std::string s1 = hex32_from_tag("s06-s1");
        std::string s2 = hex32_from_tag("s06-s2");

        auto b1 = cl.bind_H("k-s06", "ep1", "bounded", R, m1, s1, true, pb, wb);
        auto b2 = cl.bind_H("k-s06", "ep1", "bounded", R, m1, s2, true, pb, wb);
        check(b1.ok && b2.ok, "2 binds");

        std::string r1, r2;
        check(compute_point_x_mod_q_hex(b1.Y_hex, r1) && compute_point_x_mod_q_hex(b2.Y_hex, r2), "r1/r2");
        auto tk1 = cl.request_nb_auth_ticket(3, "k-s06", "ep1", s1, m1, R, b1.Y_hex, b1.binding_id, r1, "ctx", now_unix_ms() + 60000);
        auto tk2 = cl.request_nb_auth_ticket(3, "k-s06", "ep1", s2, m1, R, b2.Y_hex, b2.binding_id, r2, "ctx", now_unix_ms() + 60000);
        check(tk1.ok && tk2.ok, "tickets");

        auto c1 = call_h_complete(cl, "k-s06", "ep1", "bounded", "tx-1", R, m1, s1, b1.binding_id, b1.receipt_mac_hex, false, &tk1.proof);
        check(c1.ok, "first completion releases honest share");

        // Second completion on SAME binding AND on SECOND valid binding with valid ticket both rejected!
        auto c1_dup = call_h_complete(cl, "k-s06", "ep1", "bounded", "tx-1-dup", R, m1, s1, b1.binding_id, b1.receipt_mac_hex, false, &tk1.proof);
        auto c2_after = call_h_complete(cl, "k-s06", "ep1", "bounded", "tx-2-after", R, m1, s2, b2.binding_id, b2.receipt_mac_hex, false, &tk2.proof);
        check(!c1_dup.ok && c1_dup.err == "ALREADY_RETIRED", "Replay of completed binding rejected");
        check(!c2_after.ok && c2_after.err == "ALREADY_RETIRED", "Second binding on same R rejected after share release");

        auto pm = cl.get_metrics("H", "k-s06");
        check(pm.retired_completion == 1 && pm.sub_S_accepted == 1 && pm.sub_S_rejected == 2,
              "S counters reflect 1 accepted + 2 rejected");
        cl.stop_all();
    });

    // V4_S07: Exact per-oracle submission counters (P/N/S accepted, cached, rejected) verified 100% against ground truth
    run_test("V4_S07", "Exact per-oracle submission counters (P/N/S accepted, cached, rejected) match ground truth 100%", [&]() {
        TwoProcessCluster cl(party_bin, work_root + "/v4_s07", "v4_s07");
        cl.configure_approver(approver_bin, 0, true);
        cl.start_all();

        elliptic_curve256_point_t pk{};
        std::array<uint8_t, 20> ea{};
        int64_t wns = 0, ch = 0, cc = 0;
        uint64_t pb = 0, wb = 0;
        check(cl.setup_key("k-s07", "ep1", "bounded", 2, pk, ea, wns, ch, cc, pb, wb, true), "setup cap=2");

        // P: 3 unique slots -> sub_P_accepted = 3, sub_P_rejected = 0
        auto pre = cl.preprocess_batch("k-s07", 0, 3, false);
        check(pre.ok && pre.slots.size() == 3, "preproc 3 slots");
        std::string R0 = pre.slots[0].second;
        std::string R1 = pre.slots[1].second;

        // Also verify duplicate-R P rejection counter via SqliteStore::test_inject_presig (no extra RPC hook needed)
        {
            std::vector<uint8_t> rk(32, 0x42);
            SqliteStore dup_store(work_root + "/v4_s07_dup.db", "H", rk);
            dup_store.set_key_policy("k-dup", "ep1", "bounded", 2);
            cmp_signature_preprocessed_data d1{};
            std::vector<uint8_t> r_bytes;
            hex_to_bytes(R0, r_bytes);
            std::memcpy(d1.R.data, r_bytes.data(), sizeof(elliptic_curve256_point_t));
            bool dup_flag = false;
            check(dup_store.test_inject_presig("k-dup", 0, d1, dup_flag) && !dup_flag, "1st inject accepted");
            check(dup_store.test_inject_presig("k-dup", 1, d1, dup_flag) && dup_flag, "2nd inject dup rejected");
            auto dlc = dup_store.get_ledger_counts("k-dup");
            check(dlc.sub_P_accepted == 1 && dlc.sub_P_rejected == 1 && dlc.duplicate_r_rejects == 1,
                  "Duplicate R injection increments sub_P_rejected and duplicate_r_rejects");
        }

        // N:
        //  - 2 new distinct binds on R0 (cap=2) -> sub_N_new = 2
        //  - 1 new distinct bind on R1 -> sub_N_new = 3
        //  - 2 exact retransmits on R0 -> sub_N_cached = 2
        //  - 1 quota-exhausted bind on R0 -> sub_N_rejected = 1
        //  - 1 wrong-epoch bind on R1 -> sub_N_rejected = 2
        //  - 1 invalid-input bind (bad hex) -> sub_N_rejected = 3
        std::string m = hex32_from_tag("s07-m");
        std::string s1 = hex32_from_tag("s07-s1");
        std::string s2 = hex32_from_tag("s07-s2");
        std::string s3 = hex32_from_tag("s07-s3");

        auto b01 = cl.bind_H("k-s07", "ep1", "bounded", R0, m, s1, true, pb, wb);
        auto b02 = cl.bind_H("k-s07", "ep1", "bounded", R0, m, s2, true, pb, wb);
        auto b11 = cl.bind_H("k-s07", "ep1", "bounded", R1, m, s1, true, pb, wb);
        check(b01.ok && b02.ok && b11.ok, "3 new binds");

        auto b01_c1 = cl.bind_H("k-s07", "ep1", "bounded", R0, m, s1, true, pb, wb);
        auto b02_c2 = cl.bind_H("k-s07", "ep1", "bounded", R0, m, s2, true, pb, wb);
        check(b01_c1.ok && b01_c1.cached_hit && b02_c2.ok && b02_c2.cached_hit, "2 cached hits");

        auto b03_q = cl.bind_H("k-s07", "ep1", "bounded", R0, m, s3, true, pb, wb);
        auto b1_ep = cl.bind_H("k-s07", "ep-WRONG", "bounded", R1, m, s2, true, pb, wb);
        auto b_inv = cl.bind_H("k-s07", "ep1", "bounded", "not-valid-hex", m, s2, true, pb, wb);
        check(!b03_q.ok && !b1_ep.ok && !b_inv.ok, "3 rejected N submissions");

        // S:
        //  - 1 missing ticket on R0 -> sub_S_rejected = 1
        //  - 1 invalid-input on S -> sub_S_rejected = 2
        //  - 1 valid completion on R0 -> sub_S_accepted = 1
        //  - 1 replay after completion on R0 -> sub_S_rejected = 3
        auto s_miss = call_h_complete(cl, "k-s07", "ep1", "bounded", "tx-m", R0, m, s1, b01.binding_id, b01.receipt_mac_hex, false, nullptr);
        auto s_inv = call_h_complete(cl, "k-s07", "ep1", "bounded", "tx-i", "bad-hex", m, s1, b01.binding_id, b01.receipt_mac_hex, false, nullptr);
        check(!s_miss.ok && !s_inv.ok, "2 rejected S before accept");

        std::string r01;
        check(compute_point_x_mod_q_hex(b01.Y_hex, r01), "r01");
        auto tk01 = cl.request_nb_auth_ticket(3, "k-s07", "ep1", s1, m, R0, b01.Y_hex, b01.binding_id, r01, "ctx", now_unix_ms() + 60000);
        check(tk01.ok, "tk01");
        auto s_ok = call_h_complete(cl, "k-s07", "ep1", "bounded", "tx-ok", R0, m, s1, b01.binding_id, b01.receipt_mac_hex, false, &tk01.proof);
        check(s_ok.ok, "1 accepted S");
        auto s_rep = call_h_complete(cl, "k-s07", "ep1", "bounded", "tx-rep", R0, m, s1, b01.binding_id, b01.receipt_mac_hex, false, &tk01.proof);
        check(!s_rep.ok, "1 rejected S replay");

        auto pm = cl.get_metrics("H", "k-s07");
        std::cout << "  [V4_S07] P=(" << pm.sub_P_accepted << "," << pm.sub_P_rejected << ")"
                  << " N=(new=" << pm.sub_N_new << ",cached=" << pm.sub_N_cached << ",rej=" << pm.sub_N_rejected << ")"
                  << " S=(acc=" << pm.sub_S_accepted << ",rej=" << pm.sub_S_rejected << ")\n";
        check(pm.sub_P_accepted == 3, "sub_P_accepted == 3");
        check(pm.sub_P_rejected == 0, "sub_P_rejected == 0");
        check(pm.sub_N_new == 3, "sub_N_new == 3");
        check(pm.sub_N_cached == 2, "sub_N_cached == 2");
        check(pm.sub_N_rejected == 3, "sub_N_rejected == 3");
        check(pm.sub_S_accepted == 1, "sub_S_accepted == 1");
        check(pm.sub_S_rejected == 3, "sub_S_rejected == 3");
        cl.stop_all();
    });

    std::cout << "V4_SECURITY_SUMMARY pass=" << g_pass << " fail=" << g_fail << "\n";
    return (g_fail == 0) ? 0 : 1;
}
