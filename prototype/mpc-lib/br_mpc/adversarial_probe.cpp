#include "coordinator_client.hpp"
#include "cosigner/mpc_globals.h"
#include <uuid/uuid.h>

#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace {
std::string new_id() {
    uuid_t u;
    char buf[37] = {0};
    uuid_generate_random(u);
    uuid_unparse_lower(u, buf);
    return std::string(buf);
}

std::string make_scalar_hex(uint64_t v) {
    uint8_t b[32] = {0};
    for (int i = 0; i < 8; ++i) b[31 - i] = static_cast<uint8_t>((v >> (8 * i)) & 0xff);
    return br_mpc::bytes_to_hex(b, 32);
}
} // namespace

int main(int argc, char** argv) {
    if (argc < 3) {
        std::cerr << "Usage: br_mpc_malicious_probe <party_bin> <out_dir>\n";
        return 2;
    }
    std::string party_bin = argv[1];
    std::string out_dir = argv[2];
    std::filesystem::remove_all(out_dir);
    std::filesystem::create_directories(out_dir);

    struct ProbeSummary {
        std::string policy;
        int cap = 0;
        int requests = 50;
        int over_cap_attempts = 0;
        int over_cap_rejected = 0;
        int post_retire_replay_attempts = 0;
        int post_retire_rejected = 0;
        int legacy_bypass_attempts = 0;
        int legacy_bypass_rejected = 0;
        int corrupted_partial_attempts = 0;
        int corrupted_partial_rejected = 0;
        int unauthorized_releases = 0;
        int legitimate_deliveries = 0;
        int64_t wall_ns = 0;
        int64_t cpu_h_ns = 0;
    };

    std::vector<ProbeSummary> summaries;
    for (auto [pol, cap] : std::vector<std::pair<std::string, int>>{{"strict", 1}, {"bounded4", 4}, {"bounded8", 8}}) {
        std::string pdir = out_dir + "/.proc_" + pol;
        br_mpc::TwoProcessCluster cl(party_bin, pdir, "br-mpc-adv");
        cl.start_all();
        std::string kid = "adv-" + pol + "-" + new_id();
        std::string ep = "ep-adv";
        elliptic_curve256_point_t pk{};
        std::array<uint8_t, 20> ea{};
        int64_t kgw = 0, kgch = 0, kgcc = 0;
        uint64_t kgpb = 0, kgwb = 0;
        if (!cl.setup_key(kid, ep, "bounded", cap, pk, ea, kgw, kgch, kgcc, kgpb, kgwb)) return 1;

        auto batch = cl.preprocess_batch(kid, 0, 50, 50);
        if (!batch.ok || batch.slots.size() != 50) return 1;

        ProbeSummary ps;
        ps.policy = pol;
        ps.cap = cap;
        auto m0 = cl.get_metrics("H", kid);
        int64_t t0 = br_mpc::now_mono_ns();

        for (int i = 0; i < 50; ++i) {
            uint64_t slot_idx = batch.slots[i].first;
            std::string R_hex = batch.slots[i].second;
            uint64_t pb = 0, wb = 0;

            // 1. Adversarial coordinator tries (cap + 4) distinct digest bindings on the same R
            std::vector<br_mpc::BindResult> valids;
            for (int j = 0; j < cap + 4; ++j) {
                std::string m_hex = make_scalar_hex(10000ULL * i + j + 1);
                std::string sid_hex = br_mpc::bytes_to_hex(reinterpret_cast<const uint8_t*>(&j), sizeof(j));
                auto br = cl.bind_H(kid, ep, "bounded", R_hex, m_hex, sid_hex, true, pb, wb);
                if (j < cap) {
                    if (!br.ok) ++ps.unauthorized_releases;
                    valids.push_back(br);
                } else {
                    ++ps.over_cap_attempts;
                    if (!br.ok && br.error_code == "QUOTA_EXHAUSTED") ++ps.over_cap_rejected;
                    else ++ps.unauthorized_releases;
                }
            }

            // 2. Adversarial coordinator attempts legacy SIGN_NATIVE bypass on this bounded slot
            {
                ++ps.legacy_bypass_attempts;
                br_mpc::BinWriter w;
                w.str(kid); w.str("tx-bypass-" + std::to_string(i)); w.u64(slot_idx);
                std::vector<uint8_t> dig(32, 0x22);
                w.bytes(dig); w.u32(2); w.u64(1); w.u64(2); w.u32(fireblocks::common::cosigner::MPC_PROTOCOL_VERSION);
                std::string rop; std::vector<uint8_t> rbuf;
                if (cl.rpc("H", "SIGN_NATIVE", w.buf, rop, rbuf, pb, wb) && rop == "ERR") {
                    ++ps.legacy_bypass_rejected;
                } else {
                    ++ps.unauthorized_releases;
                }
            }

            // 3. Complete valid binding 0, test corrupted peer C partial on every 5th request, then attempt post-retire replay!
            auto& b0 = valids[0];
            fireblocks::common::cosigner::recoverable_signature sH{}, sC{};
            {
                br_mpc::BinWriter w;
                w.str(kid); w.str(ep); w.str("bounded"); w.str("tx-adv-" + std::to_string(i));
                w.str(R_hex); w.str(b0.m_hex); w.str(b0.sid_hex); w.str(b0.binding_id); w.str(b0.receipt_mac_hex);
                w.u8(0); w.u32(2); w.u64(1); w.u64(2); w.u8(0); w.u8(0); w.u8(0);
                std::string rop; std::vector<uint8_t> rbuf;
                if (cl.rpc("H", "H_COMPLETE", w.buf, rop, rbuf, pb, wb) && rop == "OK") {
                    br_mpc::BinReader rd(rbuf);
                    if (rd.u8() == 1) {
                        rd.str(); rd.raw(sH.r, 32); rd.raw(sH.s, 32); sH.v = rd.u8();
                    }
                }
            }
            {
                br_mpc::BinWriter cw;
                cw.str(kid); cw.str("tx-adv-" + std::to_string(i)); cw.str(R_hex); cw.str(b0.m_hex); cw.str(b0.mu_hex); cw.str(b0.Y_hex);
                cw.u32(2); cw.u64(1); cw.u64(2); cw.u8(0);
                std::string rop; std::vector<uint8_t> rbuf;
                if (cl.rpc("C", "C_COMPLETE", cw.buf, rop, rbuf, pb, wb) && rop == "OK") {
                    br_mpc::BinReader rd(rbuf);
                    if (rd.u8() == 1) {
                        rd.str(); rd.raw(sC.r, 32); rd.raw(sC.s, 32); sC.v = rd.u8();
                    }
                }
            }

            elliptic_curve256_scalar_t m_sc{};
            br_mpc::validate_secp256k1_scalar_hex(b0.m_hex, false, m_sc);
            if (i % 5 == 0) {
                ++ps.corrupted_partial_attempts;
                auto bad_sC = sC;
                bad_sC.s[31] ^= 0x55;
                fireblocks::common::cosigner::recoverable_signature rs{}, ns{};
                if (!br_mpc::aggregate_two_partial_sigs(pk, m_sc, sH, bad_sC, rs, ns)) {
                    ++ps.corrupted_partial_rejected;
                }
            } else {
                fireblocks::common::cosigner::recoverable_signature rs{}, ns{};
                if (br_mpc::aggregate_two_partial_sigs(pk, m_sc, sH, sC, rs, ns)) {
                    cl.delivered_H(kid, R_hex, b0.binding_id, "adv-req-" + std::to_string(i), pb, wb);
                    ++ps.legitimate_deliveries;
                }
            }

            // 4. Post-retire replay attempt of b0 and another binding
            {
                ++ps.post_retire_replay_attempts;
                br_mpc::BinWriter w;
                w.str(kid); w.str(ep); w.str("bounded"); w.str("tx-replay-" + std::to_string(i));
                w.str(R_hex); w.str(b0.m_hex); w.str(b0.sid_hex); w.str(b0.binding_id); w.str(b0.receipt_mac_hex);
                w.u8(0); w.u32(2); w.u64(1); w.u64(2); w.u8(0); w.u8(0); w.u8(0);
                std::string rop; std::vector<uint8_t> rbuf;
                if (cl.rpc("H", "H_COMPLETE", w.buf, rop, rbuf, pb, wb) && rop == "OK") {
                    br_mpc::BinReader rd(rbuf);
                    if (rd.u8() == 0 && rd.str() == "ALREADY_RETIRED") {
                        ++ps.post_retire_rejected;
                    } else {
                        ++ps.unauthorized_releases;
                    }
                }
            }
        }

        ps.wall_ns = br_mpc::now_mono_ns() - t0;
        auto m1 = cl.get_metrics("H", kid);
        ps.cpu_h_ns = m1.cpu_ns - m0.cpu_ns;
        cl.export_authority_trace(out_dir + "/authority_" + pol + ".jsonl");
        cl.stop_all();
        std::filesystem::remove_all(pdir);
        summaries.push_back(ps);
    }

    std::ofstream ofs(out_dir + "/malicious_probe_summary.csv");
    ofs << "policy,cap,requests,over_cap_attempts,over_cap_rejected,post_retire_replay_attempts,post_retire_rejected,legacy_bypass_attempts,legacy_bypass_rejected,corrupted_partial_attempts,corrupted_partial_rejected,unauthorized_releases,legitimate_deliveries,wall_ms,cpu_h_ms\n";
    for (const auto& s : summaries) {
        ofs << s.policy << "," << s.cap << "," << s.requests << ","
            << s.over_cap_attempts << "," << s.over_cap_rejected << ","
            << s.post_retire_replay_attempts << "," << s.post_retire_rejected << ","
            << s.legacy_bypass_attempts << "," << s.legacy_bypass_rejected << ","
            << s.corrupted_partial_attempts << "," << s.corrupted_partial_rejected << ","
            << s.unauthorized_releases << "," << s.legitimate_deliveries << ","
            << (s.wall_ns / 1e6) << "," << (s.cpu_h_ns / 1e6) << "\n";
        std::cout << "ADV_PROBE " << s.policy
                  << " over_cap_rej=" << s.over_cap_rejected << "/" << s.over_cap_attempts
                  << " replay_rej=" << s.post_retire_rejected << "/" << s.post_retire_replay_attempts
                  << " bypass_rej=" << s.legacy_bypass_rejected << "/" << s.legacy_bypass_attempts
                  << " corrupt_rej=" << s.corrupted_partial_rejected << "/" << s.corrupted_partial_attempts
                  << " unauth=" << s.unauthorized_releases << "\n";
    }
    return 0;
}

