#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <vector>
#include "cosigner/types.h"

namespace br_mpc {

inline constexpr size_t SCALAR_BYTES = 32;
inline constexpr size_t POINT_BYTES = 33;

std::string bytes_to_hex(const uint8_t* data, size_t len);
inline std::string bytes_to_hex(const std::vector<uint8_t>& v) {
    return bytes_to_hex(v.data(), v.size());
}
bool hex_to_bytes(const std::string& hex, std::vector<uint8_t>& out);
bool is_lowercase_hex(const std::string& s);

bool validate_secp256k1_point_hex(const std::string& hex, elliptic_curve256_point_t& out);
bool validate_secp256k1_scalar_hex(const std::string& hex, bool require_nonzero, elliptic_curve256_scalar_t& out);
bool scalar_bytes_to_mod_q(const uint8_t hash32[32], elliptic_curve256_scalar_t& out_scalar, bool& reduced);

bool sample_uniform_nonzero_mu(elliptic_curve256_scalar_t& out_mu, bool force_rng_fail_test_only = false);
bool compute_point_mul_secp256k1(const elliptic_curve256_point_t& base_R,
                                 const elliptic_curve256_scalar_t& scalar_mu,
                                 elliptic_curve256_point_t& out_Y);

std::vector<uint8_t> hmac_sha256(const std::vector<uint8_t>& key, const uint8_t* data, size_t len);
inline std::vector<uint8_t> hmac_sha256(const std::vector<uint8_t>& key, const std::string& s) {
    return hmac_sha256(key, reinterpret_cast<const uint8_t*>(s.data()), s.size());
}
bool constant_time_equal(const std::vector<uint8_t>& a, const std::vector<uint8_t>& b);

int64_t now_mono_ns();
int64_t now_unix_ms();
int64_t now_process_cpu_ns();
int64_t now_thread_cpu_ns();

std::vector<uint8_t> keccak256(const uint8_t* data, size_t len);
inline std::vector<uint8_t> keccak256(const std::vector<uint8_t>& v) {
    return keccak256(v.data(), v.size());
}

bool pubkey33_to_eth_address(const elliptic_curve256_point_t& pubkey33, std::array<uint8_t, 20>& out_addr);

struct EvmTxParams {
    uint64_t chain_id = 31337;
    uint64_t nonce = 0;
    uint64_t gas_price_wei = 1000000000ULL;
    uint64_t gas_limit = 21000ULL;
    std::array<uint8_t, 20> to{};
    uint64_t value_wei = 1000000000000000ULL;
    std::vector<uint8_t> data;
};

EvmTxParams make_synthetic_evm_tx(uint64_t seed, uint64_t tx_index);
std::vector<uint8_t> rlp_encode_unsigned_eip155(const EvmTxParams& tx);
std::vector<uint8_t> rlp_encode_signed_eip155(const EvmTxParams& tx,
                                              const elliptic_curve256_scalar_t& r,
                                              const elliptic_curve256_scalar_t& s,
                                              uint8_t rec_id);
std::array<uint8_t, 32> evm_tx_sighash(const EvmTxParams& tx);

bool verify_secp256k1_signature_independent(const elliptic_curve256_point_t& pubkey33,
                                            const uint8_t msg32[32],
                                            const elliptic_curve256_scalar_t& r,
                                            const elliptic_curve256_scalar_t& s,
                                            uint8_t rec_id,
                                            const std::array<uint8_t, 20>* expected_eth_addr = nullptr);

std::string json_escape(const std::string& s);

// Phase 2: Exact thread-local per-RPC CPU breakdown (disjoint categories)
struct RpcCpuBreakdown {
    int64_t handler_cpu_ns = 0;
    int64_t state_cpu_ns = 0;
    int64_t bind_crypto_cpu_ns = 0;
    int64_t sign_crypto_cpu_ns = 0;
};

void reset_rpc_cpu_counters();
RpcCpuBreakdown get_rpc_cpu_counters();

struct ScopedStateCpu {
    int64_t t0 = 0;
    bool active = false;
    ScopedStateCpu();
    ~ScopedStateCpu();
    ScopedStateCpu(const ScopedStateCpu&) = delete;
    ScopedStateCpu& operator=(const ScopedStateCpu&) = delete;
};

struct ScopedBindCryptoCpu {
    int64_t t0 = 0;
    ScopedBindCryptoCpu();
    ~ScopedBindCryptoCpu();
    ScopedBindCryptoCpu(const ScopedBindCryptoCpu&) = delete;
    ScopedBindCryptoCpu& operator=(const ScopedBindCryptoCpu&) = delete;
};

struct ScopedSignCryptoCpu {
    int64_t t0 = 0;
    ScopedSignCryptoCpu();
    ~ScopedSignCryptoCpu();
    ScopedSignCryptoCpu(const ScopedSignCryptoCpu&) = delete;
    ScopedSignCryptoCpu& operator=(const ScopedSignCryptoCpu&) = delete;
};

// Phase 2/3: Proposed Nonce-Bound External Transaction Authorization (NB-Auth)
bool compute_point_x_mod_q_hex(const std::string& point33_hex, std::string& out_r_hex);

// Phase 3 (Task 1): Canonical length-prefixed domain-separated NB-Auth v3 ticket hashing & verification
std::array<uint8_t, 32> compute_nb_auth_ticket_hash_v3(uint32_t proto_ver,
                                                       const std::string& key_id,
                                                       const std::string& epoch,
                                                       const std::string& sid_hex,
                                                       const std::string& m_hex,
                                                       const std::string& R_hex,
                                                       const std::string& Y_hex,
                                                       const std::string& binding_id,
                                                       const std::string& r_exp_hex,
                                                       const std::string& auth_context,
                                                       int64_t expiry_unix_ms);

bool verify_nb_auth_ticket_v3(const std::string& approver_pubkey33_hex,
                              uint32_t proto_ver,
                              const std::string& key_id,
                              const std::string& epoch,
                              const std::string& sid_hex,
                              const std::string& m_hex,
                              const std::string& R_hex,
                              const std::string& Y_hex,
                              const std::string& binding_id,
                              const std::string& r_exp_hex,
                              const std::string& auth_context,
                              int64_t expiry_unix_ms,
                              const std::vector<uint8_t>& sig64);

std::array<uint8_t, 32> compute_digest_only_ticket_hash_v3(uint32_t proto_ver,
                                                           const std::string& key_id,
                                                           const std::string& epoch,
                                                           const std::string& sid_hex,
                                                           const std::string& m_hex,
                                                           const std::string& auth_context,
                                                           int64_t expiry_unix_ms);

bool verify_digest_only_ticket_v3(const std::string& approver_pubkey33_hex,
                                  uint32_t proto_ver,
                                  const std::string& key_id,
                                  const std::string& epoch,
                                  const std::string& sid_hex,
                                  const std::string& m_hex,
                                  const std::string& auth_context,
                                  int64_t expiry_unix_ms,
                                  const std::vector<uint8_t>& sig64);

class ExternalPolicyApprover {
public:
    explicit ExternalPolicyApprover(uint64_t seed = 0x4E4241555448ULL);
    ~ExternalPolicyApprover();
    ExternalPolicyApprover(const ExternalPolicyApprover&) = delete;
    ExternalPolicyApprover& operator=(const ExternalPolicyApprover&) = delete;

    // Early-bind ticket committed to (key_id, m, sid, R, Y, r_exp = x(Y) mod q)
    bool issue_nb_auth_ticket(const std::string& key_id,
                              const std::string& m_hex,
                              const std::string& sid_hex,
                              const std::string& R_hex,
                              const std::string& Y_hex,
                              const std::string& r_exp_hex,
                              std::array<uint8_t, 64>& out_sig64) const;

    bool verify_nb_auth_ticket(const std::string& key_id,
                               const std::string& m_hex,
                               const std::string& sid_hex,
                               const std::string& R_hex,
                               const std::string& Y_hex,
                               const std::string& r_exp_hex,
                               const std::array<uint8_t, 64>& sig64) const;

    // Deferred digest-only ticket committed only to (key_id, m, sid) (cannot pre-commit r_exp)
    bool issue_digest_only_ticket(const std::string& key_id,
                                  const std::string& m_hex,
                                  const std::string& sid_hex,
                                  std::array<uint8_t, 64>& out_sig64) const;

    bool verify_digest_only_ticket(const std::string& key_id,
                                   const std::string& m_hex,
                                   const std::string& sid_hex,
                                   const std::array<uint8_t, 64>& sig64) const;

private:
    std::array<uint8_t, 32> _privkey{};
    std::array<uint8_t, 33> _pubkey33{};
};

} // namespace br_mpc
