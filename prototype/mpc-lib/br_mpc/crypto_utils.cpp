#include <chrono>
#include "crypto_utils.hpp"
#include "crypto/keccak1600/keccak1600.h"

#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/hmac.h>
#include <openssl/obj_mac.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <secp256k1.h>
#include <secp256k1_recovery.h>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <sstream>
#include <time.h>

namespace br_mpc {

namespace {

EC_GROUP* get_secp256k1_group() {
    thread_local struct GroupHolder {
        EC_GROUP* grp = EC_GROUP_new_by_curve_name(NID_secp256k1);
        ~GroupHolder() {
            if (grp) EC_GROUP_free(grp);
        }
    } holder;
    return holder.grp;
}

secp256k1_context* get_secp256k1_verify_ctx() {
    thread_local struct CtxHolder {
        secp256k1_context* ctx = secp256k1_context_create(SECP256K1_CONTEXT_VERIFY);
        ~CtxHolder() {
            if (ctx) secp256k1_context_destroy(ctx);
        }
    } holder;
    return holder.ctx;
}

std::vector<uint8_t> uint_to_be_minimal(uint64_t v) {
    if (v == 0) return {};
    std::vector<uint8_t> out;
    while (v > 0) {
        out.push_back(static_cast<uint8_t>(v & 0xff));
        v >>= 8;
    }
    std::reverse(out.begin(), out.end());
    return out;
}

std::vector<uint8_t> trim_leading_zeros(const uint8_t* data, size_t len) {
    size_t idx = 0;
    while (idx < len && data[idx] == 0) ++idx;
    return std::vector<uint8_t>(data + idx, data + len);
}

std::vector<uint8_t> rlp_encode_bytes(const uint8_t* data, size_t len) {
    if (len == 1 && data[0] < 0x80) {
        return {data[0]};
    }
    std::vector<uint8_t> out;
    if (len <= 55) {
        out.push_back(static_cast<uint8_t>(0x80 + len));
    } else {
        auto lb = uint_to_be_minimal(len);
        out.push_back(static_cast<uint8_t>(0xb7 + lb.size()));
        out.insert(out.end(), lb.begin(), lb.end());
    }
    out.insert(out.end(), data, data + len);
    return out;
}

std::vector<uint8_t> rlp_encode_bytes(const std::vector<uint8_t>& v) {
    return rlp_encode_bytes(v.data(), v.size());
}

std::vector<uint8_t> rlp_encode_list(const std::vector<std::vector<uint8_t>>& items) {
    std::vector<uint8_t> payload;
    for (const auto& item : items) {
        payload.insert(payload.end(), item.begin(), item.end());
    }
    std::vector<uint8_t> out;
    if (payload.size() <= 55) {
        out.push_back(static_cast<uint8_t>(0xc0 + payload.size()));
    } else {
        auto lb = uint_to_be_minimal(payload.size());
        out.push_back(static_cast<uint8_t>(0xf7 + lb.size()));
        out.insert(out.end(), lb.begin(), lb.end());
    }
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

} // namespace

std::string bytes_to_hex(const uint8_t* data, size_t len) {
    static const char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(kHex[(data[i] >> 4) & 0x0f]);
        out.push_back(kHex[data[i] & 0x0f]);
    }
    return out;
}

bool is_lowercase_hex(const std::string& s) {
    if (s.size() % 2 != 0) return false;
    for (unsigned char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

bool hex_to_bytes(const std::string& hex, std::vector<uint8_t>& out) {
    if (!is_lowercase_hex(hex)) return false;
    out.resize(hex.size() / 2);
    auto nibble = [](char c) -> uint8_t {
        return (c >= '0' && c <= '9') ? static_cast<uint8_t>(c - '0') : static_cast<uint8_t>(c - 'a' + 10);
    };
    for (size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<uint8_t>((nibble(hex[2 * i]) << 4) | nibble(hex[2 * i + 1]));
    }
    return true;
}

bool validate_secp256k1_point_hex(const std::string& hex, elliptic_curve256_point_t& out) {
    if (hex.size() != POINT_BYTES * 2) return false;
    std::vector<uint8_t> raw;
    if (!hex_to_bytes(hex, raw) || raw.size() != POINT_BYTES) return false;
    if (raw[0] != 0x02 && raw[0] != 0x03) return false;

    EC_GROUP* grp = get_secp256k1_group();
    BN_CTX* ctx = BN_CTX_new();
    EC_POINT* pt = EC_POINT_new(grp);
    bool ok = false;
    if (grp && ctx && pt) {
        if (EC_POINT_oct2point(grp, pt, raw.data(), raw.size(), ctx) == 1 &&
            !EC_POINT_is_at_infinity(grp, pt) &&
            EC_POINT_is_on_curve(grp, pt, ctx) == 1) {
            uint8_t roundtrip[POINT_BYTES] = {0};
            if (EC_POINT_point2oct(grp, pt, POINT_CONVERSION_COMPRESSED, roundtrip, POINT_BYTES, ctx) == POINT_BYTES &&
                std::memcmp(roundtrip, raw.data(), POINT_BYTES) == 0) {
                std::memcpy(out, raw.data(), POINT_BYTES);
                ok = true;
            }
        }
    }
    if (pt) EC_POINT_free(pt);
    if (ctx) BN_CTX_free(ctx);
    return ok;
}

bool validate_secp256k1_scalar_hex(const std::string& hex, bool require_nonzero, elliptic_curve256_scalar_t& out) {
    if (hex.size() != SCALAR_BYTES * 2) return false;
    std::vector<uint8_t> raw;
    if (!hex_to_bytes(hex, raw) || raw.size() != SCALAR_BYTES) return false;

    EC_GROUP* grp = get_secp256k1_group();
    const BIGNUM* order = grp ? EC_GROUP_get0_order(grp) : nullptr;
    BIGNUM* bn = BN_bin2bn(raw.data(), static_cast<int>(raw.size()), nullptr);
    bool ok = false;
    if (order && bn) {
        ok = (BN_cmp(bn, order) < 0) && (!require_nonzero || !BN_is_zero(bn));
        if (ok) {
            std::memcpy(out, raw.data(), SCALAR_BYTES);
        }
    }
    if (bn) BN_clear_free(bn);
    OPENSSL_cleanse(raw.data(), raw.size());
    return ok;
}

bool scalar_bytes_to_mod_q(const uint8_t hash32[32], elliptic_curve256_scalar_t& out_scalar, bool& reduced) {
    EC_GROUP* grp = get_secp256k1_group();
    const BIGNUM* order = grp ? EC_GROUP_get0_order(grp) : nullptr;
    BN_CTX* ctx = BN_CTX_new();
    BIGNUM* bn = BN_bin2bn(hash32, 32, nullptr);
    bool ok = false;
    reduced = false;
    if (order && ctx && bn) {
        if (BN_cmp(bn, order) >= 0) {
            reduced = true;
            if (!BN_mod(bn, bn, order, ctx)) {
                BN_clear_free(bn);
                BN_CTX_free(ctx);
                return false;
            }
        }
        ok = (BN_bn2binpad(bn, out_scalar, SCALAR_BYTES) == static_cast<int>(SCALAR_BYTES));
    }
    if (bn) BN_clear_free(bn);
    if (ctx) BN_CTX_free(ctx);
    return ok;
}

bool sample_uniform_nonzero_mu(elliptic_curve256_scalar_t& out_mu, bool force_rng_fail_test_only) {
    if (force_rng_fail_test_only) {
        OPENSSL_cleanse(out_mu, SCALAR_BYTES);
        return false;
    }
    EC_GROUP* grp = get_secp256k1_group();
    const BIGNUM* order = grp ? EC_GROUP_get0_order(grp) : nullptr;
    if (!order) return false;

    uint8_t buf[SCALAR_BYTES] = {0};
    BIGNUM* bn = BN_new();
    if (!bn) return false;

    bool ok = false;
    // Rejection sampling from 256-bit uniform CSPRNG output into {1, ..., q-1}.
    for (int attempt = 0; attempt < 256; ++attempt) {
        if (RAND_bytes(buf, sizeof(buf)) != 1) {
            break;
        }
        if (!BN_bin2bn(buf, sizeof(buf), bn)) {
            break;
        }
        if (!BN_is_zero(bn) && BN_cmp(bn, order) < 0) {
            if (BN_bn2binpad(bn, out_mu, SCALAR_BYTES) == static_cast<int>(SCALAR_BYTES)) {
                ok = true;
            }
            break;
        }
    }
    OPENSSL_cleanse(buf, sizeof(buf));
    BN_clear_free(bn);
    return ok;
}

bool compute_point_mul_secp256k1(const elliptic_curve256_point_t& base_R,
                                 const elliptic_curve256_scalar_t& scalar_mu,
                                 elliptic_curve256_point_t& out_Y) {
    EC_GROUP* grp = get_secp256k1_group();
    BN_CTX* ctx = BN_CTX_new();
    EC_POINT* p = EC_POINT_new(grp);
    EC_POINT* res = EC_POINT_new(grp);
    BIGNUM* bn_mu = BN_bin2bn(scalar_mu, SCALAR_BYTES, nullptr);
    bool ok = false;
    if (grp && ctx && p && res && bn_mu && !BN_is_zero(bn_mu)) {
        if (EC_POINT_oct2point(grp, p, base_R, POINT_BYTES, ctx) == 1 &&
            !EC_POINT_is_at_infinity(grp, p) &&
            EC_POINT_mul(grp, res, nullptr, p, bn_mu, ctx) == 1 &&
            !EC_POINT_is_at_infinity(grp, res) &&
            EC_POINT_point2oct(grp, res, POINT_CONVERSION_COMPRESSED, out_Y, POINT_BYTES, ctx) == POINT_BYTES) {
            ok = true;
        }
    }
    if (bn_mu) BN_clear_free(bn_mu);
    if (res) EC_POINT_free(res);
    if (p) EC_POINT_free(p);
    if (ctx) BN_CTX_free(ctx);
    return ok;
}

std::vector<uint8_t> hmac_sha256(const std::vector<uint8_t>& key, const uint8_t* data, size_t len) {
    std::vector<uint8_t> mac(32, 0);
    unsigned int out_len = 0;
    HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()), data, len, mac.data(), &out_len);
    mac.resize(out_len);
    return mac;
}

bool constant_time_equal(const std::vector<uint8_t>& a, const std::vector<uint8_t>& b) {
    if (a.size() != b.size()) return false;
    if (a.empty()) return true;
    return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

int64_t now_unix_ms() {
    auto now = std::chrono::system_clock::now().time_since_epoch();
    return std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
}

int64_t now_mono_ns() {
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<int64_t>(ts.tv_sec) * 1000000000LL + static_cast<int64_t>(ts.tv_nsec);
}

int64_t now_process_cpu_ns() {
    struct timespec ts{};
    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts);
    return static_cast<int64_t>(ts.tv_sec) * 1000000000LL + static_cast<int64_t>(ts.tv_nsec);
}

int64_t now_thread_cpu_ns() {
    struct timespec ts{};
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts);
    return static_cast<int64_t>(ts.tv_sec) * 1000000000LL + static_cast<int64_t>(ts.tv_nsec);
}

std::vector<uint8_t> keccak256(const uint8_t* data, size_t len) {
    KECCAK1600_CTX ctx;
    keccak1600_init(&ctx, 256, KECCAK256_PAD);
    if (len > 0) {
        keccak1600_update(&ctx, data, len);
    }
    std::vector<uint8_t> digest(32, 0);
    keccak1600_final(&ctx, digest.data());
    return digest;
}

bool pubkey33_to_eth_address(const elliptic_curve256_point_t& pubkey33, std::array<uint8_t, 20>& out_addr) {
    secp256k1_context* ctx = get_secp256k1_verify_ctx();
    secp256k1_pubkey pk{};
    if (!secp256k1_ec_pubkey_parse(ctx, &pk, pubkey33, POINT_BYTES)) {
        return false;
    }
    uint8_t uncompressed[65] = {0};
    size_t ulen = sizeof(uncompressed);
    if (!secp256k1_ec_pubkey_serialize(ctx, uncompressed, &ulen, &pk, SECP256K1_EC_UNCOMPRESSED) || ulen != 65) {
        return false;
    }
    auto h = keccak256(uncompressed + 1, 64);
    std::memcpy(out_addr.data(), h.data() + 12, 20);
    return true;
}

EvmTxParams make_synthetic_evm_tx(uint64_t seed, uint64_t tx_index) {
    EvmTxParams tx;
    tx.chain_id = 31337;
    tx.nonce = tx_index;
    tx.gas_price_wei = 1000000000ULL + (tx_index % 17) * 1000000ULL;
    tx.gas_limit = 21000ULL;
    std::string label = "br-mpc-synthetic-to:" + std::to_string(seed) + ":" + std::to_string(tx_index);
    auto h = keccak256(reinterpret_cast<const uint8_t*>(label.data()), label.size());
    std::memcpy(tx.to.data(), h.data() + 12, 20);
    tx.value_wei = 100000000000000ULL + tx_index * 1000ULL;
    tx.data.clear();
    return tx;
}

std::vector<uint8_t> rlp_encode_unsigned_eip155(const EvmTxParams& tx) {
    return rlp_encode_list({
        rlp_encode_bytes(uint_to_be_minimal(tx.nonce)),
        rlp_encode_bytes(uint_to_be_minimal(tx.gas_price_wei)),
        rlp_encode_bytes(uint_to_be_minimal(tx.gas_limit)),
        rlp_encode_bytes(tx.to.data(), tx.to.size()),
        rlp_encode_bytes(uint_to_be_minimal(tx.value_wei)),
        rlp_encode_bytes(tx.data),
        rlp_encode_bytes(uint_to_be_minimal(tx.chain_id)),
        rlp_encode_bytes(nullptr, 0),
        rlp_encode_bytes(nullptr, 0)
    });
}

std::vector<uint8_t> rlp_encode_signed_eip155(const EvmTxParams& tx,
                                              const elliptic_curve256_scalar_t& r,
                                              const elliptic_curve256_scalar_t& s,
                                              uint8_t rec_id) {
    uint64_t v = tx.chain_id * 2ULL + 35ULL + static_cast<uint64_t>(rec_id);
    return rlp_encode_list({
        rlp_encode_bytes(uint_to_be_minimal(tx.nonce)),
        rlp_encode_bytes(uint_to_be_minimal(tx.gas_price_wei)),
        rlp_encode_bytes(uint_to_be_minimal(tx.gas_limit)),
        rlp_encode_bytes(tx.to.data(), tx.to.size()),
        rlp_encode_bytes(uint_to_be_minimal(tx.value_wei)),
        rlp_encode_bytes(tx.data),
        rlp_encode_bytes(uint_to_be_minimal(v)),
        rlp_encode_bytes(trim_leading_zeros(r, SCALAR_BYTES)),
        rlp_encode_bytes(trim_leading_zeros(s, SCALAR_BYTES))
    });
}

std::array<uint8_t, 32> evm_tx_sighash(const EvmTxParams& tx) {
    auto encoded = rlp_encode_unsigned_eip155(tx);
    auto h = keccak256(encoded);
    std::array<uint8_t, 32> out{};
    std::memcpy(out.data(), h.data(), 32);
    return out;
}

bool verify_secp256k1_signature_independent(const elliptic_curve256_point_t& pubkey33,
                                            const uint8_t msg32[32],
                                            const elliptic_curve256_scalar_t& r,
                                            const elliptic_curve256_scalar_t& s,
                                            uint8_t rec_id,
                                            const std::array<uint8_t, 20>* expected_eth_addr) {
    secp256k1_context* ctx = get_secp256k1_verify_ctx();
    secp256k1_pubkey pk{};
    if (!secp256k1_ec_pubkey_parse(ctx, &pk, pubkey33, POINT_BYTES)) {
        return false;
    }
    uint8_t compact64[64];
    std::memcpy(compact64, r, 32);
    std::memcpy(compact64 + 32, s, 32);

    secp256k1_ecdsa_signature sig{};
    if (!secp256k1_ecdsa_signature_parse_compact(ctx, &sig, compact64)) {
        return false;
    }
    if (secp256k1_ecdsa_verify(ctx, &sig, msg32, &pk) != 1) {
        return false;
    }
    if (rec_id > 3) {
        return false;
    }
    secp256k1_ecdsa_recoverable_signature rec_sig{};
    if (!secp256k1_ecdsa_recoverable_signature_parse_compact(ctx, &rec_sig, compact64, static_cast<int>(rec_id))) {
        return false;
    }
    secp256k1_pubkey rec_pk{};
    if (!secp256k1_ecdsa_recover(ctx, &rec_pk, &rec_sig, msg32)) {
        return false;
    }
    uint8_t rec_comp[POINT_BYTES] = {0};
    size_t clen = POINT_BYTES;
    if (!secp256k1_ec_pubkey_serialize(ctx, rec_comp, &clen, &rec_pk, SECP256K1_EC_COMPRESSED) || clen != POINT_BYTES) {
        return false;
    }
    if (std::memcmp(rec_comp, pubkey33, POINT_BYTES) != 0) {
        return false;
    }
    if (expected_eth_addr) {
        std::array<uint8_t, 20> rec_addr{};
        if (!pubkey33_to_eth_address(rec_comp, rec_addr)) return false;
        if (rec_addr != *expected_eth_addr) return false;
    }
    return true;
}

std::string json_escape(const std::string& s) {
    std::ostringstream oss;
    for (unsigned char c : s) {
        switch (c) {
            case '"': oss << "\\\""; break;
            case '\\': oss << "\\\\"; break;
            case '\b': oss << "\\b"; break;
            case '\f': oss << "\\f"; break;
            case '\n': oss << "\\n"; break;
            case '\r': oss << "\\r"; break;
            case '\t': oss << "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    snprintf(buf, sizeof(buf), "\\u%04x", c);
                    oss << buf;
                } else {
                    oss << static_cast<char>(c);
                }
        }
    }
    return oss.str();
}

namespace {
thread_local int64_t tls_state_cpu_ns = 0;
thread_local int64_t tls_bind_crypto_cpu_ns = 0;
thread_local int64_t tls_sign_crypto_cpu_ns = 0;
thread_local int tls_state_depth = 0;

secp256k1_context* get_secp256k1_sign_verify_ctx() {
    thread_local struct SignVerifyCtx {
        secp256k1_context* ctx = secp256k1_context_create(SECP256K1_CONTEXT_SIGN | SECP256K1_CONTEXT_VERIFY);
        ~SignVerifyCtx() {
            if (ctx) secp256k1_context_destroy(ctx);
        }
    } holder;
    return holder.ctx;
}

std::array<uint8_t, 32> sha256_str(const std::string& s) {
    std::array<uint8_t, 32> out{};
    SHA256(reinterpret_cast<const unsigned char*>(s.data()), s.size(), out.data());
    return out;
}
} // namespace

void reset_rpc_cpu_counters() {
    tls_state_cpu_ns = 0;
    tls_bind_crypto_cpu_ns = 0;
    tls_sign_crypto_cpu_ns = 0;
    tls_state_depth = 0;
}

RpcCpuBreakdown get_rpc_cpu_counters() {
    RpcCpuBreakdown bd;
    bd.state_cpu_ns = std::max<int64_t>(0, tls_state_cpu_ns);
    bd.bind_crypto_cpu_ns = std::max<int64_t>(0, tls_bind_crypto_cpu_ns);
    bd.sign_crypto_cpu_ns = std::max<int64_t>(0, tls_sign_crypto_cpu_ns);
    return bd;
}

ScopedStateCpu::ScopedStateCpu() {
    if (tls_state_depth == 0) {
        t0 = now_thread_cpu_ns();
        active = true;
    }
    ++tls_state_depth;
}

ScopedStateCpu::~ScopedStateCpu() {
    --tls_state_depth;
    if (active) {
        int64_t dt = now_thread_cpu_ns() - t0;
        if (dt > 0) tls_state_cpu_ns += dt;
    }
}

ScopedBindCryptoCpu::ScopedBindCryptoCpu() : t0(now_thread_cpu_ns()) {}
ScopedBindCryptoCpu::~ScopedBindCryptoCpu() {
    int64_t dt = now_thread_cpu_ns() - t0;
    if (dt > 0) {
        tls_bind_crypto_cpu_ns += dt;
        if (tls_state_depth > 0) tls_state_cpu_ns -= dt;
    }
}

ScopedSignCryptoCpu::ScopedSignCryptoCpu() : t0(now_thread_cpu_ns()) {}
ScopedSignCryptoCpu::~ScopedSignCryptoCpu() {
    int64_t dt = now_thread_cpu_ns() - t0;
    if (dt > 0) {
        tls_sign_crypto_cpu_ns += dt;
        if (tls_state_depth > 0) tls_state_cpu_ns -= dt;
    }
}

namespace {

void sha256_update_u32_be(SHA256_CTX* ctx, uint32_t v) {
    uint8_t b[4] = {
        static_cast<uint8_t>((v >> 24) & 0xff),
        static_cast<uint8_t>((v >> 16) & 0xff),
        static_cast<uint8_t>((v >> 8) & 0xff),
        static_cast<uint8_t>(v & 0xff),
    };
    SHA256_Update(ctx, b, 4);
}

void sha256_update_i64_be(SHA256_CTX* ctx, int64_t sv) {
    uint64_t v = static_cast<uint64_t>(sv);
    uint8_t b[8] = {
        static_cast<uint8_t>((v >> 56) & 0xff),
        static_cast<uint8_t>((v >> 48) & 0xff),
        static_cast<uint8_t>((v >> 40) & 0xff),
        static_cast<uint8_t>((v >> 32) & 0xff),
        static_cast<uint8_t>((v >> 24) & 0xff),
        static_cast<uint8_t>((v >> 16) & 0xff),
        static_cast<uint8_t>((v >> 8) & 0xff),
        static_cast<uint8_t>(v & 0xff),
    };
    SHA256_Update(ctx, b, 8);
}

void sha256_update_lp_str(SHA256_CTX* ctx, const std::string& s) {
    sha256_update_u32_be(ctx, static_cast<uint32_t>(s.size()));
    if (!s.empty()) {
        SHA256_Update(ctx, s.data(), s.size());
    }
}

} // namespace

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
                                                       int64_t expiry_unix_ms) {
    SHA256_CTX ctx;
    SHA256_Init(&ctx);
    sha256_update_lp_str(&ctx, "BRMPC-NBAUTH-TICKET-V3");
    sha256_update_u32_be(&ctx, proto_ver);
    sha256_update_lp_str(&ctx, key_id);
    sha256_update_lp_str(&ctx, epoch);
    sha256_update_lp_str(&ctx, sid_hex);
    sha256_update_lp_str(&ctx, m_hex);
    sha256_update_lp_str(&ctx, R_hex);
    sha256_update_lp_str(&ctx, Y_hex);
    sha256_update_lp_str(&ctx, binding_id);
    sha256_update_lp_str(&ctx, r_exp_hex);
    sha256_update_lp_str(&ctx, auth_context);
    sha256_update_i64_be(&ctx, expiry_unix_ms);
    std::array<uint8_t, 32> out{};
    SHA256_Final(out.data(), &ctx);
    return out;
}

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
                              const std::vector<uint8_t>& sig64) {
    if (sig64.size() != 64) return false;
    elliptic_curve256_point_t pk_pt{};
    if (!validate_secp256k1_point_hex(approver_pubkey33_hex, pk_pt)) return false;
    std::string computed_r;
    if (!compute_point_x_mod_q_hex(Y_hex, computed_r) || computed_r != r_exp_hex) return false;
    auto digest = compute_nb_auth_ticket_hash_v3(
        proto_ver, key_id, epoch, sid_hex, m_hex, R_hex, Y_hex,
        binding_id, r_exp_hex, auth_context, expiry_unix_ms);
    auto* ctx = get_secp256k1_sign_verify_ctx();
    secp256k1_pubkey pk{};
    secp256k1_ecdsa_signature sig{};
    if (secp256k1_ec_pubkey_parse(ctx, &pk, pk_pt, POINT_BYTES) != 1) return false;
    if (secp256k1_ecdsa_signature_parse_compact(ctx, &sig, sig64.data()) != 1) return false;
    return secp256k1_ecdsa_verify(ctx, &sig, digest.data(), &pk) == 1;
}

std::array<uint8_t, 32> compute_digest_only_ticket_hash_v3(uint32_t proto_ver,
                                                           const std::string& key_id,
                                                           const std::string& epoch,
                                                           const std::string& sid_hex,
                                                           const std::string& m_hex,
                                                           const std::string& auth_context,
                                                           int64_t expiry_unix_ms) {
    SHA256_CTX ctx;
    SHA256_Init(&ctx);
    sha256_update_lp_str(&ctx, "BRMPC-DIGESTAUTH-TICKET-V3");
    sha256_update_u32_be(&ctx, proto_ver);
    sha256_update_lp_str(&ctx, key_id);
    sha256_update_lp_str(&ctx, epoch);
    sha256_update_lp_str(&ctx, sid_hex);
    sha256_update_lp_str(&ctx, m_hex);
    sha256_update_lp_str(&ctx, auth_context);
    sha256_update_i64_be(&ctx, expiry_unix_ms);
    std::array<uint8_t, 32> out{};
    SHA256_Final(out.data(), &ctx);
    return out;
}

bool verify_digest_only_ticket_v3(const std::string& approver_pubkey33_hex,
                                  uint32_t proto_ver,
                                  const std::string& key_id,
                                  const std::string& epoch,
                                  const std::string& sid_hex,
                                  const std::string& m_hex,
                                  const std::string& auth_context,
                                  int64_t expiry_unix_ms,
                                  const std::vector<uint8_t>& sig64) {
    if (sig64.size() != 64) return false;
    elliptic_curve256_point_t pk_pt{};
    if (!validate_secp256k1_point_hex(approver_pubkey33_hex, pk_pt)) return false;
    auto digest = compute_digest_only_ticket_hash_v3(
        proto_ver, key_id, epoch, sid_hex, m_hex, auth_context, expiry_unix_ms);
    auto* ctx = get_secp256k1_sign_verify_ctx();
    secp256k1_pubkey pk{};
    secp256k1_ecdsa_signature sig{};
    if (secp256k1_ec_pubkey_parse(ctx, &pk, pk_pt, POINT_BYTES) != 1) return false;
    if (secp256k1_ecdsa_signature_parse_compact(ctx, &sig, sig64.data()) != 1) return false;
    return secp256k1_ecdsa_verify(ctx, &sig, digest.data(), &pk) == 1;
}

bool compute_point_x_mod_q_hex(const std::string& point33_hex, std::string& out_r_hex) {
    elliptic_curve256_point_t pt{};
    if (!validate_secp256k1_point_hex(point33_hex, pt)) return false;
    // Compressed point is [0x02|0x03 || 32-byte x-coordinate]
    elliptic_curve256_scalar_t r_sc{};
    bool reduced = false;
    if (!scalar_bytes_to_mod_q(pt + 1, r_sc, reduced)) return false;
    out_r_hex = bytes_to_hex(r_sc, SCALAR_BYTES);
    return true;
}

ExternalPolicyApprover::ExternalPolicyApprover(uint64_t seed) {
    std::string material = "BRMPC-APPROVER-KEY-V1|" + std::to_string(seed);
    _privkey = sha256_str(material);
    auto* ctx = get_secp256k1_sign_verify_ctx();
    while (!secp256k1_ec_seckey_verify(ctx, _privkey.data())) {
        _privkey = sha256_str(std::string(reinterpret_cast<const char*>(_privkey.data()), 32));
    }
    secp256k1_pubkey pk{};
    if (!secp256k1_ec_pubkey_create(ctx, &pk, _privkey.data())) {
        throw std::runtime_error("ExternalPolicyApprover pubkey create failed");
    }
    size_t clen = 33;
    if (!secp256k1_ec_pubkey_serialize(ctx, _pubkey33.data(), &clen, &pk, SECP256K1_EC_COMPRESSED) || clen != 33) {
        throw std::runtime_error("ExternalPolicyApprover pubkey serialize failed");
    }
}

ExternalPolicyApprover::~ExternalPolicyApprover() {
    OPENSSL_cleanse(_privkey.data(), _privkey.size());
}

bool ExternalPolicyApprover::issue_nb_auth_ticket(const std::string& key_id,
                                                  const std::string& m_hex,
                                                  const std::string& sid_hex,
                                                  const std::string& R_hex,
                                                  const std::string& Y_hex,
                                                  const std::string& r_exp_hex,
                                                  std::array<uint8_t, 64>& out_sig64) const {
    std::string computed_r;
    if (!compute_point_x_mod_q_hex(Y_hex, computed_r) || computed_r != r_exp_hex) return false;
    std::string msg = "BRMPC-NBAUTH-V1|" + key_id + "|" + m_hex + "|" + sid_hex + "|" + R_hex + "|" + Y_hex + "|" + r_exp_hex;
    auto digest = sha256_str(msg);
    auto* ctx = get_secp256k1_sign_verify_ctx();
    secp256k1_ecdsa_signature sig{};
    if (!secp256k1_ecdsa_sign(ctx, &sig, digest.data(), _privkey.data(), nullptr, nullptr)) return false;
    return secp256k1_ecdsa_signature_serialize_compact(ctx, out_sig64.data(), &sig) == 1;
}

bool ExternalPolicyApprover::verify_nb_auth_ticket(const std::string& key_id,
                                                   const std::string& m_hex,
                                                   const std::string& sid_hex,
                                                   const std::string& R_hex,
                                                   const std::string& Y_hex,
                                                   const std::string& r_exp_hex,
                                                   const std::array<uint8_t, 64>& sig64) const {
    std::string computed_r;
    if (!compute_point_x_mod_q_hex(Y_hex, computed_r) || computed_r != r_exp_hex) return false;
    std::string msg = "BRMPC-NBAUTH-V1|" + key_id + "|" + m_hex + "|" + sid_hex + "|" + R_hex + "|" + Y_hex + "|" + r_exp_hex;
    auto digest = sha256_str(msg);
    auto* ctx = get_secp256k1_sign_verify_ctx();
    secp256k1_pubkey pk{};
    secp256k1_ecdsa_signature sig{};
    if (!secp256k1_ec_pubkey_parse(ctx, &pk, _pubkey33.data(), 33)) return false;
    if (!secp256k1_ecdsa_signature_parse_compact(ctx, &sig, sig64.data())) return false;
    return secp256k1_ecdsa_verify(ctx, &sig, digest.data(), &pk) == 1;
}

bool ExternalPolicyApprover::issue_digest_only_ticket(const std::string& key_id,
                                                      const std::string& m_hex,
                                                      const std::string& sid_hex,
                                                      std::array<uint8_t, 64>& out_sig64) const {
    std::string msg = "BRMPC-DIGESTAUTH-V1|" + key_id + "|" + m_hex + "|" + sid_hex;
    auto digest = sha256_str(msg);
    auto* ctx = get_secp256k1_sign_verify_ctx();
    secp256k1_ecdsa_signature sig{};
    if (!secp256k1_ecdsa_sign(ctx, &sig, digest.data(), _privkey.data(), nullptr, nullptr)) return false;
    return secp256k1_ecdsa_signature_serialize_compact(ctx, out_sig64.data(), &sig) == 1;
}

bool ExternalPolicyApprover::verify_digest_only_ticket(const std::string& key_id,
                                                       const std::string& m_hex,
                                                       const std::string& sid_hex,
                                                       const std::array<uint8_t, 64>& sig64) const {
    std::string msg = "BRMPC-DIGESTAUTH-V1|" + key_id + "|" + m_hex + "|" + sid_hex;
    auto digest = sha256_str(msg);
    auto* ctx = get_secp256k1_sign_verify_ctx();
    secp256k1_pubkey pk{};
    secp256k1_ecdsa_signature sig{};
    if (!secp256k1_ec_pubkey_parse(ctx, &pk, _pubkey33.data(), 33)) return false;
    if (!secp256k1_ecdsa_signature_parse_compact(ctx, &sig, sig64.data())) return false;
    return secp256k1_ecdsa_verify(ctx, &sig, digest.data(), &pk) == 1;
}

} // namespace br_mpc
