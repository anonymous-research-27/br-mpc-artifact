#pragma once

#include "cosigner/cmp_ecdsa_offline_signing_service.h"
#include "cosigner/cmp_setup_service.h"
#include "cosigner/platform_service.h"
#include "crypto_utils.hpp"
#include "sqlite_store.hpp"
#include "wire_ipc.hpp"

#include <openssl/rand.h>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <string>

namespace br_mpc {

class BrMpcPlatformService final : public fireblocks::common::cosigner::platform_service {
public:
    BrMpcPlatformService(uint64_t player_id, std::string tenant_id)
        : _player_id(player_id), _tenant_id(std::move(tenant_id)) {}

    void gen_random(size_t len, uint8_t* random_data) const override {
        if (RAND_bytes(random_data, static_cast<int>(len)) != 1) {
            throw std::runtime_error("RAND_bytes failed");
        }
    }

    const std::string get_current_tenantid() const override { return _tenant_id; }
    uint64_t get_id_from_keyid(const std::string&) const override { return _player_id; }

    void on_start_signing(const std::string&,
                          const std::string&,
                          const fireblocks::common::cosigner::signing_data&,
                          const std::string&,
                          const std::set<std::string>&,
                          const signing_type) override {}

    void prepare_for_signing(const std::string&, const std::string) override {}

    void fill_signing_info_from_metadata(const std::string&, std::vector<uint32_t>& flags) const override {
        for (auto& f : flags) f = 0; // fixed-key mode forbids POSITIVE_R
    }

    void fill_eddsa_signing_info_from_metadata(std::vector<fireblocks::common::cosigner::eddsa_signature_data>&, const std::string&) const override {}
    void fill_bam_signing_info_from_metadata(std::vector<fireblocks::common::cosigner::bam_signing_properties>&, const std::string&) const override {}
    void fill_frost_signing_info_from_metadata(std::vector<fireblocks::common::cosigner::frost_signing_properties>&, const std::string&) const override {}

    void derive_initial_share(const fireblocks::common::cosigner::share_derivation_args&,
                              cosigner_sign_algorithm,
                              elliptic_curve256_scalar_t*) const override {
        throw fireblocks::common::cosigner::cosigner_exception(fireblocks::common::cosigner::cosigner_exception::NOT_IMPLEMENTED);
    }

    fireblocks::common::cosigner::byte_vector_t encrypt_for_player(const uint64_t,
                                                                   const fireblocks::common::cosigner::byte_vector_t& data,
                                                                   const std::optional<std::string>& = std::nullopt) const override {
        return data;
    }

    fireblocks::common::cosigner::byte_vector_t decrypt_message(const fireblocks::common::cosigner::byte_vector_t& encrypted_data) const override {
        return encrypted_data;
    }

    bool backup_key(const std::string&,
                    cosigner_sign_algorithm,
                    const elliptic_curve256_scalar_t&,
                    const fireblocks::common::cosigner::cmp_key_metadata&,
                    const fireblocks::common::cosigner::auxiliary_keys&) override {
        return true;
    }

    void mark_key_setup_in_progress(const std::string&) const override {}
    void clear_key_setup_in_progress(const std::string&) const override {}
    bool is_client_id(uint64_t) const override { return false; }
    uint64_t now_msec() const override {
        return static_cast<uint64_t>(now_mono_ns() / 1000000LL);
    }

private:
    uint64_t _player_id;
    std::string _tenant_id;
};

struct PartyNode {
    uint64_t player_id;
    std::string role;
    BrMpcPlatformService platform;
    SqliteStore store;
    fireblocks::common::cosigner::cmp_setup_service setup_svc;
    fireblocks::common::cosigner::cmp_ecdsa_offline_signing_service offline_svc;

    PartyNode(uint64_t pid,
              const std::string& role_in,
              const std::string& db_path,
              const std::string& tenant_id,
              const std::vector<uint8_t>& receipt_hmac_key)
        : player_id(pid),
          role(role_in),
          platform(pid, tenant_id),
          store(db_path, role_in, receipt_hmac_key),
          setup_svc(platform, store),
          offline_svc(platform, store, store) {
        store.reconcile_on_startup();
    }
};

} // namespace br_mpc

