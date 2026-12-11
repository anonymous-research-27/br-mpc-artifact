#pragma once

#include "cosigner/cmp_ecdsa_offline_signing_service.h"
#include "cosigner/cmp_setup_service.h"
#include "crypto_utils.hpp"

#include <sqlite3.h>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace br_mpc {

enum class AuthorityCrashPoint {
    NONE = 0,
    AFTER_RESERVE_BEFORE_COMMIT,
    AFTER_COMMIT_BEFORE_REVEAL,
    AFTER_COMMIT_BEFORE_REPLY,
    BEFORE_RETIRE,
    AFTER_RETIRE_BEFORE_CONSUME,
    AFTER_CONSUME_BEFORE_RELEASE,
    AFTER_AUTH_VERIFY_BEFORE_RETIRE
};

struct NbAuthProof {
    bool present = false;
    uint32_t proto_ver = 0;
    std::string auth_context;
    int64_t expiry_unix_ms = 0;
    std::vector<uint8_t> sig64;
};

struct BindResult {
    bool ok = false;
    std::string error_code;
    std::string binding_id;
    std::string R_hex;
    std::string m_hex;
    std::string sid_hex;
    std::string mu_hex;
    std::string Y_hex;
    std::string receipt_mac_hex;
    bool cached_hit = false;
};

struct AuthorizeCompleteResult {
    bool ok = false;
    std::string error_code;
    std::string binding_id;
    std::string consume_permit;
    std::string mu_hex;
    std::string Y_hex;
    uint64_t slot_index = 0;
};

struct LedgerCounts {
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

class SqliteStore : public fireblocks::common::cosigner::cmp_setup_service::setup_key_persistency,
                    public fireblocks::common::cosigner::cmp_ecdsa_offline_signing_service::preprocessing_persistency {
public:
    SqliteStore(const std::string& db_path,
                const std::string& role,
                const std::vector<uint8_t>& receipt_hmac_key);
    ~SqliteStore() override;

    SqliteStore(const SqliteStore&) = delete;
    SqliteStore& operator=(const SqliteStore&) = delete;

    // Key mode & epoch metadata
    void set_key_policy(const std::string& key_id,
                        const std::string& epoch,
                        const std::string& mode,
                        int cap,
                        bool nb_auth_required = false,
                        const std::string& approver_pubkey_hex = "");
    bool get_key_policy(const std::string& key_id,
                        std::string& epoch,
                        std::string& mode,
                        int& cap) const;
    bool get_key_nb_auth_policy(const std::string& key_id,
                                std::string& epoch,
                                std::string& mode,
                                int& cap,
                                bool& nb_auth_required,
                                std::string& approver_pubkey_hex) const;
    bool get_public_key(const std::string& key_id, elliptic_curve256_point_t& pubkey) const;

    // Startup reconciliation after crash/restart (fail-closed on ambiguous uncommitted reservations or uncleaned secrets)
    int reconcile_on_startup();

    // Authority H / Party C lifecycle operations
    BindResult bind_request(const std::string& key_id,
                            const std::string& expected_epoch,
                            const std::string& expected_mode,
                            const std::string& R_hex,
                            const std::string& m_hex,
                            const std::string& sid_hex,
                            bool early_reveal,
                            AuthorityCrashPoint crash_point = AuthorityCrashPoint::NONE,
                            bool force_rng_fail_test_only = false);

    bool clean_abort(const std::string& key_id,
                     const std::string& R_hex,
                     const std::string& binding_id,
                     std::string& err);

    bool retire_entry(const std::string& key_id,
                      const std::string& R_hex,
                      const std::string& reason,
                      std::string& err);

    // For Party H: validates receipt, checks live tuple, durably retires (reason=completion), returns consume_permit
    AuthorizeCompleteResult authorize_completion(const std::string& key_id,
                                                 const std::string& expected_epoch,
                                                 const std::string& expected_mode,
                                                 const std::string& R_hex,
                                                 const std::string& m_hex,
                                                 const std::string& sid_hex,
                                                 const std::string& binding_id,
                                                 const std::string& receipt_mac_hex,
                                                 bool allow_deferred,
                                                 AuthorityCrashPoint crash_point = AuthorityCrashPoint::NONE,
                                                 const NbAuthProof* nb_auth = nullptr,
                                                 const std::string& pinned_approver_pk_hex = "");

    // For Party C: consumes local share by R_hex atomically once
    bool consume_party_c_presig(const std::string& key_id,
                                const std::string& R_hex,
                                uint64_t& out_slot_index,
                                std::string& out_permit,
                                std::string& err);

    // For Party C: registers an authorized permit for consume_preprocessed_data_bounded
    bool install_party_c_permit(const std::string& key_id,
                                const std::string& R_hex,
                                const std::string& permit,
                                uint64_t& out_slot_index,
                                std::string& err);

    void record_completion_receipt(const std::string& key_id,
                                   const std::string& R_hex,
                                   const std::string& binding_id,
                                   const std::string& mu_hex,
                                   const std::string& Y_hex);

    void record_honest_share_release(const std::string& key_id,
                                     const std::string& R_hex,
                                     const std::string& binding_id);

    void record_delivered(const std::string& key_id,
                          const std::string& R_hex,
                          const std::string& binding_id,
                          const std::string& request_id);

    void record_reject(const std::string& key_id,
                       const std::string& R_hex,
                       const std::string& reason);

    bool export_authority_trace(const std::string& out_path) const;
    LedgerCounts get_ledger_counts(const std::string& key_id) const;
    std::vector<std::string> list_live_R(const std::string& key_id) const;
    bool get_entry_state(const std::string& key_id, const std::string& R_hex, std::string& state, std::string& reason, int& consumed, int& binding_count) const;
    bool get_slot_by_R(const std::string& key_id, const std::string& R_hex, uint64_t& slot_index) const;
    bool get_R_by_slot(const std::string& key_id, uint64_t slot_index, std::string& R_hex) const;

    // Test-only helper to inject a duplicate R at a new slot index (for S05)
    bool test_inject_presig(const std::string& key_id,
                            uint64_t slot_index,
                            const fireblocks::common::cosigner::cmp_signature_preprocessed_data& data,
                            bool& out_duplicate);

    // Native mode helpers
    bool pop_native_ready_slot(const std::string& key_id, uint64_t& slot_index, std::string& R_hex);
    bool get_native_slot_R(const std::string& key_id, uint64_t slot_index, std::string& R_hex) const;

    // cmp_key_persistency & setup_key_persistency overrides
    bool key_exist(const std::string& key_id) const override;
    void load_key(const std::string& key_id, cosigner_sign_algorithm& algorithm, elliptic_curve256_scalar_t& private_key) const override;
    const std::string get_tenantid_from_keyid(const std::string& key_id) const override;
    void load_key_metadata(const std::string& key_id, fireblocks::common::cosigner::cmp_key_metadata& metadata, bool full_load) const override;
    void load_auxiliary_keys(const std::string& key_id, fireblocks::common::cosigner::auxiliary_keys& aux) const override;

    void store_key(const std::string& key_id, cosigner_sign_algorithm algorithm, const elliptic_curve256_scalar_t& private_key, uint64_t ttl = 0) override;
    void store_key_metadata(const std::string& key_id, const fireblocks::common::cosigner::cmp_key_metadata& metadata, bool allow_override) override;
    void store_auxiliary_keys(const std::string& key_id, const fireblocks::common::cosigner::auxiliary_keys& aux) override;
    void store_keyid_tenant_id(const std::string& key_id, const std::string& tenant_id) override;
    void store_setup_data(const std::string& key_id, const fireblocks::common::cosigner::setup_data& metadata, bool override) override;
    void load_setup_data(const std::string& key_id, fireblocks::common::cosigner::setup_data& metadata) override;
    void store_setup_commitments(const std::string& key_id, const std::map<uint64_t, fireblocks::common::cosigner::commitment>& commitments) override;
    void load_setup_commitments(const std::string& key_id, std::map<uint64_t, fireblocks::common::cosigner::commitment>& commitments) override;
    void delete_temporary_key_data(const std::string& key_id, bool delete_key = false) override;

    // preprocessing_persistency overrides
    void store_preprocessing_metadata(const std::string& request_id, const fireblocks::common::cosigner::preprocessing_metadata& data, bool override = false) override;
    void load_preprocessing_metadata(const std::string& request_id, fireblocks::common::cosigner::preprocessing_metadata& data) const override;
    void store_preprocessing_data(const std::string& request_id, uint64_t index, const fireblocks::common::cosigner::ecdsa_preprocessing_data& data) override;
    void load_preprocessing_data(const std::string& request_id, uint64_t index, fireblocks::common::cosigner::ecdsa_preprocessing_data& data) const override;
    void delete_preprocessing_data(const std::string& request_id) override;

    void create_preprocessed_data(const std::string& key_id, uint64_t size) override;
    void store_preprocessed_data(const std::string& key_id, uint64_t index, const fireblocks::common::cosigner::cmp_signature_preprocessed_data& data) override;
    void load_preprocessed_data(const std::string& key_id, uint64_t index, fireblocks::common::cosigner::cmp_signature_preprocessed_data& data) override;
    void delete_preprocessed_data(const std::string& key_id) override;

    void load_preprocessed_public_point(const std::string& key_id, uint64_t index, fireblocks::common::cosigner::elliptic_curve_point& R) const override;
    bool is_bounded_mode_key(const std::string& key_id) const override;
    void consume_preprocessed_data_bounded(const std::string& key_id,
                                           uint64_t index,
                                           const elliptic_curve256_point_t& expected_R,
                                           const std::string& consume_permit,
                                           fireblocks::common::cosigner::cmp_signature_preprocessed_data& data) override;

    uint64_t last_stored_slot_duplicates() const;

private:
    void init_schema();
    void exec_sql(const char* sql);
    void append_event_in_tx(const std::string& json_line);
    void bump_counter_in_tx(const std::string& key_id, const char* col);
    void bump_counter_standalone(const std::string& key_id, const char* col);
    std::string compute_receipt_mac_hex(const std::string& key_id,
                                        const std::string& epoch,
                                        const std::string& mode,
                                        const std::string& R_hex,
                                        const std::string& m_hex,
                                        const std::string& sid_hex,
                                        const std::string& binding_id,
                                        const std::string& mu_hex,
                                        const std::string& Y_hex) const;

    std::string _db_path;
    std::string _role;
    std::vector<uint8_t> _receipt_hmac_key;
    sqlite3* _db = nullptr;
    mutable std::recursive_mutex _mu;

    // Transient in-flight setup/preprocessing data (single session scope)
    std::map<std::string, fireblocks::common::cosigner::setup_data> _setup_data;
    std::map<std::string, std::map<uint64_t, fireblocks::common::cosigner::commitment>> _setup_commitments;
    std::map<std::string, fireblocks::common::cosigner::preprocessing_metadata> _preproc_meta;
    std::map<std::string, std::map<uint64_t, fireblocks::common::cosigner::ecdsa_preprocessing_data>> _preproc_data;
    std::map<std::string, std::string> _pending_permits; // key_id|R_hex -> permit (C side or H in-memory dispatch)
    uint64_t _duplicate_counter = 0;
};

} // namespace br_mpc
