#include "cosigner/cmp_signature_preprocessed_data.h"
#include "sqlite_store.hpp"
#include "cosigner/cosigner_exception.h"
#include "crypto/paillier/paillier.h"
#include "crypto/commitments/ring_pedersen.h"

#include <openssl/crypto.h>
#include <uuid/uuid.h>

#include <cstring>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <unistd.h>

using namespace fireblocks::common::cosigner;

namespace br_mpc {

namespace {

struct Stmt {
    sqlite3_stmt* s = nullptr;
    Stmt(sqlite3* db, const char* sql) {
        if (sqlite3_prepare_v2(db, sql, -1, &s, nullptr) != SQLITE_OK) {
            std::string err = sqlite3_errmsg(db);
            throw std::runtime_error("sqlite3_prepare_v2 failed: " + err + " sql=" + sql);
        }
    }
    ~Stmt() {
        if (s) sqlite3_finalize(s);
    }
    Stmt(const Stmt&) = delete;
    Stmt& operator=(const Stmt&) = delete;
};

struct TxGuard {
    ScopedStateCpu cpu_guard;
    sqlite3* db = nullptr;
    bool committed = false;
    explicit TxGuard(sqlite3* d) : db(d) {
        char* err = nullptr;
        if (sqlite3_exec(db, "BEGIN IMMEDIATE;", nullptr, nullptr, &err) != SQLITE_OK) {
            std::string msg = err ? err : "BEGIN IMMEDIATE failed";
            if (err) sqlite3_free(err);
            throw std::runtime_error(msg);
        }
    }
    void commit() {
        char* err = nullptr;
        if (sqlite3_exec(db, "COMMIT;", nullptr, nullptr, &err) != SQLITE_OK) {
            std::string msg = err ? err : "COMMIT failed";
            if (err) sqlite3_free(err);
            throw std::runtime_error(msg);
        }
        committed = true;
    }
    ~TxGuard() {
        if (!committed && db) {
            sqlite3_exec(db, "ROLLBACK;", nullptr, nullptr, nullptr);
        }
    }
};

std::string new_uuid_str() {
    uuid_t u;
    char buf[37] = {0};
    uuid_generate_random(u);
    uuid_unparse_lower(u, buf);
    return std::string(buf);
}

void write_u8(std::vector<uint8_t>& out, uint8_t v) { out.push_back(v); }
void write_u32(std::vector<uint8_t>& out, uint32_t v) {
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xff));
}
void write_u64(std::vector<uint8_t>& out, uint64_t v) {
    for (int i = 0; i < 8; ++i) out.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xff));
}
void write_bytes(std::vector<uint8_t>& out, const void* data, size_t len) {
    write_u32(out, static_cast<uint32_t>(len));
    const auto* p = static_cast<const uint8_t*>(data);
    out.insert(out.end(), p, p + len);
}

uint8_t read_u8(const uint8_t*& p, const uint8_t* end) {
    if (p + 1 > end) throw std::runtime_error("deser u8 overflow");
    return *p++;
}
uint32_t read_u32(const uint8_t*& p, const uint8_t* end) {
    if (p + 4 > end) throw std::runtime_error("deser u32 overflow");
    uint32_t v = 0;
    for (int i = 0; i < 4; ++i) v |= static_cast<uint32_t>(p[i]) << (8 * i);
    p += 4;
    return v;
}
uint64_t read_u64(const uint8_t*& p, const uint8_t* end) {
    if (p + 8 > end) throw std::runtime_error("deser u64 overflow");
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (8 * i);
    p += 8;
    return v;
}
std::vector<uint8_t> read_bytes(const uint8_t*& p, const uint8_t* end) {
    uint32_t len = read_u32(p, end);
    if (p + len > end) throw std::runtime_error("deser bytes overflow");
    std::vector<uint8_t> out(p, p + len);
    p += len;
    return out;
}

std::vector<uint8_t> serialize_paillier_pub(const std::shared_ptr<paillier_public_key_t>& pub) {
    if (!pub) return {};
    uint32_t real_len = 0;
    paillier_public_key_serialize(pub.get(), nullptr, 0, &real_len);
    std::vector<uint8_t> buf(real_len);
    if (!paillier_public_key_serialize(pub.get(), buf.data(), real_len, &real_len)) {
        throw std::runtime_error("paillier_public_key_serialize failed");
    }
    buf.resize(real_len);
    return buf;
}

std::vector<uint8_t> serialize_paillier_priv(const std::shared_ptr<paillier_private_key_t>& priv) {
    if (!priv) return {};
    uint32_t real_len = 0;
    paillier_private_key_serialize(priv.get(), nullptr, 0, &real_len);
    std::vector<uint8_t> buf(real_len);
    if (!paillier_private_key_serialize(priv.get(), buf.data(), real_len, &real_len)) {
        throw std::runtime_error("paillier_private_key_serialize failed");
    }
    buf.resize(real_len);
    return buf;
}

std::vector<uint8_t> serialize_rp_pub(const std::shared_ptr<ring_pedersen_public_t>& pub) {
    if (!pub) return {};
    uint32_t real_len = 0;
    ring_pedersen_public_serialize(pub.get(), nullptr, 0, &real_len);
    std::vector<uint8_t> buf(real_len);
    if (!ring_pedersen_public_serialize(pub.get(), buf.data(), real_len, &real_len)) {
        throw std::runtime_error("ring_pedersen_public_serialize failed");
    }
    buf.resize(real_len);
    return buf;
}

std::vector<uint8_t> serialize_rp_priv(const std::shared_ptr<ring_pedersen_private_t>& priv) {
    if (!priv) return {};
    uint32_t real_len = 0;
    ring_pedersen_private_serialize(priv.get(), nullptr, 0, &real_len);
    std::vector<uint8_t> buf(real_len);
    if (!ring_pedersen_private_serialize(priv.get(), buf.data(), real_len, &real_len)) {
        throw std::runtime_error("ring_pedersen_private_serialize failed");
    }
    buf.resize(real_len);
    return buf;
}

std::vector<uint8_t> serialize_key_metadata(const cmp_key_metadata& md) {
    std::vector<uint8_t> out;
    write_u8(out, md.t);
    write_u8(out, md.n);
    write_u32(out, md.flags);
    write_u64(out, md.ttl);
    write_u32(out, static_cast<uint32_t>(md.algorithm));
    write_bytes(out, md.public_key, sizeof(elliptic_curve256_point_t));
    write_bytes(out, md.seed, sizeof(commitments_sha256_t));
    write_u32(out, static_cast<uint32_t>(md.players_info.size()));
    for (const auto& [pid, pinfo] : md.players_info) {
        write_u64(out, pid);
        write_bytes(out, pinfo.public_share.data, sizeof(elliptic_curve256_point_t));
        auto pp = serialize_paillier_pub(pinfo.paillier);
        auto rp = serialize_rp_pub(pinfo.ring_pedersen);
        write_bytes(out, pp.data(), pp.size());
        write_bytes(out, rp.data(), rp.size());
    }
    return out;
}

cmp_key_metadata deserialize_key_metadata(const uint8_t* data, size_t len, bool) {
    const uint8_t* p = data;
    const uint8_t* end = data + len;
    cmp_key_metadata md;
    md.t = read_u8(p, end);
    md.n = read_u8(p, end);
    md.flags = read_u32(p, end);
    md.ttl = read_u64(p, end);
    md.algorithm = static_cast<cosigner_sign_algorithm>(read_u32(p, end));
    auto pk = read_bytes(p, end);
    if (pk.size() != sizeof(elliptic_curve256_point_t)) throw std::runtime_error("bad pubkey len");
    std::memcpy(md.public_key, pk.data(), pk.size());
    auto sd = read_bytes(p, end);
    if (sd.size() != sizeof(commitments_sha256_t)) throw std::runtime_error("bad seed len");
    std::memcpy(md.seed, sd.data(), sd.size());
    uint32_t cnt = read_u32(p, end);
    for (uint32_t i = 0; i < cnt; ++i) {
        uint64_t pid = read_u64(p, end);
        cmp_player_info info;
        auto ps = read_bytes(p, end);
        if (ps.size() != sizeof(elliptic_curve256_point_t)) throw std::runtime_error("bad player pubshare len");
        std::memcpy(info.public_share.data, ps.data(), ps.size());
        auto pp = read_bytes(p, end);
        auto rp = read_bytes(p, end);
        if (!pp.empty()) {
            paillier_public_key_t* raw = paillier_public_key_deserialize(pp.data(), static_cast<uint32_t>(pp.size()));
            if (!raw) throw std::runtime_error("paillier_public_key_deserialize failed");
            info.paillier.reset(raw, paillier_free_public_key);
        }
        if (!rp.empty()) {
            ring_pedersen_public_t* raw = ring_pedersen_public_deserialize(rp.data(), static_cast<uint32_t>(rp.size()));
            if (!raw) throw std::runtime_error("ring_pedersen_public_deserialize failed");
            info.ring_pedersen.reset(raw, ring_pedersen_free_public);
        }
        md.players_info.emplace(pid, std::move(info));
    }
    return md;
}

std::vector<uint8_t> serialize_aux_keys(const auxiliary_keys& aux) {
    std::vector<uint8_t> out;
    auto pp = serialize_paillier_priv(aux.paillier);
    auto rp = serialize_rp_priv(aux.ring_pedersen);
    write_bytes(out, pp.data(), pp.size());
    write_bytes(out, rp.data(), rp.size());
    if (!pp.empty()) OPENSSL_cleanse(pp.data(), pp.size());
    if (!rp.empty()) OPENSSL_cleanse(rp.data(), rp.size());
    return out;
}

auxiliary_keys deserialize_aux_keys(const uint8_t* data, size_t len) {
    const uint8_t* p = data;
    const uint8_t* end = data + len;
    auxiliary_keys aux;
    auto pp = read_bytes(p, end);
    auto rp = read_bytes(p, end);
    if (!pp.empty()) {
        paillier_private_key_t* raw = paillier_private_key_deserialize(pp.data(), static_cast<uint32_t>(pp.size()));
        OPENSSL_cleanse(pp.data(), pp.size());
        if (!raw) throw std::runtime_error("paillier_private_key_deserialize failed");
        aux.paillier.reset(raw, paillier_free_private_key);
    }
    if (!rp.empty()) {
        ring_pedersen_private_t* raw = ring_pedersen_private_deserialize(rp.data(), static_cast<uint32_t>(rp.size()));
        OPENSSL_cleanse(rp.data(), rp.size());
        if (!raw) throw std::runtime_error("ring_pedersen_private_deserialize failed");
        aux.ring_pedersen.reset(raw, ring_pedersen_free_private);
    }
    return aux;
}

} // namespace

SqliteStore::SqliteStore(const std::string& db_path,
                         const std::string& role,
                         const std::vector<uint8_t>& receipt_hmac_key)
    : _db_path(db_path), _role(role), _receipt_hmac_key(receipt_hmac_key) {
    if (sqlite3_open(_db_path.c_str(), &_db) != SQLITE_OK) {
        std::string err = _db ? sqlite3_errmsg(_db) : "unknown";
        if (_db) sqlite3_close(_db);
        _db = nullptr;
        throw std::runtime_error("Failed to open SQLite DB " + _db_path + ": " + err);
    }
    init_schema();
}

SqliteStore::~SqliteStore() {
    if (_db) {
        sqlite3_close(_db);
        _db = nullptr;
    }
}

void SqliteStore::exec_sql(const char* sql) {
    char* err = nullptr;
    if (sqlite3_exec(_db, sql, nullptr, nullptr, &err) != SQLITE_OK) {
        std::string msg = err ? err : "sqlite3_exec error";
        if (err) sqlite3_free(err);
        throw std::runtime_error(msg);
    }
}

void SqliteStore::init_schema() {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    exec_sql("PRAGMA journal_mode=WAL;");
    exec_sql("PRAGMA synchronous=FULL;");
    exec_sql("PRAGMA foreign_keys=ON;");
    exec_sql("PRAGMA busy_timeout=15000;");

    exec_sql(R"SQL(
        CREATE TABLE IF NOT EXISTS keys (
            key_id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL DEFAULT '',
            epoch TEXT NOT NULL DEFAULT '',
            mode TEXT NOT NULL DEFAULT 'bounded',
            cap INTEGER NOT NULL DEFAULT 1,
            algorithm INTEGER NOT NULL DEFAULT 0,
            private_share BLOB,
            metadata_blob BLOB,
            aux_blob BLOB,
            nb_auth_required INTEGER NOT NULL DEFAULT 0,
            approver_pubkey_hex TEXT NOT NULL DEFAULT '',
            policy_locked INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS presig_entries (
            key_id TEXT NOT NULL,
            R_hex TEXT NOT NULL,
            slot_index INTEGER NOT NULL,
            cap INTEGER NOT NULL,
            state TEXT NOT NULL CHECK(state IN ('LIVE', 'RETIRED')),
            retire_reason TEXT,
            completion_binding_id TEXT,
            consume_permit TEXT,
            consumed INTEGER NOT NULL DEFAULT 0,
            secret_k BLOB,
            secret_chi BLOB,
            PRIMARY KEY(key_id, R_hex),
            UNIQUE(key_id, slot_index)
        );
        CREATE TABLE IF NOT EXISTS native_presig_entries (
            key_id TEXT NOT NULL,
            slot_index INTEGER NOT NULL,
            R_hex TEXT NOT NULL,
            secret_k BLOB NOT NULL,
            secret_chi BLOB NOT NULL,
            PRIMARY KEY(key_id, slot_index)
        );
        CREATE TABLE IF NOT EXISTS bindings (
            binding_id TEXT PRIMARY KEY,
            key_id TEXT NOT NULL,
            R_hex TEXT NOT NULL,
            m_hex TEXT NOT NULL,
            sid_hex TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('RESERVED', 'COMMITTED', 'REVEALED', 'CLEAN_ABORTED')),
            mu_hex TEXT,
            Y_hex TEXT,
            receipt_mac_hex TEXT,
            UNIQUE(key_id, R_hex, m_hex, sid_hex),
            FOREIGN KEY(key_id, R_hex) REFERENCES presig_entries(key_id, R_hex)
        );
        CREATE TABLE IF NOT EXISTS authority_events (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            event_json TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS counters (
            key_id TEXT PRIMARY KEY,
            duplicate_r_rejects INTEGER NOT NULL DEFAULT 0,
            sub_P_accepted INTEGER NOT NULL DEFAULT 0,
            sub_P_rejected INTEGER NOT NULL DEFAULT 0,
            sub_N_new INTEGER NOT NULL DEFAULT 0,
            sub_N_cached INTEGER NOT NULL DEFAULT 0,
            sub_N_rejected INTEGER NOT NULL DEFAULT 0,
            sub_S_accepted INTEGER NOT NULL DEFAULT 0,
            sub_S_rejected INTEGER NOT NULL DEFAULT 0
        );
    )SQL");
    // Defensive migration for existing DBs
    sqlite3_exec(_db, "ALTER TABLE keys ADD COLUMN nb_auth_required INTEGER NOT NULL DEFAULT 0;", nullptr, nullptr, nullptr);
    sqlite3_exec(_db, "ALTER TABLE keys ADD COLUMN approver_pubkey_hex TEXT NOT NULL DEFAULT '';", nullptr, nullptr, nullptr);
    sqlite3_exec(_db, "ALTER TABLE keys ADD COLUMN policy_locked INTEGER NOT NULL DEFAULT 0;", nullptr, nullptr, nullptr);
    sqlite3_exec(_db, "ALTER TABLE counters ADD COLUMN sub_P_accepted INTEGER NOT NULL DEFAULT 0;", nullptr, nullptr, nullptr);
    sqlite3_exec(_db, "ALTER TABLE counters ADD COLUMN sub_P_rejected INTEGER NOT NULL DEFAULT 0;", nullptr, nullptr, nullptr);
    sqlite3_exec(_db, "ALTER TABLE counters ADD COLUMN sub_N_new INTEGER NOT NULL DEFAULT 0;", nullptr, nullptr, nullptr);
    sqlite3_exec(_db, "ALTER TABLE counters ADD COLUMN sub_N_cached INTEGER NOT NULL DEFAULT 0;", nullptr, nullptr, nullptr);
    sqlite3_exec(_db, "ALTER TABLE counters ADD COLUMN sub_N_rejected INTEGER NOT NULL DEFAULT 0;", nullptr, nullptr, nullptr);
    sqlite3_exec(_db, "ALTER TABLE counters ADD COLUMN sub_S_accepted INTEGER NOT NULL DEFAULT 0;", nullptr, nullptr, nullptr);
    sqlite3_exec(_db, "ALTER TABLE counters ADD COLUMN sub_S_rejected INTEGER NOT NULL DEFAULT 0;", nullptr, nullptr, nullptr);
}

void SqliteStore::bump_counter_in_tx(const std::string& key_id, const char* col) {
    if (key_id.empty() || !col) return;
    std::string sql = std::string("INSERT INTO counters(key_id, ") + col + ") VALUES(?, 1) "
                      "ON CONFLICT(key_id) DO UPDATE SET " + col + " = " + col + " + 1;";
    Stmt cu(_db, sql.c_str());
    sqlite3_bind_text(cu.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_step(cu.s);
}

void SqliteStore::bump_counter_standalone(const std::string& key_id, const char* col) {
    if (key_id.empty() || !col) return;
    std::lock_guard<std::recursive_mutex> lg(_mu);
    TxGuard tx(_db);
    bump_counter_in_tx(key_id, col);
    tx.commit();
}

void SqliteStore::append_event_in_tx(const std::string& json_line_no_seq) {
    Stmt ins(_db, "INSERT INTO authority_events(event_json) VALUES(?);");
    sqlite3_bind_text(ins.s, 1, json_line_no_seq.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(ins.s) != SQLITE_DONE) {
        throw std::runtime_error("Failed to insert authority_event");
    }
}

std::string SqliteStore::compute_receipt_mac_hex(const std::string& key_id,
                                                 const std::string& epoch,
                                                 const std::string& mode,
                                                 const std::string& R_hex,
                                                 const std::string& m_hex,
                                                 const std::string& sid_hex,
                                                 const std::string& binding_id,
                                                 const std::string& mu_hex,
                                                 const std::string& Y_hex) const {
    std::string msg = "BRMPC-RECEIPT-V1|" + key_id + "|" + epoch + "|" + mode + "|" +
                      R_hex + "|" + m_hex + "|" + sid_hex + "|" + binding_id + "|" +
                      mu_hex + "|" + Y_hex;
    auto mac = hmac_sha256(_receipt_hmac_key, msg);
    return bytes_to_hex(mac);
}

void SqliteStore::set_key_policy(const std::string& key_id,
                                 const std::string& epoch,
                                 const std::string& mode,
                                 int cap,
                                 bool nb_auth_required,
                                 const std::string& approver_pubkey_hex) {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    if (nb_auth_required) {
        if (mode == "deferred" || mode == "native") {
            throw std::runtime_error("NB_AUTH_INCOMPATIBLE_MODE:" + mode);
        }
        elliptic_curve256_point_t pk_pt{};
        if (!validate_secp256k1_point_hex(approver_pubkey_hex, pk_pt)) {
            throw std::runtime_error("NB_AUTH_INVALID_APPROVER_PUBKEY");
        }
    }
    TxGuard tx(_db);
    {
        Stmt chk(_db, "SELECT epoch, mode, cap, nb_auth_required, approver_pubkey_hex, policy_locked FROM keys WHERE key_id=?;");
        sqlite3_bind_text(chk.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(chk.s) == SQLITE_ROW) {
            std::string cur_ep = reinterpret_cast<const char*>(sqlite3_column_text(chk.s, 0));
            std::string cur_mode = reinterpret_cast<const char*>(sqlite3_column_text(chk.s, 1));
            int cur_cap = sqlite3_column_int(chk.s, 2);
            int cur_nb = sqlite3_column_int(chk.s, 3);
            std::string cur_pk = sqlite3_column_text(chk.s, 4) ? reinterpret_cast<const char*>(sqlite3_column_text(chk.s, 4)) : "";
            int cur_locked = sqlite3_column_int(chk.s, 5);
            if (cur_locked != 0 || cur_nb != 0) {
                bool identical = (cur_ep == epoch && cur_mode == mode && cur_cap == cap &&
                                  (cur_nb != 0) == nb_auth_required && cur_pk == approver_pubkey_hex);
                if (identical) {
                    tx.commit();
                    return;
                }
                std::ostringstream oss;
                oss << "\"event\":\"REJECT\",\"key_id\":\"" << json_escape(key_id)
                    << "\",\"reason\":\"policy_immutable_locked\"";
                append_event_in_tx(oss.str());
                tx.commit();
                throw std::runtime_error("POLICY_IMMUTABLE_LOCKED");
            }
        }
    }
    int lock_flag = nb_auth_required ? 1 : 0;
    Stmt st(_db, R"SQL(
        INSERT INTO keys(key_id, epoch, mode, cap, nb_auth_required, approver_pubkey_hex, policy_locked)
        VALUES(?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(key_id) DO UPDATE SET
            epoch=excluded.epoch,
            mode=excluded.mode,
            cap=excluded.cap,
            nb_auth_required=excluded.nb_auth_required,
            approver_pubkey_hex=excluded.approver_pubkey_hex,
            policy_locked=excluded.policy_locked;
    )SQL");
    sqlite3_bind_text(st.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 2, epoch.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 3, mode.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(st.s, 4, cap);
    sqlite3_bind_int(st.s, 5, nb_auth_required ? 1 : 0);
    sqlite3_bind_text(st.s, 6, approver_pubkey_hex.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(st.s, 7, lock_flag);
    if (sqlite3_step(st.s) != SQLITE_DONE) throw std::runtime_error("set_key_policy failed");

    Stmt cs(_db, "INSERT OR IGNORE INTO counters(key_id, duplicate_r_rejects) VALUES(?, 0);");
    sqlite3_bind_text(cs.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_step(cs.s);
    tx.commit();
}

bool SqliteStore::get_key_nb_auth_policy(const std::string& key_id,
                                         std::string& epoch,
                                         std::string& mode,
                                         int& cap,
                                         bool& nb_auth_required,
                                         std::string& approver_pubkey_hex) const {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    ScopedStateCpu cpu_guard;
    Stmt st(_db, "SELECT epoch, mode, cap, nb_auth_required, approver_pubkey_hex FROM keys WHERE key_id=?;");
    sqlite3_bind_text(st.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(st.s) != SQLITE_ROW) return false;
    epoch = reinterpret_cast<const char*>(sqlite3_column_text(st.s, 0));
    mode = reinterpret_cast<const char*>(sqlite3_column_text(st.s, 1));
    cap = sqlite3_column_int(st.s, 2);
    nb_auth_required = sqlite3_column_int(st.s, 3) != 0;
    approver_pubkey_hex = sqlite3_column_text(st.s, 4) ? reinterpret_cast<const char*>(sqlite3_column_text(st.s, 4)) : "";
    return true;
}

bool SqliteStore::get_key_policy(const std::string& key_id,
                                 std::string& epoch,
                                 std::string& mode,
                                 int& cap) const {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    Stmt st(_db, "SELECT epoch, mode, cap FROM keys WHERE key_id=?;");
    sqlite3_bind_text(st.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(st.s) != SQLITE_ROW) return false;
    epoch = reinterpret_cast<const char*>(sqlite3_column_text(st.s, 0));
    mode = reinterpret_cast<const char*>(sqlite3_column_text(st.s, 1));
    cap = sqlite3_column_int(st.s, 2);
    return true;
}

bool SqliteStore::get_public_key(const std::string& key_id, elliptic_curve256_point_t& pubkey) const {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    try {
        cmp_key_metadata md;
        load_key_metadata(key_id, md, false);
        std::memcpy(pubkey, md.public_key, sizeof(elliptic_curve256_point_t));
        return true;
    } catch (...) {
        return false;
    }
}

int SqliteStore::reconcile_on_startup() {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    TxGuard tx(_db);
    int reconciled = 0;

    std::vector<std::pair<std::string, std::string>> ambiguous_entries;
    {
        Stmt q(_db, R"SQL(
            SELECT DISTINCT p.key_id, p.R_hex
            FROM presig_entries p
            JOIN bindings b ON p.key_id = b.key_id AND p.R_hex = b.R_hex
            WHERE p.state = 'LIVE' AND b.status = 'RESERVED';
        )SQL");
        while (sqlite3_step(q.s) == SQLITE_ROW) {
            ambiguous_entries.emplace_back(
                reinterpret_cast<const char*>(sqlite3_column_text(q.s, 0)),
                reinterpret_cast<const char*>(sqlite3_column_text(q.s, 1)));
        }
    }
    for (const auto& [kid, rhex] : ambiguous_entries) {
        Stmt upd(_db, "UPDATE presig_entries SET state='RETIRED', retire_reason='ambiguous', consumed=1, secret_k=NULL, secret_chi=NULL WHERE key_id=? AND R_hex=? AND state='LIVE';");
        sqlite3_bind_text(upd.s, 1, kid.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(upd.s, 2, rhex.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(upd.s) == SQLITE_DONE && sqlite3_changes(_db) == 1) {
            if (_role == "H") {
                std::ostringstream oss;
                oss << "\"event\":\"RETIRE\",\"key_id\":\"" << json_escape(kid) << "\",\"R\":\"" << rhex << "\",\"reason\":\"ambiguous\"";
                append_event_in_tx(oss.str());
            }
            ++reconciled;
        }
    }

    {
        Stmt upd(_db, "UPDATE presig_entries SET consumed=1, secret_k=NULL, secret_chi=NULL WHERE state='RETIRED' AND (consumed=0 OR secret_k IS NOT NULL OR secret_chi IS NOT NULL);");
        if (sqlite3_step(upd.s) == SQLITE_DONE) {
            reconciled += sqlite3_changes(_db);
        }
    }

    tx.commit();
    return reconciled;
}

BindResult SqliteStore::bind_request(const std::string& key_id,
                                     const std::string& expected_epoch,
                                     const std::string& expected_mode,
                                     const std::string& R_hex,
                                     const std::string& m_hex,
                                     const std::string& sid_hex,
                                     bool early_reveal,
                                     AuthorityCrashPoint crash_point,
                                     bool force_rng_fail_test_only) {
    BindResult res;
    if (_role != "H") {
        res.error_code = "NOT_AUTHORITY";
        return res;
    }

    elliptic_curve256_point_t R_pt{};
    elliptic_curve256_scalar_t m_sc{};
    if (!validate_secp256k1_point_hex(R_hex, R_pt) ||
        !validate_secp256k1_scalar_hex(m_hex, false, m_sc) ||
        !is_lowercase_hex(sid_hex)) {
        bump_counter_standalone(key_id, "sub_N_rejected");
        res.error_code = "INVALID_CANONICAL_INPUT";
        return res;
    }

    std::lock_guard<std::recursive_mutex> lg(_mu);

    std::string actual_epoch, actual_mode;
    int key_cap = 0;
    if (!get_key_policy(key_id, actual_epoch, actual_mode, key_cap) ||
        actual_epoch != expected_epoch ||
        actual_mode != expected_mode ||
        (actual_mode != "bounded" && actual_mode != "deferred")) {
        record_reject(key_id, R_hex, "wrong_key_epoch_or_mode");
        bump_counter_standalone(key_id, "sub_N_rejected");
        res.error_code = "WRONG_KEY_EPOCH_OR_MODE";
        return res;
    }

    std::string binding_id;
    {
        TxGuard tx(_db);
        Stmt est(_db, "SELECT cap, state FROM presig_entries WHERE key_id=? AND R_hex=?;");
        sqlite3_bind_text(est.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(est.s, 2, R_hex.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(est.s) != SQLITE_ROW) {
            std::ostringstream oss;
            oss << "\"event\":\"REJECT\",\"key_id\":\"" << json_escape(key_id) << "\",\"R\":\"" << R_hex << "\",\"reason\":\"unknown_R\"";
            append_event_in_tx(oss.str());
            bump_counter_in_tx(key_id, "sub_N_rejected");
            tx.commit();
            res.error_code = "UNKNOWN_R";
            return res;
        }
        int entry_cap = sqlite3_column_int(est.s, 0);
        std::string entry_state = reinterpret_cast<const char*>(sqlite3_column_text(est.s, 1));
        if (entry_state != "LIVE") {
            std::ostringstream oss;
            oss << "\"event\":\"REJECT\",\"key_id\":\"" << json_escape(key_id) << "\",\"R\":\"" << R_hex << "\",\"reason\":\"entry_retired\"";
            append_event_in_tx(oss.str());
            bump_counter_in_tx(key_id, "sub_N_rejected");
            tx.commit();
            res.error_code = "ENTRY_RETIRED";
            return res;
        }

        Stmt bst(_db, "SELECT binding_id, status, mu_hex, Y_hex, receipt_mac_hex FROM bindings WHERE key_id=? AND R_hex=? AND m_hex=? AND sid_hex=?;");
        sqlite3_bind_text(bst.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(bst.s, 2, R_hex.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(bst.s, 3, m_hex.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(bst.s, 4, sid_hex.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(bst.s) == SQLITE_ROW) {
            std::string b_id = reinterpret_cast<const char*>(sqlite3_column_text(bst.s, 0));
            std::string b_status = reinterpret_cast<const char*>(sqlite3_column_text(bst.s, 1));
            if (b_status == "RESERVED") {
                Stmt ret(_db, "UPDATE presig_entries SET state='RETIRED', retire_reason='ambiguous', consumed=1, secret_k=NULL, secret_chi=NULL WHERE key_id=? AND R_hex=?;");
                sqlite3_bind_text(ret.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_bind_text(ret.s, 2, R_hex.c_str(), -1, SQLITE_TRANSIENT);
                sqlite3_step(ret.s);
                std::ostringstream oss;
                oss << "\"event\":\"RETIRE\",\"key_id\":\"" << json_escape(key_id) << "\",\"R\":\"" << R_hex << "\",\"reason\":\"ambiguous\"";
                append_event_in_tx(oss.str());
                bump_counter_in_tx(key_id, "sub_N_rejected");
                tx.commit();
                res.error_code = "AMBIGUOUS_RESERVATION_RETIRED";
                return res;
            }
            std::string mu_h = reinterpret_cast<const char*>(sqlite3_column_text(bst.s, 2));
            std::string Y_h = reinterpret_cast<const char*>(sqlite3_column_text(bst.s, 3));
            std::string mac_h = reinterpret_cast<const char*>(sqlite3_column_text(bst.s, 4));
            if (early_reveal) {
                if (b_status == "COMMITTED") {
                    Stmt upd(_db, "UPDATE bindings SET status='REVEALED' WHERE binding_id=?;");
                    sqlite3_bind_text(upd.s, 1, b_id.c_str(), -1, SQLITE_TRANSIENT);
                    sqlite3_step(upd.s);
                }
                std::ostringstream oss;
                oss << "\"event\":\"REVEAL_BIND\",\"key_id\":\"" << json_escape(key_id) << "\",\"R\":\"" << R_hex
                    << "\",\"binding_id\":\"" << b_id << "\",\"mu\":\"" << mu_h << "\",\"Y\":\"" << Y_h << "\"";
                append_event_in_tx(oss.str());
            }
            bump_counter_in_tx(key_id, "sub_N_cached");
            tx.commit();
            res.ok = true;
            res.cached_hit = true;
            res.binding_id = b_id;
            res.R_hex = R_hex;
            res.m_hex = m_hex;
            res.sid_hex = sid_hex;
            res.mu_hex = mu_h;
            res.Y_hex = Y_h;
            res.receipt_mac_hex = mac_h;
            return res;
        }

        Stmt cnt(_db, "SELECT COUNT(*) FROM bindings WHERE key_id=? AND R_hex=?;");
        sqlite3_bind_text(cnt.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(cnt.s, 2, R_hex.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_step(cnt.s);
        int used = sqlite3_column_int(cnt.s, 0);
        if (used >= entry_cap) {
            std::ostringstream oss;
            oss << "\"event\":\"REJECT\",\"key_id\":\"" << json_escape(key_id) << "\",\"R\":\"" << R_hex << "\",\"reason\":\"quota_exhausted\"";
            append_event_in_tx(oss.str());
            bump_counter_in_tx(key_id, "sub_N_rejected");
            tx.commit();
            res.error_code = "QUOTA_EXHAUSTED";
            return res;
        }

        binding_id = "b-" + new_uuid_str();
        Stmt ins(_db, "INSERT INTO bindings(binding_id, key_id, R_hex, m_hex, sid_hex, status) VALUES(?, ?, ?, ?, ?, 'RESERVED');");
        sqlite3_bind_text(ins.s, 1, binding_id.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(ins.s, 2, key_id.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(ins.s, 3, R_hex.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(ins.s, 4, m_hex.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(ins.s, 5, sid_hex.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(ins.s) != SQLITE_DONE) throw std::runtime_error("RESERVE_BIND insert failed");

        std::ostringstream oss;
        oss << "\"event\":\"RESERVE_BIND\",\"key_id\":\"" << json_escape(key_id) << "\",\"R\":\"" << R_hex
            << "\",\"binding_id\":\"" << binding_id << "\",\"m\":\"" << m_hex << "\",\"sid\":\"" << sid_hex << "\"";
        append_event_in_tx(oss.str());
        tx.commit();
    }

    if (crash_point == AuthorityCrashPoint::AFTER_RESERVE_BEFORE_COMMIT) {
        res.error_code = "INJECTED_CRASH_AFTER_RESERVE";
        res.binding_id = binding_id;
        return res;
    }

    elliptic_curve256_scalar_t mu_sc{};
    scalar_cleaner<elliptic_curve256_scalar_t> clean_mu(mu_sc);
    bool mu_ok = false;
    {
        ScopedBindCryptoCpu bind_cpu_guard;
        mu_ok = sample_uniform_nonzero_mu(mu_sc, force_rng_fail_test_only);
    }
    if (!mu_ok) {
        TxGuard tx(_db);
        Stmt ret(_db, "UPDATE presig_entries SET state='RETIRED', retire_reason='invalid', consumed=1, secret_k=NULL, secret_chi=NULL WHERE key_id=? AND R_hex=? AND state='LIVE';");
        sqlite3_bind_text(ret.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(ret.s, 2, R_hex.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_step(ret.s);
        std::ostringstream oss;
        oss << "\"event\":\"RETIRE\",\"key_id\":\"" << json_escape(key_id) << "\",\"R\":\"" << R_hex << "\",\"reason\":\"invalid\"";
        append_event_in_tx(oss.str());
        bump_counter_in_tx(key_id, "sub_N_rejected");
        tx.commit();
        res.error_code = "CSPRNG_FAILURE";
        return res;
    }

    elliptic_curve256_point_t Y_pt{};
    std::string mu_hex, Y_hex, mac_hex;
    {
        ScopedBindCryptoCpu bind_cpu_guard;
        if (!compute_point_mul_secp256k1(R_pt, mu_sc, Y_pt)) {
            bump_counter_standalone(key_id, "sub_N_rejected");
            res.error_code = "POINT_MUL_FAILURE";
            return res;
        }
        mu_hex = bytes_to_hex(mu_sc, SCALAR_BYTES);
        Y_hex = bytes_to_hex(Y_pt, POINT_BYTES);
        mac_hex = compute_receipt_mac_hex(key_id, actual_epoch, actual_mode, R_hex, m_hex, sid_hex, binding_id, mu_hex, Y_hex);
    }

    {
        TxGuard tx(_db);
        Stmt upd(_db, "UPDATE bindings SET status='COMMITTED', mu_hex=?, Y_hex=?, receipt_mac_hex=? WHERE binding_id=? AND status='RESERVED';");
        sqlite3_bind_text(upd.s, 1, mu_hex.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(upd.s, 2, Y_hex.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(upd.s, 3, mac_hex.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(upd.s, 4, binding_id.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(upd.s) != SQLITE_DONE || sqlite3_changes(_db) != 1) {
            throw std::runtime_error("COMMIT_BIND update failed");
        }
        std::ostringstream oss;
        oss << "\"event\":\"COMMIT_BIND\",\"key_id\":\"" << json_escape(key_id) << "\",\"R\":\"" << R_hex
            << "\",\"binding_id\":\"" << binding_id << "\",\"mu\":\"" << mu_hex << "\",\"Y\":\"" << Y_hex << "\"";
        append_event_in_tx(oss.str());

        if (early_reveal && crash_point != AuthorityCrashPoint::AFTER_COMMIT_BEFORE_REVEAL) {
            Stmt rev(_db, "UPDATE bindings SET status='REVEALED' WHERE binding_id=?;");
            sqlite3_bind_text(rev.s, 1, binding_id.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_step(rev.s);
            std::ostringstream oss2;
            oss2 << "\"event\":\"REVEAL_BIND\",\"key_id\":\"" << json_escape(key_id) << "\",\"R\":\"" << R_hex
                 << "\",\"binding_id\":\"" << binding_id << "\",\"mu\":\"" << mu_hex << "\",\"Y\":\"" << Y_hex << "\"";
            append_event_in_tx(oss2.str());
        }
        bump_counter_in_tx(key_id, "sub_N_new");
        tx.commit();
    }

    if (crash_point == AuthorityCrashPoint::AFTER_COMMIT_BEFORE_REVEAL ||
        crash_point == AuthorityCrashPoint::AFTER_COMMIT_BEFORE_REPLY) {
        res.error_code = "INJECTED_CRASH_AFTER_COMMIT";
        res.binding_id = binding_id;
        return res;
    }

    res.ok = true;
    res.binding_id = binding_id;
    res.R_hex = R_hex;
    res.m_hex = m_hex;
    res.sid_hex = sid_hex;
    res.mu_hex = mu_hex;
    res.Y_hex = Y_hex;
    res.receipt_mac_hex = mac_hex;
    return res;
}

bool SqliteStore::clean_abort(const std::string& key_id,
                              const std::string& R_hex,
                              const std::string& binding_id,
                              std::string& err) {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    TxGuard tx(_db);
    Stmt st(_db, R"SQL(
        SELECT p.state, b.status
        FROM presig_entries p
        JOIN bindings b ON p.key_id = b.key_id AND p.R_hex = b.R_hex
        WHERE p.key_id=? AND p.R_hex=? AND b.binding_id=?;
    )SQL");
    sqlite3_bind_text(st.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 2, R_hex.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 3, binding_id.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(st.s) != SQLITE_ROW) {
        err = "UNKNOWN_BINDING";
        return false;
    }
    std::string pstate = reinterpret_cast<const char*>(sqlite3_column_text(st.s, 0));
    std::string bstatus = reinterpret_cast<const char*>(sqlite3_column_text(st.s, 1));
    if (pstate != "LIVE" || bstatus != "REVEALED") {
        err = "INVALID_STATE_FOR_CLEAN_ABORT";
        return false;
    }
    Stmt upd(_db, "UPDATE bindings SET status='CLEAN_ABORTED' WHERE binding_id=?;");
    sqlite3_bind_text(upd.s, 1, binding_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_step(upd.s);

    std::ostringstream oss;
    oss << "\"event\":\"CLEAN_ABORT\",\"key_id\":\"" << json_escape(key_id) << "\",\"R\":\"" << R_hex
        << "\",\"binding_id\":\"" << binding_id << "\"";
    append_event_in_tx(oss.str());
    tx.commit();
    return true;
}

bool SqliteStore::retire_entry(const std::string& key_id,
                               const std::string& R_hex,
                               const std::string& reason,
                               std::string& err) {
    if (reason != "clean_discard" && reason != "quota_discard" && reason != "ambiguous" &&
        reason != "crash" && reason != "invalid" && reason != "shutdown") {
        err = "INVALID_RETIRE_REASON";
        return false;
    }
    std::lock_guard<std::recursive_mutex> lg(_mu);
    TxGuard tx(_db);
    Stmt upd(_db, "UPDATE presig_entries SET state='RETIRED', retire_reason=?, consumed=1, secret_k=NULL, secret_chi=NULL WHERE key_id=? AND R_hex=? AND state='LIVE';");
    sqlite3_bind_text(upd.s, 1, reason.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(upd.s, 2, key_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(upd.s, 3, R_hex.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(upd.s) != SQLITE_DONE || sqlite3_changes(_db) != 1) {
        err = "NOT_LIVE";
        return false;
    }
    if (_role == "H") {
        std::ostringstream oss;
        oss << "\"event\":\"RETIRE\",\"key_id\":\"" << json_escape(key_id) << "\",\"R\":\"" << R_hex
            << "\",\"reason\":\"" << reason << "\"";
        append_event_in_tx(oss.str());
    }
    tx.commit();
    return true;
}

AuthorizeCompleteResult SqliteStore::authorize_completion(const std::string& key_id,
                                                          const std::string& expected_epoch,
                                                          const std::string& expected_mode,
                                                          const std::string& R_hex,
                                                          const std::string& m_hex,
                                                          const std::string& sid_hex,
                                                          const std::string& binding_id,
                                                          const std::string& receipt_mac_hex,
                                                          bool allow_deferred,
                                                          AuthorityCrashPoint crash_point,
                                                          const NbAuthProof* nb_auth,
                                                          const std::string& pinned_approver_pk_hex) {
    AuthorizeCompleteResult res;
    if (_role != "H") {
        res.error_code = "NOT_AUTHORITY";
        return res;
    }

    elliptic_curve256_point_t R_pt{};
    elliptic_curve256_scalar_t m_sc{};
    if (!validate_secp256k1_point_hex(R_hex, R_pt) ||
        !validate_secp256k1_scalar_hex(m_hex, false, m_sc) ||
        !is_lowercase_hex(sid_hex)) {
        bump_counter_standalone(key_id, "sub_S_rejected");
        res.error_code = "INVALID_CANONICAL_INPUT";
        return res;
    }

    std::lock_guard<std::recursive_mutex> lg(_mu);
    std::string actual_epoch, actual_mode, db_approver_pk;
    int key_cap = 0;
    bool nb_auth_required = false;
    if (!get_key_nb_auth_policy(key_id, actual_epoch, actual_mode, key_cap, nb_auth_required, db_approver_pk) ||
        actual_epoch != expected_epoch ||
        actual_mode != expected_mode ||
        (actual_mode != "bounded" && actual_mode != "deferred")) {
        bump_counter_standalone(key_id, "sub_S_rejected");
        res.error_code = "POLICY_OR_EPOCH_MISMATCH";
        return res;
    }
    if (!pinned_approver_pk_hex.empty()) {
        if (!nb_auth_required || db_approver_pk != pinned_approver_pk_hex) {
            bump_counter_standalone(key_id, "sub_S_rejected");
            res.error_code = "NB_AUTH_TRUST_ROOT_MISMATCH";
            return res;
        }
    }
    if (false) {
        record_reject(key_id, R_hex, "wrong_key_epoch_or_mode");
        res.error_code = "WRONG_KEY_EPOCH_OR_MODE";
        return res;
    }

    if (crash_point == AuthorityCrashPoint::BEFORE_RETIRE) {
        res.error_code = "INJECTED_CRASH_BEFORE_RETIRE";
        return res;
    }

    TxGuard tx(_db);
    Stmt st(_db, R"SQL(
        SELECT p.slot_index, p.state, p.consumed, b.binding_id, b.status, b.mu_hex, b.Y_hex, b.receipt_mac_hex
        FROM presig_entries p
        LEFT JOIN bindings b ON p.key_id = b.key_id AND p.R_hex = b.R_hex AND b.m_hex = ? AND b.sid_hex = ?
        WHERE p.key_id = ? AND p.R_hex = ?;
    )SQL");
    sqlite3_bind_text(st.s, 1, m_hex.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 2, sid_hex.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 3, key_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 4, R_hex.c_str(), -1, SQLITE_TRANSIENT);

    if (sqlite3_step(st.s) != SQLITE_ROW) {
        std::ostringstream oss;
        oss << "\"event\":\"REJECT\",\"key_id\":\"" << json_escape(key_id) << "\",\"R\":\"" << R_hex << "\",\"reason\":\"unknown_R\"";
        append_event_in_tx(oss.str());
        bump_counter_in_tx(key_id, "sub_S_rejected");
        tx.commit();
        res.error_code = "UNKNOWN_R";
        return res;
    }

    uint64_t slot_index = static_cast<uint64_t>(sqlite3_column_int64(st.s, 0));
    std::string pstate = reinterpret_cast<const char*>(sqlite3_column_text(st.s, 1));
    int consumed = sqlite3_column_int(st.s, 2);
    if (pstate != "LIVE" || consumed != 0) {
        std::ostringstream oss;
        oss << "\"event\":\"REJECT\",\"key_id\":\"" << json_escape(key_id) << "\",\"R\":\"" << R_hex << "\",\"reason\":\"already_retired\"";
        append_event_in_tx(oss.str());
        bump_counter_in_tx(key_id, "sub_S_rejected");
        tx.commit();
        res.error_code = "ALREADY_RETIRED";
        return res;
    }

    if (sqlite3_column_type(st.s, 3) == SQLITE_NULL) {
        std::ostringstream oss;
        oss << "\"event\":\"REJECT\",\"key_id\":\"" << json_escape(key_id) << "\",\"R\":\"" << R_hex << "\",\"reason\":\"unregistered_tuple\"";
        append_event_in_tx(oss.str());
        bump_counter_in_tx(key_id, "sub_S_rejected");
        tx.commit();
        res.error_code = "UNREGISTERED_TUPLE";
        return res;
    }

    std::string db_bid = reinterpret_cast<const char*>(sqlite3_column_text(st.s, 3));
    std::string bstatus = reinterpret_cast<const char*>(sqlite3_column_text(st.s, 4));
    std::string mu_h = sqlite3_column_text(st.s, 5) ? reinterpret_cast<const char*>(sqlite3_column_text(st.s, 5)) : "";
    std::string Y_h = sqlite3_column_text(st.s, 6) ? reinterpret_cast<const char*>(sqlite3_column_text(st.s, 6)) : "";
    std::string db_mac = sqlite3_column_text(st.s, 7) ? reinterpret_cast<const char*>(sqlite3_column_text(st.s, 7)) : "";

    if (db_bid != binding_id || mu_h.empty() || Y_h.empty()) {
        std::ostringstream oss;
        oss << "\"event\":\"REJECT\",\"key_id\":\"" << json_escape(key_id) << "\",\"R\":\"" << R_hex << "\",\"reason\":\"binding_mismatch\"";
        append_event_in_tx(oss.str());
        bump_counter_in_tx(key_id, "sub_S_rejected");
        tx.commit();
        res.error_code = "BINDING_MISMATCH";
        return res;
    }

    if (nb_auth_required && allow_deferred) {
        std::ostringstream oss;
        oss << "\"event\":\"REJECT\",\"key_id\":\"" << json_escape(key_id) << "\",\"R\":\"" << R_hex << "\",\"reason\":\"nb_auth_deferred_forbidden\"";
        append_event_in_tx(oss.str());
        bump_counter_in_tx(key_id, "sub_S_rejected");
        tx.commit();
        res.error_code = "NB_AUTH_DEFERRED_FORBIDDEN";
        return res;
    }

    if (!(bstatus == "REVEALED" || (!nb_auth_required && allow_deferred && bstatus == "COMMITTED"))) {
        std::ostringstream oss;
        oss << "\"event\":\"REJECT\",\"key_id\":\"" << json_escape(key_id) << "\",\"R\":\"" << R_hex << "\",\"reason\":\"binding_not_eligible\"";
        append_event_in_tx(oss.str());
        bump_counter_in_tx(key_id, "sub_S_rejected");
        tx.commit();
        res.error_code = "BINDING_NOT_ELIGIBLE";
        return res;
    }

    std::vector<uint8_t> mac_expected, mac_given;
    if (!hex_to_bytes(db_mac, mac_expected) || !hex_to_bytes(receipt_mac_hex, mac_given) ||
        !constant_time_equal(mac_expected, mac_given)) {
        std::ostringstream oss;
        oss << "\"event\":\"REJECT\",\"key_id\":\"" << json_escape(key_id) << "\",\"R\":\"" << R_hex << "\",\"reason\":\"invalid_receipt_mac\"";
        append_event_in_tx(oss.str());
        bump_counter_in_tx(key_id, "sub_S_rejected");
        tx.commit();
        res.error_code = "INVALID_RECEIPT_MAC";
        return res;
    }

    if (nb_auth_required) {
        auto reject_nb = [&](const std::string& reason, const std::string& err_code) {
            std::ostringstream oss;
            oss << "\"event\":\"REJECT\",\"key_id\":\"" << json_escape(key_id)
                << "\",\"R\":\"" << R_hex << "\",\"binding_id\":\"" << db_bid
                << "\",\"reason\":\"" << reason << "\"";
            append_event_in_tx(oss.str());
            bump_counter_in_tx(key_id, "sub_S_rejected");
            tx.commit();
            res.error_code = err_code;
            return res;
        };
        if (nb_auth == nullptr || !nb_auth->present) {
            return reject_nb("nb_auth_ticket_missing", "NB_AUTH_TICKET_MISSING");
        }
        if (nb_auth->proto_ver != 3) {
            return reject_nb("nb_auth_bad_version", "NB_AUTH_BAD_VERSION");
        }
        if (nb_auth->expiry_unix_ms <= now_unix_ms()) {
            return reject_nb("nb_auth_ticket_expired", "NB_AUTH_TICKET_EXPIRED");
        }
        if (nb_auth->sig64.size() != 64) {
            return reject_nb("nb_auth_ticket_malformed", "NB_AUTH_TICKET_MALFORMED");
        }
        // Derive expected r strictly from Party H's own persisted Y_h
        std::string r_exp_hex;
        if (!compute_point_x_mod_q_hex(Y_h, r_exp_hex)) {
            return reject_nb("nb_auth_internal_y_error", "NB_AUTH_INTERNAL_Y_ERROR");
        }
        const std::string& verify_pk = !pinned_approver_pk_hex.empty() ? pinned_approver_pk_hex : db_approver_pk;
        bool sig_ok = false;
        {
            ScopedSignCryptoCpu sign_verify_cpu;
            sig_ok = verify_nb_auth_ticket_v3(
                verify_pk,
                nb_auth->proto_ver,
                key_id,
                actual_epoch,
                sid_hex,
                m_hex,
                R_hex,
                Y_h,
                db_bid,
                r_exp_hex,
                nb_auth->auth_context,
                nb_auth->expiry_unix_ms,
                nb_auth->sig64);
        }
        if (!sig_ok) {
            return reject_nb("nb_auth_invalid_signature", "NB_AUTH_INVALID_TICKET");
        }
        if (crash_point == AuthorityCrashPoint::AFTER_AUTH_VERIFY_BEFORE_RETIRE) {
            // Rollback tx (no retirement, no secret consumption, no share release)
            res.error_code = "INJECTED_CRASH_AFTER_AUTH_VERIFY_BEFORE_RETIRE";
            res.binding_id = db_bid;
            return res;
        }
    }

    std::string permit = "permit-" + new_uuid_str();
    Stmt upd(_db, R"SQL(
        UPDATE presig_entries
        SET state='RETIRED', retire_reason='completion', completion_binding_id=?, consume_permit=?
        WHERE key_id=? AND R_hex=? AND state='LIVE' AND consumed=0;
    )SQL");
    sqlite3_bind_text(upd.s, 1, db_bid.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(upd.s, 2, permit.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(upd.s, 3, key_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(upd.s, 4, R_hex.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(upd.s) != SQLITE_DONE || sqlite3_changes(_db) != 1) {
        throw std::runtime_error("Concurrent retirement conflict");
    }

    std::ostringstream oss;
    oss << "\"event\":\"RETIRE\",\"key_id\":\"" << json_escape(key_id) << "\",\"R\":\"" << R_hex
        << "\",\"reason\":\"completion\",\"binding_id\":\"" << db_bid << "\"";
    append_event_in_tx(oss.str());
    bump_counter_in_tx(key_id, "sub_S_accepted");
    tx.commit();

    if (crash_point == AuthorityCrashPoint::AFTER_RETIRE_BEFORE_CONSUME) {
        res.error_code = "INJECTED_CRASH_AFTER_RETIRE";
        res.binding_id = db_bid;
        return res;
    }

    res.ok = true;
    res.binding_id = db_bid;
    res.consume_permit = permit;
    res.mu_hex = mu_h;
    res.Y_hex = Y_h;
    res.slot_index = slot_index;
    return res;
}

bool SqliteStore::install_party_c_permit(const std::string& key_id,
                                         const std::string& R_hex,
                                         const std::string& permit,
                                         uint64_t& out_slot_index,
                                         std::string& err) {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    TxGuard tx(_db);
    Stmt q(_db, "SELECT slot_index, state, consumed FROM presig_entries WHERE key_id=? AND R_hex=?;");
    sqlite3_bind_text(q.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(q.s, 2, R_hex.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(q.s) != SQLITE_ROW) {
        err = "UNKNOWN_R";
        return false;
    }
    out_slot_index = static_cast<uint64_t>(sqlite3_column_int64(q.s, 0));
    std::string state = reinterpret_cast<const char*>(sqlite3_column_text(q.s, 1));
    int consumed = sqlite3_column_int(q.s, 2);
    if (state != "LIVE" || consumed != 0) {
        err = "ALREADY_RETIRED";
        return false;
    }
    Stmt upd(_db, "UPDATE presig_entries SET state='RETIRED', retire_reason='completion', completion_binding_id='party_c', consume_permit=? WHERE key_id=? AND R_hex=? AND state='LIVE' AND consumed=0;");
    sqlite3_bind_text(upd.s, 1, permit.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(upd.s, 2, key_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(upd.s, 3, R_hex.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(upd.s) != SQLITE_DONE || sqlite3_changes(_db) != 1) {
        err = "RETIRE_CONFLICT";
        return false;
    }
    tx.commit();
    return true;
}

bool SqliteStore::consume_party_c_presig(const std::string& key_id,
                                         const std::string& R_hex,
                                         uint64_t& out_slot_index,
                                         std::string& out_permit,
                                         std::string& err) {
    out_permit = "c-permit-" + new_uuid_str();
    return install_party_c_permit(key_id, R_hex, out_permit, out_slot_index, err);
}

void SqliteStore::record_completion_receipt(const std::string& key_id,
                                            const std::string& R_hex,
                                            const std::string& binding_id,
                                            const std::string& mu_hex,
                                            const std::string& Y_hex) {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    TxGuard tx(_db);
    std::ostringstream oss;
    oss << "\"event\":\"COMPLETION_RECEIPT\",\"key_id\":\"" << json_escape(key_id) << "\",\"R\":\"" << R_hex
        << "\",\"binding_id\":\"" << binding_id << "\",\"mu\":\"" << mu_hex << "\",\"Y\":\"" << Y_hex << "\"";
    append_event_in_tx(oss.str());
    tx.commit();
}

void SqliteStore::record_honest_share_release(const std::string& key_id,
                                              const std::string& R_hex,
                                              const std::string& binding_id) {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    TxGuard tx(_db);
    std::ostringstream oss;
    oss << "\"event\":\"HONEST_SHARE_RELEASE\",\"key_id\":\"" << json_escape(key_id) << "\",\"R\":\"" << R_hex
        << "\",\"binding_id\":\"" << binding_id << "\"";
    append_event_in_tx(oss.str());
    tx.commit();
}

void SqliteStore::record_delivered(const std::string& key_id,
                                   const std::string& R_hex,
                                   const std::string& binding_id,
                                   const std::string& request_id) {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    TxGuard tx(_db);
    std::ostringstream oss;
    oss << "\"event\":\"DELIVERED\",\"key_id\":\"" << json_escape(key_id) << "\",\"R\":\"" << R_hex
        << "\",\"binding_id\":\"" << binding_id << "\",\"request_id\":\"" << json_escape(request_id) << "\",\"verified\":true";
    append_event_in_tx(oss.str());
    tx.commit();
}

void SqliteStore::record_reject(const std::string& key_id,
                                const std::string& R_hex,
                                const std::string& reason) {
    elliptic_curve256_point_t pt{};
    if (key_id.empty() || !validate_secp256k1_point_hex(R_hex, pt)) {
        return;
    }
    std::lock_guard<std::recursive_mutex> lg(_mu);
    TxGuard tx(_db);
    std::ostringstream oss;
    oss << "\"event\":\"REJECT\",\"key_id\":\"" << json_escape(key_id) << "\",\"R\":\"" << R_hex
        << "\",\"reason\":\"" << json_escape(reason) << "\"";
    append_event_in_tx(oss.str());
    tx.commit();
}

bool SqliteStore::export_authority_trace(const std::string& out_path) const {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    std::ofstream ofs(out_path, std::ios::trunc);
    if (!ofs.is_open()) return false;
    Stmt st(_db, "SELECT seq, event_json FROM authority_events ORDER BY seq ASC;");
    while (sqlite3_step(st.s) == SQLITE_ROW) {
        int64_t seq = sqlite3_column_int64(st.s, 0);
        const char* body = reinterpret_cast<const char*>(sqlite3_column_text(st.s, 1));
        ofs << "{\"seq\":" << seq << "," << body << "}\n";
    }
    ofs.flush();
    return ofs.good();
}

LedgerCounts SqliteStore::get_ledger_counts(const std::string& key_id) const {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    LedgerCounts lc;
    {
        Stmt st(_db, R"SQL(
            SELECT
                COALESCE(SUM(CASE WHEN state='LIVE' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN state='RETIRED' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN state='RETIRED' AND retire_reason='completion' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN state='RETIRED' AND retire_reason!='completion' THEN 1 ELSE 0 END), 0)
            FROM presig_entries WHERE key_id=?;
        )SQL");
        sqlite3_bind_text(st.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(st.s) == SQLITE_ROW) {
            lc.live_entries = sqlite3_column_int64(st.s, 0);
            lc.retired_entries = sqlite3_column_int64(st.s, 1);
            lc.retired_completion = sqlite3_column_int64(st.s, 2);
            lc.retired_other = sqlite3_column_int64(st.s, 3);
        }
    }
    {
        Stmt st(_db, "SELECT COUNT(*) FROM bindings WHERE key_id=?;");
        sqlite3_bind_text(st.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(st.s) == SQLITE_ROW) lc.total_bindings = sqlite3_column_int64(st.s, 0);
    }
    {
        Stmt st(_db, "SELECT duplicate_r_rejects, sub_P_accepted, sub_P_rejected, "
                     "sub_N_new, sub_N_cached, sub_N_rejected, sub_S_accepted, sub_S_rejected "
                     "FROM counters WHERE key_id=?;");
        sqlite3_bind_text(st.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(st.s) == SQLITE_ROW) {
            lc.duplicate_r_rejects = sqlite3_column_int64(st.s, 0);
            lc.sub_P_accepted = sqlite3_column_int64(st.s, 1);
            lc.sub_P_rejected = sqlite3_column_int64(st.s, 2);
            lc.sub_N_new = sqlite3_column_int64(st.s, 3);
            lc.sub_N_cached = sqlite3_column_int64(st.s, 4);
            lc.sub_N_rejected = sqlite3_column_int64(st.s, 5);
            lc.sub_S_accepted = sqlite3_column_int64(st.s, 6);
            lc.sub_S_rejected = sqlite3_column_int64(st.s, 7);
        }
    }
    return lc;
}

std::vector<std::string> SqliteStore::list_live_R(const std::string& key_id) const {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    std::vector<std::string> out;
    Stmt st(_db, "SELECT R_hex FROM presig_entries WHERE key_id=? AND state='LIVE' ORDER BY slot_index ASC;");
    sqlite3_bind_text(st.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
    while (sqlite3_step(st.s) == SQLITE_ROW) {
        out.emplace_back(reinterpret_cast<const char*>(sqlite3_column_text(st.s, 0)));
    }
    return out;
}

bool SqliteStore::get_entry_state(const std::string& key_id, const std::string& R_hex, std::string& state, std::string& reason, int& consumed, int& binding_count) const {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    Stmt st(_db, "SELECT state, COALESCE(retire_reason,''), consumed FROM presig_entries WHERE key_id=? AND R_hex=?;");
    sqlite3_bind_text(st.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 2, R_hex.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(st.s) != SQLITE_ROW) return false;
    state = reinterpret_cast<const char*>(sqlite3_column_text(st.s, 0));
    reason = reinterpret_cast<const char*>(sqlite3_column_text(st.s, 1));
    consumed = sqlite3_column_int(st.s, 2);

    Stmt c(_db, "SELECT COUNT(*) FROM bindings WHERE key_id=? AND R_hex=?;");
    sqlite3_bind_text(c.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(c.s, 2, R_hex.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_step(c.s);
    binding_count = sqlite3_column_int(c.s, 0);
    return true;
}

bool SqliteStore::get_slot_by_R(const std::string& key_id, const std::string& R_hex, uint64_t& slot_index) const {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    Stmt st(_db, "SELECT slot_index FROM presig_entries WHERE key_id=? AND R_hex=?;");
    sqlite3_bind_text(st.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 2, R_hex.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(st.s) != SQLITE_ROW) return false;
    slot_index = static_cast<uint64_t>(sqlite3_column_int64(st.s, 0));
    return true;
}

bool SqliteStore::get_R_by_slot(const std::string& key_id, uint64_t slot_index, std::string& R_hex) const {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    Stmt st(_db, "SELECT R_hex FROM presig_entries WHERE key_id=? AND slot_index=?;");
    sqlite3_bind_text(st.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st.s, 2, static_cast<sqlite3_int64>(slot_index));
    if (sqlite3_step(st.s) != SQLITE_ROW) return false;
    R_hex = reinterpret_cast<const char*>(sqlite3_column_text(st.s, 0));
    return true;
}

bool SqliteStore::test_inject_presig(const std::string& key_id,
                                     uint64_t slot_index,
                                     const cmp_signature_preprocessed_data& data,
                                     bool& out_duplicate) {
    uint64_t before = last_stored_slot_duplicates();
    store_preprocessed_data(key_id, slot_index, data);
    out_duplicate = (last_stored_slot_duplicates() > before);
    return true;
}

bool SqliteStore::pop_native_ready_slot(const std::string& key_id, uint64_t& slot_index, std::string& R_hex) {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    Stmt st(_db, "SELECT slot_index, R_hex FROM native_presig_entries WHERE key_id=? ORDER BY slot_index ASC LIMIT 1;");
    sqlite3_bind_text(st.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(st.s) != SQLITE_ROW) return false;
    slot_index = static_cast<uint64_t>(sqlite3_column_int64(st.s, 0));
    R_hex = reinterpret_cast<const char*>(sqlite3_column_text(st.s, 1));
    return true;
}

bool SqliteStore::get_native_slot_R(const std::string& key_id, uint64_t slot_index, std::string& R_hex) const {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    Stmt st(_db, "SELECT R_hex FROM native_presig_entries WHERE key_id=? AND slot_index=?;");
    sqlite3_bind_text(st.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st.s, 2, static_cast<sqlite3_int64>(slot_index));
    if (sqlite3_step(st.s) != SQLITE_ROW) return false;
    R_hex = reinterpret_cast<const char*>(sqlite3_column_text(st.s, 0));
    return true;
}

uint64_t SqliteStore::last_stored_slot_duplicates() const {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    return _duplicate_counter;
}

bool SqliteStore::key_exist(const std::string& key_id) const {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    Stmt st(_db, "SELECT 1 FROM keys WHERE key_id=? AND private_share IS NOT NULL;");
    sqlite3_bind_text(st.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
    return sqlite3_step(st.s) == SQLITE_ROW;
}

void SqliteStore::load_key(const std::string& key_id, cosigner_sign_algorithm& algorithm, elliptic_curve256_scalar_t& private_key) const {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    Stmt st(_db, "SELECT algorithm, private_share FROM keys WHERE key_id=? AND private_share IS NOT NULL;");
    sqlite3_bind_text(st.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(st.s) != SQLITE_ROW) throw cosigner_exception(cosigner_exception::BAD_KEY);
    algorithm = static_cast<cosigner_sign_algorithm>(sqlite3_column_int(st.s, 0));
    const void* blob = sqlite3_column_blob(st.s, 1);
    int len = sqlite3_column_bytes(st.s, 1);
    if (!blob || len != sizeof(elliptic_curve256_scalar_t)) throw cosigner_exception(cosigner_exception::BAD_KEY);
    std::memcpy(private_key, blob, len);
}

const std::string SqliteStore::get_tenantid_from_keyid(const std::string& key_id) const {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    Stmt st(_db, "SELECT tenant_id FROM keys WHERE key_id=?;");
    sqlite3_bind_text(st.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(st.s) != SQLITE_ROW) throw cosigner_exception(cosigner_exception::BAD_KEY);
    const char* txt = reinterpret_cast<const char*>(sqlite3_column_text(st.s, 0));
    return txt ? std::string(txt) : std::string();
}

void SqliteStore::load_key_metadata(const std::string& key_id, cmp_key_metadata& metadata, bool full_load) const {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    Stmt st(_db, "SELECT metadata_blob FROM keys WHERE key_id=? AND metadata_blob IS NOT NULL;");
    sqlite3_bind_text(st.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(st.s) != SQLITE_ROW) throw cosigner_exception(cosigner_exception::BAD_KEY);
    const void* blob = sqlite3_column_blob(st.s, 0);
    int len = sqlite3_column_bytes(st.s, 0);
    if (!blob || len <= 0) throw cosigner_exception(cosigner_exception::BAD_KEY);
    metadata = deserialize_key_metadata(static_cast<const uint8_t*>(blob), static_cast<size_t>(len), full_load);
}

void SqliteStore::load_auxiliary_keys(const std::string& key_id, auxiliary_keys& aux) const {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    Stmt st(_db, "SELECT aux_blob FROM keys WHERE key_id=? AND aux_blob IS NOT NULL;");
    sqlite3_bind_text(st.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(st.s) != SQLITE_ROW) throw cosigner_exception(cosigner_exception::BAD_KEY);
    const void* blob = sqlite3_column_blob(st.s, 0);
    int len = sqlite3_column_bytes(st.s, 0);
    if (!blob || len <= 0) throw cosigner_exception(cosigner_exception::BAD_KEY);
    aux = deserialize_aux_keys(static_cast<const uint8_t*>(blob), static_cast<size_t>(len));
}

void SqliteStore::store_key(const std::string& key_id, cosigner_sign_algorithm algorithm, const elliptic_curve256_scalar_t& private_key, uint64_t) {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    TxGuard tx(_db);
    Stmt st(_db, R"SQL(
        INSERT INTO keys(key_id, algorithm, private_share)
        VALUES(?, ?, ?)
        ON CONFLICT(key_id) DO UPDATE SET
            algorithm=excluded.algorithm,
            private_share=excluded.private_share;
    )SQL");
    sqlite3_bind_text(st.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(st.s, 2, static_cast<int>(algorithm));
    sqlite3_bind_blob(st.s, 3, private_key, sizeof(elliptic_curve256_scalar_t), SQLITE_TRANSIENT);
    if (sqlite3_step(st.s) != SQLITE_DONE) throw cosigner_exception(cosigner_exception::INTERNAL_ERROR);
    tx.commit();
}

void SqliteStore::store_key_metadata(const std::string& key_id, const cmp_key_metadata& metadata, bool allow_override) {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    auto blob = serialize_key_metadata(metadata);
    TxGuard tx(_db);
    if (!allow_override) {
        Stmt chk(_db, "SELECT 1 FROM keys WHERE key_id=? AND metadata_blob IS NOT NULL;");
        sqlite3_bind_text(chk.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(chk.s) == SQLITE_ROW) throw cosigner_exception(cosigner_exception::BAD_KEY);
    }
    Stmt st(_db, R"SQL(
        INSERT INTO keys(key_id, metadata_blob) VALUES(?, ?)
        ON CONFLICT(key_id) DO UPDATE SET metadata_blob=excluded.metadata_blob;
    )SQL");
    sqlite3_bind_text(st.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_blob(st.s, 2, blob.data(), static_cast<int>(blob.size()), SQLITE_TRANSIENT);
    if (sqlite3_step(st.s) != SQLITE_DONE) throw cosigner_exception(cosigner_exception::INTERNAL_ERROR);
    tx.commit();
}

void SqliteStore::store_auxiliary_keys(const std::string& key_id, const auxiliary_keys& aux) {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    auto blob = serialize_aux_keys(aux);
    TxGuard tx(_db);
    Stmt st(_db, R"SQL(
        INSERT INTO keys(key_id, aux_blob) VALUES(?, ?)
        ON CONFLICT(key_id) DO UPDATE SET aux_blob=excluded.aux_blob;
    )SQL");
    sqlite3_bind_text(st.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_blob(st.s, 2, blob.data(), static_cast<int>(blob.size()), SQLITE_TRANSIENT);
    if (sqlite3_step(st.s) != SQLITE_DONE) throw cosigner_exception(cosigner_exception::INTERNAL_ERROR);
    OPENSSL_cleanse(blob.data(), blob.size());
    tx.commit();
}

void SqliteStore::store_keyid_tenant_id(const std::string& key_id, const std::string& tenant_id) {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    TxGuard tx(_db);
    Stmt st(_db, R"SQL(
        INSERT INTO keys(key_id, tenant_id) VALUES(?, ?)
        ON CONFLICT(key_id) DO UPDATE SET tenant_id=excluded.tenant_id;
    )SQL");
    sqlite3_bind_text(st.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 2, tenant_id.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(st.s) != SQLITE_DONE) throw cosigner_exception(cosigner_exception::INTERNAL_ERROR);
    tx.commit();
}

void SqliteStore::store_setup_data(const std::string& key_id, const setup_data& metadata, bool override) {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    if (!override && _setup_data.find(key_id) != _setup_data.end()) throw cosigner_exception(cosigner_exception::BAD_KEY);
    _setup_data[key_id] = metadata;
}

void SqliteStore::load_setup_data(const std::string& key_id, setup_data& metadata) {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    auto it = _setup_data.find(key_id);
    if (it == _setup_data.end()) throw cosigner_exception(cosigner_exception::BAD_KEY);
    metadata = it->second;
}

void SqliteStore::store_setup_commitments(const std::string& key_id, const std::map<uint64_t, commitment>& commitments) {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    if (_setup_commitments.find(key_id) != _setup_commitments.end()) throw cosigner_exception(cosigner_exception::BAD_KEY);
    _setup_commitments[key_id] = commitments;
}

void SqliteStore::load_setup_commitments(const std::string& key_id, std::map<uint64_t, commitment>& commitments) {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    auto it = _setup_commitments.find(key_id);
    if (it == _setup_commitments.end()) throw cosigner_exception(cosigner_exception::BAD_KEY);
    commitments = it->second;
}

void SqliteStore::delete_temporary_key_data(const std::string& key_id, bool delete_key) {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    _setup_data.erase(key_id);
    _setup_commitments.erase(key_id);
    if (delete_key) {
        TxGuard tx(_db);
        Stmt st(_db, "DELETE FROM keys WHERE key_id=?;");
        sqlite3_bind_text(st.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_step(st.s);
        tx.commit();
    }
}

void SqliteStore::store_preprocessing_metadata(const std::string& request_id, const preprocessing_metadata& data, bool override) {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    if (!override && _preproc_meta.find(request_id) != _preproc_meta.end()) throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
    _preproc_meta[request_id] = data;
}

void SqliteStore::load_preprocessing_metadata(const std::string& request_id, preprocessing_metadata& data) const {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    auto it = _preproc_meta.find(request_id);
    if (it == _preproc_meta.end()) throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
    data = it->second;
}

void SqliteStore::store_preprocessing_data(const std::string& request_id, uint64_t index, const ecdsa_preprocessing_data& data) {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    _preproc_data[request_id][index] = data;
}

void SqliteStore::load_preprocessing_data(const std::string& request_id, uint64_t index, ecdsa_preprocessing_data& data) const {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    auto it = _preproc_data.find(request_id);
    if (it == _preproc_data.end()) throw cosigner_exception(cosigner_exception::INVALID_TRANSACTION);
    auto it2 = it->second.find(index);
    if (it2 == it->second.end()) throw cosigner_exception(cosigner_exception::INVALID_PRESIGNING_INDEX);
    data = it2->second;
}

void SqliteStore::delete_preprocessing_data(const std::string& request_id) {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    _preproc_meta.erase(request_id);
    _preproc_data.erase(request_id);
}

void SqliteStore::create_preprocessed_data(const std::string& key_id, uint64_t) {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    if (!key_exist(key_id)) throw cosigner_exception(cosigner_exception::BAD_KEY);
}

void SqliteStore::store_preprocessed_data(const std::string& key_id, uint64_t index, const cmp_signature_preprocessed_data& data) {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    std::string epoch, mode;
    int cap = 1;
    if (!get_key_policy(key_id, epoch, mode, cap)) {
        mode = "native";
        cap = 0;
    }

    std::string R_hex = bytes_to_hex(data.R.data, sizeof(elliptic_curve256_point_t));
    elliptic_curve256_point_t chk{};
    if (!validate_secp256k1_point_hex(R_hex, chk)) {
        throw cosigner_exception(cosigner_exception::INTERNAL_ERROR);
    }

    TxGuard tx(_db);
    if (mode == "native") {
        Stmt ins(_db, "INSERT INTO native_presig_entries(key_id, slot_index, R_hex, secret_k, secret_chi) VALUES(?, ?, ?, ?, ?);");
        sqlite3_bind_text(ins.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(ins.s, 2, static_cast<sqlite3_int64>(index));
        sqlite3_bind_text(ins.s, 3, R_hex.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_blob(ins.s, 4, data.k.data, sizeof(elliptic_curve256_scalar_t), SQLITE_TRANSIENT);
        sqlite3_bind_blob(ins.s, 5, data.chi.data, sizeof(elliptic_curve256_scalar_t), SQLITE_TRANSIENT);
        if (sqlite3_step(ins.s) != SQLITE_DONE) throw cosigner_exception(cosigner_exception::INVALID_PRESIGNING_INDEX);
        bump_counter_in_tx(key_id, "sub_P_accepted");
        tx.commit();
        return;
    }

    Stmt chk_dup(_db, "SELECT 1 FROM presig_entries WHERE key_id=? AND R_hex=?;");
    sqlite3_bind_text(chk_dup.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(chk_dup.s, 2, R_hex.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(chk_dup.s) == SQLITE_ROW) {
        ++_duplicate_counter;
        bump_counter_in_tx(key_id, "duplicate_r_rejects");
        bump_counter_in_tx(key_id, "sub_P_rejected");
        if (_role == "H") {
            std::ostringstream oss;
            oss << "\"event\":\"DUPLICATE\",\"key_id\":\"" << json_escape(key_id) << "\",\"R\":\"" << R_hex << "\"";
            append_event_in_tx(oss.str());
        }
        tx.commit();
        return;
    }

    Stmt ins(_db, R"SQL(
        INSERT INTO presig_entries(key_id, R_hex, slot_index, cap, state, consumed, secret_k, secret_chi)
        VALUES(?, ?, ?, ?, 'LIVE', 0, ?, ?);
    )SQL");
    sqlite3_bind_text(ins.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(ins.s, 2, R_hex.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(ins.s, 3, static_cast<sqlite3_int64>(index));
    sqlite3_bind_int(ins.s, 4, cap);
    sqlite3_bind_blob(ins.s, 5, data.k.data, sizeof(elliptic_curve256_scalar_t), SQLITE_TRANSIENT);
    sqlite3_bind_blob(ins.s, 6, data.chi.data, sizeof(elliptic_curve256_scalar_t), SQLITE_TRANSIENT);
    if (sqlite3_step(ins.s) != SQLITE_DONE) throw cosigner_exception(cosigner_exception::INVALID_PRESIGNING_INDEX);

    bump_counter_in_tx(key_id, "sub_P_accepted");
    if (_role == "H") {
        std::ostringstream oss;
        oss << "\"event\":\"REGISTER\",\"key_id\":\"" << json_escape(key_id) << "\",\"R\":\"" << R_hex << "\",\"cap\":" << cap;
        append_event_in_tx(oss.str());
    }
    tx.commit();
}

void SqliteStore::load_preprocessed_data(const std::string& key_id, uint64_t index, cmp_signature_preprocessed_data& data) {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    if (is_bounded_mode_key(key_id)) {
        throw cosigner_exception(cosigner_exception::UNAUTHORIZED);
    }
    TxGuard tx(_db);
    Stmt q(_db, "SELECT R_hex, secret_k, secret_chi FROM native_presig_entries WHERE key_id=? AND slot_index=?;");
    sqlite3_bind_text(q.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(q.s, 2, static_cast<sqlite3_int64>(index));
    if (sqlite3_step(q.s) != SQLITE_ROW) throw cosigner_exception(cosigner_exception::INVALID_PRESIGNING_INDEX);

    std::string R_hex = reinterpret_cast<const char*>(sqlite3_column_text(q.s, 0));
    std::vector<uint8_t> rbytes;
    if (!hex_to_bytes(R_hex, rbytes) || rbytes.size() != POINT_BYTES) throw cosigner_exception(cosigner_exception::INTERNAL_ERROR);
    const void* kb = sqlite3_column_blob(q.s, 1);
    int kl = sqlite3_column_bytes(q.s, 1);
    const void* cb = sqlite3_column_blob(q.s, 2);
    int cl = sqlite3_column_bytes(q.s, 2);
    if (!kb || kl != SCALAR_BYTES || !cb || cl != SCALAR_BYTES) throw cosigner_exception(cosigner_exception::INVALID_PRESIGNING_INDEX);

    std::memcpy(data.R.data, rbytes.data(), POINT_BYTES);
    std::memcpy(data.k.data, kb, SCALAR_BYTES);
    std::memcpy(data.chi.data, cb, SCALAR_BYTES);

    Stmt del(_db, "DELETE FROM native_presig_entries WHERE key_id=? AND slot_index=?;");
    sqlite3_bind_text(del.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(del.s, 2, static_cast<sqlite3_int64>(index));
    if (sqlite3_step(del.s) != SQLITE_DONE || sqlite3_changes(_db) != 1) throw cosigner_exception(cosigner_exception::INVALID_PRESIGNING_INDEX);
    tx.commit();
}

void SqliteStore::delete_preprocessed_data(const std::string& key_id) {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    TxGuard tx(_db);
    Stmt d1(_db, "DELETE FROM native_presig_entries WHERE key_id=?;");
    sqlite3_bind_text(d1.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_step(d1.s);
    Stmt d2(_db, "UPDATE presig_entries SET state='RETIRED', retire_reason='shutdown', consumed=1, secret_k=NULL, secret_chi=NULL WHERE key_id=? AND state='LIVE';");
    sqlite3_bind_text(d2.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_step(d2.s);
    tx.commit();
}

void SqliteStore::load_preprocessed_public_point(const std::string& key_id, uint64_t index, elliptic_curve_point& R) const {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    std::string R_hex;
    if (is_bounded_mode_key(key_id)) {
        if (!get_R_by_slot(key_id, index, R_hex)) throw cosigner_exception(cosigner_exception::INVALID_PRESIGNING_INDEX);
    } else {
        if (!get_native_slot_R(key_id, index, R_hex)) throw cosigner_exception(cosigner_exception::INVALID_PRESIGNING_INDEX);
    }
    if (!validate_secp256k1_point_hex(R_hex, R.data)) throw cosigner_exception(cosigner_exception::INTERNAL_ERROR);
}

bool SqliteStore::is_bounded_mode_key(const std::string& key_id) const {
    std::string epoch, mode;
    int cap = 0;
    if (!get_key_policy(key_id, epoch, mode, cap)) return false;
    return (mode == "bounded" || mode == "deferred");
}

void SqliteStore::consume_preprocessed_data_bounded(const std::string& key_id,
                                                  uint64_t index,
                                                  const elliptic_curve256_point_t& expected_R,
                                                  const std::string& consume_permit,
                                                  cmp_signature_preprocessed_data& data) {
    std::lock_guard<std::recursive_mutex> lg(_mu);
    if (!is_bounded_mode_key(key_id) || consume_permit.empty()) {
        throw cosigner_exception(cosigner_exception::UNAUTHORIZED);
    }
    std::string R_hex = bytes_to_hex(expected_R, sizeof(elliptic_curve256_point_t));

    TxGuard tx(_db);
    Stmt q(_db, R"SQL(
        SELECT slot_index, state, retire_reason, completion_binding_id, consume_permit, consumed, secret_k, secret_chi
        FROM presig_entries
        WHERE key_id=? AND R_hex=?;
    )SQL");
    sqlite3_bind_text(q.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(q.s, 2, R_hex.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(q.s) != SQLITE_ROW) throw cosigner_exception(cosigner_exception::INVALID_PRESIGNING_INDEX);

    uint64_t db_slot = static_cast<uint64_t>(sqlite3_column_int64(q.s, 0));
    std::string state = reinterpret_cast<const char*>(sqlite3_column_text(q.s, 1));
    std::string reason = sqlite3_column_text(q.s, 2) ? reinterpret_cast<const char*>(sqlite3_column_text(q.s, 2)) : "";
    std::string cbid = sqlite3_column_text(q.s, 3) ? reinterpret_cast<const char*>(sqlite3_column_text(q.s, 3)) : "";
    std::string db_permit = sqlite3_column_text(q.s, 4) ? reinterpret_cast<const char*>(sqlite3_column_text(q.s, 4)) : "";
    int consumed = sqlite3_column_int(q.s, 5);

    if (db_slot != index || state != "RETIRED" || reason != "completion" ||
        consumed != 0 || db_permit.empty() || db_permit != consume_permit) {
        throw cosigner_exception(cosigner_exception::UNAUTHORIZED);
    }

    const void* kb = sqlite3_column_blob(q.s, 6);
    int kl = sqlite3_column_bytes(q.s, 6);
    const void* cb = sqlite3_column_blob(q.s, 7);
    int cl = sqlite3_column_bytes(q.s, 7);
    if (!kb || kl != SCALAR_BYTES || !cb || cl != SCALAR_BYTES) {
        throw cosigner_exception(cosigner_exception::INVALID_PRESIGNING_INDEX);
    }

    std::memcpy(data.R.data, expected_R, POINT_BYTES);
    std::memcpy(data.k.data, kb, SCALAR_BYTES);
    std::memcpy(data.chi.data, cb, SCALAR_BYTES);

    Stmt upd(_db, "UPDATE presig_entries SET consumed=1, secret_k=NULL, secret_chi=NULL, consume_permit=NULL WHERE key_id=? AND R_hex=? AND consumed=0;");
    sqlite3_bind_text(upd.s, 1, key_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(upd.s, 2, R_hex.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(upd.s) != SQLITE_DONE || sqlite3_changes(_db) != 1) {
        OPENSSL_cleanse(&data, sizeof(data));
        throw cosigner_exception(cosigner_exception::UNAUTHORIZED);
    }

    if (_role == "H") {
        std::ostringstream oss;
        oss << "\"event\":\"SECRET_CONSUME\",\"key_id\":\"" << json_escape(key_id) << "\",\"R\":\"" << R_hex
            << "\",\"binding_id\":\"" << json_escape(cbid) << "\"";
        append_event_in_tx(oss.str());
    }
    tx.commit();
}

} // namespace br_mpc

