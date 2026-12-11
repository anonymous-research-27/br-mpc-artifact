#pragma once

#include <cstdint>
#include <cstring>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

#include "cosigner/cmp_ecdsa_signing_service.h"
#include "cosigner/cmp_setup_service.h"
#include "crypto_utils.hpp"

namespace br_mpc {

class BinWriter {
public:
    void u8(uint8_t v) { buf.push_back(v); }
    void u32(uint32_t v) {
        for (int i = 0; i < 4; ++i) buf.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xff));
    }
    void u64(uint64_t v) {
        for (int i = 0; i < 8; ++i) buf.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xff));
    }
    void i64(int64_t v) { u64(static_cast<uint64_t>(v)); }
    void raw(const void* p, size_t n) {
        const auto* b = static_cast<const uint8_t*>(p);
        buf.insert(buf.end(), b, b + n);
    }
    void bytes(const std::vector<uint8_t>& v) {
        u32(static_cast<uint32_t>(v.size()));
        raw(v.data(), v.size());
    }
    void str(const std::string& s) {
        u32(static_cast<uint32_t>(s.size()));
        raw(s.data(), s.size());
    }
    std::vector<uint8_t> buf;
};

class BinReader {
public:
    explicit BinReader(const std::vector<uint8_t>& v) : p(v.data()), end(v.data() + v.size()) {}
    uint8_t u8() {
        if (p + 1 > end) throw std::runtime_error("BinReader u8 underflow");
        return *p++;
    }
    uint32_t u32() {
        if (p + 4 > end) throw std::runtime_error("BinReader u32 underflow");
        uint32_t v = 0;
        for (int i = 0; i < 4; ++i) v |= static_cast<uint32_t>(p[i]) << (8 * i);
        p += 4;
        return v;
    }
    uint64_t u64() {
        if (p + 8 > end) throw std::runtime_error("BinReader u64 underflow");
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (8 * i);
        p += 8;
        return v;
    }
    int64_t i64() { return static_cast<int64_t>(u64()); }
    void raw(void* dst, size_t n) {
        if (p + n > end) throw std::runtime_error("BinReader raw underflow");
        std::memcpy(dst, p, n);
        p += n;
    }
    std::vector<uint8_t> bytes() {
        uint32_t n = u32();
        if (p + n > end) throw std::runtime_error("BinReader bytes underflow");
        std::vector<uint8_t> out(p, p + n);
        p += n;
        return out;
    }
    std::string str() {
        uint32_t n = u32();
        if (p + n > end) throw std::runtime_error("BinReader str underflow");
        std::string out(reinterpret_cast<const char*>(p), n);
        p += n;
        return out;
    }
    bool at_end() const { return p == end; }
private:
    const uint8_t* p;
    const uint8_t* end;
};

// Serialization helpers for upstream Fireblocks CMP structs
void write_mta_requests(BinWriter& w, const std::vector<fireblocks::common::cosigner::cmp_mta_request>& reqs);
std::vector<fireblocks::common::cosigner::cmp_mta_request> read_mta_requests(BinReader& r);

void write_mta_responses(BinWriter& w, const fireblocks::common::cosigner::cmp_mta_responses& resp);
fireblocks::common::cosigner::cmp_mta_responses read_mta_responses(BinReader& r);

void write_mta_deltas(BinWriter& w, const std::vector<fireblocks::common::cosigner::cmp_mta_deltas>& deltas);
std::vector<fireblocks::common::cosigner::cmp_mta_deltas> read_mta_deltas(BinReader& r);

struct FrameStats {
    uint64_t payload_bytes = 0;
    uint64_t wire_bytes = 0;
    int64_t handler_cpu_ns = 0;
    RpcCpuBreakdown cpu_bd{};
};

bool send_auth_frame(int fd,
                     const std::vector<uint8_t>& auth_key,
                     uint64_t seq_no,
                     const std::string& op,
                     const std::vector<uint8_t>& payload,
                     FrameStats* stats = nullptr,
                     const RpcCpuBreakdown& cpu_bd = RpcCpuBreakdown{});

bool recv_auth_frame(int fd,
                     const std::vector<uint8_t>& auth_key,
                     uint64_t& out_seq_no,
                     std::string& out_op,
                     std::vector<uint8_t>& out_payload,
                     FrameStats* stats = nullptr);

class TcpClient {
public:
    TcpClient(const std::string& host, uint16_t port, const std::vector<uint8_t>& auth_key, int64_t half_rtt_us = 0);
    ~TcpClient();

    TcpClient(const TcpClient&) = delete;
    TcpClient& operator=(const TcpClient&) = delete;

    bool call(const std::string& op,
              const std::vector<uint8_t>& req_payload,
              std::string& resp_op,
              std::vector<uint8_t>& resp_payload,
              uint64_t& out_payload_bytes,
              uint64_t& out_wire_bytes,
              int64_t* out_handler_cpu_ns = nullptr,
              RpcCpuBreakdown* out_cpu_bd = nullptr);

    void set_half_rtt_us(int64_t us) { _half_rtt_us = us; }
    void reconnect();

private:
    std::string _host;
    uint16_t _port;
    std::vector<uint8_t> _auth_key;
    int64_t _half_rtt_us;
    int _fd = -1;
    uint64_t _seq = 1;
};

int create_listen_socket(const std::string& host, uint16_t requested_port, uint16_t& bound_port);

} // namespace br_mpc

