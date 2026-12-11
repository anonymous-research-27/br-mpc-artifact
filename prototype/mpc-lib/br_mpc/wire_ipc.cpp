#include "wire_ipc.hpp"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <thread>

using namespace fireblocks::common::cosigner;

namespace br_mpc {

namespace {

bool write_all(int fd, const uint8_t* data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = ::send(fd, data + sent, len - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

bool read_all(int fd, uint8_t* data, size_t len) {
    size_t recvd = 0;
    while (recvd < len) {
        ssize_t n = ::recv(fd, data + recvd, len - recvd, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        recvd += static_cast<size_t>(n);
    }
    return true;
}

void write_mta_msg(BinWriter& w, const cmp_mta_message& m) {
    w.bytes(m.message);
    w.bytes(m.commitment);
    w.bytes(m.proof);
}

cmp_mta_message read_mta_msg(BinReader& r) {
    cmp_mta_message m;
    m.message = r.bytes();
    m.commitment = r.bytes();
    m.proof = r.bytes();
    return m;
}

} // namespace

void write_mta_requests(BinWriter& w, const std::vector<cmp_mta_request>& reqs) {
    w.u32(static_cast<uint32_t>(reqs.size()));
    for (const auto& q : reqs) {
        write_mta_msg(w, q.mta);
        w.u32(static_cast<uint32_t>(q.mta_proofs.size()));
        for (const auto& [pid, prf] : q.mta_proofs) {
            w.u64(pid);
            w.bytes(prf);
        }
        w.raw(q.A.data, sizeof(elliptic_curve256_point_t));
        w.raw(q.B.data, sizeof(elliptic_curve256_point_t));
        w.raw(q.Z.data, sizeof(elliptic_curve256_point_t));
    }
}

std::vector<cmp_mta_request> read_mta_requests(BinReader& r) {
    uint32_t cnt = r.u32();
    std::vector<cmp_mta_request> out(cnt);
    for (uint32_t i = 0; i < cnt; ++i) {
        out[i].mta = read_mta_msg(r);
        uint32_t pcnt = r.u32();
        for (uint32_t j = 0; j < pcnt; ++j) {
            uint64_t pid = r.u64();
            out[i].mta_proofs[pid] = r.bytes();
        }
        r.raw(out[i].A.data, sizeof(elliptic_curve256_point_t));
        r.raw(out[i].B.data, sizeof(elliptic_curve256_point_t));
        r.raw(out[i].Z.data, sizeof(elliptic_curve256_point_t));
    }
    return out;
}

void write_mta_responses(BinWriter& w, const cmp_mta_responses& resp) {
    w.raw(resp.ack, sizeof(commitments_sha256_t));
    w.u32(static_cast<uint32_t>(resp.response.size()));
    for (const auto& rs : resp.response) {
        w.u32(static_cast<uint32_t>(rs.k_gamma_mta.size()));
        for (const auto& [pid, msg] : rs.k_gamma_mta) {
            w.u64(pid);
            write_mta_msg(w, msg);
        }
        w.u32(static_cast<uint32_t>(rs.k_x_mta.size()));
        for (const auto& [pid, msg] : rs.k_x_mta) {
            w.u64(pid);
            write_mta_msg(w, msg);
        }
        w.raw(rs.GAMMA.data, sizeof(elliptic_curve256_point_t));
        w.u32(static_cast<uint32_t>(rs.gamma_proofs.size()));
        for (const auto& [pid, prf] : rs.gamma_proofs) {
            w.u64(pid);
            w.bytes(prf);
        }
    }
}

cmp_mta_responses read_mta_responses(BinReader& r) {
    cmp_mta_responses out;
    r.raw(out.ack, sizeof(commitments_sha256_t));
    uint32_t cnt = r.u32();
    out.response.resize(cnt);
    for (uint32_t i = 0; i < cnt; ++i) {
        uint32_t kgc = r.u32();
        for (uint32_t j = 0; j < kgc; ++j) {
            uint64_t pid = r.u64();
            out.response[i].k_gamma_mta[pid] = read_mta_msg(r);
        }
        uint32_t kxc = r.u32();
        for (uint32_t j = 0; j < kxc; ++j) {
            uint64_t pid = r.u64();
            out.response[i].k_x_mta[pid] = read_mta_msg(r);
        }
        r.raw(out.response[i].GAMMA.data, sizeof(elliptic_curve256_point_t));
        uint32_t gpc = r.u32();
        for (uint32_t j = 0; j < gpc; ++j) {
            uint64_t pid = r.u64();
            out.response[i].gamma_proofs[pid] = r.bytes();
        }
    }
    return out;
}

void write_mta_deltas(BinWriter& w, const std::vector<cmp_mta_deltas>& deltas) {
    w.u32(static_cast<uint32_t>(deltas.size()));
    for (const auto& d : deltas) {
        w.raw(d.delta.data, sizeof(elliptic_curve256_scalar_t));
        w.raw(d.DELTA.data, sizeof(elliptic_curve256_point_t));
        w.bytes(d.proof);
    }
}

std::vector<cmp_mta_deltas> read_mta_deltas(BinReader& r) {
    uint32_t cnt = r.u32();
    std::vector<cmp_mta_deltas> out(cnt);
    for (uint32_t i = 0; i < cnt; ++i) {
        r.raw(out[i].delta.data, sizeof(elliptic_curve256_scalar_t));
        r.raw(out[i].DELTA.data, sizeof(elliptic_curve256_point_t));
        out[i].proof = r.bytes();
    }
    return out;
}

bool send_auth_frame(int fd,
                     const std::vector<uint8_t>& auth_key,
                     uint64_t seq_no,
                     const std::string& op,
                     const std::vector<uint8_t>& payload,
                     FrameStats* stats,
                     const RpcCpuBreakdown& cpu_bd) {
    BinWriter frame;
    frame.u32(static_cast<uint32_t>(op.size()));
    frame.u32(static_cast<uint32_t>(payload.size()));
    frame.u64(seq_no);
    frame.i64(cpu_bd.handler_cpu_ns);
    frame.i64(cpu_bd.state_cpu_ns);
    frame.i64(cpu_bd.bind_crypto_cpu_ns);
    frame.i64(cpu_bd.sign_crypto_cpu_ns);
    frame.raw(op.data(), op.size());
    frame.raw(payload.data(), payload.size());
    auto mac = hmac_sha256(auth_key, frame.buf.data(), frame.buf.size());
    frame.raw(mac.data(), mac.size());

    if (stats) {
        stats->payload_bytes += op.size() + payload.size();
        stats->wire_bytes += frame.buf.size();
    }
    return write_all(fd, frame.buf.data(), frame.buf.size());
}

bool recv_auth_frame(int fd,
                     const std::vector<uint8_t>& auth_key,
                     uint64_t& out_seq_no,
                     std::string& out_op,
                     std::vector<uint8_t>& out_payload,
                     FrameStats* stats) {
    uint8_t hdr[48] = {0};
    if (!read_all(fd, hdr, sizeof(hdr))) return false;
    auto read_u64_le = [&](size_t off) -> uint64_t {
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(hdr[off + i]) << (8 * i);
        return v;
    };
    uint32_t op_len = 0, payload_len = 0;
    for (int i = 0; i < 4; ++i) op_len |= static_cast<uint32_t>(hdr[i]) << (8 * i);
    for (int i = 0; i < 4; ++i) payload_len |= static_cast<uint32_t>(hdr[4 + i]) << (8 * i);
    uint64_t seq = read_u64_le(8);
    int64_t h_cpu = static_cast<int64_t>(read_u64_le(16));
    int64_t st_cpu = static_cast<int64_t>(read_u64_le(24));
    int64_t bc_cpu = static_cast<int64_t>(read_u64_le(32));
    int64_t sc_cpu = static_cast<int64_t>(read_u64_le(40));

    if (op_len > 1024 || payload_len > 64 * 1024 * 1024) return false;

    std::vector<uint8_t> body(op_len + payload_len + 32);
    if (!read_all(fd, body.data(), body.size())) return false;

    std::vector<uint8_t> mac_input(48 + op_len + payload_len);
    std::memcpy(mac_input.data(), hdr, 48);
    std::memcpy(mac_input.data() + 48, body.data(), op_len + payload_len);
    auto expected_mac = hmac_sha256(auth_key, mac_input.data(), mac_input.size());
    std::vector<uint8_t> given_mac(body.begin() + op_len + payload_len, body.end());
    if (!constant_time_equal(expected_mac, given_mac)) return false;

    out_seq_no = seq;
    out_op.assign(reinterpret_cast<const char*>(body.data()), op_len);
    out_payload.assign(body.begin() + op_len, body.begin() + op_len + payload_len);
    if (stats) {
        stats->payload_bytes += op_len + payload_len;
        stats->wire_bytes += 48 + body.size();
        stats->handler_cpu_ns = h_cpu;
        stats->cpu_bd.handler_cpu_ns = h_cpu;
        stats->cpu_bd.state_cpu_ns = st_cpu;
        stats->cpu_bd.bind_crypto_cpu_ns = bc_cpu;
        stats->cpu_bd.sign_crypto_cpu_ns = sc_cpu;
    }
    return true;
}

TcpClient::TcpClient(const std::string& host, uint16_t port, const std::vector<uint8_t>& auth_key, int64_t half_rtt_us)
    : _host(host), _port(port), _auth_key(auth_key), _half_rtt_us(half_rtt_us) {
    reconnect();
}

TcpClient::~TcpClient() {
    if (_fd >= 0) ::close(_fd);
}

void TcpClient::reconnect() {
    if (_fd >= 0) {
        ::close(_fd);
        _fd = -1;
    }
    _fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (_fd < 0) throw std::runtime_error("socket() failed");
    int yes = 1;
    setsockopt(_fd, IPPROTO_TCP, TCP_NODELAY, &yes, sizeof(yes));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(_port);
    if (inet_pton(AF_INET, _host.c_str(), &addr.sin_addr) != 1) {
        ::close(_fd);
        _fd = -1;
        throw std::runtime_error("inet_pton failed");
    }
    for (int i = 0; i < 100; ++i) {
        if (::connect(_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0) {
            return;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    ::close(_fd);
    _fd = -1;
    throw std::runtime_error("connect() failed to " + _host + ":" + std::to_string(_port));
}

bool TcpClient::call(const std::string& op,
                     const std::vector<uint8_t>& req_payload,
                     std::string& resp_op,
                     std::vector<uint8_t>& resp_payload,
                     uint64_t& out_payload_bytes,
                     uint64_t& out_wire_bytes,
                     int64_t* out_handler_cpu_ns,
                     RpcCpuBreakdown* out_cpu_bd) {
    if (_fd < 0) return false;
    if (_half_rtt_us > 0) {
        std::this_thread::sleep_for(std::chrono::microseconds(_half_rtt_us));
    }
    FrameStats st;
    if (!send_auth_frame(_fd, _auth_key, _seq++, op, req_payload, &st)) return false;
    uint64_t rseq = 0;
    if (!recv_auth_frame(_fd, _auth_key, rseq, resp_op, resp_payload, &st)) return false;
    if (_half_rtt_us > 0) {
        std::this_thread::sleep_for(std::chrono::microseconds(_half_rtt_us));
    }
    out_payload_bytes = st.payload_bytes;
    out_wire_bytes = st.wire_bytes;
    if (out_handler_cpu_ns) *out_handler_cpu_ns = st.handler_cpu_ns;
    if (out_cpu_bd) *out_cpu_bd = st.cpu_bd;
    return true;
}

int create_listen_socket(const std::string& host, uint16_t requested_port, uint16_t& bound_port) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) throw std::runtime_error("socket() failed");
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(requested_port);
    if (inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1) {
        ::close(fd);
        throw std::runtime_error("inet_pton failed");
    }
    if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        ::close(fd);
        throw std::runtime_error("bind() failed");
    }
    if (::listen(fd, 128) != 0) {
        ::close(fd);
        throw std::runtime_error("listen() failed");
    }
    sockaddr_in actual{};
    socklen_t len = sizeof(actual);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&actual), &len) != 0) {
        ::close(fd);
        throw std::runtime_error("getsockname() failed");
    }
    bound_port = ntohs(actual.sin_port);
    return fd;
}

} // namespace br_mpc

