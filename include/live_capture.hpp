#pragma once
// ============================================================================
// tt-neuro-netsec — Linux AF_PACKET Live Interface Capture + Filter Engine
// ============================================================================
#include "packet_dpi.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <functional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#ifdef __linux__
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace netsec {

// Lightweight BPF-style packet filter: supports "tcp", "udp", "icmp", "port N", "host X.X.X.X"
struct PacketFilter {
    bool     active    = false;
    uint8_t  proto     = 0;     // 0 = any
    uint16_t port      = 0;     // 0 = any
    bool     has_host  = false;
    std::array<uint8_t, 4> host_v4{};

    static PacketFilter parse(const std::string& expr) {
        PacketFilter f;
        if (expr.empty()) return f;
        std::istringstream iss(expr);
        std::string tok;
        while (iss >> tok) {
            if (tok == "and" || tok == "&&") continue;
            if (tok == "tcp") { f.proto = 6; f.active = true; }
            else if (tok == "udp") { f.proto = 17; f.active = true; }
            else if (tok == "icmp") { f.proto = 1; f.active = true; }
            else if (tok == "port") {
                int p = 0;
                if (iss >> p && p > 0 && p <= 65535) {
                    f.port = static_cast<uint16_t>(p);
                    f.active = true;
                }
            } else if (tok == "host") {
                std::string ip;
                if (iss >> ip) {
                    unsigned a = 0, b = 0, c = 0, d = 0;
                    if (std::sscanf(ip.c_str(), "%u.%u.%u.%u", &a, &b, &c, &d) == 4 &&
                        a < 256 && b < 256 && c < 256 && d < 256) {
                        f.host_v4 = {static_cast<uint8_t>(a), static_cast<uint8_t>(b),
                                     static_cast<uint8_t>(c), static_cast<uint8_t>(d)};
                        f.has_host = true;
                        f.active = true;
                    }
                }
            }
        }
        return f;
    }

    bool matches(const ParsedPacket& p) const {
        if (!active) return true;
        if (proto != 0 && p.proto != proto) return false;
        if (port != 0 && p.src_port != port && p.dst_port != port) return false;
        if (has_host) {
            if (p.ip_version != 4) return false;
            bool src_m = std::memcmp(p.src_ip.data(), host_v4.data(), 4) == 0;
            bool dst_m = std::memcmp(p.dst_ip.data(), host_v4.data(), 4) == 0;
            if (!src_m && !dst_m) return false;
        }
        return true;
    }
};

class LiveCapture {
public:
    struct Result {
        uint64_t packets_captured = 0;
        double   elapsed_sec      = 0.0;
        bool     permission_error = false;
        std::string error_msg;
    };

    static Result capture_interface(
        const std::string& iface,
        double duration_sec,
        uint64_t max_packets,
        const std::atomic<bool>& stop_flag,
        const std::function<void(double ts_sec, const uint8_t* data, uint32_t len)>& cb)
    {
        Result res;
#ifndef __linux__
        res.error_msg = "AF_PACKET live capture is only supported on Linux";
        return res;
#else
        int fd = ::socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
        if (fd < 0) {
            res.permission_error = (errno == EPERM || errno == EACCES);
            res.error_msg = std::string("socket(AF_PACKET) failed: ") + std::strerror(errno) +
                            " (requires CAP_NET_RAW or sudo; use --pcap or --demo without privileges)";
            return res;
        }

        if (!iface.empty() && iface != "any") {
            unsigned int ifindex = ::if_nametoindex(iface.c_str());
            if (ifindex == 0) {
                ::close(fd);
                res.error_msg = "Unknown network interface: " + iface;
                return res;
            }
            struct sockaddr_ll sll{};
            sll.sll_family   = AF_PACKET;
            sll.sll_protocol = htons(ETH_P_ALL);
            sll.sll_ifindex  = static_cast<int>(ifindex);
            if (::bind(fd, reinterpret_cast<struct sockaddr*>(&sll), sizeof(sll)) < 0) {
                int e = errno;
                ::close(fd);
                res.error_msg = std::string("bind(") + iface + ") failed: " + std::strerror(e);
                return res;
            }
        }

        // Increase kernel socket receive buffer to 8 MiB to avoid drops under burst
        int rcvbuf = 8 * 1024 * 1024;
        ::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));

        std::vector<uint8_t> buf(65536);
        auto t0 = std::chrono::steady_clock::now();

        while (!stop_flag.load(std::memory_order_relaxed)) {
            double elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
            if (duration_sec > 0.0 && elapsed >= duration_sec) break;
            if (max_packets > 0 && res.packets_captured >= max_packets) break;

            struct pollfd pfd{};
            pfd.fd     = fd;
            pfd.events = POLLIN;
            int pr = ::poll(&pfd, 1, 100);
            if (pr <= 0) continue;

            ssize_t n = ::recv(fd, buf.data(), buf.size(), MSG_DONTWAIT);
            if (n <= 0) continue;

            double now_unix = std::chrono::duration<double>(
                std::chrono::system_clock::now().time_since_epoch()).count();
            ++res.packets_captured;
            cb(now_unix, buf.data(), static_cast<uint32_t>(n));
        }

        res.elapsed_sec = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
        ::close(fd);
        return res;
#endif
    }
};

} // namespace netsec
