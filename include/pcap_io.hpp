#pragma once
// ============================================================================
// tt-neuro-netsec — Zero-Dependency Standard Libpcap (.pcap) Reader & Writer
// Supports microsecond & nanosecond timestamps, little/big endian, strict bounds
// ============================================================================
#include <cstdint>
#include <cstring>
#include <fstream>
#include <functional>
#include <stdexcept>
#include <string>
#include <vector>

namespace netsec {

struct PcapGlobalHeader {
    uint32_t magic_number  = 0xa1b2c3d4u;
    uint16_t version_major = 2;
    uint16_t version_minor = 4;
    int32_t  thiszone      = 0;
    uint32_t sigfigs       = 0;
    uint32_t snaplen       = 65535;
    uint32_t network       = 1; // LINKTYPE_ETHERNET
};

struct PcapPacketHeader {
    uint32_t ts_sec   = 0;
    uint32_t ts_sub   = 0; // usec or nsec
    uint32_t incl_len = 0;
    uint32_t orig_len = 0;
};

class PcapWriter {
    std::ofstream ofs_;
    uint64_t packets_written_ = 0;

public:
    explicit PcapWriter(const std::string& path) : ofs_(path, std::ios::binary | std::ios::trunc) {
        if (!ofs_) throw std::runtime_error("PcapWriter: cannot open " + path);
        PcapGlobalHeader gh;
        ofs_.write(reinterpret_cast<const char*>(&gh), sizeof(gh));
    }

    void write_packet(double ts_sec, const uint8_t* data, uint32_t len) {
        if (!ofs_ || !data || len == 0 || len > 65535u) return;
        double sec_part = std::floor(std::max(0.0, ts_sec));
        double frac = std::max(0.0, ts_sec - sec_part);
        PcapPacketHeader ph;
        ph.ts_sec   = static_cast<uint32_t>(sec_part);
        ph.ts_sub   = static_cast<uint32_t>(frac * 1e6);
        ph.incl_len = len;
        ph.orig_len = len;
        ofs_.write(reinterpret_cast<const char*>(&ph), sizeof(ph));
        ofs_.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(len));
        ++packets_written_;
    }

    uint64_t count() const { return packets_written_; }
};

class PcapReader {
    static uint16_t bswap16(uint16_t v) { return static_cast<uint16_t>((v >> 8) | (v << 8)); }
    static uint32_t bswap32(uint32_t v) {
        return ((v & 0x000000FFu) << 24) | ((v & 0x0000FF00u) << 8) |
               ((v & 0x00FF0000u) >> 8)  | ((v & 0xFF000000u) >> 24);
    }

public:
    struct Stats {
        uint64_t packets_read = 0;
        uint64_t truncated_skipped = 0;
        uint32_t linktype = 0;
        bool     nanosecond = false;
    };

    static Stats read_file(
        const std::string& path,
        const std::function<bool(double ts_sec, const uint8_t* data, uint32_t cap_len, uint32_t wire_len)>& cb,
        uint64_t max_packets = 0)
    {
        std::ifstream ifs(path, std::ios::binary);
        if (!ifs) throw std::runtime_error("PcapReader: cannot open " + path);

        PcapGlobalHeader gh;
        ifs.read(reinterpret_cast<char*>(&gh), sizeof(gh));
        if (ifs.gcount() != sizeof(gh)) {
            throw std::runtime_error("PcapReader: truncated global header in " + path);
        }

        bool swapped = false;
        bool nsec    = false;
        if (gh.magic_number == 0xa1b2c3d4u) {
            swapped = false; nsec = false;
        } else if (gh.magic_number == 0xd4c3b2a1u) {
            swapped = true;  nsec = false;
        } else if (gh.magic_number == 0xa1b23c4du) {
            swapped = false; nsec = true;
        } else if (gh.magic_number == 0x4d3cb2a1u) {
            swapped = true;  nsec = true;
        } else {
            throw std::runtime_error("PcapReader: unsupported PCAP magic in " + path);
        }

        if (swapped) {
            gh.version_major = bswap16(gh.version_major);
            gh.version_minor = bswap16(gh.version_minor);
            gh.snaplen       = bswap32(gh.snaplen);
            gh.network       = bswap32(gh.network);
        }

        Stats st;
        st.linktype   = gh.network;
        st.nanosecond = nsec;

        constexpr uint32_t MAX_SAFE_PKT = 262144u; // 256 KiB hard cap against OOM attacks
        std::vector<uint8_t> buf;
        buf.reserve(4096);

        PcapPacketHeader ph;
        while (ifs.read(reinterpret_cast<char*>(&ph), sizeof(ph))) {
            if (swapped) {
                ph.ts_sec   = bswap32(ph.ts_sec);
                ph.ts_sub   = bswap32(ph.ts_sub);
                ph.incl_len = bswap32(ph.incl_len);
                ph.orig_len = bswap32(ph.orig_len);
            }
            if (ph.incl_len > MAX_SAFE_PKT) {
                ++st.truncated_skipped;
                break; // Corrupted or hostile packet header
            }
            buf.resize(ph.incl_len);
            if (ph.incl_len > 0) {
                ifs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(ph.incl_len));
                if (static_cast<uint32_t>(ifs.gcount()) != ph.incl_len) {
                    ++st.truncated_skipped;
                    break;
                }
            }

            double ts = static_cast<double>(ph.ts_sec) +
                        static_cast<double>(ph.ts_sub) * (nsec ? 1e-9 : 1e-6);
            ++st.packets_read;
            if (!cb(ts, buf.data(), ph.incl_len, std::max(ph.orig_len, ph.incl_len))) {
                break;
            }
            if (max_packets > 0 && st.packets_read >= max_packets) {
                break;
            }
        }
        return st;
    }
};

} // namespace netsec
