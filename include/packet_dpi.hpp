#pragma once
// ============================================================================
// tt-neuro-netsec — Zero-Copy L2/L3/L4/L7 Deep Packet Inspection (DPI) Engine
// Hardened against truncated frames, IPv6 extension loops, DNS pointer cycles
// ============================================================================
#include "netsec_types.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>

namespace netsec {

struct ParsedPacket {
    double   timestamp_sec = 0.0;
    uint32_t wire_len      = 0;
    uint32_t cap_len       = 0;

    // L2
    uint16_t ethertype     = 0;
    uint8_t  vlan_depth    = 0;
    bool     malformed     = false;

    // L3
    uint8_t  ip_version    = 0; // 4 or 6
    uint8_t  proto         = 0; // 6=TCP, 17=UDP, 1=ICMP, 58=ICMPv6
    uint8_t  ttl           = 0;
    bool     ip_fragmented = false;
    std::array<uint8_t, 16> src_ip{};
    std::array<uint8_t, 16> dst_ip{};

    // L4
    uint16_t src_port      = 0;
    uint16_t dst_port      = 0;
    uint8_t  tcp_flags     = 0; // FIN=1, SYN=2, RST=4, PSH=8, ACK=16, URG=32
    uint16_t tcp_window    = 0;
    uint8_t  icmp_type     = 0;
    uint8_t  icmp_code     = 0;

    // Payload & Information-Theoretic Features
    uint32_t payload_offset      = 0;
    uint32_t payload_len         = 0;
    float    payload_entropy     = 0.0f; // Shannon entropy [0..8]
    float    payload_chi2_unif   = 0.0f; // Normalized chi-square vs uniform
    float    payload_printable   = 0.0f; // Printable ASCII ratio [0..1]
    float    payload_bigram_ent  = 0.0f; // 4-bit nibble bigram transition entropy

    // L7 DNS
    bool     is_dns              = false;
    bool     dns_is_response     = false;
    uint16_t dns_qtype           = 0;
    uint8_t  dns_subdomain_depth = 0;
    uint16_t dns_max_label_len   = 0;
    float    dns_label_entropy   = 0.0f;
    std::string dns_qname;

    // L7 TLS ClientHello (SNI + JA3-style hash)
    bool     is_tls_client_hello = false;
    uint32_t tls_ja3_hash        = 0;
    float    tls_sni_entropy     = 0.0f;
    std::string tls_sni;

    // L7 HTTP/1.x
    bool     is_http             = false;
    uint16_t http_uri_len        = 0;
    uint8_t  http_suspect_score  = 0; // traversal, SQLi, XSS, abnormal headers
    bool     http_partial_header = false;
};

namespace detail {

inline uint16_t rd_be16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}
inline uint32_t rd_be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8)  |
           static_cast<uint32_t>(p[3]);
}

inline uint32_t fnv1a_32(uint32_t h, const uint8_t* data, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        h ^= data[i];
        h *= 16777619u;
    }
    return h;
}

inline float string_shannon_entropy(const uint8_t* data, size_t len) {
    if (len == 0) return 0.0f;
    std::array<uint32_t, 256> freq{};
    for (size_t i = 0; i < len; ++i) ++freq[data[i]];
    double h = 0.0;
    const double inv_n = 1.0 / static_cast<double>(len);
    for (uint32_t c : freq) {
        if (c > 0) {
            double p = c * inv_n;
            h -= p * std::log2(p);
        }
    }
    return static_cast<float>(h);
}

inline void analyze_payload_stats(const uint8_t* data, size_t len, ParsedPacket& pkt) {
    if (len == 0) return;
    // Cap per-packet scan at 1500 bytes for constant-time line-rate safety
    const size_t n = std::min<size_t>(len, 1500);
    std::array<uint32_t, 256> freq{};
    std::array<uint32_t, 256> nibble_pair{}; // high-nibble transition 16x16
    uint32_t printable = 0;

    uint8_t prev_nib = data[0] >> 4;
    for (size_t i = 0; i < n; ++i) {
        uint8_t b = data[i];
        ++freq[b];
        if ((b >= 32 && b <= 126) || b == '\r' || b == '\n' || b == '\t') {
            ++printable;
        }
        if (i > 0) {
            uint8_t cur_nib = b >> 4;
            ++nibble_pair[(prev_nib << 4) | cur_nib];
            prev_nib = cur_nib;
        }
    }

    const double inv_n = 1.0 / static_cast<double>(n);
    double ent = 0.0;
    double expected = static_cast<double>(n) / 256.0;
    double chi2 = 0.0;
    for (uint32_t c : freq) {
        if (c > 0) {
            double p = c * inv_n;
            ent -= p * std::log2(p);
        }
        double diff = static_cast<double>(c) - expected;
        chi2 += (diff * diff) / std::max(expected, 1e-6);
    }

    double b_ent = 0.0;
    if (n > 1) {
        double inv_m = 1.0 / static_cast<double>(n - 1);
        for (uint32_t c : nibble_pair) {
            if (c > 0) {
                double p = c * inv_m;
                b_ent -= p * std::log2(p);
            }
        }
    }

    pkt.payload_entropy    = static_cast<float>(ent);
    // For truly random/encrypted payloads, chi2 ~ 255; normalize log1p(chi2) / 10
    pkt.payload_chi2_unif  = static_cast<float>(std::min(1.0, std::log1p(chi2) / 10.0));
    pkt.payload_printable  = static_cast<float>(printable * inv_n);
    pkt.payload_bigram_ent = static_cast<float>(b_ent);
}

inline void parse_dns_l7(const uint8_t* payload, size_t len, ParsedPacket& pkt) {
    if (len < 12) return;
    uint16_t flags   = rd_be16(payload + 2);
    uint16_t qdcount = rd_be16(payload + 4);
    uint16_t ancount = rd_be16(payload + 6);
    if (qdcount == 0 || qdcount > 64 || ancount > 256) return;

    pkt.is_dns          = true;
    pkt.dns_is_response = ((flags & 0x8000u) != 0);

    // Walk first QNAME with strict RFC 1035 pointer-loop & hop guards
    size_t pos = 12;
    size_t hops = 0;
    size_t labels = 0;
    uint16_t max_label = 0;
    bool jumped = false;
    size_t after_qname_pos = 0;
    std::string qname;
    qname.reserve(128);

    std::array<bool, 512> visited{};
    while (pos < len && hops < 64) {
        if (pos < visited.size()) {
            if (visited[pos]) {
                pkt.malformed = true;
                return; // Defeat DNS compression pointer loop!
            }
            visited[pos] = true;
        }
        uint8_t lab = payload[pos];
        if (lab == 0) {
            if (!jumped) after_qname_pos = pos + 1;
            break;
        }
        if ((lab & 0xC0u) == 0xC0u) {
            if (pos + 1 >= len) { pkt.malformed = true; return; }
            uint16_t ptr = static_cast<uint16_t>(((lab & 0x3Fu) << 8) | payload[pos + 1]);
            if (ptr >= len) { pkt.malformed = true; return; }
            if (!jumped) {
                after_qname_pos = pos + 2;
                jumped = true;
            }
            pos = ptr;
            ++hops;
            continue;
        }
        if ((lab & 0xC0u) != 0) {
            pkt.malformed = true;
            return;
        }
        if (pos + 1 + lab > len) {
            pkt.malformed = true;
            return;
        }
        if (!qname.empty() && qname.size() < 255) qname.push_back('.');
        size_t copy_n = std::min<size_t>(lab, 255 - qname.size());
        qname.append(reinterpret_cast<const char*>(payload + pos + 1), copy_n);
        max_label = std::max<uint16_t>(max_label, lab);
        ++labels;
        pos += 1 + lab;
        ++hops;
    }

    if (after_qname_pos + 4 <= len) {
        pkt.dns_qtype = rd_be16(payload + after_qname_pos);
    }
    pkt.dns_subdomain_depth = static_cast<uint8_t>(std::min<size_t>(labels, 255));
    pkt.dns_max_label_len   = max_label;
    pkt.dns_qname           = qname;
    if (!qname.empty()) {
        // Compute entropy specifically on subdomain prefix (excluding TLD)
        size_t first_dot = qname.find('.');
        size_t ent_len = (first_dot != std::string::npos && first_dot >= 4) ? first_dot : qname.size();
        pkt.dns_label_entropy = string_shannon_entropy(
            reinterpret_cast<const uint8_t*>(qname.data()), ent_len);
    }
}

inline void parse_tls_l7(const uint8_t* payload, size_t len, ParsedPacket& pkt) {
    // TLS Record: ContentType=0x16 (Handshake), Version=0x0300..0x0304, HandshakeType=0x01 (ClientHello)
    if (len < 43) return;
    if (payload[0] != 0x16 || payload[1] != 0x03 || payload[2] > 0x04) return;
    if (payload[5] != 0x01) return; // ClientHello

    uint32_t hs_len = (static_cast<uint32_t>(payload[6]) << 16) |
                      (static_cast<uint32_t>(payload[7]) << 8)  |
                       static_cast<uint32_t>(payload[8]);
    if (hs_len < 34) return;

    pkt.is_tls_client_hello = true;
    uint32_t ja3_h = 2166136261u;
    ja3_h = fnv1a_32(ja3_h, payload + 9, 2); // client_version

    size_t pos = 9 + 2 + 32; // skip version + random
    if (pos >= len) { pkt.tls_ja3_hash = ja3_h; return; }
    uint8_t sid_len = payload[pos++];
    if (pos + sid_len + 2 > len) { pkt.tls_ja3_hash = ja3_h; return; }
    pos += sid_len;

    uint16_t cs_len = rd_be16(payload + pos);
    pos += 2;
    if (pos + cs_len > len || (cs_len & 1u)) { pkt.tls_ja3_hash = ja3_h; return; }
    ja3_h = fnv1a_32(ja3_h, payload + pos, cs_len);
    pos += cs_len;

    if (pos >= len) { pkt.tls_ja3_hash = ja3_h; return; }
    uint8_t comp_len = payload[pos++];
    if (pos + comp_len + 2 > len) { pkt.tls_ja3_hash = ja3_h; return; }
    pos += comp_len;

    uint16_t ext_total = rd_be16(payload + pos);
    pos += 2;
    size_t ext_end = std::min(len, pos + ext_total);
    uint32_t ext_count = 0;
    while (pos + 4 <= ext_end && ext_count < 64) {
        uint16_t ext_type = rd_be16(payload + pos);
        uint16_t ext_len  = rd_be16(payload + pos + 2);
        ja3_h = fnv1a_32(ja3_h, payload + pos, 2);
        pos += 4;
        if (pos + ext_len > ext_end) break;

        // SNI extension (0x0000)
        if (ext_type == 0x0000 && ext_len >= 5) {
            uint8_t name_type = payload[pos + 2];
            uint16_t name_len = rd_be16(payload + pos + 3);
            if (name_type == 0 && pos + 5 + name_len <= ext_end && name_len <= 255) {
                pkt.tls_sni.assign(reinterpret_cast<const char*>(payload + pos + 5), name_len);
                pkt.tls_sni_entropy = string_shannon_entropy(payload + pos + 5, name_len);
            }
        }
        pos += ext_len;
        ++ext_count;
    }
    pkt.tls_ja3_hash = ja3_h;
}

inline void parse_http_l7(const uint8_t* payload, size_t len, ParsedPacket& pkt) {
    if (len < 12) return;
    std::string_view sv(reinterpret_cast<const char*>(payload), std::min<size_t>(len, 512));
    bool starts_http = sv.starts_with("GET ") || sv.starts_with("POST ") ||
                       sv.starts_with("HEAD ") || sv.starts_with("PUT ") ||
                       sv.starts_with("DELETE ") || sv.starts_with("OPTIONS ") ||
                       sv.starts_with("HTTP/1.");
    if (!starts_http) return;
    pkt.is_http = true;

    // Extract URI length for request lines
    if (!sv.starts_with("HTTP/")) {
        size_t sp1 = sv.find(' ');
        if (sp1 != std::string_view::npos) {
            size_t sp2 = sv.find(' ', sp1 + 1);
            if (sp2 != std::string_view::npos && sp2 > sp1 + 1) {
                pkt.http_uri_len = static_cast<uint16_t>(std::min<size_t>(sp2 - sp1 - 1, 65535));
            }
        }
        // Slowloris heuristic: HTTP request header missing terminating \r\n\r\n
        if (sv.find("\r\n\r\n") == std::string_view::npos) {
            pkt.http_partial_header = true;
        }
    }

    // Lightweight injection/traversal pattern detection (case-insensitive substring scan)
    uint8_t suspect = 0;
    auto has_icase = [&](std::string_view needle) {
        if (needle.size() > sv.size()) return false;
        for (size_t i = 0; i + needle.size() <= sv.size(); ++i) {
            bool ok = true;
            for (size_t j = 0; j < needle.size(); ++j) {
                char c = sv[i + j];
                if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
                if (c != needle[j]) { ok = false; break; }
            }
            if (ok) return true;
        }
        return false;
    };
    if (has_icase("../") || has_icase("%2e%2e")) ++suspect;
    if (has_icase("union select") || has_icase("' or 1=1") || has_icase("or%201=1")) ++suspect;
    if (has_icase("<script") || has_icase("/etc/passwd") || has_icase("cmd.exe")) ++suspect;
    if (has_icase("x-a:") || has_icase("x-b:") || has_icase("x-slow:")) ++suspect;
    pkt.http_suspect_score = suspect;
}

} // namespace detail

// ============================================================================
// Main Zero-Copy Wire Packet Parser
// ============================================================================
inline ParsedPacket parse_ethernet_packet(const uint8_t* data, size_t cap_len,
                                          uint32_t wire_len, double ts_sec) {
    ParsedPacket pkt;
    pkt.timestamp_sec = ts_sec;
    pkt.wire_len      = wire_len;
    pkt.cap_len       = static_cast<uint32_t>(cap_len);

    if (!data || cap_len < 14) {
        pkt.malformed = true;
        return pkt;
    }

    size_t off = 12;
    uint16_t eth = detail::rd_be16(data + off);
    off += 2;

    // Peel up to 4 stacked 802.1Q / 802.1ad VLAN tags (anti-loop bounded)
    while ((eth == 0x8100 || eth == 0x88A8 || eth == 0x9100) && pkt.vlan_depth < 4) {
        if (off + 4 > cap_len) { pkt.malformed = true; return pkt; }
        eth = detail::rd_be16(data + off + 2);
        off += 4;
        ++pkt.vlan_depth;
    }
    pkt.ethertype = eth;

    size_t l3_end = cap_len;
    if (eth == 0x0800) {
        // IPv4
        if (off + 20 > cap_len) { pkt.malformed = true; return pkt; }
        uint8_t ver_ihl = data[off];
        if ((ver_ihl >> 4) != 4) { pkt.malformed = true; return pkt; }
        uint8_t ihl = static_cast<uint8_t>((ver_ihl & 0x0Fu) * 4);
        if (ihl < 20 || off + ihl > cap_len) { pkt.malformed = true; return pkt; }

        uint16_t tot_len = detail::rd_be16(data + off + 2);
        if (tot_len < ihl) { pkt.malformed = true; return pkt; }
        l3_end = std::min(cap_len, off + static_cast<size_t>(tot_len));
        // Strip IEEE 802.3 60-byte minimum Ethernet MAC padding on physical NIC wire captures
        if (pkt.wire_len <= 64 && l3_end < pkt.wire_len) {
            pkt.wire_len = static_cast<uint32_t>(l3_end);
        }

        uint16_t frag = detail::rd_be16(data + off + 6);
        pkt.ip_fragmented = ((frag & 0x3FFFu) != 0); // MF or non-zero offset
        pkt.ip_version    = 4;
        pkt.ttl           = data[off + 8];
        pkt.proto         = data[off + 9];
        std::memcpy(pkt.src_ip.data(), data + off + 12, 4);
        std::memcpy(pkt.dst_ip.data(), data + off + 16, 4);
        off += ihl;
    } else if (eth == 0x86DD) {
        // IPv6 with bounded extension-header traversal (max 8 headers)
        if (off + 40 > cap_len) { pkt.malformed = true; return pkt; }
        if ((data[off] >> 4) != 6) { pkt.malformed = true; return pkt; }
        uint16_t pay_len = detail::rd_be16(data + off + 4);
        uint8_t next_hdr = data[off + 6];
        pkt.ip_version   = 6;
        pkt.ttl          = data[off + 7];
        std::memcpy(pkt.src_ip.data(), data + off + 8, 16);
        std::memcpy(pkt.dst_ip.data(), data + off + 24, 16);
        off += 40;
        l3_end = std::min(cap_len, off + static_cast<size_t>(pay_len));
        if (pkt.wire_len <= 64 && l3_end < pkt.wire_len) {
            pkt.wire_len = static_cast<uint32_t>(l3_end);
        }

        for (int ext_hops = 0; ext_hops < 8; ++ext_hops) {
            if (next_hdr == 0 || next_hdr == 43 || next_hdr == 60) {
                // Hop-by-Hop, Routing, Destination Options
                if (off + 2 > l3_end) { pkt.malformed = true; return pkt; }
                uint8_t nh = data[off];
                size_t elen = (static_cast<size_t>(data[off + 1]) + 1) * 8;
                if (off + elen > l3_end) { pkt.malformed = true; return pkt; }
                off += elen;
                next_hdr = nh;
            } else if (next_hdr == 44) {
                // Fragment header
                if (off + 8 > l3_end) { pkt.malformed = true; return pkt; }
                pkt.ip_fragmented = true;
                next_hdr = data[off];
                off += 8;
            } else {
                break;
            }
        }
        pkt.proto = next_hdr;
    } else {
        // Non-IP (ARP/LLDP/etc.) — safe return
        return pkt;
    }

    // L4 Dispatch
    if (pkt.proto == 6) {
        // TCP
        if (off + 20 > l3_end) { pkt.malformed = true; return pkt; }
        pkt.src_port   = detail::rd_be16(data + off);
        pkt.dst_port   = detail::rd_be16(data + off + 2);
        uint8_t data_off = static_cast<uint8_t>((data[off + 12] >> 4) * 4);
        if (data_off < 20 || off + data_off > l3_end) { pkt.malformed = true; return pkt; }
        pkt.tcp_flags  = data[off + 13];
        pkt.tcp_window = detail::rd_be16(data + off + 14);
        off += data_off;
    } else if (pkt.proto == 17) {
        // UDP
        if (off + 8 > l3_end) { pkt.malformed = true; return pkt; }
        pkt.src_port = detail::rd_be16(data + off);
        pkt.dst_port = detail::rd_be16(data + off + 2);
        uint16_t ulen = detail::rd_be16(data + off + 4);
        if (ulen < 8) { pkt.malformed = true; return pkt; }
        l3_end = std::min(l3_end, off + static_cast<size_t>(ulen));
        off += 8;
    } else if (pkt.proto == 1 || pkt.proto == 58) {
        // ICMP / ICMPv6
        if (off + 8 > l3_end) { pkt.malformed = true; return pkt; }
        pkt.icmp_type = data[off];
        pkt.icmp_code = data[off + 1];
        off += 8;
    }

    if (off < l3_end) {
        pkt.payload_offset = static_cast<uint32_t>(off);
        pkt.payload_len    = static_cast<uint32_t>(l3_end - off);
        const uint8_t* pay = data + off;
        detail::analyze_payload_stats(pay, pkt.payload_len, pkt);

        if (pkt.proto == 17 && (pkt.src_port == 53 || pkt.dst_port == 53)) {
            detail::parse_dns_l7(pay, pkt.payload_len, pkt);
        } else if (pkt.proto == 6) {
            if (pkt.payload_len >= 43 && pay[0] == 0x16 && pay[1] == 0x03) {
                detail::parse_tls_l7(pay, pkt.payload_len, pkt);
            } else {
                detail::parse_http_l7(pay, pkt.payload_len, pkt);
            }
        }
    }

    return pkt;
}

} // namespace netsec
