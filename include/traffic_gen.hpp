#pragma once
// ============================================================================
// tt-neuro-netsec — Realistic Wire-Format Traffic & 10-Class Cyber Attack Gen
// Produces genuine Ethernet/IPv4/IPv6/TCP/UDP/ICMP/DNS/TLS/HTTP wire frames
// ============================================================================
#include "netsec_types.hpp"
#include "packet_dpi.hpp"
#include "pcap_io.hpp"

#include <array>
#include <cstdint>
#include <cstring>
#include <random>
#include <string>
#include <vector>

namespace netsec {

struct WirePacket {
    double ts_sec = 0.0;
    AttackClass label = AttackClass::Benign;
    std::vector<uint8_t> frame;
};

class SyntheticTrafficGenerator {
    std::mt19937_64 rng_;

    static void wr_be16(std::vector<uint8_t>& b, size_t off, uint16_t v) {
        b[off]     = static_cast<uint8_t>(v >> 8);
        b[off + 1] = static_cast<uint8_t>(v & 0xFFu);
    }
    static void wr_be32(std::vector<uint8_t>& b, size_t off, uint32_t v) {
        b[off]     = static_cast<uint8_t>((v >> 24) & 0xFFu);
        b[off + 1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
        b[off + 2] = static_cast<uint8_t>((v >> 8)  & 0xFFu);
        b[off + 3] = static_cast<uint8_t>(v & 0xFFu);
    }

    static std::vector<uint8_t> build_eth_ipv4_tcp(
        const std::array<uint8_t, 4>& sip, const std::array<uint8_t, 4>& dip,
        uint16_t sport, uint16_t dport, uint8_t flags, uint16_t win, uint8_t ttl,
        const std::vector<uint8_t>& payload, bool frag = false)
    {
        size_t total = 14 + 20 + 20 + payload.size();
        std::vector<uint8_t> f(total, 0);
        // Eth
        f[0]=0x00; f[1]=0x1b; f[2]=0x21; f[3]=0xaa; f[4]=0xbb; f[5]=0xcc;
        f[6]=0x00; f[7]=0x1b; f[8]=0x21; f[9]=0x11; f[10]=0x22; f[11]=0x33;
        wr_be16(f, 12, 0x0800);
        // IPv4
        f[14] = 0x45;
        wr_be16(f, 16, static_cast<uint16_t>(20 + 20 + payload.size()));
        if (frag) wr_be16(f, 20, 0x2008); // MF + offset
        f[22] = ttl;
        f[23] = 6; // TCP
        std::memcpy(&f[26], sip.data(), 4);
        std::memcpy(&f[30], dip.data(), 4);
        // TCP
        wr_be16(f, 34, sport);
        wr_be16(f, 36, dport);
        f[46] = 0x50; // data offset = 20B
        f[47] = flags;
        wr_be16(f, 48, win);
        if (!payload.empty()) std::memcpy(&f[54], payload.data(), payload.size());
        return f;
    }

    static std::vector<uint8_t> build_eth_ipv4_udp(
        const std::array<uint8_t, 4>& sip, const std::array<uint8_t, 4>& dip,
        uint16_t sport, uint16_t dport, uint8_t ttl,
        const std::vector<uint8_t>& payload)
    {
        size_t total = 14 + 20 + 8 + payload.size();
        std::vector<uint8_t> f(total, 0);
        f[0]=0x00; f[1]=0x1b; f[2]=0x21; f[3]=0xaa; f[4]=0xbb; f[5]=0xcc;
        f[6]=0x00; f[7]=0x1b; f[8]=0x21; f[9]=0x11; f[10]=0x22; f[11]=0x33;
        wr_be16(f, 12, 0x0800);
        f[14] = 0x45;
        wr_be16(f, 16, static_cast<uint16_t>(20 + 8 + payload.size()));
        f[22] = ttl;
        f[23] = 17; // UDP
        std::memcpy(&f[26], sip.data(), 4);
        std::memcpy(&f[30], dip.data(), 4);
        wr_be16(f, 34, sport);
        wr_be16(f, 36, dport);
        wr_be16(f, 38, static_cast<uint16_t>(8 + payload.size()));
        if (!payload.empty()) std::memcpy(&f[42], payload.data(), payload.size());
        return f;
    }

    static std::vector<uint8_t> build_eth_ipv4_icmp(
        const std::array<uint8_t, 4>& sip, const std::array<uint8_t, 4>& dip,
        uint8_t type, uint8_t ttl, const std::vector<uint8_t>& payload)
    {
        size_t total = 14 + 20 + 8 + payload.size();
        std::vector<uint8_t> f(total, 0);
        wr_be16(f, 12, 0x0800);
        f[14] = 0x45;
        wr_be16(f, 16, static_cast<uint16_t>(20 + 8 + payload.size()));
        f[22] = ttl;
        f[23] = 1; // ICMP
        std::memcpy(&f[26], sip.data(), 4);
        std::memcpy(&f[30], dip.data(), 4);
        f[34] = type;
        f[35] = 0;
        if (!payload.empty()) std::memcpy(&f[42], payload.data(), payload.size());
        return f;
    }

    static std::vector<uint8_t> build_dns_query(const std::string& domain, uint16_t qtype, bool is_resp) {
        std::vector<uint8_t> p(12, 0);
        p[0] = 0x12; p[1] = 0x34;
        p[2] = is_resp ? 0x81 : 0x01; p[3] = 0x00;
        p[5] = 1; // QDCOUNT=1
        if (is_resp) p[7] = 1; // ANCOUNT=1
        size_t start = 0;
        while (start < domain.size()) {
            size_t dot = domain.find('.', start);
            if (dot == std::string::npos) dot = domain.size();
            size_t lab = std::min<size_t>(63, dot - start);
            p.push_back(static_cast<uint8_t>(lab));
            for (size_t i = 0; i < lab; ++i) p.push_back(static_cast<uint8_t>(domain[start + i]));
            start = dot + 1;
        }
        p.push_back(0);
        p.push_back(static_cast<uint8_t>(qtype >> 8));
        p.push_back(static_cast<uint8_t>(qtype & 0xFFu));
        p.push_back(0x00); p.push_back(0x01); // IN
        if (is_resp) {
            for (int i = 0; i < 16; ++i) p.push_back(static_cast<uint8_t>(i + 1));
        }
        return p;
    }

    static std::vector<uint8_t> build_tls_client_hello(const std::string& sni, uint16_t cipher_seed) {
        std::vector<uint8_t> ext;
        // SNI extension (0x0000)
        uint16_t slen = static_cast<uint16_t>(sni.size());
        uint16_t list_len = static_cast<uint16_t>(slen + 3);
        uint16_t ext_len = static_cast<uint16_t>(list_len + 2);
        ext.push_back(0x00); ext.push_back(0x00);
        ext.push_back(static_cast<uint8_t>(ext_len >> 8)); ext.push_back(static_cast<uint8_t>(ext_len & 0xFF));
        ext.push_back(static_cast<uint8_t>(list_len >> 8)); ext.push_back(static_cast<uint8_t>(list_len & 0xFF));
        ext.push_back(0x00);
        ext.push_back(static_cast<uint8_t>(slen >> 8)); ext.push_back(static_cast<uint8_t>(slen & 0xFF));
        for (char c : sni) ext.push_back(static_cast<uint8_t>(c));

        std::vector<uint8_t> body;
        body.push_back(0x03); body.push_back(0x03); // TLS 1.2
        for (int i = 0; i < 32; ++i) body.push_back(static_cast<uint8_t>((i * 17 + cipher_seed) & 0xFF));
        body.push_back(0x00); // sid len = 0
        // 3 cipher suites
        body.push_back(0x00); body.push_back(0x06);
        body.push_back(0x13); body.push_back(static_cast<uint8_t>(0x01 + (cipher_seed & 3)));
        body.push_back(0xc0); body.push_back(static_cast<uint8_t>(0x2f + (cipher_seed & 7)));
        body.push_back(0x00); body.push_back(0x9c);
        body.push_back(0x01); body.push_back(0x00); // compression
        body.push_back(static_cast<uint8_t>(ext.size() >> 8));
        body.push_back(static_cast<uint8_t>(ext.size() & 0xFF));
        body.insert(body.end(), ext.begin(), ext.end());

        std::vector<uint8_t> rec;
        rec.push_back(0x16); rec.push_back(0x03); rec.push_back(0x01);
        uint16_t rlen = static_cast<uint16_t>(body.size() + 4);
        rec.push_back(static_cast<uint8_t>(rlen >> 8)); rec.push_back(static_cast<uint8_t>(rlen & 0xFF));
        rec.push_back(0x01); // ClientHello
        uint32_t blen = static_cast<uint32_t>(body.size());
        rec.push_back(static_cast<uint8_t>((blen >> 16) & 0xFF));
        rec.push_back(static_cast<uint8_t>((blen >> 8) & 0xFF));
        rec.push_back(static_cast<uint8_t>(blen & 0xFF));
        rec.insert(rec.end(), body.begin(), body.end());
        return rec;
    }

    std::vector<uint8_t> random_bytes(size_t n, bool printable_only = false) {
        std::vector<uint8_t> v(n);
        if (printable_only) {
            static constexpr char ALPH[] = "abcdefghijklmnopqrstuvwxyz0123456789 /-_=:.,{}[]\"";
            std::uniform_int_distribution<size_t> d(0, sizeof(ALPH) - 2);
            for (auto& b : v) b = static_cast<uint8_t>(ALPH[d(rng_)]);
        } else {
            for (auto& b : v) b = static_cast<uint8_t>(rng_() & 0xFFu);
        }
        return v;
    }

    std::string random_base32(size_t n) {
        static constexpr char B32[] = "abcdefghijklmnopqrstuvwxyz234567";
        std::uniform_int_distribution<size_t> d(0, 31);
        std::string s(n, 'a');
        for (auto& c : s) c = B32[d(rng_)];
        return s;
    }

    std::array<uint8_t, 4> rand_lan_ip() {
        return {10, 20, static_cast<uint8_t>(1 + (rng_() % 20)), static_cast<uint8_t>(2 + (rng_() % 240))};
    }
    std::array<uint8_t, 4> rand_wan_ip() {
        return {static_cast<uint8_t>(20 + (rng_() % 180)), static_cast<uint8_t>(1 + (rng_() % 250)),
                static_cast<uint8_t>(1 + (rng_() % 250)), static_cast<uint8_t>(1 + (rng_() % 250))};
    }
    uint16_t rand_ephemeral() { return static_cast<uint16_t>(49152 + (rng_() % 16000)); }

public:
    explicit SyntheticTrafficGenerator(uint64_t seed = 1337) : rng_(seed) {}

    // Generate one realistic benign flow (HTTPS, HTTP, DNS, SSH, Streaming, NTP/DB)
    void generate_benign_flow(double base_ts, std::vector<WirePacket>& out) {
        int profile = static_cast<int>(rng_() % 6);
        auto cli = rand_lan_ip();
        auto srv = rand_wan_ip();
        uint16_t sport = rand_ephemeral();
        std::uniform_real_distribution<double> jit(0.004, 0.095);
        double t = base_ts;

        if (profile == 0) {
            // Normal HTTPS/TLS Web session (popular domains, balanced handshake + response download)
            static const char* DOMAINS[] = {"www.wikipedia.org", "api.github.com", "cdn.kernel.org",
                                            "docs.python.org", "cloud.example.com", "static.mozilla.org"};
            std::string sni = DOMAINS[rng_() % 6];
            uint16_t cseed = static_cast<uint16_t>(rng_() % 3); // common browser JA3s
            out.push_back({t, AttackClass::Benign, build_eth_ipv4_tcp(cli, srv, sport, 443, 0x02, 64240, 64, {})});
            t += 0.012;
            out.push_back({t, AttackClass::Benign, build_eth_ipv4_tcp(srv, cli, 443, sport, 0x12, 65160, 56, {})});
            t += 0.008;
            out.push_back({t, AttackClass::Benign, build_eth_ipv4_tcp(cli, srv, sport, 443, 0x10, 64240, 64, {})});
            t += 0.015;
            out.push_back({t, AttackClass::Benign, build_eth_ipv4_tcp(cli, srv, sport, 443, 0x18, 64240, 64, build_tls_client_hello(sni, cseed))});
            int n_exch = 4 + static_cast<int>(rng_() % 8);
            for (int i = 0; i < n_exch; ++i) {
                t += jit(rng_);
                out.push_back({t, AttackClass::Benign, build_eth_ipv4_tcp(srv, cli, 443, sport, 0x18, 65160, 56, random_bytes(600 + (rng_() % 750)))});
                t += jit(rng_) * 0.6;
                out.push_back({t, AttackClass::Benign, build_eth_ipv4_tcp(cli, srv, sport, 443, 0x10, 64240, 64, random_bytes(80 + (rng_() % 140)))});
            }
            t += 0.03;
            out.push_back({t, AttackClass::Benign, build_eth_ipv4_tcp(cli, srv, sport, 443, 0x11, 64240, 64, {})});
        } else if (profile == 1) {
            // Normal HTTP/1.1 API / web fetch
            out.push_back({t, AttackClass::Benign, build_eth_ipv4_tcp(cli, srv, sport, 80, 0x02, 64240, 64, {})});
            t += 0.01;
            out.push_back({t, AttackClass::Benign, build_eth_ipv4_tcp(srv, cli, 80, sport, 0x12, 64240, 54, {})});
            t += 0.01;
            std::string req = "GET /api/v1/items?page=1 HTTP/1.1\r\nHost: service.local\r\nUser-Agent: curl/8.4\r\n\r\n";
            std::vector<uint8_t> rp(req.begin(), req.end());
            out.push_back({t, AttackClass::Benign, build_eth_ipv4_tcp(cli, srv, sport, 80, 0x18, 64240, 64, rp)});
            for (int i = 0; i < 3 + static_cast<int>(rng_() % 4); ++i) {
                t += jit(rng_);
                auto resp = random_bytes(450 + (rng_() % 700), true);
                out.push_back({t, AttackClass::Benign, build_eth_ipv4_tcp(srv, cli, 80, sport, 0x18, 64240, 54, resp)});
            }
            t += 0.02;
            out.push_back({t, AttackClass::Benign, build_eth_ipv4_tcp(cli, srv, sport, 80, 0x11, 64240, 64, {})});
        } else if (profile == 2) {
            // Normal DNS lookup (short clean domain, A/AAAA query + reply)
            static const char* NAMES[] = {"www.google.com", "github.com", "ubuntu.com",
                                          "time.cloudflare.com", "mail.example.org", "deb.debian.org"};
            std::array<uint8_t, 4> dns_srv = {10, 20, 0, 53};
            std::string qn = NAMES[rng_() % 6];
            out.push_back({t, AttackClass::Benign, build_eth_ipv4_udp(cli, dns_srv, sport, 53, 64, build_dns_query(qn, 1, false))});
            t += 0.008 + (rng_() % 20) * 0.001;
            out.push_back({t, AttackClass::Benign, build_eth_ipv4_udp(dns_srv, cli, 53, sport, 64, build_dns_query(qn, 1, true))});
        } else if (profile == 3) {
            // Normal SSH interactive session (moderate bi-directional small-medium packets, normal handshake)
            out.push_back({t, AttackClass::Benign, build_eth_ipv4_tcp(cli, srv, sport, 22, 0x02, 64240, 64, {})});
            t += 0.015;
            out.push_back({t, AttackClass::Benign, build_eth_ipv4_tcp(srv, cli, 22, sport, 0x12, 64240, 60, {})});
            for (int i = 0; i < 6 + static_cast<int>(rng_() % 8); ++i) {
                t += 0.05 + (rng_() % 350) * 0.001; // irregular human typing
                out.push_back({t, AttackClass::Benign, build_eth_ipv4_tcp(cli, srv, sport, 22, 0x18, 64240, 64, random_bytes(48 + (rng_() % 96)))});
                t += 0.01 + (rng_() % 40) * 0.001;
                out.push_back({t, AttackClass::Benign, build_eth_ipv4_tcp(srv, cli, 22, sport, 0x18, 64240, 60, random_bytes(64 + (rng_() % 260)))});
            }
            t += 0.08;
            out.push_back({t, AttackClass::Benign, build_eth_ipv4_tcp(cli, srv, sport, 22, 0x11, 64240, 64, {})});
        } else if (profile == 4) {
            // Normal Video / Media download (mostly inbound large packets, TCP ACKs outbound)
            out.push_back({t, AttackClass::Benign, build_eth_ipv4_tcp(cli, srv, sport, 443, 0x02, 64240, 64, {})});
            t += 0.01;
            out.push_back({t, AttackClass::Benign, build_eth_ipv4_tcp(srv, cli, 443, sport, 0x12, 64240, 56, {})});
            for (int i = 0; i < 10 + static_cast<int>(rng_() % 10); ++i) {
                t += 0.005 + (rng_() % 25) * 0.001;
                out.push_back({t, AttackClass::Benign, build_eth_ipv4_tcp(srv, cli, 443, sport, 0x18, 65160, 56, random_bytes(1320 + (rng_() % 100)))});
                if (i % 2 == 0) {
                    t += 0.002;
                    out.push_back({t, AttackClass::Benign, build_eth_ipv4_tcp(cli, srv, sport, 443, 0x10, 64240, 64, {})});
                }
            }
            t += 0.02;
            out.push_back({t, AttackClass::Benign, build_eth_ipv4_tcp(cli, srv, sport, 443, 0x11, 64240, 64, {})});
        } else {
            // Normal NTP / Database internal query (balanced UDP or TCP/5432)
            if (rng_() % 2 == 0) {
                out.push_back({t, AttackClass::Benign, build_eth_ipv4_udp(cli, srv, sport, 123, 64, random_bytes(48))});
                t += 0.015;
                out.push_back({t, AttackClass::Benign, build_eth_ipv4_udp(srv, cli, 123, sport, 58, random_bytes(48))});
            } else {
                out.push_back({t, AttackClass::Benign, build_eth_ipv4_tcp(cli, srv, sport, 5432, 0x02, 64240, 64, {})});
                t += 0.003;
                out.push_back({t, AttackClass::Benign, build_eth_ipv4_tcp(srv, cli, 5432, sport, 0x12, 64240, 64, {})});
                for (int i = 0; i < 4; ++i) {
                    t += 0.005 + (rng_() % 15) * 0.001;
                    out.push_back({t, AttackClass::Benign, build_eth_ipv4_tcp(cli, srv, sport, 5432, 0x18, 64240, 64, random_bytes(120, true))});
                    t += 0.006;
                    out.push_back({t, AttackClass::Benign, build_eth_ipv4_tcp(srv, cli, 5432, sport, 0x18, 64240, 64, random_bytes(380, true))});
                }
                t += 0.01;
                out.push_back({t, AttackClass::Benign, build_eth_ipv4_tcp(cli, srv, sport, 5432, 0x11, 64240, 64, {})});
            }
        }
    }

    // Generate one realistic attack flow of a specific AttackClass
    void generate_attack_flow(AttackClass cls, double base_ts, std::vector<WirePacket>& out,
                              const std::array<uint8_t, 4>* fixed_src = nullptr) {
        auto atk = fixed_src ? *fixed_src : std::array<uint8_t, 4>{198, 51, 100, static_cast<uint8_t>(10 + (rng_() % 200))};
        auto vic = std::array<uint8_t, 4>{10, 20, 1, static_cast<uint8_t>(10 + (rng_() % 20))};
        uint16_t sport = rand_ephemeral();
        double t = base_ts;

        switch (cls) {
            case AttackClass::SynFlood: {
                // High-rate bare SYN flood with zero ACKs, tiny window, zero payload
                for (int i = 0; i < 20 + static_cast<int>(rng_() % 20); ++i) {
                    out.push_back({t, cls, build_eth_ipv4_tcp(atk, vic, sport, 80, 0x02, 1024, 48, {})});
                    t += 0.0004 + (rng_() % 5) * 0.0001;
                }
                break;
            }
            case AttackClass::StealthPortScan: {
                // Malformed Xmas/Null/FIN or SYN stealth probe across many ports from same attacker IP
                uint8_t scan_flags[] = {0x29 /*Xmas*/, 0x00 /*Null*/, 0x01 /*FIN*/, 0x03 /*SYN+FIN*/};
                uint8_t fl = scan_flags[rng_() % 4];
                uint16_t dport = static_cast<uint16_t>(20 + (rng_() % 9000));
                out.push_back({t, cls, build_eth_ipv4_tcp(atk, vic, sport, dport, fl, 1024, 52, {})});
                t += 0.002;
                out.push_back({t, cls, build_eth_ipv4_tcp(vic, atk, dport, sport, 0x14 /*RST+ACK*/, 0, 64, {})});
                break;
            }
            case AttackClass::DnsTunneling: {
                // High-entropy base32 deep subdomains with TXT/NULL queries
                std::array<uint8_t, 4> dns_srv = {10, 20, 0, 53};
                for (int i = 0; i < 6 + static_cast<int>(rng_() % 6); ++i) {
                    std::string qn = random_base32(42 + (rng_() % 16)) + "." +
                                     random_base32(24) + ".c2.exfil-tunnel.xyz";
                    uint16_t qt = (rng_() % 2 == 0) ? 16 /*TXT*/ : 10 /*NULL*/;
                    out.push_back({t, cls, build_eth_ipv4_udp(vic, dns_srv, sport, 53, 64, build_dns_query(qn, qt, false))});
                    t += 0.025;
                    out.push_back({t, cls, build_eth_ipv4_udp(dns_srv, vic, 53, sport, 64, build_dns_query(qn, qt, true))});
                    t += 0.04;
                }
                break;
            }
            case AttackClass::C2Beaconing: {
                // Periodic low-volume callbacks with tight period (e.g., 2.0s ± 2% jitter) + rare JA3
                uint16_t c2_port = (rng_() % 2 == 0) ? 443 : 8443;
                double period = 1.5 + (rng_() % 3) * 0.5;
                out.push_back({t, cls, build_eth_ipv4_tcp(vic, atk, sport, c2_port, 0x02, 64240, 64, {})});
                t += 0.02;
                out.push_back({t, cls, build_eth_ipv4_tcp(atk, vic, c2_port, sport, 0x12, 64240, 50, {})});
                t += 0.02;
                std::string sni = random_base32(18) + ".cdn-update.biz";
                out.push_back({t, cls, build_eth_ipv4_tcp(vic, atk, sport, c2_port, 0x18, 64240, 64,
                               build_tls_client_hello(sni, static_cast<uint16_t>(100 + (rng_() % 50))))});
                std::uniform_real_distribution<double> j(-0.025, 0.025);
                for (int i = 0; i < 12; ++i) {
                    t += period * (1.0 + j(rng_));
                    out.push_back({t, cls, build_eth_ipv4_tcp(vic, atk, sport, c2_port, 0x18, 64240, 64, random_bytes(76))});
                    t += 0.015;
                    out.push_back({t, cls, build_eth_ipv4_tcp(atk, vic, c2_port, sport, 0x18, 64240, 50, random_bytes(64))});
                }
                break;
            }
            case AttackClass::Slowloris: {
                // Slow HTTP partial headers sent periodically without terminating \r\n\r\n
                out.push_back({t, cls, build_eth_ipv4_tcp(atk, vic, sport, 80, 0x02, 4096, 56, {})});
                t += 0.01;
                out.push_back({t, cls, build_eth_ipv4_tcp(vic, atk, 80, sport, 0x12, 64240, 64, {})});
                std::string h0 = "GET /index.html HTTP/1.1\r\nHost: target.local\r\n";
                out.push_back({t + 0.02, cls, build_eth_ipv4_tcp(atk, vic, sport, 80, 0x18, 4096, 56,
                               std::vector<uint8_t>(h0.begin(), h0.end()))});
                for (int i = 0; i < 8; ++i) {
                    t += 1.2 + (rng_() % 200) * 0.001;
                    std::string kh = "GET / HTTP/1.1\r\nX-a: " + std::to_string(i) + "\r\n";
                    out.push_back({t, cls, build_eth_ipv4_tcp(atk, vic, sport, 80, 0x18, 4096, 56,
                                   std::vector<uint8_t>(kh.begin(), kh.end()))});
                }
                break;
            }
            case AttackClass::DataExfiltration: {
                // Massive outbound high-entropy encrypted stream (fwd >> bwd) to rare external port
                uint16_t dport = static_cast<uint16_t>(9000 + (rng_() % 20000));
                out.push_back({t, cls, build_eth_ipv4_tcp(vic, atk, sport, dport, 0x02, 64240, 64, {})});
                t += 0.015;
                out.push_back({t, cls, build_eth_ipv4_tcp(atk, vic, dport, sport, 0x12, 64240, 48, {})});
                for (int i = 0; i < 24; ++i) {
                    t += 0.003 + (rng_() % 6) * 0.001;
                    out.push_back({t, cls, build_eth_ipv4_tcp(vic, atk, sport, dport, 0x18, 64240, 64, random_bytes(1400))});
                    if (i % 6 == 0) {
                        t += 0.002;
                        out.push_back({t, cls, build_eth_ipv4_tcp(atk, vic, dport, sport, 0x10, 64240, 48, {})});
                    }
                }
                break;
            }
            case AttackClass::UdpAmplification: {
                // Tiny UDP request (16-32B) triggering huge burst of 1400B responses (NTP/Memcached/DNS)
                uint16_t amp_ports[] = {123, 11211, 1900, 53};
                uint16_t ap = amp_ports[rng_() % 4];
                out.push_back({t, cls, build_eth_ipv4_udp(vic, atk, sport, ap, 64, random_bytes(20))});
                for (int i = 0; i < 12; ++i) {
                    t += 0.001;
                    out.push_back({t, cls, build_eth_ipv4_udp(atk, vic, ap, sport, 44, random_bytes(1400))});
                }
                break;
            }
            case AttackClass::IcmpCovertTunnel: {
                // High-entropy oversized ICMP Echo packets carrying encrypted covert payload
                for (int i = 0; i < 10; ++i) {
                    out.push_back({t, cls, build_eth_ipv4_icmp(vic, atk, 8, 64, random_bytes(768 + (rng_() % 300)))});
                    t += 0.04;
                    out.push_back({t, cls, build_eth_ipv4_icmp(atk, vic, 0, 52, random_bytes(768 + (rng_() % 300)))});
                    t += 0.06;
                }
                break;
            }
            case AttackClass::BruteForce: {
                // Rapid high-churn failed SSH/HTTP login attempts with RST/FIN churn
                uint16_t dport = (rng_() % 2 == 0) ? 22 : 3389;
                for (int i = 0; i < 14; ++i) {
                    out.push_back({t, cls, build_eth_ipv4_tcp(atk, vic, sport, dport, 0x02, 8192, 54, {})});
                    t += 0.002;
                    out.push_back({t, cls, build_eth_ipv4_tcp(vic, atk, dport, sport, 0x12, 64240, 64, {})});
                    t += 0.003;
                    out.push_back({t, cls, build_eth_ipv4_tcp(atk, vic, sport, dport, 0x18, 8192, 54, random_bytes(64, true))});
                    t += 0.004;
                    out.push_back({t, cls, build_eth_ipv4_tcp(vic, atk, dport, sport, 0x14 /*RST+ACK*/, 0, 64, {})});
                    t += 0.006;
                }
                break;
            }
            case AttackClass::AdversarialMimic: {
                // Adversarial evasion attack: mimics HTTPS port 443 & normal packet count/sizes,
                // BUT smuggles high-entropy outbound covert data + rare JA3 + subtle periodic cadence + SQLi/frag
                out.push_back({t, cls, build_eth_ipv4_tcp(vic, atk, sport, 443, 0x02, 64240, 64, {})});
                t += 0.014;
                out.push_back({t, cls, build_eth_ipv4_tcp(atk, vic, 443, sport, 0x12, 65160, 56, {})});
                t += 0.010;
                std::string sni = random_base32(28) + ".api-cloud.net";
                out.push_back({t, cls, build_eth_ipv4_tcp(vic, atk, sport, 443, 0x18, 64240, 64,
                               build_tls_client_hello(sni, static_cast<uint16_t>(200 + (rng_() % 40))))});
                // Outbound-heavy covert upload masked with periodic 0.6s pacing
                for (int i = 0; i < 8; ++i) {
                    t += 0.60 + ((rng_() % 10) - 5) * 0.004;
                    out.push_back({t, cls, build_eth_ipv4_tcp(vic, atk, sport, 443, 0x18, 64240, 64, random_bytes(980), (i == 0))});
                    t += 0.012;
                    out.push_back({t, cls, build_eth_ipv4_tcp(atk, vic, 443, sport, 0x10, 65160, 56, random_bytes(52))});
                }
                break;
            }
            default:
                generate_benign_flow(base_ts, out);
                break;
        }
    }

    // Generate a full labeled dataset of flows directly into wire packets
    std::vector<WirePacket> generate_dataset(uint32_t n_benign_flows, uint32_t n_attack_flows_per_class,
                                             bool include_adversarial = true) {
        std::vector<WirePacket> pkts;
        pkts.reserve((n_benign_flows + n_attack_flows_per_class * 10) * 10);
        double ts = 1797716600.0;

        for (uint32_t i = 0; i < n_benign_flows; ++i) {
            generate_benign_flow(ts, pkts);
            ts += 0.05;
        }

        int max_cls = include_adversarial ? static_cast<int>(AttackClass::AdversarialMimic)
                                          : static_cast<int>(AttackClass::BruteForce);
        // Use persistent attacker IPs for port scans so fan-out sketch sees realistic sweeps
        std::array<uint8_t, 4> scanner_ip = {198, 51, 100, 77};
        for (int c = 1; c <= max_cls; ++c) {
            AttackClass cls = static_cast<AttackClass>(c);
            for (uint32_t i = 0; i < n_attack_flows_per_class; ++i) {
                const std::array<uint8_t, 4>* fsrc = (cls == AttackClass::StealthPortScan) ? &scanner_ip : nullptr;
                generate_attack_flow(cls, ts, pkts, fsrc);
                ts += 0.03;
            }
        }
        return pkts;
    }

    static std::vector<FlowFeatureRecord> packets_to_flows(const std::vector<WirePacket>& pkts,
                                                           size_t max_flows = 131072) {
        FlowEngine fe(max_flows, 32768, 0xCAFEBABE12345678ULL);
        std::vector<FlowFeatureRecord> out;
        for (const auto& wp : pkts) {
            ParsedPacket pp = parse_ethernet_packet(
                wp.frame.data(), wp.frame.size(),
                static_cast<uint32_t>(wp.frame.size()), wp.ts_sec);
            FlowFeatureRecord ev;
            size_t before = fe.evicted_flow_count();
            fe.ingest(pp, wp.label, &ev);
            if (fe.evicted_flow_count() > before) {
                out.push_back(std::move(ev));
            }
        }
        auto rem = fe.flush_all();
        out.insert(out.end(), std::make_move_iterator(rem.begin()), std::make_move_iterator(rem.end()));
        return out;
    }
};

} // namespace netsec
