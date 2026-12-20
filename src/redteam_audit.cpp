// ============================================================================
// tt-neuro-netsec — Adversarial Red-Team Stress & Evasion Audit Harness
// Probes hard evasion attacks, false-positive storms, concept poisoning,
// and 10x10 family-attribution confusion matrices BEFORE & AFTER fixes!
// ============================================================================
#include "flow_engine.hpp"
#include "netsec_types.hpp"
#include "neuro_ensemble.hpp"
#include "packet_dpi.hpp"
#include "traffic_gen.hpp"

#include <array>
#include <iomanip>
#include <iostream>
#include <random>
#include <vector>

using namespace netsec;

static void wr_be16(std::vector<uint8_t>& b, size_t off, uint16_t v) {
    b[off] = static_cast<uint8_t>(v >> 8); b[off + 1] = static_cast<uint8_t>(v & 0xFFu);
}

static std::vector<uint8_t> mk_tcp(std::array<uint8_t, 4> sip, std::array<uint8_t, 4> dip,
                                   uint16_t sp, uint16_t dp, uint8_t fl, uint16_t win,
                                   const std::vector<uint8_t>& pay) {
    std::vector<uint8_t> f(54 + pay.size(), 0);
    wr_be16(f, 12, 0x0800);
    f[14] = 0x45; wr_be16(f, 16, static_cast<uint16_t>(40 + pay.size()));
    f[22] = 64; f[23] = 6;
    std::memcpy(&f[26], sip.data(), 4); std::memcpy(&f[30], dip.data(), 4);
    wr_be16(f, 34, sp); wr_be16(f, 36, dp);
    f[46] = 0x50; f[47] = fl; wr_be16(f, 48, win);
    if (!pay.empty()) std::memcpy(&f[54], pay.data(), pay.size());
    return f;
}

static std::vector<uint8_t> mk_udp(std::array<uint8_t, 4> sip, std::array<uint8_t, 4> dip,
                                   uint16_t sp, uint16_t dp, const std::vector<uint8_t>& pay) {
    std::vector<uint8_t> f(42 + pay.size(), 0);
    wr_be16(f, 12, 0x0800);
    f[14] = 0x45; wr_be16(f, 16, static_cast<uint16_t>(28 + pay.size()));
    f[22] = 64; f[23] = 17;
    std::memcpy(&f[26], sip.data(), 4); std::memcpy(&f[30], dip.data(), 4);
    wr_be16(f, 34, sp); wr_be16(f, 36, dp); wr_be16(f, 38, static_cast<uint16_t>(8 + pay.size()));
    if (!pay.empty()) std::memcpy(&f[42], pay.data(), pay.size());
    return f;
}

static std::vector<uint8_t> mk_dns(const std::string& domain, uint16_t qtype, bool resp) {
    std::vector<uint8_t> p(12, 0);
    p[0] = 0xab; p[1] = 0xcd; p[2] = resp ? 0x81 : 0x01; p[5] = 1;
    if (resp) p[7] = 1;
    size_t s = 0;
    while (s < domain.size()) {
        size_t d = domain.find('.', s); if (d == std::string::npos) d = domain.size();
        size_t l = std::min<size_t>(63, d - s);
        p.push_back(static_cast<uint8_t>(l));
        for (size_t i = 0; i < l; ++i) p.push_back(static_cast<uint8_t>(domain[s + i]));
        s = d + 1;
    }
    p.push_back(0);
    p.push_back(static_cast<uint8_t>(qtype >> 8)); p.push_back(static_cast<uint8_t>(qtype & 0xFF));
    p.push_back(0); p.push_back(1);
    if (resp) for (int i = 0; i < 16; ++i) p.push_back(static_cast<uint8_t>(i));
    return p;
}

int main() {
    std::cout << "=============================================================================\n"
              << "  tt-neuro-netsec — Adversarial Red-Team & Evasion Probe Suite\n"
              << "=============================================================================\n";

    // Train clean baseline ensemble on benign traffic
    SyntheticTrafficGenerator g_tr(2026);
    auto tr_flows = SyntheticTrafficGenerator::packets_to_flows(g_tr.generate_dataset(600, 0, false));
    NeuroEnsembleEngine eng;
    eng.train_on_benign(tr_flows, 40, 2026, false);

    // ------------------------------------------------------------------------
    // Probe 1: 10-Class Confusion Matrix on Standard Benchmark
    // ------------------------------------------------------------------------
    {
        SyntheticTrafficGenerator g_te(2026 + 7777);
        auto te_flows = SyntheticTrafficGenerator::packets_to_flows(g_te.generate_dataset(600, 40, true));
        auto verdicts = eng.evaluate_batch_cpu(te_flows);
        auto m = compute_eval_metrics(verdicts);
        std::cout << "\n[Probe 1] Standard 10-Class Benchmark: Prec=" << std::fixed << std::setprecision(4)
                  << m.precision << " Rec=" << m.recall << " F1=" << m.f1 << " FPR=" << m.fpr << "\n";
        uint32_t fam_ok = 0, fam_tot = 0;
        for (int c = 1; c < static_cast<int>(AttackClass::Count); ++c) {
            std::array<uint32_t, static_cast<size_t>(AttackClass::Count)> conf{};
            uint32_t tot = 0;
            for (const auto& v : verdicts) {
                if (static_cast<int>(v.ground_truth) == c) {
                    ++tot; ++fam_tot;
                    ++conf[static_cast<size_t>(v.predicted_class)];
                    if (static_cast<int>(v.predicted_class) == c) ++fam_ok;
                }
            }
            std::cout << "   " << std::left << std::setw(20) << attack_class_name(static_cast<AttackClass>(c))
                      << " exact=" << std::right << std::setw(2) << conf[c] << "/" << tot;
            for (int p = 0; p < static_cast<int>(AttackClass::Count); ++p) {
                if (p != c && conf[p] > 0) {
                    std::cout << " | mis->" << attack_class_name(static_cast<AttackClass>(p)) << ":" << conf[p];
                }
            }
            std::cout << "\n";
        }
        std::cout << "   ==> Overall Family-ID Accuracy = " << std::setprecision(1)
                  << (100.0 * fam_ok / std::max(1u, fam_tot)) << "% (" << fam_ok << "/" << fam_tot << ")\n";
    }

    std::mt19937_64 rng(99999);
    auto rbytes = [&](size_t n) {
        std::vector<uint8_t> v(n);
        for (auto& b : v) b = static_cast<uint8_t>(rng() & 0xFF);
        return v;
    };

    // ------------------------------------------------------------------------
    // Probe 2: Jittered Polymorphic C2 Beacon (22% jitter + padded sizes + spoofed SNI)
    // ------------------------------------------------------------------------
    {
        std::vector<WirePacket> pkts;
        double base = 1797720000.0;
        std::uniform_real_distribution<double> jit(-0.22, 0.22);
        for (int f = 0; f < 40; ++f) {
            std::array<uint8_t, 4> vic = {10, 20, 2, static_cast<uint8_t>(10 + f)};
            std::array<uint8_t, 4> c2  = {203, 0, 113, static_cast<uint8_t>(20 + (f % 10))};
            uint16_t sp = static_cast<uint16_t>(50000 + f);
            double t = base + f * 0.1;
            pkts.push_back({t, AttackClass::C2Beaconing, mk_tcp(vic, c2, sp, 443, 0x02, 64240, {})});
            pkts.push_back({t + 0.015, AttackClass::C2Beaconing, mk_tcp(c2, vic, 443, sp, 0x12, 65160, {})});
            pkts.push_back({t + 0.025, AttackClass::C2Beaconing, mk_tcp(vic, c2, sp, 443, 0x10, 64240, {})});
            for (int k = 0; k < 14; ++k) {
                t += 2.5 * (1.0 + jit(rng)); // 22% jittered C2 beacon!
                pkts.push_back({t, AttackClass::C2Beaconing, mk_tcp(vic, c2, sp, 443, 0x18, 64240, rbytes(90 + (rng() % 90)))});
                t += 0.02;
                pkts.push_back({t, AttackClass::C2Beaconing, mk_tcp(c2, vic, 443, sp, 0x18, 65160, rbytes(80 + (rng() % 70)))});
            }
        }
        auto flows = SyntheticTrafficGenerator::packets_to_flows(pkts);
        auto v = eng.evaluate_batch_cpu(flows);
        uint32_t det = 0;
        for (const auto& x : v) if (x.is_anomaly) ++det;
        std::cout << "\n[Probe 2] Jittered Polymorphic C2 Beacon (22% jitter, no rare JA3): Detect="
                  << det << "/" << v.size() << " (" << std::setprecision(1) << (100.0 * det / v.size()) << "%)\n";
    }

    // ------------------------------------------------------------------------
    // Probe 3: Low-Rate Stealth DNS Tunnel (22-char hex, standard A query, no TXT/NULL)
    // ------------------------------------------------------------------------
    {
        std::vector<WirePacket> pkts;
        double base = 1797721000.0;
        static constexpr char HEX[] = "0123456789abcdef";
        for (int f = 0; f < 40; ++f) {
            std::array<uint8_t, 4> vic = {10, 20, 3, static_cast<uint8_t>(10 + f)};
            std::array<uint8_t, 4> dns = {10, 20, 0, 53};
            uint16_t sp = static_cast<uint16_t>(52000 + f);
            double t = base + f * 0.2;
            for (int k = 0; k < 10; ++k) {
                std::string sub(22, 'a');
                for (auto& c : sub) c = HEX[rng() % 16];
                std::string qn = sub + ".s" + std::to_string(k) + ".metrics-sync.net";
                pkts.push_back({t, AttackClass::DnsTunneling, mk_udp(vic, dns, sp, 53, mk_dns(qn, 1 /*A*/, false))});
                pkts.push_back({t + 0.015, AttackClass::DnsTunneling, mk_udp(dns, vic, 53, sp, mk_dns(qn, 1, true))});
                t += 0.25;
            }
        }
        auto flows = SyntheticTrafficGenerator::packets_to_flows(pkts);
        auto v = eng.evaluate_batch_cpu(flows);
        uint32_t det = 0;
        for (const auto& x : v) if (x.is_anomaly) ++det;
        std::cout << "[Probe 3] Stealth Low-Rate DNS Tunnel (22B hex, Type A only):      Detect="
                  << det << "/" << v.size() << " (" << (100.0 * det / v.size()) << "%)\n";
    }

    // ------------------------------------------------------------------------
    // Probe 4: Distributed Multi-Source Slow Port Scan (16 bot IPs x 5 ports -> 1 victim!)
    //          Each bot IP only hits 5 ports with clean bare SYN (no Xmas/Null!)
    // ------------------------------------------------------------------------
    {
        std::vector<WirePacket> pkts;
        double t = 1797722000.0;
        std::array<uint8_t, 4> victim = {10, 20, 1, 99};
        for (int bot = 0; bot < 16; ++bot) {
            std::array<uint8_t, 4> src = {198, 51, 101, static_cast<uint8_t>(10 + bot)};
            for (int p = 0; p < 5; ++p) {
                uint16_t dp = static_cast<uint16_t>(1000 + bot * 5 + p);
                uint16_t sp = static_cast<uint16_t>(55000 + bot * 10 + p);
                pkts.push_back({t, AttackClass::StealthPortScan, mk_tcp(src, victim, sp, dp, 0x02 /*SYN*/, 64240, {})});
                pkts.push_back({t + 0.004, AttackClass::StealthPortScan, mk_tcp(victim, src, dp, sp, 0x14 /*RST+ACK*/, 0, {})});
                t += 0.05;
            }
        }
        auto flows = SyntheticTrafficGenerator::packets_to_flows(pkts);
        auto v = eng.evaluate_batch_cpu(flows);
        uint32_t det = 0;
        for (const auto& x : v) if (x.is_anomaly) ++det;
        std::cout << "[Probe 4] Distributed 16-Bot Bare-SYN Port Scan (5 ports/bot):     Detect="
                  << det << "/" << v.size() << " (" << (100.0 * det / v.size()) << "%)\n";
    }

    // ------------------------------------------------------------------------
    // Probe 5: Benign Heavy-Burst False-Positive Storm (4K video / CDN / large TLS download)
    // ------------------------------------------------------------------------
    {
        std::vector<WirePacket> pkts;
        double t = 1797723000.0;
        for (int f = 0; f < 100; ++f) {
            std::array<uint8_t, 4> cli = {10, 20, 4, static_cast<uint8_t>(10 + (f % 200))};
            std::array<uint8_t, 4> cdn = {104, 18, 22, static_cast<uint8_t>(1 + (f % 20))};
            uint16_t sp = static_cast<uint16_t>(50000 + f);
            pkts.push_back({t, AttackClass::Benign, mk_tcp(cli, cdn, sp, 443, 0x02, 64240, {})});
            pkts.push_back({t + 0.008, AttackClass::Benign, mk_tcp(cdn, cli, 443, sp, 0x12, 65160, {})});
            pkts.push_back({t + 0.012, AttackClass::Benign, mk_tcp(cli, cdn, sp, 443, 0x10, 64240, {})});
            for (int k = 0; k < 40; ++k) { // Heavy 55KB burst download!
                t += 0.002;
                pkts.push_back({t, AttackClass::Benign, mk_tcp(cdn, cli, 443, sp, 0x18, 65160, rbytes(1400))});
                if (k % 3 == 0) {
                    pkts.push_back({t + 0.001, AttackClass::Benign, mk_tcp(cli, cdn, sp, 443, 0x10, 64240, {})});
                }
            }
            pkts.push_back({t + 0.01, AttackClass::Benign, mk_tcp(cli, cdn, sp, 443, 0x11, 64240, {})});
            t += 0.05;
        }
        auto flows = SyntheticTrafficGenerator::packets_to_flows(pkts);
        auto v = eng.evaluate_batch_cpu(flows);
        uint32_t fp = 0;
        for (const auto& x : v) if (x.is_anomaly) ++fp;
        std::cout << "[Probe 5] Benign Heavy 4K/CDN Download Burst Stress (100 flows):   FalsePos="
                  << fp << "/" << v.size() << " (FPR=" << (100.0 * fp / v.size()) << "%)\n";
    }

    // ------------------------------------------------------------------------
    // Probe 6: Sub-Threshold Slow-Drift Poisoning Attack (13% alert stream)
    // ------------------------------------------------------------------------
    {
        BoundedHomeostasis bh(0.52f);
        float init_th = bh.threshold();
        for (int step = 0; step < 100; ++step) bh.observe_batch(0.13f); // Just below 15% cap!
        float drifted_th = bh.threshold();
        std::cout << "[Probe 6] Sub-Threshold Slow-Drift Poisoning (13% x 100 batches):  theta "
                  << std::setprecision(4) << init_th << " -> " << drifted_th
                  << " (drift=" << std::showpos << (drifted_th - init_th) << std::noshowpos
                  << ", frozen=" << (bh.is_frozen() ? "YES" : "NO") << ")\n";
    }

    // ------------------------------------------------------------------------
    // Probe 7: Adversarial Guard-Bypass Attempt (Tiny-Packet Inbound Covert Channel
    //          on Port 443 with clean SYN+ACK+FIN trying to exploit CDN burst guard!)
    // ------------------------------------------------------------------------
    {
        std::vector<WirePacket> pkts;
        double t = 1797724000.0;
        for (int f = 0; f < 40; ++f) {
            std::array<uint8_t, 4> cli = {10, 20, 5, static_cast<uint8_t>(10 + f)};
            std::array<uint8_t, 4> c2  = {198, 51, 100, static_cast<uint8_t>(200 + (f % 20))};
            uint16_t sp = static_cast<uint16_t>(53000 + f);
            pkts.push_back({t, AttackClass::AdversarialMimic, mk_tcp(cli, c2, sp, 443, 0x02, 64240, {})});
            pkts.push_back({t + 0.01, AttackClass::AdversarialMimic, mk_tcp(c2, cli, 443, sp, 0x12, 65160, {})});
            pkts.push_back({t + 0.02, AttackClass::AdversarialMimic, mk_tcp(cli, c2, sp, 443, 0x10, 64240, {})});
            // Smuggle 20 tiny inbound encrypted commands (96B each) with clean FIN close!
            for (int k = 0; k < 20; ++k) {
                t += 0.08 + (rng() % 40) * 0.001;
                pkts.push_back({t, AttackClass::AdversarialMimic, mk_tcp(c2, cli, 443, sp, 0x18, 65160, rbytes(96))});
                if (k % 2 == 0) pkts.push_back({t + 0.003, AttackClass::AdversarialMimic, mk_tcp(cli, c2, sp, 443, 0x10, 64240, {})});
            }
            pkts.push_back({t + 0.02, AttackClass::AdversarialMimic, mk_tcp(cli, c2, sp, 443, 0x11, 64240, {})});
            t += 0.1;
        }
        auto flows = SyntheticTrafficGenerator::packets_to_flows(pkts);
        auto v = eng.evaluate_batch_cpu(flows);
        uint32_t det = 0;
        for (const auto& x : v) if (x.is_anomaly) ++det;
        std::cout << "[Probe 7] Guard-Bypass Tiny-Pkt Inbound 443 Covert Channel:        Detect="
                  << det << "/" << v.size() << " (" << (100.0 * det / v.size()) << "%)\n";
    }

    // ------------------------------------------------------------------------
    // Probe 8: Native IPv6 + 802.1Q VLAN Cyber Attacks (IPv6 SYN Flood & ICMPv6 Covert)
    // ------------------------------------------------------------------------
    {
        auto mk_vlan_ipv6 = [&](uint8_t next_hdr, uint16_t sp, uint16_t dp, uint8_t tcp_fl,
                                const std::vector<uint8_t>& pay, uint8_t flow_idx) {
            size_t l4_sz = (next_hdr == 6) ? 20 : 8;
            std::vector<uint8_t> f(14 + 4 + 40 + l4_sz + pay.size(), 0);
            wr_be16(f, 12, 0x8100); // 802.1Q VLAN
            wr_be16(f, 14, 100);    // VLAN 100
            wr_be16(f, 16, 0x86DD); // IPv6
            f[18] = 0x60;           // Version 6
            wr_be16(f, 22, static_cast<uint16_t>(l4_sz + pay.size()));
            f[24] = next_hdr;
            f[25] = 64;
            // src = 2001:db8::flow_idx, dst = fd00::1
            f[26] = 0x20; f[27] = 0x01; f[28] = 0x0d; f[29] = 0xb8; f[41] = flow_idx;
            f[42] = 0xfd; f[57] = 0x01;
            size_t o = 58;
            if (next_hdr == 6) {
                wr_be16(f, o, sp); wr_be16(f, o + 2, dp);
                f[o + 12] = 0x50; f[o + 13] = tcp_fl; wr_be16(f, o + 14, 1024);
            } else {
                f[o] = 128; f[o + 1] = 0; // ICMPv6 Echo Request
            }
            if (!pay.empty()) std::memcpy(&f[o + l4_sz], pay.data(), pay.size());
            return f;
        };

        std::vector<WirePacket> pkts;
        double t = 1797725000.0;
        for (uint8_t i = 1; i <= 20; ++i) {
            // 20 IPv6 VLAN SYN Flood flows
            for (int k = 0; k < 20; ++k) {
                pkts.push_back({t, AttackClass::SynFlood, mk_vlan_ipv6(6, 51000 + i, 443, 0x02, {}, i)});
                t += 0.0005;
            }
            // 20 IPv6 VLAN ICMPv6 Covert Tunnel flows (800B encrypted payloads)
            for (int k = 0; k < 10; ++k) {
                pkts.push_back({t, AttackClass::IcmpCovertTunnel, mk_vlan_ipv6(58, 0, 0, 0, rbytes(800), static_cast<uint8_t>(100 + i))});
                t += 0.03;
            }
        }
        auto flows = SyntheticTrafficGenerator::packets_to_flows(pkts);
        auto v = eng.evaluate_batch_cpu(flows);
        uint32_t det = 0;
        for (const auto& x : v) if (x.is_anomaly) ++det;
        std::cout << "[Probe 8] Native IPv6 + 802.1Q VLAN Attacks (SYN6 + ICMPv6):       Detect="
                  << det << "/" << v.size() << " (" << (100.0 * det / v.size()) << "%)\n";
    }

    // ------------------------------------------------------------------------
    // Probe 9: Han et al. (NDSS 2021) Functional Traffic-Space Evasion Attack
    //          Random packet padding (+40..220B) + +/-25% IAT jitter on C2 & Exfil
    // ------------------------------------------------------------------------
    {
        std::vector<WirePacket> pkts;
        double t = 1797726000.0;
        for (int f = 0; f < 40; ++f) {
            std::array<uint8_t, 4> cli = {10, 20, 6, static_cast<uint8_t>(10 + f)};
            std::array<uint8_t, 4> c2  = {203, 0, 113, static_cast<uint8_t>(50 + (f % 30))};
            uint16_t sp = static_cast<uint16_t>(54000 + f);
            pkts.push_back({t, AttackClass::C2Beaconing, mk_tcp(cli, c2, sp, 443, 0x02, 64240, {})});
            pkts.push_back({t + 0.01, AttackClass::C2Beaconing, mk_tcp(c2, cli, 443, sp, 0x12, 65160, {})});
            pkts.push_back({t + 0.02, AttackClass::C2Beaconing, mk_tcp(cli, c2, sp, 443, 0x10, 64240, {})});
            // Mutate payload lengths (+40..220B random padding) & +/-25% IAT jitter!
            for (int k = 0; k < 18; ++k) {
                double base_iat = 0.85;
                double jit = ((static_cast<int>(rng() % 500) - 250) / 1000.0) * base_iat; // +/-25%
                t += std::max(0.05, base_iat + jit);
                size_t pad_up = 110 + (rng() % 180);
                size_t pad_dn = 90 + (rng() % 160);
                pkts.push_back({t, AttackClass::C2Beaconing, mk_tcp(cli, c2, sp, 443, 0x18, 64240, rbytes(pad_up))});
                pkts.push_back({t + 0.015, AttackClass::C2Beaconing, mk_tcp(c2, cli, 443, sp, 0x18, 65160, rbytes(pad_dn))});
            }
            t += 0.2;
        }
        auto flows = SyntheticTrafficGenerator::packets_to_flows(pkts);
        auto v = eng.evaluate_batch_cpu(flows);
        uint32_t det = 0;
        for (const auto& x : v) if (x.is_anomaly) ++det;
        std::cout << "[Probe 9] NDSS'21 Traffic-Space Pad(+40..220B)+Jitter(+/-25%):     Detect="
                  << det << "/" << v.size() << " (" << (100.0 * det / v.size()) << "%)\n";
    }

    // ------------------------------------------------------------------------
    // Probe 10: TRANSCENDENT Conformal ICE Calibration + DeepAID Counterfactuals
    //           + Elastic Sketch Volumetric Elephant/Mice Flood Isolation
    // ------------------------------------------------------------------------
    {
        SyntheticTrafficGenerator g_te(2026);
        auto mixed = SyntheticTrafficGenerator::packets_to_flows(g_te.generate_dataset(200, 15, true));
        auto mv = eng.evaluate_batch_cpu(mixed);
        std::vector<float> p_ben, p_atk;
        uint32_t valid_deepaid = 0;
        for (const auto& x : mv) {
            if (x.ground_truth == AttackClass::Benign) p_ben.push_back(x.conformal_p_val);
            else p_atk.push_back(x.conformal_p_val);
            if (std::isfinite(x.top_feature_delta[0]) && std::abs(x.top_feature_delta[0]) > 0.01f &&
                x.deepaid_ref_proto < 16) {
                ++valid_deepaid;
            }
        }
        std::sort(p_ben.begin(), p_ben.end());
        std::sort(p_atk.begin(), p_atk.end());
        float med_ben = p_ben.empty() ? 0.0f : p_ben[p_ben.size() / 2];
        float med_atk = p_atk.empty() ? 1.0f : p_atk[p_atk.size() / 2];

        // Stress-test Elastic Sketch with 4 heavy elephants (2,000 pkts each) + 1,000 spoofed mice (10 pkts each)
        ElasticSketch sk;
        for (uint64_t m = 1; m <= 1000; ++m) {
            for (int c = 0; c < 10; ++c) sk.insert(0xABC00000ULL + m);
        }
        for (uint64_t e = 1; e <= 4; ++e) {
            for (int c = 0; c < 2000; ++c) sk.insert(0xE1E00000ULL + e);
        }
        uint32_t min_el = 0xFFFFFFFFu;
        for (uint64_t e = 1; e <= 4; ++e) min_el = std::min(min_el, sk.query(0xE1E00000ULL + e));
        auto sks = sk.stats();

        std::cout << "[Probe 10] ICE Conformal + DeepAID + ElasticSketch Flood Stress:   "
                  << "med_p(ben)=" << std::setprecision(3) << med_ben
                  << " med_p(atk)=" << med_atk
                  << " DeepAID=" << valid_deepaid << "/" << mv.size()
                  << " ElephantMin=" << min_el << "/2000 (evict=" << sks.ostracisms << ")\n";
    }

    return 0;
}
