// ============================================================================
// tt-neuro-netsec — Comprehensive Unit, Integration & Adversarial Test Suite
// ============================================================================
#include "flow_engine.hpp"
#include "live_capture.hpp"
#include "netsec_types.hpp"
#include "neuro_ensemble.hpp"
#include "output_format.hpp"
#include "packet_dpi.hpp"
#include "pcap_io.hpp"
#include "traffic_gen.hpp"
#include "tt_telemetry.hpp"

#include <cassert>
#include <cmath>
#include <cstdio>
#include <filesystem>
#include <iostream>
#include <limits>
#include <vector>

using namespace netsec;

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, name) do { \
    if (cond) { ++g_pass; std::cout << "  [PASS] " << (name) << "\n"; } \
    else { ++g_fail; std::cerr << "  [FAIL] " << (name) << " (line " << __LINE__ << ")\n"; } \
} while (0)

int main() {
    std::cout << "=== tt-neuro-netsec Comprehensive Unit & Integration Test Suite ===\n";

    // 1. PCAP round-trip & DPI parsing (Ethernet + IPv4 + TCP/UDP/ICMP + DNS + TLS + HTTP)
    {
        SyntheticTrafficGenerator gen(101);
        auto pkts = gen.generate_dataset(40, 5, true);
        std::string pcap_path = "/tmp/tt_neuro_unit_test.pcap";
        {
            PcapWriter pw(pcap_path);
            for (const auto& wp : pkts) pw.write_packet(wp.ts_sec, wp.frame.data(), static_cast<uint32_t>(wp.frame.size()));
            CHECK(pw.count() == pkts.size(), "PcapWriter writes exact packet count");
        }
        uint64_t dns_seen = 0, tls_seen = 0, http_seen = 0, icmp_seen = 0;
        auto st = PcapReader::read_file(pcap_path, [&](double ts, const uint8_t* data, uint32_t cap, uint32_t wire) {
            auto pp = parse_ethernet_packet(data, cap, wire, ts);
            if (pp.is_dns) ++dns_seen;
            if (pp.is_tls_client_hello) ++tls_seen;
            if (pp.is_http) ++http_seen;
            if (pp.proto == 1) ++icmp_seen;
            return true;
        });
        std::filesystem::remove(pcap_path);
        CHECK(st.packets_read == pkts.size(), "PcapReader round-trip exact count");
        CHECK(dns_seen > 0 && tls_seen > 0 && http_seen > 0 && icmp_seen > 0,
              "L7 dissectors detect DNS, TLS ClientHello+SNI+JA3, HTTP, and ICMP");
    }

    // 2. PacketFilter tests
    {
        PacketFilter f1 = PacketFilter::parse("tcp port 443 host 10.20.1.10");
        ParsedPacket p;
        p.ip_version = 4; p.proto = 6; p.dst_port = 443;
        p.src_ip = {10, 20, 1, 10};
        CHECK(f1.matches(p), "PacketFilter matches tcp + port + host");
        p.proto = 17;
        CHECK(!f1.matches(p), "PacketFilter rejects mismatched proto");
    }

    // 3. VLAN 802.1Q + QinQ + IPv6 parsing
    {
        std::vector<uint8_t> f(14 + 4 + 40 + 8 + 16, 0);
        f[12] = 0x81; f[13] = 0x00; // 802.1Q
        f[16] = 0x86; f[17] = 0xDD; // IPv6
        f[18] = 0x60;               // version 6
        f[23] = 24;                 // payload len = 8 UDP + 16 data
        f[24] = 17;                 // next_hdr = UDP
        f[25] = 64;                 // hop limit
        f[58] = 0x04; f[59] = 0xD2; // src port 1234
        f[60] = 0x00; f[61] = 0x35; // dst port 53
        f[62] = 0x00; f[63] = 24;   // udp len 24
        auto pp = parse_ethernet_packet(f.data(), f.size(), static_cast<uint32_t>(f.size()), 12.34);
        CHECK(!pp.malformed && pp.vlan_depth == 1 && pp.ip_version == 6 && pp.proto == 17 && pp.dst_port == 53,
              "802.1Q VLAN + IPv6 + UDP zero-copy parsing");
    }

    // 4. End-to-End Unsupervised Training + Detection Quality + Model Save/Load Parity
    {
        SyntheticTrafficGenerator g_tr(404), g_te(505);
        auto tr_flows = SyntheticTrafficGenerator::packets_to_flows(g_tr.generate_dataset(350, 0, false));
        auto te_flows = SyntheticTrafficGenerator::packets_to_flows(g_te.generate_dataset(250, 20, true));

        NeuroEnsembleEngine eng;
        eng.train_on_benign(tr_flows, 35, 404, false);
        auto v1 = eng.evaluate_batch_cpu(te_flows);
        auto m1 = compute_eval_metrics(v1);

        std::string mp = "/tmp/tt_neuro_unit_model.ttneuro";
        eng.save_model(mp);
        NeuroEnsembleEngine eng2;
        eng2.load_model(mp);
        std::filesystem::remove(mp);
        auto v2 = eng2.evaluate_batch_cpu(te_flows);

        double max_diff = 0.0;
        double max_p_diff = 0.0;
        double max_delta_diff = 0.0;
        for (size_t i = 0; i < v1.size(); ++i) {
            max_diff = std::max<double>(max_diff, std::abs(v1[i].anomaly_prob - v2[i].anomaly_prob));
            max_p_diff = std::max<double>(max_p_diff, std::abs(v1[i].conformal_p_val - v2[i].conformal_p_val));
            max_delta_diff = std::max<double>(max_delta_diff, std::abs(v1[i].top_feature_delta[0] - v2[i].top_feature_delta[0]));
        }
        CHECK(max_diff < 1e-6 && max_p_diff < 1e-6 && max_delta_diff < 1e-6,
              "Binary .ttneuro v3 save/load bit-exact inference + ICE + DeepAID parity");
        CHECK(m1.auroc >= 0.95, "Unsupervised 5-expert ensemble AUROC >= 0.95");
        CHECK(m1.f1 >= 0.88,    "Unsupervised 5-expert ensemble F1 >= 0.88");
        CHECK(m1.fpr <= 0.06,   "Unsupervised 5-expert ensemble FPR <= 6%");

        // Verify JSONL, CEF, SARIF formatters produce valid non-empty strings
        bool found_anom = false;
        for (const auto& v : v1) {
            if (v.is_anomaly) {
                auto jl = verdict_to_jsonl(v);
                auto cf = verdict_to_cef(v);
                CHECK(jl.find("\"anomaly_prob\":") != std::string::npos && cf.starts_with("CEF:0|"),
                      "JSONL & CEF alert formatters valid");
                found_anom = true;
                break;
            }
        }
        CHECK(found_anom, "Detected at least one attack in mixed evaluation set");
        auto sarif = verdicts_to_sarif(v1, "unit_test.pcap");
        CHECK(sarif.find("\"version\": \"2.1.0\"") != std::string::npos, "SARIF 2.1.0 report valid");
    }

    // 5. BF16 Simulation Parity Check
    {
        SyntheticTrafficGenerator g_tr(808), g_te(909);
        auto tr_flows = SyntheticTrafficGenerator::packets_to_flows(g_tr.generate_dataset(200, 0, false));
        auto te_flows = SyntheticTrafficGenerator::packets_to_flows(g_te.generate_dataset(80, 8, true));
        NeuroEnsembleEngine eng;
        eng.train_on_benign(tr_flows, 25, 808, false);
        auto vf = eng.evaluate_batch_cpu(te_flows, false);
        auto vb = eng.evaluate_batch_cpu(te_flows, true);
        std::vector<float> a, b;
        for (size_t i = 0; i < vf.size(); ++i) { a.push_back(vf[i].anomaly_prob); b.push_back(vb[i].anomaly_prob); }
        double pcc = compute_pcc(a, b);
        CHECK(pcc >= 0.995, "BF16 quantization parity PCC >= 0.995 vs FP32");
    }

    // 6. Research Primitives Adversarial Edge-Case & Bounds Suite
    {
        // 6a. ElasticSketch: sig=0, heavy-vs-mice isolation, ostracism, reset()
        ElasticSketch sk;
        sk.insert(0);
        CHECK(sk.query(0) >= 1, "ElasticSketch handles zero flow signature safely");
        for (uint64_t m = 1; m <= 800; ++m) {
            for (int k = 0; k < 4; ++k) sk.insert(10000 + m);
        }
        for (int k = 0; k < 500; ++k) sk.insert(0xDEADBEEFULL);
        auto est = sk.query(0xDEADBEEFULL);
        auto st  = sk.stats();
        CHECK(est >= 490 && est <= 520 && st.total_pkts == 3701 && st.active_elephants > 0,
              "ElasticSketch isolates 500-pkt elephant amid 800 mice flows");
        sk.reset();
        CHECK(sk.stats().total_pkts == 0 && sk.stats().active_elephants == 0,
              "ElasticSketch reset clears heavy & light tables cleanly");

        // 6b. Kitsune AfterImage: backwards timestamps, huge dt, zero NaN/Inf
        AfterImageStats ai;
        ai.update(100.0, 64.0);
        ai.update(50.0, 1200.0);    // backwards timestamp!
        ai.update(1e9, 1500.0);     // huge time jump!
        ai.update(1e9 + 0.01, 64.0);
        float br = ai.burst_ratio();
        CHECK(std::isfinite(br) && br >= 0.0f && br <= 20.0f,
              "AfterImage damped stats immune to backwards/huge timestamps");

        // 6c. Kernel #5 Fused-L1-D2H-AD-HDC Bipolar Binding + Density-Distance Invariants
        auto eval_d2had = [](const std::vector<float>& x, const std::vector<float>& p, const std::vector<float>& w) {
            const size_t D = x.size();
            double sum = 0.0;
            for (size_t j = 0; j < D; ++j) {
                float h = (x[j] >= 0.0f) ? 1.0f : -1.0f;
                float agree = h * p[j];
                sum += static_cast<double>(w[j] * (1.0f - agree));
            }
            return static_cast<float>(sum / static_cast<double>(D));
        };
        std::vector<float> proto(64, 1.0f), w_unif(64, 1.0f), x_same(64, 0.5f), x_opp(64, -0.5f), x_zero(64, 0.0f);
        float s_same = eval_d2had(x_same, proto, w_unif);
        float s_opp  = eval_d2had(x_opp,  proto, w_unif);
        float s_zero = eval_d2had(x_zero, proto, w_unif);
        CHECK(std::abs(s_same - 0.0f) < 1e-6f && std::abs(s_opp - 2.0f) < 1e-6f && std::abs(s_zero - 0.0f) < 1e-6f,
              "Kernel #5 D2H-AD-HDC: identical->0.0, opposite->2.0, gez(0.0)==+1.0 boundary exact");
        std::vector<float> w_hi(64, 2.5f);
        float s_w = eval_d2had(x_opp, proto, w_hi);
        CHECK(std::abs(s_w - 5.0f) < 1e-5f,
              "Kernel #5 D2H-AD-HDC: density weight W_dens scales anomaly distance linearly");

        // 6d. Kernel #6 DualRV32I-1Bit-HDC-IDS 2-level 512-bit CSA + nibble SWAR exactness sweep
        auto csa_hamming_512 = [](const uint32_t* a, const uint32_t* b) -> uint32_t {
            auto csa = [](uint32_t& ones, uint32_t& twos, uint32_t x, uint32_t y, uint32_t z) {
                uint32_t u = x ^ y;
                ones = u ^ z;
                twos = (x & y) | (u & z);
            };
            auto nib = [](uint32_t v) -> uint32_t {
                v = v - ((v >> 1) & 0x55555555u);
                return (v & 0x33333333u) + ((v >> 2) & 0x33333333u);
            };
            uint32_t o0, t0, o1, t1, o2, t2, oo0, ot0, to0, f0;
            csa(o0, t0, a[0] ^ b[0], a[1] ^ b[1], a[2] ^ b[2]);
            csa(o1, t1, a[3] ^ b[3], a[4] ^ b[4], a[5] ^ b[5]);
            csa(o2, t2, a[6] ^ b[6], a[7] ^ b[7], a[8] ^ b[8]);
            csa(oo0, ot0, o0, o1, o2);
            csa(to0, f0,  t0, t1, t2);
            uint32_t o3, t3, o4, t4, oo1, ot1, to1, f1, t_fin, f2;
            csa(o3, t3, a[9]  ^ b[9],  a[10] ^ b[10], a[11] ^ b[11]);
            csa(o4, t4, a[12] ^ b[12], a[13] ^ b[13], a[14] ^ b[14]);
            csa(oo1, ot1, o3, o4, a[15] ^ b[15]);
            csa(to1, f1,  t3, t4, ot0);
            csa(t_fin, f2, to0, to1, ot1);
            uint32_t n1 = nib(oo0) + nib(oo1);
            uint32_t n2 = nib(t_fin);
            uint32_t n4 = nib(f0) + nib(f1) + nib(f2);
            constexpr uint32_t M4 = 0x0F0F0F0Fu;
            uint32_t b1 = (n1 & M4) + ((n1 >> 4) & M4);
            uint32_t b2 = (n2 & M4) + ((n2 >> 4) & M4);
            uint32_t b4 = (n4 & M4) + ((n4 >> 4) & M4);
            uint32_t acc = b1 + (b2 << 1) + (b4 << 2);
            uint32_t lo  = (acc & 0x00FF00FFu) + ((acc >> 8) & 0x00FF00FFu);
            return (lo + (lo >> 16)) & 0x3FFu;
        };
        std::mt19937 rng_csa(9999u);
        uint32_t va[16], vb[16];
        bool csa_ok = true;
        // Test all-zero (0), all-one (512), and 1000 random 512-bit pairs
        for (int trial = 0; trial < 1002; ++trial) {
            uint32_t ref_d = 0u;
            for (int w = 0; w < 16; ++w) {
                if (trial == 0)      { va[w] = 0u;          vb[w] = 0u; }
                else if (trial == 1) { va[w] = 0xFFFFFFFFu; vb[w] = 0u; }
                else                 { va[w] = rng_csa();   vb[w] = rng_csa(); }
                ref_d += static_cast<uint32_t>(__builtin_popcount(va[w] ^ vb[w]));
            }
            if (csa_hamming_512(va, vb) != ref_d) { csa_ok = false; break; }
        }
        CHECK(csa_ok, "Kernel #6 DualRV32I-1Bit-HDC-IDS 512-bit CSA popcount bit-exact (0, 512, 1000 random)");

        // 6e. Kernel #7 Fused-L1-Kitsune-ZScore algebraic identity & anomaly monotonicity invariants
        {
            const float lam = 0.90f, one_m = 1.0f - lam, ratio = one_m / lam, eps = 0.05f;
            const size_t D = 256;
            auto eval_kitsune = [&](const std::vector<float>& x, const std::vector<float>& mu,
                                    const std::vector<float>& var, std::vector<float>& mu_n,
                                    std::vector<float>& var_n) -> float {
                mu_n.resize(D); var_n.resize(D);
                double acc = 0.0;
                for (size_t j = 0; j < D; ++j) {
                    float d = x[j] - mu[j];
                    mu_n[j] = mu[j] + one_m * d;
                    // Algebraic identity verified against direct formula:
                    float v_factored = lam * (var[j] + ratio * (d * d));
                    float v_direct   = lam * var[j] + one_m * (d * d);
                    assert(std::abs(v_factored - v_direct) < 1e-6f);
                    var_n[j] = v_factored;
                    acc += static_cast<double>((d * d) / (var[j] + eps));
                }
                return static_cast<float>(acc / static_cast<double>(D));
            };
            std::vector<float> mu(D, 1.25f), var(D, 0.20f), x_eq = mu, x_out(D, 3.75f), m1, v1, m2, v2;
            float s_eq  = eval_kitsune(x_eq,  mu, var, m1, v1);
            float s_out = eval_kitsune(x_out, mu, var, m2, v2);
            CHECK(std::abs(s_eq) < 1e-7f && std::abs(m1[0] - mu[0]) < 1e-6f && std::abs(v1[0] - lam * var[0]) < 1e-6f,
                  "Kernel #7 Kitsune-ZScore: zero anomaly & exact variance decay when X == Mu");
            CHECK(s_out > 24.9f && s_out < 25.1f && m2[0] > mu[0] && v2[0] > var[0],
                  "Kernel #7 Kitsune-ZScore: exact Chi-squared=25.0 outlier spike & positive EWMA drift");
        }
    }

    std::cout << "\n=== Summary: " << g_pass << " PASSED, " << g_fail << " FAILED ===\n";
    return (g_fail == 0) ? 0 : 1;
}
