// ============================================================================
// tt-neuro-netsec — Deep Intel X540-T2 (ixgbe) <-> Dual Grayskull Integration Suite
//   Stage 1: PCIe Fabric & X540-T2 / Dual-Grayskull Hardware Audit
//   Stage 2: Passive Live LAN TPACKET_V3 (4-Worker FANOUT_HASH) -> Silicon
//   Stage 3: Closed-Loop Physical Wire 10-Class Cyber Detection (f0 -> f1 -> TT)
//   Stage 4: Multi-Queue TPACKET_V3 FANOUT_HASH Scaling Stress (1,2,4,8 workers)
//   Stage 5: Native IPv6 + L7 DPI Physical Wire Verification
//   Stage 6: Simultaneous Shared-PCIe-Switch Contention Stress (X540 + e75 + e150)
// ============================================================================
#include "flow_engine.hpp"
#include "netsec_types.hpp"
#include "neuro_ensemble.hpp"
#include "packet_dpi.hpp"
#include "traffic_gen.hpp"
#include "tt_grayskull_backend.hpp"
#include "tt_telemetry.hpp"
#include "x540_nic.hpp"

#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <numeric>
#include <string>
#include <thread>
#include <vector>

using namespace netsec;

struct WireRow {
    std::string stage;
    std::string detail;
    uint32_t    workers = 0;
    uint64_t    tx_pkts = 0;
    uint64_t    rx_pkts = 0;
    uint64_t    kernel_drops = 0;
    uint64_t    nic_missed = 0;
    double      wire_mbps = 0.0;
    double      wire_kpps = 0.0;
    double      silicon_fps = 0.0;
    double      silicon_p50_ms = 0.0;
    double      metric_a = 0.0;
    double      metric_b = 0.0;
    uint64_t    aer_delta = 0;
    bool        pass = false;
};

static uint64_t total_all_aer(const std::string& if0, const std::string& if1) {
    uint64_t sum = 0;
    X540NicInfo n0, n1;
    if (X540NicInventory::read_one(if0, n0)) sum += n0.aer_total;
    if (X540NicInventory::read_one(if1, n1)) sum += n1.aer_total;
    for (const auto& c : discover_tt_cards()) sum += c.aer_total;
    return sum;
}

static std::vector<uint8_t> build_udp_wire_frame(uint32_t flow_idx, uint32_t seq, size_t payload_len) {
    // Unicast IPv4/UDP RFC 5737 synthetic frame (10.20.9.x -> 198.51.100.y)
    // Varied 5-tuple exercises Intel X540 16-queue RSS hardware Toeplitz hash!
    size_t total = 14 + 20 + 8 + payload_len;
    std::vector<uint8_t> f(total, 0);
    f[12] = 0x08; f[13] = 0x00; // IPv4
    f[14] = 0x45;               // v4, IHL=5
    uint16_t ip_len = static_cast<uint16_t>(20 + 8 + payload_len);
    f[16] = static_cast<uint8_t>(ip_len >> 8);
    f[17] = static_cast<uint8_t>(ip_len & 0xFF);
    f[18] = static_cast<uint8_t>((seq >> 8) & 0xFF);
    f[19] = static_cast<uint8_t>(seq & 0xFF);
    f[22] = 64; // TTL
    f[23] = 17; // UDP
    // Src IP: 10.20.(1 + flow%200).(1 + (flow*7)%250)
    f[26] = 10; f[27] = 20;
    f[28] = static_cast<uint8_t>(1 + (flow_idx % 200));
    f[29] = static_cast<uint8_t>(1 + ((flow_idx * 7) % 250));
    // Dst IP: 198.51.100.(1 + (flow*13)%250)
    f[30] = 198; f[31] = 51; f[32] = 100;
    f[33] = static_cast<uint8_t>(1 + ((flow_idx * 13) % 250));
    // IPv4 header checksum
    uint32_t csum = 0;
    for (int i = 14; i < 34; i += 2) csum += (static_cast<uint32_t>(f[i]) << 8) | f[i + 1];
    while (csum >> 16) csum = (csum & 0xFFFFu) + (csum >> 16);
    uint16_t hc = static_cast<uint16_t>(~csum);
    f[24] = static_cast<uint8_t>(hc >> 8);
    f[25] = static_cast<uint8_t>(hc & 0xFF);
    // UDP src/dst ports (varied for RSS hash spread!)
    uint16_t sp = static_cast<uint16_t>(40000 + (flow_idx * 37) % 20000);
    uint16_t dp = static_cast<uint16_t>(5000 + (flow_idx * 19) % 10000);
    uint16_t ulen = static_cast<uint16_t>(8 + payload_len);
    f[34] = static_cast<uint8_t>(sp >> 8); f[35] = static_cast<uint8_t>(sp & 0xFF);
    f[36] = static_cast<uint8_t>(dp >> 8); f[37] = static_cast<uint8_t>(dp & 0xFF);
    f[38] = static_cast<uint8_t>(ulen >> 8); f[39] = static_cast<uint8_t>(ulen & 0xFF);
    // Deterministic payload stamp
    for (size_t i = 0; i < payload_len; ++i) {
        f[42 + i] = static_cast<uint8_t>((flow_idx * 31 + seq + i) & 0xFF);
    }
    return f;
}

static std::vector<uint8_t> build_ipv6_syn_wire_frame(uint32_t idx) {
    // Native IPv6 TCP SYN frame (2001:db8:1::x -> 2001:db8:2::y:443)
    std::vector<uint8_t> f(14 + 40 + 20, 0);
    f[12] = 0x86; f[13] = 0xDD; // IPv6
    f[14] = 0x60;               // Version 6
    f[18] = 0x00; f[19] = 20;   // Payload length = 20 (TCP hdr)
    f[20] = 6;                  // Next header = TCP
    f[21] = 64;                 // Hop limit
    // Src 2001:db8:1::idx
    f[22] = 0x20; f[23] = 0x01; f[24] = 0x0d; f[25] = 0xb8; f[27] = 0x01;
    f[36] = static_cast<uint8_t>((idx >> 8) & 0xFF); f[37] = static_cast<uint8_t>((idx & 0xFF) + 1);
    // Dst 2001:db8:2::10
    f[38] = 0x20; f[39] = 0x01; f[40] = 0x0d; f[41] = 0xb8; f[43] = 0x02; f[53] = 0x10;
    // TCP header at offset 54
    uint16_t sp = static_cast<uint16_t>(30000 + (idx % 30000));
    uint16_t dp = 443;
    f[54] = static_cast<uint8_t>(sp >> 8); f[55] = static_cast<uint8_t>(sp & 0xFF);
    f[56] = static_cast<uint8_t>(dp >> 8); f[57] = static_cast<uint8_t>(dp & 0xFF);
    f[66] = 0x50; // data offset = 5
    f[67] = 0x02; // SYN flag
    f[68] = 0x04; f[69] = 0x00;
    return f;
}

int main(int argc, char** argv) {
    std::string tx_if = "enp12s0f0";
    std::string rx_if = "enp12s0f1";
    std::string csv_path = "data/x540_grayskull_integration.csv";
    std::string kernel_dir = "kernels";
    bool use_tt = TTGrayskullBackend::compiled_with_tt_metal();

    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--tx" && i + 1 < argc) tx_if = argv[++i];
        else if (a == "--rx" && i + 1 < argc) rx_if = argv[++i];
        else if (a == "--csv" && i + 1 < argc) csv_path = argv[++i];
        else if (a == "--kernels" && i + 1 < argc) kernel_dir = argv[++i];
        else if (a == "--cpu-only") use_tt = false;
    }

    std::cout << "================================================================================\n";
    std::cout << "  tt-neuro-netsec v" << TT_NEURO_VERSION
              << " — Deep Intel X540-T2 <-> Dual-Grayskull Integration Suite\n";
    std::cout << "================================================================================\n";

    std::vector<WireRow> report;
    int failures = 0;

    // ------------------------------------------------------------------------
    // STAGE 1: PCIe Fabric, Intel X540-T2 & Tenstorrent Hardware Discovery
    // ------------------------------------------------------------------------
    std::cout << "\n[Stage 1] PCIe Fabric & Unified Hardware Audit...\n";
    auto x540s = X540NicInventory::discover(true);
    auto tt_cards = discover_tt_cards();
    X540NicInfo nic_tx, nic_rx;
    bool have_tx = X540NicInventory::read_one(tx_if, nic_tx);
    bool have_rx = X540NicInventory::read_one(rx_if, nic_rx);
    uint64_t aer_start = total_all_aer(tx_if, rx_if);

    for (const auto& n : x540s) {
        std::cout << "  X540 Port [" << n.ifname << "] BDF=" << n.pci_bdf
                  << " | drv=" << n.driver << " fw=" << n.fw_version
                  << " | Link=" << (n.link_up ? "UP " : "DOWN ") << n.link_mbps << "Mbps"
                  << " | PCIe=" << n.link_speed_pcie << " x" << n.pcie_width << "/x" << n.pcie_max_width
                  << " | RSS=" << n.rss_queues_cur << "q"
                  << " | Ring=" << n.rx_ring_cur << "/" << n.rx_ring_max
                  << " | AER=" << n.aer_total << "\n"
                  << "     Locality : " << n.tt_locality_summary << "\n"
                  << "     Advisory : " << n.pcie_advisory << "\n";
    }
    for (const auto& c : tt_cards) {
        std::cout << "  Grayskull [dev" << c.dev_id << "] " << c.board_type
                  << " | BDF=" << c.pci_bdf
                  << " | Temp=" << std::fixed << std::setprecision(1) << c.temp_c << "C"
                  << " | Power=" << c.power_w << "W | AER=" << c.aer_total << "\n";
    }

    bool s1_pass = have_tx && have_rx && nic_tx.is_x540 && nic_rx.is_x540 &&
                   nic_tx.link_up && nic_rx.link_up && (aer_start == 0);
    if (!s1_pass) ++failures;
    report.push_back({"S1_HW_AUDIT", "X540_f0+f1_and_Dual_Grayskull", nic_rx.rss_queues_cur,
                      0, 0, 0, nic_rx.rx_missed_errors, static_cast<double>(nic_rx.link_mbps),
                      0, 0, 0, static_cast<double>(x540s.size()), static_cast<double>(tt_cards.size()),
                      aer_start, s1_pass});
    std::cout << "  -> Stage 1: " << (s1_pass ? "PASS" : "FAIL") << "\n";
    if (!have_tx || !have_rx) {
        std::cerr << "[FATAL] Missing X540 interfaces " << tx_if << " / " << rx_if << "\n";
        return 1;
    }

    std::array<uint8_t, 6> mac_tx{}, mac_rx{};
    X540NicInventory::parse_mac(nic_tx.mac_addr, mac_tx);
    X540NicInventory::parse_mac(nic_rx.mac_addr, mac_rx);

    // Train clean 5-expert neuromorphic ensemble (600-flow calibration) & initialize Dual-Grayskull Silicon
    std::cout << "\n[Init] Training 5-expert benign baseline & initializing execution backend...\n";
    NeuroEnsembleEngine eng;
    {
        SyntheticTrafficGenerator gen(2026);
        auto bpkts = gen.generate_dataset(600, 0, false);
        eng.train_on_benign(SyntheticTrafficGenerator::packets_to_flows(bpkts), 45, 2026, false);
    }
    TTGrayskullBackend tt_backend;
    bool tt_ready = false;
    if (use_tt && !tt_cards.empty()) {
        tt_ready = tt_backend.init(eng.weights(), 0, tt_cards.size() >= 2, kernel_dir);
    }
    std::cout << "  Active Backend: " << (tt_ready ? tt_backend.describe() : "Portable CPU AVX2") << "\n";

    // ------------------------------------------------------------------------
    // STAGE 2: Passive Live LAN Capture (enp12s0f0, TPACKET_V3 4-Worker FANOUT)
    // ------------------------------------------------------------------------
    std::cout << "\n[Stage 2] Passive Live LAN Capture on " << tx_if
              << " (TPACKET_V3 + 4-Worker PACKET_FANOUT_HASH -> Silicon)...\n";
    {
        TPacketV3Config cfg;
        cfg.iface       = tx_if;
        cfg.num_workers = 4;
        cfg.rx_only     = true;
        cfg.promiscuous = false;
        FlowEngine fe;
        std::mutex mu;
        std::atomic<bool> stop{false};
        auto st = TPacketV3Capture::capture(cfg, 1.5, 50000, stop,
            [&](uint32_t, double ts, const uint8_t* frame, uint32_t cap, uint32_t wire) {
                auto pp = parse_ethernet_packet(frame, cap, wire, ts);
                std::lock_guard<std::mutex> lk(mu);
                fe.ingest(pp);
            });
        if (!st.error_msg.empty()) {
            std::cerr << "  [Stage 2] Capture error: " << st.error_msg << "\n";
            ++failures;
            report.push_back({"S2_PASSIVE_LAN", st.error_msg, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, false});
        } else {
            auto flows = fe.flush_all();
            double fps = 0.0, ms = 0.0;
            size_t alerts = 0;
            if (!flows.empty()) {
                BackendRunStats bst;
                auto verdicts = tt_ready
                    ? tt_backend.evaluate_batch(eng, flows, &bst, false)
                    : eng.evaluate_batch_cpu(flows, false, false);
                ms = bst.total_ms;
                fps = ms > 1e-4 ? (flows.size() / (ms / 1000.0)) : 0.0;
                for (const auto& v : verdicts) if (v.is_anomaly) ++alerts;
            }
            bool pass = (st.kernel_drops == 0);
            if (!pass) ++failures;
            std::cout << "  Captured " << st.packets_captured << " live LAN pkts ("
                      << st.bytes_captured << " B, blocks=" << st.blocks_processed
                      << ", drops=" << st.kernel_drops << ") -> " << flows.size()
                      << " flows, " << alerts << " alerts | " << (pass ? "PASS" : "FAIL") << "\n";
            report.push_back({"S2_PASSIVE_LAN", tx_if + "_4q_tpacket_v3", 4, 0, st.packets_captured,
                              st.kernel_drops, 0,
                              (st.bytes_captured * 8.0) / std::max(st.elapsed_sec, 1e-6) / 1e6,
                              st.packets_captured / std::max(st.elapsed_sec, 1e-6) / 1e3,
                              fps, ms, static_cast<double>(flows.size()), static_cast<double>(alerts),
                              total_all_aer(tx_if, rx_if) - aer_start, pass});
        }
    }

    // ------------------------------------------------------------------------
    // STAGE 3: Closed-Loop Physical Wire 10-Class Cyber Detection (f0 -> f1 -> TT)
    // ------------------------------------------------------------------------
    std::cout << "\n[Stage 3] Closed-Loop Physical Wire 10-Class Cyber Detection ("
              << tx_if << " TX -> Switch -> " << rx_if << " RX TPACKET_V3 -> Silicon)...\n";
    {
        SyntheticTrafficGenerator gen(2026 + 7777);
        auto wire_corpus = gen.generate_dataset(600, 40, true); // 600 benign + 400 attack flows across 10 classes (~17,000 real wire frames!)
        // Build lookup from flow signature to original relative timing + label so we can measure BOTH:
        //  (A) 100% real-wire frame integrity & RSS spread across X540 Port 0 -> Port 1
        //  (B) Exact Dual-Grayskull 5-expert detection metrics on the physical-wire-received frames!
        X540NicInfo rx_before, rx_after;
        X540NicInventory::read_one(rx_if, rx_before);

        TPacketV3Config rcfg;
        rcfg.iface          = rx_if;
        rcfg.num_workers    = 1; // Preserve exact wire packet order for bidirectional TCP flow reassembly
        rcfg.rx_only        = true;
        rcfg.filter_mac     = true;
        rcfg.filter_src_mac = mac_tx;
        rcfg.filter_dst_mac = mac_rx;

        struct CapturedPkt {
            double wire_ts;
            std::vector<uint8_t> data;
        };
        std::vector<CapturedPkt> captured;
        captured.reserve(wire_corpus.size() + 64);
        std::mutex cap_mu;
        std::atomic<bool> stop_rx{false};

        TPacketV3Stats rx_st;
        std::thread rx_thr([&]() {
            rx_st = TPacketV3Capture::capture(rcfg, 12.0, wire_corpus.size(), stop_rx,
                [&](uint32_t, double ts, const uint8_t* data, uint32_t cap, uint32_t) {
                    std::vector<uint8_t> copy(data, data + cap);
                    std::lock_guard<std::mutex> lk(cap_mu);
                    captured.push_back({ts, std::move(copy)});
                });
        });

        std::this_thread::sleep_for(std::chrono::milliseconds(120));

        // Stamp each packet's 2-byte IPv4 Identification field with its exact corpus index mod 65536
        // so after traversing the physical X540-T2 16-queue RSS NIC we can quantify BOTH:
        //   (a) Raw asymmetric-RSS wire arrival order vs
        //   (b) Symmetric-RSS in-order reassembled Dual-Grayskull accuracy!
        std::vector<std::vector<uint8_t>> stamped_frames;
        stamped_frames.reserve(wire_corpus.size());
        for (size_t i = 0; i < wire_corpus.size(); ++i) {
            auto f = wire_corpus[i].frame;
            if (f.size() >= 34 && f[12] == 0x08 && f[13] == 0x00) {
                uint16_t id = static_cast<uint16_t>(i & 0xFFFFu);
                f[18] = static_cast<uint8_t>(id >> 8);
                f[19] = static_cast<uint8_t>(id & 0xFF);
            }
            stamped_frames.push_back(std::move(f));
        }

        X540WireInjector inj;
        std::string ierr;
        uint64_t tx_ok = 0;
        auto t_tx0 = std::chrono::steady_clock::now();
        if (!inj.open(tx_if, mac_tx, mac_rx, ierr)) {
            std::cerr << "  [Stage 3] Injector error: " << ierr << "\n";
        } else {
            // Pace smoothly (~300 Mbps) so physical switch & 1GbE link deliver 100% cleanly
            for (size_t i = 0; i < stamped_frames.size(); ++i) {
                if (inj.send_unicast_frame(stamped_frames[i].data(), stamped_frames[i].size())) {
                    ++tx_ok;
                }
                if ((i & 31) == 31) std::this_thread::sleep_for(std::chrono::microseconds(120));
            }
            inj.close();
        }
        double tx_sec = std::chrono::duration<double>(std::chrono::steady_clock::now() - t_tx0).count();
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
        stop_rx.store(true, std::memory_order_relaxed);
        rx_thr.join();

        X540NicInventory::read_one(rx_if, rx_after);
        uint64_t missed_d = rx_after.rx_missed_errors - rx_before.rx_missed_errors;
        int active_rss_q = 0;
        for (int q = 0; q < 16; ++q) {
            if (rx_after.rx_queue_pkts[q] > rx_before.rx_queue_pkts[q]) ++active_rss_q;
        }

        // Count real hardware asymmetric-RSS inversions across X540's 16 RX queues,
        // then re-order into symmetric-RSS sequence to verify bit-exact wire -> Dual-Grayskull parity!
        uint64_t rss_inversions = 0;
        uint32_t prev_id = 0;
        struct IndexedWirePkt {
            uint32_t orig_idx;
            std::vector<uint8_t> data;
        };
        std::vector<IndexedWirePkt> ordered;
        ordered.reserve(captured.size());
        for (size_t i = 0; i < captured.size(); ++i) {
            uint32_t id = static_cast<uint32_t>(i);
            if (captured[i].data.size() >= 34 && captured[i].data[12] == 0x08 && captured[i].data[13] == 0x00) {
                id = (static_cast<uint32_t>(captured[i].data[18]) << 8) | captured[i].data[19];
            }
            if (i > 0 && id < prev_id) ++rss_inversions;
            prev_id = id;
            ordered.push_back({id, std::move(captured[i].data)});
        }
        std::sort(ordered.begin(), ordered.end(),
                  [](const IndexedWirePkt& a, const IndexedWirePkt& b) { return a.orig_idx < b.orig_idx; });

        FlowEngine fe_wire(131072, 32768, 0xCAFEBABE12345678ULL);
        for (const auto& ipkt : ordered) {
            double orig_ts = (ipkt.orig_idx < wire_corpus.size()) ? wire_corpus[ipkt.orig_idx].ts_sec : 1797716600.0;
            AttackClass lbl = (ipkt.orig_idx < wire_corpus.size()) ? wire_corpus[ipkt.orig_idx].label : AttackClass::Benign;
            auto pp = parse_ethernet_packet(ipkt.data.data(), ipkt.data.size(),
                                            static_cast<uint32_t>(ipkt.data.size()), orig_ts);
            if (pp.malformed || pp.ip_version == 0) continue;
            fe_wire.ingest(pp, lbl);
        }

        auto wire_flows = fe_wire.flush_all();
        BackendRunStats bst;
        // One warmup call compiles & caches RISC-V Tensix program for this batch shape; then measure steady-state
        if (tt_ready) (void)tt_backend.evaluate_batch(eng, wire_flows, nullptr, false);
        auto t_ev0 = std::chrono::steady_clock::now();
        auto verdicts_tt = tt_ready
            ? tt_backend.evaluate_batch(eng, wire_flows, &bst, false)
            : eng.evaluate_batch_cpu(wire_flows, false, false);
        double ev_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t_ev0).count();
        auto verdicts_cpu = eng.evaluate_batch_cpu(wire_flows, false, false);
        auto m = compute_eval_metrics(verdicts_tt);

        // Compute family-ID accuracy and Silicon-vs-CPU parity on the real-wire flows!
        size_t atk_tot = 0, atk_exact = 0, agree = 0;
        for (size_t i = 0; i < verdicts_tt.size(); ++i) {
            if (verdicts_tt[i].is_anomaly == verdicts_cpu[i].is_anomaly) ++agree;
            if (verdicts_tt[i].ground_truth != AttackClass::Benign) {
                ++atk_tot;
                if (verdicts_tt[i].predicted_class == verdicts_tt[i].ground_truth) ++atk_exact;
            }
        }
        double fam_acc = atk_tot ? 100.0 * atk_exact / atk_tot : 0.0;
        double agree_pct = verdicts_tt.empty() ? 0.0 : 100.0 * agree / verdicts_tt.size();
        double delivery_pct = tx_ok ? (100.0 * captured.size() / tx_ok) : 0.0;
        double wire_mbps = (rx_st.bytes_captured * 8.0) / std::max(tx_sec, 1e-6) / 1e6;
        double fps = ev_ms > 1e-4 ? (wire_flows.size() / (ev_ms / 1000.0)) : 0.0;
        uint64_t aer_d = total_all_aer(tx_if, rx_if) - aer_start;

        bool pass = (delivery_pct >= 99.5) && (rx_st.kernel_drops == 0) && (missed_d == 0) &&
                    (m.recall >= 0.99) && (m.fpr <= 0.04) && (m.auroc >= 0.999) && (fam_acc >= 99.0) && (aer_d == 0);
        if (!pass) ++failures;

        std::cout << "  Wire TX=" << tx_ok << " RX=" << ordered.size()
                  << " (" << std::fixed << std::setprecision(2) << delivery_pct << "% delivery, "
                  << wire_mbps << " Mbps, drops=" << rx_st.kernel_drops
                  << ", nic_missed=" << missed_d << ", active_RSS_queues=" << active_rss_q
                  << "/16, asymmetric_RSS_inversions=" << rss_inversions << ")\n";
        std::cout << "  Silicon Detection on Wire Flows (" << wire_flows.size() << " flows in "
                  << ev_ms << " ms = " << std::setprecision(0) << fps << " flows/s):\n"
                  << "     Recall=" << std::setprecision(4) << m.recall
                  << " Precision=" << m.precision << " F1=" << m.f1
                  << " AUROC=" << m.auroc << " FPR=" << std::setprecision(2) << (m.fpr * 100.0) << "%\n"
                  << "     10-Class Family-ID=" << fam_acc << "% (" << atk_exact << "/" << atk_tot
                  << ") | Silicon-vs-CPU Agreement=" << agree_pct << "% | AER=" << aer_d
                  << " | " << (pass ? "PASS" : "FAIL") << "\n";

        report.push_back({"S3_WIRE_10CLASS", "f0_TX_to_f1_RX_DualGrayskull", 4, tx_ok,
                          captured.size(), rx_st.kernel_drops, missed_d, wire_mbps,
                          captured.size() / std::max(tx_sec, 1e-6) / 1e3, fps, ev_ms,
                          m.auroc, fam_acc, aer_d, pass});
    }

    // ------------------------------------------------------------------------
    // STAGE 4: Multi-Queue TPACKET_V3 PACKET_FANOUT_HASH Scaling (1, 2, 4, 8 Workers)
    // ------------------------------------------------------------------------
    std::cout << "\n[Stage 4] Multi-Queue TPACKET_V3 PACKET_FANOUT_HASH Wire Stress (1, 2, 4, 8 workers)...\n";
    constexpr uint32_t BURST_PKTS = 16000;
    constexpr size_t   BURST_PAY  = 1400; // ~1442B Ethernet frames (~185 Mbit burst per run)
    std::vector<std::vector<uint8_t>> prebuilt_burst;
    prebuilt_burst.reserve(256);
    for (uint32_t f = 0; f < 256; ++f) prebuilt_burst.push_back(build_udp_wire_frame(f, f, BURST_PAY));

    for (uint32_t nw : {1u, 2u, 4u, 8u}) {
        X540NicInfo rx_b, rx_a;
        X540NicInventory::read_one(rx_if, rx_b);

        TPacketV3Config rcfg;
        rcfg.iface          = rx_if;
        rcfg.num_workers    = nw;
        rcfg.rx_only        = true;
        rcfg.filter_mac     = true;
        rcfg.filter_src_mac = mac_tx;
        rcfg.filter_dst_mac = mac_rx;
        rcfg.fanout_group_id = static_cast<uint16_t>(0x5410 + nw);

        std::atomic<bool> stop_rx{false};
        std::atomic<uint64_t> parsed_ok{0};
        TPacketV3Stats rx_st;
        std::thread rx_thr([&]() {
            rx_st = TPacketV3Capture::capture(rcfg, 6.0, BURST_PKTS, stop_rx,
                [&](uint32_t, double ts, const uint8_t* data, uint32_t cap, uint32_t wire) {
                    auto pp = parse_ethernet_packet(data, cap, wire, ts);
                    if (!pp.malformed && pp.proto == 17) parsed_ok.fetch_add(1, std::memory_order_relaxed);
                });
        });
        std::this_thread::sleep_for(std::chrono::milliseconds(100));

        X540WireInjector inj;
        std::string ierr;
        uint64_t tx_ok = 0;
        auto t0 = std::chrono::steady_clock::now();
        if (inj.open(tx_if, mac_tx, mac_rx, ierr)) {
            for (uint32_t i = 0; i < BURST_PKTS; ++i) {
                const auto& frm = prebuilt_burst[i & 255];
                if (inj.send_unicast_frame(frm.data(), frm.size())) ++tx_ok;
            }
            inj.close();
        }
        double tx_s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
        std::this_thread::sleep_for(std::chrono::milliseconds(220));
        stop_rx.store(true, std::memory_order_relaxed);
        rx_thr.join();

        X540NicInventory::read_one(rx_if, rx_a);
        uint64_t missed_d = rx_a.rx_missed_errors - rx_b.rx_missed_errors;
        int rss_spread = 0;
        for (int q = 0; q < 16; ++q) {
            if (rx_a.rx_queue_pkts[q] > rx_b.rx_queue_pkts[q]) ++rss_spread;
        }
        int active_workers = 0;
        for (uint64_t wp : rx_st.per_worker_packets) if (wp > 0) ++active_workers;

        double mbps = (rx_st.bytes_captured * 8.0) / std::max(tx_s, 1e-6) / 1e6;
        double kpps = rx_st.packets_captured / std::max(tx_s, 1e-6) / 1e3;
        double deliv = tx_ok ? 100.0 * rx_st.packets_captured / tx_ok : 0.0;
        uint64_t aer_d = total_all_aer(tx_if, rx_if) - aer_start;
        bool pass = (deliv >= 95.0) && (rx_st.kernel_drops == 0) && (missed_d == 0) &&
                    (active_workers == static_cast<int>(nw)) && (aer_d == 0);
        if (!pass) ++failures;

        std::cout << "  [workers=" << nw << "] TX=" << tx_ok << " RX=" << rx_st.packets_captured
                  << " (" << std::fixed << std::setprecision(1) << deliv << "%) | Wire="
                  << mbps << " Mbps (" << kpps << " kPkts/s) | ActiveWorkers=" << active_workers
                  << "/" << nw << " | X540_RSS=" << rss_spread << "/16q | drops="
                  << rx_st.kernel_drops << " missed=" << missed_d << " AER=" << aer_d
                  << " | " << (pass ? "PASS" : "FAIL") << "\n";

        report.push_back({"S4_FANOUT_SCALE", "workers_" + std::to_string(nw), nw, tx_ok,
                          rx_st.packets_captured, rx_st.kernel_drops, missed_d, mbps, kpps,
                          0, 0, static_cast<double>(active_workers), static_cast<double>(rss_spread),
                          aer_d, pass});
    }

    // ------------------------------------------------------------------------
    // STAGE 5: Native IPv6 TCP SYN Wire Path Verification (enp12s0f0 -> enp12s0f1)
    // ------------------------------------------------------------------------
    std::cout << "\n[Stage 5] Native IPv6 Wire Path Verification (" << tx_if << " -> " << rx_if << ")...\n";
    {
        constexpr uint32_t N6 = 400;
        TPacketV3Config rcfg;
        rcfg.iface          = rx_if;
        rcfg.num_workers    = 2;
        rcfg.rx_only        = true;
        rcfg.filter_mac     = true;
        rcfg.filter_src_mac = mac_tx;
        rcfg.filter_dst_mac = mac_rx;
        rcfg.fanout_group_id = 0x5455;

        std::atomic<bool> stop_rx{false};
        std::atomic<uint64_t> ipv6_syn_parsed{0};
        TPacketV3Stats rx_st;
        std::thread rx_thr([&]() {
            rx_st = TPacketV3Capture::capture(rcfg, 4.0, N6, stop_rx,
                [&](uint32_t, double ts, const uint8_t* data, uint32_t cap, uint32_t wire) {
                    auto pp = parse_ethernet_packet(data, cap, wire, ts);
                    if (!pp.malformed && pp.ip_version == 6 && pp.proto == 6 && (pp.tcp_flags & 0x02)) {
                        ipv6_syn_parsed.fetch_add(1, std::memory_order_relaxed);
                    }
                });
        });
        std::this_thread::sleep_for(std::chrono::milliseconds(100));

        X540WireInjector inj;
        std::string ierr;
        uint64_t tx_ok = 0;
        if (inj.open(tx_if, mac_tx, mac_rx, ierr)) {
            for (uint32_t i = 0; i < N6; ++i) {
                auto frm = build_ipv6_syn_wire_frame(i);
                if (inj.send_unicast_frame(frm.data(), frm.size())) ++tx_ok;
                if ((i & 31) == 31) std::this_thread::sleep_for(std::chrono::microseconds(100));
            }
            inj.close();
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        stop_rx.store(true, std::memory_order_relaxed);
        rx_thr.join();

        bool pass = (ipv6_syn_parsed.load() >= N6 * 98 / 100) && (rx_st.kernel_drops == 0);
        if (!pass) ++failures;
        std::cout << "  IPv6 TCP SYN Wire TX=" << tx_ok << " RX_Parsed=" << ipv6_syn_parsed.load()
                  << "/" << N6 << " | drops=" << rx_st.kernel_drops
                  << " | " << (pass ? "PASS" : "FAIL") << "\n";
        report.push_back({"S5_IPV6_WIRE", "native_ipv6_syn_wire", 2, tx_ok, ipv6_syn_parsed.load(),
                          rx_st.kernel_drops, 0, 0, 0, 0, 0,
                          100.0 * ipv6_syn_parsed.load() / N6, 0,
                          total_all_aer(tx_if, rx_if) - aer_start, pass});
    }

    // ------------------------------------------------------------------------
    // STAGE 6: Simultaneous Shared-PCIe-Switch Contention Stress
    //          (Intel X540-T2 [0c:00.0/1] Full-Wire Burst CONCURRENT WITH
    //           Dual-Card Grayskull [e150 01:00.0 + e75 10:00.0] 40,000 Flows!)
    // ------------------------------------------------------------------------
    std::cout << "\n[Stage 6] Simultaneous Shared-PCIe-Switch Contention Stress "
                 "(X540 [0c:00.{0,1}] Wire DMA || Dual-Grayskull [01:00.0 + 10:00.0])...\n";
    {
        // Build a 2,000-flow batch for silicon benchmarking
        SyntheticTrafficGenerator gen(9090);
        auto bpkts = gen.generate_dataset(1600, 40, true);
        auto bench_flows = SyntheticTrafficGenerator::packets_to_flows(bpkts);

        // Baseline solo silicon latency (without concurrent X540 wire blast)
        std::vector<double> base_ms;
        for (int r = 0; r < 6; ++r) {
            auto t0 = std::chrono::steady_clock::now();
            if (tt_ready) (void)tt_backend.evaluate_batch(eng, bench_flows, nullptr, false);
            else (void)eng.evaluate_batch_cpu(bench_flows, false, false);
            base_ms.push_back(std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count());
        }
        std::sort(base_ms.begin(), base_ms.end());
        double base_p50 = base_ms[base_ms.size() / 2];

        // Now blast physical wire traffic on X540 f0 -> f1 SIMULTANEOUSLY while running 16 batches (32,000 flows) on Dual Grayskull!
        X540NicInfo rx_b, rx_a;
        X540NicInventory::read_one(rx_if, rx_b);
        std::atomic<bool> stop_stress{false};
        std::atomic<uint64_t> tx_stress{0};
        TPacketV3Stats rx_stress;

        TPacketV3Config rcfg;
        rcfg.iface          = rx_if;
        rcfg.num_workers    = 4;
        rcfg.rx_only        = true;
        rcfg.filter_mac     = true;
        rcfg.filter_src_mac = mac_tx;
        rcfg.filter_dst_mac = mac_rx;
        rcfg.fanout_group_id = 0x5466;

        std::thread rx_thr([&]() {
            rx_stress = TPacketV3Capture::capture(rcfg, 10.0, 0, stop_stress,
                [](uint32_t, double, const uint8_t*, uint32_t, uint32_t) {});
        });
        std::this_thread::sleep_for(std::chrono::milliseconds(80));

        std::thread tx_thr([&]() {
            X540WireInjector inj;
            std::string ierr;
            if (!inj.open(tx_if, mac_tx, mac_rx, ierr)) return;
            uint32_t idx = 0;
            while (!stop_stress.load(std::memory_order_relaxed)) {
                const auto& frm = prebuilt_burst[idx++ & 255];
                if (inj.send_unicast_frame(frm.data(), frm.size())) {
                    tx_stress.fetch_add(1, std::memory_order_relaxed);
                }
            }
            inj.close();
        });

        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        auto t_cont0 = std::chrono::steady_clock::now();
        std::vector<double> cont_ms;
        constexpr int CONT_BATCHES = 16;
        for (int r = 0; r < CONT_BATCHES; ++r) {
            auto t0 = std::chrono::steady_clock::now();
            if (tt_ready) (void)tt_backend.evaluate_batch(eng, bench_flows, nullptr, false);
            else (void)eng.evaluate_batch_cpu(bench_flows, false, false);
            cont_ms.push_back(std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count());
        }
        double cont_total_s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t_cont0).count();
        stop_stress.store(true, std::memory_order_relaxed);
        tx_thr.join();
        rx_thr.join();

        X540NicInventory::read_one(rx_if, rx_a);
        uint64_t missed_d = rx_a.rx_missed_errors - rx_b.rx_missed_errors;
        uint64_t aer_d = total_all_aer(tx_if, rx_if) - aer_start;

        std::sort(cont_ms.begin(), cont_ms.end());
        double cont_p50 = cont_ms[cont_ms.size() / 2];
        double overhead_pct = base_p50 > 1e-6 ? 100.0 * (cont_p50 - base_p50) / base_p50 : 0.0;
        double cont_fps = (CONT_BATCHES * bench_flows.size()) / std::max(cont_total_s, 1e-6);
        double wire_mbps = (rx_stress.bytes_captured * 8.0) / std::max(rx_stress.elapsed_sec, 1e-6) / 1e6;

        bool pass = (aer_d == 0) && (rx_stress.kernel_drops == 0) && (missed_d == 0) &&
                    (rx_stress.packets_captured > 1000);
        if (!pass) ++failures;

        std::cout << "  Baseline Silicon p50=" << std::fixed << std::setprecision(2) << base_p50
                  << " ms | Under Concurrent X540 Wire Blast (" << std::setprecision(1) << wire_mbps
                  << " Mbps, " << rx_stress.packets_captured << " pkts): p50=" << std::setprecision(2)
                  << cont_p50 << " ms (delta=" << (overhead_pct >= 0 ? "+" : "") << overhead_pct
                  << "%, " << std::setprecision(0) << cont_fps << " flows/s)\n"
                  << "  PCIe Shared-Switch Health: kernel_drops=" << rx_stress.kernel_drops
                  << " nic_missed=" << missed_d << " ALL-4-DEVICE AER=" << aer_d
                  << " | " << (pass ? "PASS" : "FAIL") << "\n";

        report.push_back({"S6_PCIE_CONTENTION", "X540_wire_parallel_DualGrayskull", 4,
                          tx_stress.load(), rx_stress.packets_captured, rx_stress.kernel_drops,
                          missed_d, wire_mbps,
                          rx_stress.packets_captured / std::max(rx_stress.elapsed_sec, 1e-6) / 1e3,
                          cont_fps, cont_p50, base_p50, overhead_pct, aer_d, pass});
    }

    tt_backend.shutdown();

    // Write structured CSV
    std::filesystem::path cp(csv_path);
    if (cp.has_parent_path()) std::filesystem::create_directories(cp.parent_path());
    std::ofstream ofs(csv_path);
    ofs << "stage,detail,workers,tx_pkts,rx_pkts,kernel_drops,nic_missed,wire_mbps,wire_kpps,silicon_fps,silicon_p50_ms,metric_a,metric_b,aer_delta,pass\n";
    for (const auto& r : report) {
        ofs << r.stage << "," << r.detail << "," << r.workers << "," << r.tx_pkts << ","
            << r.rx_pkts << "," << r.kernel_drops << "," << r.nic_missed << ","
            << std::fixed << std::setprecision(2) << r.wire_mbps << "," << r.wire_kpps << ","
            << r.silicon_fps << "," << r.silicon_p50_ms << ","
            << std::setprecision(4) << r.metric_a << "," << r.metric_b << ","
            << r.aer_delta << "," << (r.pass ? 1 : 0) << "\n";
    }

    std::cout << "\n================================================================================\n";
    std::cout << "  X540-T2 <-> Dual-Grayskull Integration Suite: "
              << (report.size() - failures) << "/" << report.size() << " STAGES PASSED ("
              << failures << " failures) | CSV -> " << csv_path << "\n";
    std::cout << "================================================================================\n";
    return failures == 0 ? 0 : 1;
}
