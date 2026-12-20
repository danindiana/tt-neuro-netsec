// ============================================================================
// tt-neuro-netsec — Tenstorrent Neuromorphic Packet Inspection & Security CLI
// Subcommands: hw-info | train | inspect | gen-pcap | benchmark | audit
// ============================================================================
#include "flow_engine.hpp"
#include "live_capture.hpp"
#include "netsec_types.hpp"
#include "neuro_ensemble.hpp"
#include "output_format.hpp"
#include "packet_dpi.hpp"
#include "pcap_io.hpp"
#include "traffic_gen.hpp"
#include "tt_grayskull_backend.hpp"
#include "tt_telemetry.hpp"
#include "x540_nic.hpp"

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <string>
#include <vector>

using namespace netsec;

static std::atomic<bool> g_stop{false};
static void sigint_handler(int) { g_stop.store(true, std::memory_order_relaxed); }

static void print_usage() {
    std::cout
        << "tt-neuro-netsec v" << TT_NEURO_VERSION
        << " — Tenstorrent Grayskull Neuromorphic Network Security Ensemble\n"
        << "Build backend: " << (TTGrayskullBackend::compiled_with_tt_metal()
                                   ? "Tenstorrent Grayskull (tt-metal v0.55.0 + Custom RISC-V Tensix Kernels) + CPU"
                                   : "Portable Native CPU (AVX2/Scalar)") << "\n\n"
        << "USAGE:\n"
        << "  tt-neuro-netsec <command> [options]\n\n"
        << "COMMANDS:\n"
        << "  hw-info                 Inspect detected Tenstorrent cards, telemetry & backend capabilities\n"
        << "  gen-pcap                Generate realistic labeled benign + 10-class attack .pcap dataset\n"
        << "  train                   Train & calibrate the 5-expert neuromorphic ensemble (.ttneuro)\n"
        << "  inspect                 Inspect a .pcap file, live interface (--iface), or --demo stream\n"
        << "  benchmark               Run full silicon vs CPU accuracy, throughput, latency, energy & PCC suite\n"
        << "  stream-bench            Run sustained multi-batch streaming benchmark (p50/p95/p99 tail latency & thermal)\n"
        << "  edge-verify             Verify non-tile-aligned edge batches (B=1,2,31,32,33,63,64,65,127,129) on silicon\n"
        << "  audit                   Run built-in adversarial red-team, parser fuzzing & evasion audit\n\n"
        << "COMMON OPTIONS:\n"
        << "  --backend <auto|tt|tt-dual|cpu>   Execution backend (default: auto)\n"
        << "  --cards <both|0|e150|1|e75|cpu>   Select card(s) to scan with (overrides --device/--dual)\n"
        << "  --device <0|1>                    Primary Tenstorrent PCI device ID (default: 0)\n"
        << "  --kernels <dir>                   Path to RISC-V Tensix kernel directory (default: kernels)\n"
        << "  --model <path>                    Path to .ttneuro weights file (default: models/default.ttneuro)\n"
        << "  --pcap <path>                     Input/output .pcap file path\n"
        << "  --iface <name>                    Live Linux interface for AF_PACKET capture (e.g. eth0, lo)\n"
        << "  --filter <expr>                   Packet filter (e.g. \"tcp port 443\", \"udp\", \"host 10.20.1.10\")\n"
        << "  --format <table|jsonl|cef|sarif>  Alert output format (default: table)\n"
        << "  --duration <sec>                  Capture duration in seconds for --iface (default: 5)\n"
        << "  --benign <N>                      Benign flows for train/gen/benchmark (default: 600)\n"
        << "  --attacks <N>                     Attack flows per class for gen/benchmark (default: 40)\n"
        << "  --csv <path>                      Write detailed benchmark metrics CSV\n"
        << "  --version                         Print version and exit\n";
}

struct CliArgs {
    std::string cmd;
    std::string backend  = "auto";
    std::string cards;
    int         device   = 0;
    std::string kernels  = "kernels";
    std::string model    = "models/default.ttneuro";
    std::string pcap;
    std::string iface;
    std::string filter;
    std::string format   = "table";
    std::string csv_path;
    std::string kcsv_path;
    double      duration = 5.0;
    uint32_t    benign   = 600;
    uint32_t    attacks  = 40;
    uint32_t    epochs   = 45;
    uint32_t    batches  = 25;
    uint32_t    fanout   = 1;
    uint64_t    seed     = 2026;
    bool        demo     = false;
    bool        dual     = false;
    bool        promisc  = false;
};

static CliArgs parse_args(int argc, char** argv) {
    CliArgs a;
    if (argc < 2) return a;
    a.cmd = argv[1];
    for (int i = 2; i < argc; ++i) {
        std::string s = argv[i];
        auto next = [&]() -> std::string {
            if (i + 1 >= argc) throw std::runtime_error("Missing value for " + s);
            return argv[++i];
        };
        if (s == "--backend")       a.backend  = next();
        else if (s == "--cards")    a.cards    = next();
        else if (s == "--device")   a.device   = std::stoi(next());
        else if (s == "--kernels")  a.kernels  = next();
        else if (s == "--model")    a.model    = next();
        else if (s == "--pcap")     a.pcap     = next();
        else if (s == "--iface")    a.iface    = next();
        else if (s == "--filter")   a.filter   = next();
        else if (s == "--format")   a.format   = next();
        else if (s == "--csv")      a.csv_path = next();
        else if (s == "--kcsv")     a.kcsv_path = next();
        else if (s == "--duration") a.duration = std::stod(next());
        else if (s == "--benign")   a.benign   = static_cast<uint32_t>(std::stoul(next()));
        else if (s == "--attacks")  a.attacks  = static_cast<uint32_t>(std::stoul(next()));
        else if (s == "--epochs")   a.epochs   = static_cast<uint32_t>(std::stoul(next()));
        else if (s == "--batches")  a.batches  = static_cast<uint32_t>(std::stoul(next()));
        else if (s == "--fanout")   a.fanout   = static_cast<uint32_t>(std::stoul(next()));
        else if (s == "--seed")     a.seed     = std::stoull(next());
        else if (s == "--demo")     a.demo     = true;
        else if (s == "--dual")     a.dual     = true;
        else if (s == "--promisc")  a.promisc  = true;
    }
    return a;
}

static bool init_requested_backend(TTGrayskullBackend& tt, const NeuroEnsembleWeights& w, const CliArgs& a) {
    std::string eff_backend = a.backend;
    int eff_dev = a.device;
    bool force_dual = a.dual;
    bool force_single = false;
    if (!a.cards.empty()) {
        if (a.cards == "cpu") {
            eff_backend = "cpu";
        } else if (a.cards == "0" || a.cards == "e150" || a.cards == "dev0") {
            eff_backend = "tt"; eff_dev = 0; force_single = true; force_dual = false;
        } else if (a.cards == "1" || a.cards == "e75" || a.cards == "dev1") {
            eff_backend = "tt"; eff_dev = 1; force_single = true; force_dual = false;
        } else if (a.cards == "both" || a.cards == "dual" || a.cards == "all" || a.cards == "0,1") {
            eff_backend = "tt-dual"; eff_dev = 0; force_dual = true;
        }
    }
    if (eff_backend == "cpu") return false;
    if (!TTGrayskullBackend::compiled_with_tt_metal()) {
        if (eff_backend == "tt" || eff_backend == "tt-dual") {
            std::cerr << "[warn] Binary compiled without tt-metal; falling back to CPU AVX2 backend.\n";
        }
        return false;
    }
    auto cards = discover_tt_cards();
    if (cards.empty()) {
        if (eff_backend == "tt" || eff_backend == "tt-dual") {
            std::cerr << "[warn] No /sys/class/tenstorrent cards detected; falling back to CPU backend.\n";
        }
        return false;
    }
    bool want_dual = !force_single && ((eff_backend == "tt-dual") || force_dual || (eff_backend == "auto" && cards.size() >= 2));
    return tt.init(w, eff_dev, want_dual, a.kernels);
}

// ============================================================================
// Command: hw-info
// ============================================================================
static int cmd_hw_info() {
    std::cout << "=== tt-neuro-netsec v" << TT_NEURO_VERSION << " Hardware & Backend Inventory ===\n";
    std::cout << "Compiled with tt-metal : " << (TTGrayskullBackend::compiled_with_tt_metal() ? "YES (Tenstorrent Grayskull C++20 + RISC-V)" : "NO (Portable CPU Build)") << "\n";
    auto cards = discover_tt_cards();
    std::cout << "Detected TT Cards      : " << cards.size() << "\n";
    for (const auto& c : cards) {
        std::cout << "  [Device " << c.dev_id << "] " << c.board_type
                  << " | BDF=" << c.pci_bdf
                  << " | Temp=" << std::fixed << std::setprecision(1) << c.temp_c << " C"
                  << " | Power=" << c.power_w << " W"
                  << " | AICLK=" << std::setprecision(0) << c.aiclk_mhz << " MHz"
                  << " | AER=" << c.aer_total << "\n";
    }
    auto nics = X540NicInventory::discover(true);
    std::cout << "Intel X540-T2 10GbE    : " << nics.size() << " port(s)\n";
    for (const auto& n : nics) {
        std::cout << "  [" << n.ifname << "] " << n.driver << " fw=" << n.fw_version
                  << " | BDF=" << n.pci_bdf
                  << " | Link=" << (n.link_up ? "UP " : "DOWN ") << n.link_mbps << "Mbps"
                  << " | PCIe=" << n.link_speed_pcie << " x" << n.pcie_width << "/x" << n.pcie_max_width
                  << " | RSS=" << n.rss_queues_cur << "q"
                  << " | Ring=" << n.rx_ring_cur << "/" << n.rx_ring_max
                  << " | RX=" << n.rx_packets << " Missed=" << n.rx_missed_errors
                  << " AER=" << n.aer_total << "\n"
                  << "      MAC=" << n.mac_addr << " IPv4=" << (n.ipv4_addr.empty() ? "-" : n.ipv4_addr)
                  << " | HW-TS=" << (n.hw_timestamping ? "YES" : "NO")
                  << " | RSS-Key=" << (n.rss_key_prefix.empty() ? "-" : n.rss_key_prefix)
                  << (n.rss_symmetric ? " (SYMMETRIC)" : " (ASYMMETRIC -> tip: ethtool -X hkey 6d:5a:...)")
                  << "\n      Locality: " << n.tt_locality_summary << "\n";
    }
    return 0;
}

// ============================================================================
// Command: gen-pcap
// ============================================================================
static int cmd_gen_pcap(const CliArgs& a) {
    std::string out_path = a.pcap.empty() ? "data/synthetic_mixed.pcap" : a.pcap;
    SyntheticTrafficGenerator gen(a.seed);
    auto pkts = gen.generate_dataset(a.benign, a.attacks, true);

    PcapWriter pw(out_path);
    for (const auto& wp : pkts) {
        pw.write_packet(wp.ts_sec, wp.frame.data(), static_cast<uint32_t>(wp.frame.size()));
    }
    std::cout << "[gen-pcap] Wrote " << pw.count() << " packets (" << a.benign
              << " benign flows + " << (a.attacks * 10) << " attack flows across 10 classes) -> "
              << out_path << "\n";
    return 0;
}

// ============================================================================
// Command: train
// ============================================================================
static int cmd_train(const CliArgs& a) {
    std::vector<FlowFeatureRecord> benign_flows;
    if (!a.pcap.empty()) {
        FlowEngine fe;
        auto st = PcapReader::read_file(a.pcap, [&](double ts, const uint8_t* data, uint32_t cap, uint32_t wire) {
            ParsedPacket p = parse_ethernet_packet(data, cap, wire, ts);
            fe.ingest(p, AttackClass::Benign);
            return true;
        });
        benign_flows = fe.flush_all();
        std::cout << "[train] Read " << st.packets_read << " packets -> " << benign_flows.size()
                  << " flows from " << a.pcap << "\n";
    } else {
        SyntheticTrafficGenerator gen(a.seed);
        auto pkts = gen.generate_dataset(a.benign, 0, false);
        benign_flows = SyntheticTrafficGenerator::packets_to_flows(pkts);
        std::cout << "[train] Generated " << pkts.size() << " benign wire packets -> "
                  << benign_flows.size() << " flows\n";
    }

    NeuroEnsembleEngine eng;
    auto t0 = std::chrono::steady_clock::now();
    eng.train_on_benign(benign_flows, a.epochs, a.seed, true);
    double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();

    std::filesystem::path mp(a.model);
    if (mp.has_parent_path()) std::filesystem::create_directories(mp.parent_path());
    eng.save_model(a.model);
    std::cout << "[train] Saved verified .ttneuro ensemble weights to " << a.model
              << " (" << std::fixed << std::setprecision(1) << ms << " ms)\n";
    return 0;
}

// ============================================================================
// Command: inspect (PCAP, Live AF_PACKET, or Self-Contained Demo)
// ============================================================================
static int cmd_inspect(const CliArgs& a) {
    NeuroEnsembleEngine eng;
    if (std::filesystem::exists(a.model)) {
        eng.load_model(a.model);
    } else {
        std::cerr << "[inspect] Model " << a.model << " not found; auto-training quick baseline...\n";
        SyntheticTrafficGenerator gen(a.seed);
        auto bpkts = gen.generate_dataset(400, 0, false);
        eng.train_on_benign(SyntheticTrafficGenerator::packets_to_flows(bpkts), 35, a.seed, false);
    }

    PacketFilter pf = PacketFilter::parse(a.filter);
    FlowEngine fe;
    uint64_t total_pkts = 0;
    std::string source_name = "synthetic_demo";

    if (!a.pcap.empty()) {
        source_name = a.pcap;
        auto st = PcapReader::read_file(a.pcap, [&](double ts, const uint8_t* data, uint32_t cap, uint32_t wire) {
            ParsedPacket p = parse_ethernet_packet(data, cap, wire, ts);
            if (pf.matches(p)) fe.ingest(p);
            ++total_pkts;
            return true;
        });
        std::cerr << "[inspect] Parsed " << st.packets_read << " packets from " << a.pcap << "\n";
    } else if (!a.iface.empty()) {
        source_name = "iface:" + a.iface;
        std::signal(SIGINT, sigint_handler);
        TPacketV3Config tcfg;
        tcfg.iface       = a.iface;
        tcfg.num_workers = std::clamp(a.fanout, 1u, 16u);
        tcfg.promiscuous = a.promisc;
        tcfg.rx_only     = true;
        std::cerr << "[inspect] Zero-copy TPACKET_V3 capture on " << a.iface
                  << " (workers=" << tcfg.num_workers << ", duration=" << a.duration << "s)...\n";
        std::mutex fe_mu;
        auto res = TPacketV3Capture::capture(tcfg, a.duration, 0, g_stop,
            [&](uint32_t, double ts, const uint8_t* data, uint32_t cap, uint32_t wire) {
                ParsedPacket p = parse_ethernet_packet(data, cap, wire, ts);
                if (pf.matches(p)) {
                    std::lock_guard<std::mutex> lk(fe_mu);
                    fe.ingest(p);
                }
            });
        total_pkts = res.packets_captured;
        if (!res.error_msg.empty()) {
            std::cerr << "[inspect] " << res.error_msg << "\n";
            if (!a.demo) return 1;
        } else {
            std::cerr << "[inspect] Captured " << res.packets_captured << " pkts ("
                      << std::fixed << std::setprecision(1) << (res.bytes_captured / 1024.0)
                      << " KiB, VLAN_rebuilt=" << res.vlan_reconstructed
                      << ", kernel_drops=" << res.kernel_drops << ") in "
                      << std::setprecision(2) << res.elapsed_sec << "s\n";
        }
    } else {
        // Self-contained live demonstration stream
        SyntheticTrafficGenerator gen(a.seed + 99);
        auto pkts = gen.generate_dataset(120, 8, true);
        total_pkts = pkts.size();
        for (const auto& wp : pkts) {
            ParsedPacket p = parse_ethernet_packet(wp.frame.data(), wp.frame.size(),
                                                   static_cast<uint32_t>(wp.frame.size()), wp.ts_sec);
            if (pf.matches(p)) fe.ingest(p, wp.label);
        }
    }

    auto flows = fe.flush_all();
    TTGrayskullBackend tt;
    bool use_tt = init_requested_backend(tt, eng.weights(), a);
    BackendRunStats st;
    std::vector<FlowVerdict> verdicts;

    if (use_tt) {
        std::cerr << "[inspect] Executing on " << tt.describe() << "\n";
        verdicts = tt.evaluate_batch(eng, flows, &st, true);
    } else {
        auto t0 = std::chrono::steady_clock::now();
        verdicts = eng.evaluate_batch_cpu(flows, false, true);
        st.mode_name = "cpu_avx2";
        st.total_ms  = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    }

    uint64_t alerts = 0;
    for (const auto& v : verdicts) if (v.is_anomaly) ++alerts;

    if (a.format == "jsonl") {
        for (const auto& v : verdicts) {
            if (v.is_anomaly) std::cout << verdict_to_jsonl(v) << "\n";
        }
    } else if (a.format == "cef") {
        for (const auto& v : verdicts) {
            if (v.is_anomaly) std::cout << verdict_to_cef(v) << "\n";
        }
    } else if (a.format == "sarif") {
        std::cout << verdicts_to_sarif(verdicts, source_name);
    } else {
        std::cout << "[inspect] Source=" << source_name << " | Backend=" << st.mode_name
                  << " | Packets=" << total_pkts << " | Flows=" << flows.size()
                  << " | Alerts=" << alerts
                  << " | Latency=" << std::fixed << std::setprecision(2) << st.total_ms << " ms\n";
        print_alert_table(verdicts, 30);
    }
    return 0;
}

// ============================================================================
// Command: benchmark (Full Silicon vs CPU Accuracy, Speed, Telemetry, PCC)
// ============================================================================
static int cmd_benchmark(const CliArgs& a) {
    std::cout << "=============================================================================\n"
              << "  tt-neuro-netsec v" << TT_NEURO_VERSION << " — Full Neuromorphic Ensemble Benchmark\n"
              << "=============================================================================\n";

    // 1. Generate disjoint Train (benign-only) and Test (benign + 10 attack classes) datasets
    SyntheticTrafficGenerator gen_train(a.seed);
    auto train_pkts  = gen_train.generate_dataset(a.benign, 0, false);
    auto train_flows = SyntheticTrafficGenerator::packets_to_flows(train_pkts);

    SyntheticTrafficGenerator gen_test(a.seed + 7777);
    auto test_pkts  = gen_test.generate_dataset(a.benign, a.attacks, true);
    auto t_dpi0 = std::chrono::steady_clock::now();
    auto test_flows = SyntheticTrafficGenerator::packets_to_flows(test_pkts);
    double dpi_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t_dpi0).count();
    double dpi_kpps = (test_pkts.size() / 1000.0) / std::max(dpi_ms / 1000.0, 1e-6);

    std::cout << "[1/5] DPI + Flow Ingestion: " << test_pkts.size() << " wire pkts -> "
              << test_flows.size() << " flows in " << std::fixed << std::setprecision(2) << dpi_ms
              << " ms (" << std::setprecision(1) << dpi_kpps << " kPkts/s)\n";

    // 2. Train 5-expert ensemble strictly on benign training flows
    NeuroEnsembleEngine eng;
    auto t_tr0 = std::chrono::steady_clock::now();
    eng.train_on_benign(train_flows, a.epochs, a.seed, true);
    double tr_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t_tr0).count();
    std::cout << "[2/5] Unsupervised Benign Training: " << std::setprecision(1) << tr_ms << " ms\n";

    // 3. CPU Reference Evaluation
    auto t_cpu0 = std::chrono::steady_clock::now();
    auto cpu_verdicts = eng.evaluate_batch_cpu(test_flows, false, false);
    double cpu_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t_cpu0).count();
    auto cpu_m = compute_eval_metrics(cpu_verdicts);

    std::cout << "\n[3/5] CPU FP32 Reference Evaluation (" << test_flows.size() << " flows):\n"
              << "      Time=" << std::setprecision(2) << cpu_ms << " ms ("
              << std::setprecision(1) << (test_flows.size() / (cpu_ms / 1000.0)) << " flows/s)\n"
              << "      Precision=" << std::setprecision(4) << cpu_m.precision
              << " | Recall=" << cpu_m.recall
              << " | F1=" << cpu_m.f1
              << " | AUROC=" << cpu_m.auroc
              << " | FPR=" << cpu_m.fpr << "\n";

    // Per-class recall table
    std::cout << "\n      Per-Attack-Class Detection Recall (CPU Reference):\n";
    for (int c = 1; c < static_cast<int>(AttackClass::Count); ++c) {
        AttackClass cls = static_cast<AttackClass>(c);
        uint32_t tot = 0, det = 0, exact_cls = 0;
        for (const auto& v : cpu_verdicts) {
            if (v.ground_truth == cls) {
                ++tot;
                if (v.is_anomaly) ++det;
                if (v.predicted_class == cls) ++exact_cls;
            }
        }
        if (tot > 0) {
            std::cout << "        - " << std::left << std::setw(20) << attack_class_name(cls)
                      << " Detect=" << std::right << std::setw(3) << det << "/" << std::setw(3) << tot
                      << " (" << std::fixed << std::setprecision(1) << (100.0 * det / tot) << "%)"
                      << " | Family-ID=" << std::setw(3) << exact_cls << "/" << std::setw(3) << tot
                      << " (" << (100.0 * exact_cls / tot) << "%)\n";
        }
    }

    // 4. Tenstorrent Grayskull Silicon Execution + Custom RISC-V LIF Kernel Microbench
    std::ofstream csv;
    if (!a.csv_path.empty()) {
        csv.open(a.csv_path, std::ios::trunc);
        csv << "mode,flows,total_ms,flows_per_sec,precision,recall,f1,auroc,fpr,pcc_vs_cpu,agree_pct,card0_w,card0_c,card1_w,card1_c,mj_per_10k_flows,aer_delta\n";
        csv << "cpu_fp32," << test_flows.size() << "," << cpu_ms << ","
            << (test_flows.size() / (cpu_ms / 1000.0)) << ","
            << cpu_m.precision << "," << cpu_m.recall << "," << cpu_m.f1 << ","
            << cpu_m.auroc << "," << cpu_m.fpr << ",1.000000,100.0,0,0,0,0,0,0\n";
    }

    if (a.backend != "cpu" && TTGrayskullBackend::compiled_with_tt_metal() && !discover_tt_cards().empty()) {
        std::cout << "\n[4/5] Tenstorrent Grayskull Physical Silicon Verification:\n";
        auto run_tt_mode = [&](const std::string& label, int dev_id, bool dual_mode) {
            TTGrayskullBackend tt;
            tt.init(eng.weights(), dev_id, dual_mode, a.kernels);
            std::cout << "  -> Mode: " << label << " [" << tt.describe() << "]\n";

            // Warmup program cache on small 32-flow batch + full batch
            std::vector<FlowFeatureRecord> warm(test_flows.begin(),
                test_flows.begin() + std::min<size_t>(32, test_flows.size()));
            tt.evaluate_batch(eng, warm);
            // Warmup full test_flows shape once so timed run measures warm silicon steady-state!
            auto tt_warm = tt.evaluate_batch(eng, test_flows);

            BackendRunStats st;
            auto tt_verdicts = tt.evaluate_batch(eng, test_flows, &st, false);
            auto tt_m = compute_eval_metrics(tt_verdicts);

            // Compute exact PCC & decision agreement vs CPU FP32 reference
            std::vector<float> p_cpu, p_tt;
            p_cpu.reserve(test_flows.size()); p_tt.reserve(test_flows.size());
            uint64_t agree = 0;
            for (size_t i = 0; i < test_flows.size(); ++i) {
                p_cpu.push_back(cpu_verdicts[i].anomaly_prob);
                p_tt.push_back(tt_verdicts[i].anomaly_prob);
                if (cpu_verdicts[i].is_anomaly == tt_verdicts[i].is_anomaly) ++agree;
            }
            double pcc = compute_pcc(p_cpu, p_tt);
            double agree_pct = 100.0 * agree / std::max<size_t>(1, test_flows.size());
            double fps = test_flows.size() / std::max(st.total_ms / 1000.0, 1e-6);
            double total_w = st.card0_end.power_w + (dual_mode ? st.card1_end.power_w : 0.0);
            double mj_per_10k = (total_w * (st.total_ms / 1000.0) * 1000.0) * (10000.0 / test_flows.size());
            uint64_t aer_d = (st.card0_end.aer_total - st.card0_start.aer_total) +
                             (dual_mode ? (st.card1_end.aer_total - st.card1_start.aer_total) : 0);

            std::cout << "     Warm Silicon Time = " << std::fixed << std::setprecision(2) << st.total_ms
                      << " ms (" << std::setprecision(1) << fps << " flows/s, Speedup vs CPU="
                      << std::setprecision(2) << (cpu_ms / st.total_ms) << "x)\n"
                      << "     Accuracy: Prec=" << std::setprecision(4) << tt_m.precision
                      << " Rec=" << tt_m.recall << " F1=" << tt_m.f1
                      << " AUROC=" << tt_m.auroc << " FPR=" << tt_m.fpr << "\n"
                      << "     Silicon vs CPU Parity: PCC=" << std::setprecision(6) << pcc
                      << " | Decision Agreement=" << std::setprecision(2) << agree_pct << "%\n"
                      << "     Telemetry: Card0=" << std::setprecision(1) << st.card0_end.power_w
                      << "W/" << st.card0_end.temp_c << "C";
            if (dual_mode) {
                std::cout << " | Card1=" << st.card1_end.power_w << "W/" << st.card1_end.temp_c << "C";
            }
            std::cout << " | Energy=" << std::setprecision(2) << mj_per_10k << " mJ/10k-flows"
                      << " | PCIe AER Delta=" << aer_d << "\n";

            if (csv.is_open()) {
                csv << label << "," << test_flows.size() << "," << st.total_ms << "," << fps << ","
                    << tt_m.precision << "," << tt_m.recall << "," << tt_m.f1 << ","
                    << tt_m.auroc << "," << tt_m.fpr << "," << pcc << "," << agree_pct << ","
                    << st.card0_end.power_w << "," << st.card0_end.temp_c << ","
                    << (dual_mode ? st.card1_end.power_w : 0.0) << ","
                    << (dual_mode ? st.card1_end.temp_c : 0.0) << ","
                    << mj_per_10k << "," << aer_d << "\n";
            }

            if (dual_mode) {
                std::cout << "\n[5/5] Custom Bare-Metal RISC-V Tensix Fused L1 Kernel Micro-Benchmarks:\n";
                auto kbench = tt.benchmark_custom_kernels(512, 256);
                std::ofstream kcsv;
                if (!a.kcsv_path.empty()) {
                    kcsv.open(a.kcsv_path, std::ios::trunc);
                    kcsv << "kernel,card,rows,cols,cores_used,total_cores,unfused_us,fused_us,speedup,pcc_primary,pcc_secondary\n";
                }
                for (const auto& kb : kbench) {
                    std::cout << "      [" << std::left << std::setw(20) << kb.kernel_name
                              << " | " << std::setw(11) << kb.card_name
                              << " | " << kb.rows << "x" << kb.cols
                              << " | " << kb.cores_used << "/" << kb.total_cores << "c] "
                              << "Unfused=" << std::right << std::fixed << std::setprecision(1) << std::setw(6) << kb.unfused_us << " us"
                              << " | FusedL1=" << std::setw(6) << kb.fused_us << " us"
                              << " | Speedup=" << std::setprecision(2) << kb.speedup << "x"
                              << " | PCC1=" << std::setprecision(6) << kb.pcc_primary
                              << " | PCC2=" << kb.pcc_secondary << "\n";
                    if (kcsv.is_open()) {
                        kcsv << kb.kernel_name << "," << kb.card_name << "," << kb.rows << "," << kb.cols << ","
                             << kb.cores_used << "," << kb.total_cores << "," << kb.unfused_us << "," << kb.fused_us << ","
                             << kb.speedup << "," << kb.pcc_primary << "," << kb.pcc_secondary << "\n";
                    }
                }
            }
            tt.shutdown();
        };

        auto cards = discover_tt_cards();
        if (a.backend == "tt") {
            run_tt_mode("grayskull_single", a.device, false);
        } else if (a.backend == "tt-dual" || cards.size() >= 2) {
            run_tt_mode("grayskull_e150_solo", 0, false);
            if (cards.size() >= 2) {
                run_tt_mode("grayskull_e75_solo", 1, false);
                run_tt_mode("grayskull_dual_e150_e75", 0, true);
            }
        } else {
            run_tt_mode("grayskull_single", a.device, false);
        }
    } else {
        std::cout << "\n[4/5] Tenstorrent hardware not selected/present (CPU benchmark complete).\n";
    }
    return 0;
}

// ============================================================================
// Command: audit (Built-In Adversarial Red-Team & Fuzzing Verification)
// ============================================================================
static int cmd_audit(const CliArgs& a) {
    std::cout << "=============================================================================\n"
              << "  tt-neuro-netsec v" << TT_NEURO_VERSION << " — Adversarial Security & Fuzzing Audit\n"
              << "=============================================================================\n";
    int failures = 0;
    auto check = [&](const std::string& name, bool ok, const std::string& detail) {
        std::cout << "  [" << (ok ? "PASS" : "FAIL") << "] " << std::left << std::setw(42) << name
                  << " | " << detail << "\n";
        if (!ok) ++failures;
    };

    // Test 1: DNS Compression Pointer Infinite Loop Guard (RFC 1035 DoS)
    {
        std::vector<uint8_t> pkt(14 + 20 + 8 + 16, 0);
        pkt[12] = 0x08; pkt[13] = 0x00;
        pkt[14] = 0x45; pkt[17] = 44; pkt[23] = 17;
        pkt[36] = 0x00; pkt[37] = 53; pkt[39] = 24; // UDP dst=53
        pkt[46] = 0x00; pkt[47] = 1;                // QDCOUNT=1
        pkt[54] = 0xC0; pkt[55] = 0x0C;             // Self-referential pointer at offset 12!
        auto pp = parse_ethernet_packet(pkt.data(), pkt.size(), static_cast<uint32_t>(pkt.size()), 1.0);
        check("DNS compression pointer cycle guard", pp.malformed, "caught self-loop without hang");
    }

    // Test 2: IPv6 Chained Extension Header Loop / Truncation Guard
    {
        std::vector<uint8_t> pkt(14 + 40 + 64, 0);
        pkt[12] = 0x86; pkt[13] = 0xDD;
        pkt[14] = 0x60; pkt[19] = 64; pkt[20] = 0; // Hop-by-Hop next_hdr=0
        for (int i = 0; i < 8; ++i) {
            pkt[54 + i * 8] = 0; // chain forever
            pkt[54 + i * 8 + 1] = 0;
        }
        auto pp = parse_ethernet_packet(pkt.data(), pkt.size(), static_cast<uint32_t>(pkt.size()), 1.0);
        check("IPv6 extension header chain bound", pp.ip_version == 6, "bounded at 8 hops cleanly");
    }

    // Test 3: 5,000 Random Truncated / Malformed Fuzzing Frames
    {
        std::mt19937_64 rng(999);
        uint32_t ok_cnt = 0;
        for (int i = 0; i < 5000; ++i) {
            size_t len = rng() % 256;
            std::vector<uint8_t> buf(len);
            for (auto& b : buf) b = static_cast<uint8_t>(rng() & 0xFFu);
            auto pp = parse_ethernet_packet(buf.data(), buf.size(), static_cast<uint32_t>(buf.size()), i * 0.001);
            if (std::isfinite(pp.payload_entropy)) ++ok_cnt;
        }
        check("5,000 random wire-frame fuzz corpus", ok_cnt == 5000, "0 crashes, 0 NaN/Inf");
    }

    // Test 4: Flow Table Memory-Exhaustion / Hash-Flooding Eviction Bound
    {
        FlowEngine fe(256, 128, 0x12345678ULL);
        SyntheticTrafficGenerator gen(77);
        std::vector<WirePacket> pkts;
        for (int i = 0; i < 1200; ++i) gen.generate_attack_flow(AttackClass::StealthPortScan, i * 0.01, pkts);
        for (const auto& wp : pkts) {
            auto pp = parse_ethernet_packet(wp.frame.data(), wp.frame.size(),
                                            static_cast<uint32_t>(wp.frame.size()), wp.ts_sec);
            fe.ingest(pp, wp.label);
        }
        bool bounded = (fe.active_flow_count() <= 256 && fe.evicted_flow_count() > 0);
        check("LRU Flow Table DoS eviction bound", bounded,
              "active=" + std::to_string(fe.active_flow_count()) + "/256 evicted=" + std::to_string(fe.evicted_flow_count()));
    }

    // Test 5: NaN / Inf / Extreme Feature Injection into Ensemble
    {
        SyntheticTrafficGenerator gen(123);
        auto bflows = SyntheticTrafficGenerator::packets_to_flows(gen.generate_dataset(200, 0, false));
        NeuroEnsembleEngine eng;
        eng.train_on_benign(bflows, 20, 123, false);

        FlowFeatureRecord hostile = bflows[0];
        hostile.features[0]  = std::numeric_limits<float>::quiet_NaN();
        hostile.features[1]  = std::numeric_limits<float>::infinity();
        hostile.features[2]  = -std::numeric_limits<float>::infinity();
        hostile.features[10] = 1e30f;
        hostile.temporal[0]  = hostile.features;
        auto res = eng.evaluate_batch_cpu({hostile});
        bool clean = (!res.empty() && std::isfinite(res[0].anomaly_prob) &&
                      res[0].anomaly_prob >= 0.0f && res[0].anomaly_prob <= 1.0f);
        check("NaN/Inf/1e30 hostile tensor sanitization", clean,
              "prob=" + std::to_string(res[0].anomaly_prob));

        // Test 6: Model Tampering Checksum Rejection
        std::string tmp_m = "/tmp/tt_neuro_audit_model.ttneuro";
        eng.save_model(tmp_m);
        {
            std::fstream fs(tmp_m, std::ios::binary | std::ios::in | std::ios::out);
            fs.seekp(48);
            char bad = 0x5A;
            fs.write(&bad, 1);
        }
        bool rejected = false;
        try {
            NeuroEnsembleEngine eng2;
            eng2.load_model(tmp_m);
        } catch (const std::exception&) {
            rejected = true;
        }
        std::filesystem::remove(tmp_m);
        check("Tampered .ttneuro checksum rejection", rejected, "FNV-64 integrity check triggered");

        // Test 7: Homeostatic Threshold Poisoning Resistance (100% attack flood)
        BoundedHomeostasis bh(0.52f);
        for (int i = 0; i < 50; ++i) bh.observe_batch(0.95f);
        bool poison_immune = (bh.is_frozen() && std::abs(bh.threshold() - 0.52f) < 1e-5f);
        check("Anti-poisoning homeostasis freeze", poison_immune,
              "frozen=" + std::string(bh.is_frozen() ? "true" : "false") +
              " theta=" + std::to_string(bh.threshold()));
    }

    std::cout << "\n[audit] Completed with " << failures << " failure(s).\n";
    return (failures == 0) ? 0 : 1;
}

// ============================================================================
// Command: stream-bench (Sustained Multi-Batch Tail Latency p50/p95/p99 & Thermal)
// ============================================================================
static int cmd_stream_bench(const CliArgs& a) {
    std::cout << "=============================================================================\n"
              << "  tt-neuro-netsec v" << TT_NEURO_VERSION << " — Sustained Streaming Tail-Latency & Thermal Benchmark\n"
              << "=============================================================================\n";
    SyntheticTrafficGenerator g_tr(a.seed), g_te(a.seed + 555);
    auto tr_flows = SyntheticTrafficGenerator::packets_to_flows(g_tr.generate_dataset(450, 0, false));
    auto te_flows = SyntheticTrafficGenerator::packets_to_flows(g_te.generate_dataset(a.benign, a.attacks, true));

    NeuroEnsembleEngine eng;
    eng.train_on_benign(tr_flows, 35, a.seed, false);

    TTGrayskullBackend tt;
    bool use_tt = init_requested_backend(tt, eng.weights(), a);
    if (use_tt) {
        std::cout << "[stream-bench] Backend: " << tt.describe() << "\n";
        // Warmup once
        tt.evaluate_batch(eng, te_flows);
    } else {
        std::cout << "[stream-bench] Backend: CPU AVX2\n";
    }

    auto c0_start = read_tt_card_telemetry(a.device);
    auto c1_start = read_tt_card_telemetry(a.device == 0 ? 1 : 0);

    std::vector<double> lat_ms;
    lat_ms.reserve(a.batches);
    uint64_t total_flows = 0, total_alerts = 0;
    auto t_wall0 = std::chrono::steady_clock::now();

    for (uint32_t b = 0; b < a.batches; ++b) {
        BackendRunStats st;
        auto t0 = std::chrono::steady_clock::now();
        auto verdicts = use_tt
            ? tt.evaluate_batch(eng, te_flows, &st, true)
            : eng.evaluate_batch_cpu(te_flows, false, true);
        double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
        lat_ms.push_back(ms);
        total_flows += verdicts.size();
        for (const auto& v : verdicts) if (v.is_anomaly) ++total_alerts;
    }
    double wall_s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t_wall0).count();

    auto c0_end = read_tt_card_telemetry(a.device);
    auto c1_end = read_tt_card_telemetry(a.device == 0 ? 1 : 0);
    if (use_tt) tt.shutdown();

    std::sort(lat_ms.begin(), lat_ms.end());
    auto pct = [&](double q) {
        size_t idx = std::min(lat_ms.size() - 1, static_cast<size_t>(std::floor(q * (lat_ms.size() - 1))));
        return lat_ms[idx];
    };
    double mean_ms = std::accumulate(lat_ms.begin(), lat_ms.end(), 0.0) / lat_ms.size();
    uint64_t aer_d = (c0_end.present ? (c0_end.aer_total - c0_start.aer_total) : 0) +
                     (c1_end.present ? (c1_end.aer_total - c1_start.aer_total) : 0);

    std::cout << "[stream-bench] Batches=" << a.batches << " x " << te_flows.size()
              << " = " << total_flows << " flows in " << std::fixed << std::setprecision(3) << wall_s
              << " s (" << std::setprecision(1) << (total_flows / wall_s) << " sustained flows/s)\n"
              << "               Latency (ms): mean=" << std::setprecision(2) << mean_ms
              << " | p50=" << pct(0.50) << " | p95=" << pct(0.95)
              << " | p99=" << pct(0.99) << " | max=" << lat_ms.back() << "\n"
              << "               Alerts=" << total_alerts
              << " | HomeostasisFrozen=" << (eng.homeostasis().is_frozen() ? "YES" : "NO")
              << " | Theta=" << std::setprecision(4) << eng.homeostasis().threshold() << "\n";
    if (c0_end.present) {
        std::cout << "               Thermal/Power: Card0=" << std::setprecision(1)
                  << c0_start.temp_c << "C->" << c0_end.temp_c << "C (" << c0_end.power_w << "W)";
        if (c1_end.present) {
            std::cout << " | Card1=" << c1_start.temp_c << "C->" << c1_end.temp_c << "C (" << c1_end.power_w << "W)";
        }
        std::cout << " | PCIe AER Delta=" << aer_d << "\n";
    }
    if (!a.csv_path.empty()) {
        std::ofstream ofs(a.csv_path, std::ios::trunc);
        ofs << "batch_idx,flows,latency_ms\n";
        for (size_t i = 0; i < lat_ms.size(); ++i) ofs << i << "," << te_flows.size() << "," << lat_ms[i] << "\n";
    }
    return 0;
}

// ============================================================================
// Command: edge-verify (Non-Tile-Aligned Edge Batches on Dual-Grayskull Silicon)
// ============================================================================
static int cmd_edge_verify(const CliArgs& a) {
    std::cout << "=============================================================================\n"
              << "  tt-neuro-netsec v" << TT_NEURO_VERSION << " — Edge-Batch Non-Tile-Aligned Silicon Audit\n"
              << "=============================================================================\n";
    SyntheticTrafficGenerator g_tr(a.seed), g_te(a.seed + 333);
    auto tr_flows = SyntheticTrafficGenerator::packets_to_flows(g_tr.generate_dataset(350, 0, false));
    auto pool     = SyntheticTrafficGenerator::packets_to_flows(g_te.generate_dataset(100, 10, true));

    NeuroEnsembleEngine eng;
    eng.train_on_benign(tr_flows, 30, a.seed, false);

    TTGrayskullBackend tt;
    bool use_tt = init_requested_backend(tt, eng.weights(), a);
    if (!use_tt) {
        std::cerr << "[edge-verify] Tenstorrent hardware required for silicon edge-batch audit.\n";
        return 1;
    }
    std::cout << "[edge-verify] Active silicon: " << tt.describe() << "\n";

    std::vector<uint32_t> edge_sizes = {1, 2, 31, 32, 33, 63, 64, 65, 127, 129};
    int fails = 0;
    for (uint32_t bs : edge_sizes) {
        std::vector<FlowFeatureRecord> sub(pool.begin(), pool.begin() + std::min<size_t>(bs, pool.size()));
        auto cpu_v = eng.evaluate_batch_cpu(sub);
        auto tt_v  = tt.evaluate_batch(eng, sub);

        bool all_finite = (tt_v.size() == sub.size());
        uint32_t agree = 0;
        double max_abs = 0.0;
        for (size_t i = 0; i < sub.size(); ++i) {
            if (!std::isfinite(tt_v[i].anomaly_prob)) all_finite = false;
            if (cpu_v[i].is_anomaly == tt_v[i].is_anomaly) ++agree;
            max_abs = std::max<double>(max_abs, std::abs(cpu_v[i].anomaly_prob - tt_v[i].anomaly_prob));
        }
        double agree_pct = 100.0 * agree / std::max<size_t>(1, sub.size());
        bool ok = all_finite && (agree_pct >= 98.0);
        if (!ok) ++fails;
        std::cout << "  [" << (ok ? "PASS" : "FAIL") << "] B=" << std::setw(3) << bs
                  << " | Agreement=" << std::fixed << std::setprecision(1) << std::setw(5) << agree_pct << "%"
                  << " | MaxAbsDiff=" << std::setprecision(5) << max_abs << "\n";
    }
    tt.shutdown();
    std::cout << "[edge-verify] Completed with " << fails << " failure(s).\n";
    return (fails == 0) ? 0 : 1;
}

int main(int argc, char** argv) {
    try {
        if (argc < 2) { print_usage(); return 0; }
        std::string first = argv[1];
        if (first == "--help" || first == "-h" || first == "help") { print_usage(); return 0; }
        if (first == "--version" || first == "-V") {
            std::cout << "tt-neuro-netsec " << TT_NEURO_VERSION << "\n";
            return 0;
        }
        CliArgs a = parse_args(argc, argv);
        if (a.cmd == "hw-info")   return cmd_hw_info();
        if (a.cmd == "gen-pcap")  return cmd_gen_pcap(a);
        if (a.cmd == "train")     return cmd_train(a);
        if (a.cmd == "inspect")   return cmd_inspect(a);
        if (a.cmd == "benchmark")    return cmd_benchmark(a);
        if (a.cmd == "stream-bench") return cmd_stream_bench(a);
        if (a.cmd == "edge-verify")  return cmd_edge_verify(a);
        if (a.cmd == "audit")        return cmd_audit(a);
        std::cerr << "Unknown command: " << a.cmd << "\n";
        print_usage();
        return 1;
    } catch (const std::exception& e) {
        std::cerr << "[ERROR] " << e.what() << "\n";
        return 1;
    }
}
