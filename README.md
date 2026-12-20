<p align="center">
  <img src="assets/logo-banner.png" alt="tt-neuro-netsec — Tenstorrent Grayskull Neuromorphic Network Security Ensemble" width="100%" />
</p>

<p align="center">
  <a href="#polyglot-modular-architecture"><img src="https://img.shields.io/badge/Architecture-Rust%20%2B%20C%2B%2B20%20%2B%20RISC--V%20Tensix-orange?style=flat-square" alt="Architecture" /></a>
  <a href="#interactive-rust-ratatui-tui-tt-neuro-tui"><img src="https://img.shields.io/badge/Ratatui%20TUI-tt--neuro--tui%20v1.3.0-f778ba?style=flat-square" alt="TUI" /></a>
  <a href="#intel-x540-t2-10gbe--dual-grayskull-hardware-integration"><img src="https://img.shields.io/badge/Intel%20X540--T2-TPACKET__V3%20%7C%20942%20Mbps%20%7C%200%20Drops-ff8c00?style=flat-square" alt="X540-T2" /></a>
  <a href="#verified-dual-grayskull-silicon-benchmarks"><img src="https://img.shields.io/badge/Tenstorrent-Dual%20Grayskull%20e150%20%2B%20e75%20(196%20Cores)-3fb950?style=flat-square" alt="Silicon" /></a>
  <a href="#1-end-to-end-batch-scaling-cpu-vs-e150-vs-e75-vs-dual-196-core"><img src="https://img.shields.io/badge/Peak%20Silicon-123%2C249%20flows%2Fs%20(11.36x)-58a6ff?style=flat-square" alt="Peak Throughput" /></a>
  <a href="#recursive-self-improving-adversarial-audit-cycles-03"><img src="https://img.shields.io/badge/AUROC-1.0000%20%7C%20Family--ID%20100%25-bc8cff?style=flat-square" alt="Detection" /></a>
  <a href="#testing-sanitizers--reproducibility"><img src="https://img.shields.io/badge/Rust%20DPI-%23!%5Bforbid(unsafe__code)%5D%20%7C%20ASan%2FUBSan%20Clean-39c5cf?style=flat-square" alt="Memory Safety" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-yellow?style=flat-square" alt="License: MIT" /></a>
</p>

**`tt-neuro-netsec`** is a production-grade, compiled polyglot (**Rust + C++20 + Bare-Metal RISC-V Tensix C++ Kernels**) packet/network inspection and **5-expert heterogeneous neuromorphic anomaly detection ensemble** engineered for **Tenstorrent Grayskull (`e150` + `e75`)** accelerators—with seamless portable CPU AVX2/native fallback so any Linux host can install and run it in seconds.

> **Zero Python monoliths on hot paths:** All wire-format packet parsing, Deep Packet Inspection (DPI), flow extraction, spiking neural network inference, bare-metal RISC-V Tensix kernel execution, and Prometheus metrics streaming run in compiled **Rust** and **C++20**. Python is reserved strictly for offline diagram/plot generation (`scripts/`).

---

## Single-Line Validated `curl` Install

Install the verified Linux release binaries (`tt-neuro-netsec`, `tt-neuro-ctl`, `tt-neuro-tui`, `libtt_neuro_capi.so`, and bare-metal RISC-V `kernels/`) with SHA256 checksum verification and automatic post-install security & TUI render self-tests:

```sh
curl -fsSL https://raw.githubusercontent.com/danindiana/tt-neuro-netsec/main/install.sh | sh
```

### Installer Options

```sh
# Install into a custom directory
curl -fsSL https://raw.githubusercontent.com/danindiana/tt-neuro-netsec/main/install.sh | TT_NEURO_INSTALL_DIR="$HOME/bin" sh

# Build directly from source (including Tenstorrent Grayskull tt-metal binary if TT_METAL_HOME is set)
curl -fsSL https://raw.githubusercontent.com/danindiana/tt-neuro-netsec/main/install.sh | TT_NEURO_FROM_SOURCE=1 TT_NEURO_WITH_TT_METAL=1 sh
```

### 10-Second Quickstart

```sh
# 1. Launch the interactive Rust Ratatui SOC dashboard (works on CPU or Dual Grayskull!)
tt-neuro-tui

# 2. Inspect detected Tenstorrent cards, live sysfs/hwmon telemetry & backend support
tt-neuro-netsec hw-info

# 3. Run built-in adversarial security & parser fuzzing audit
tt-neuro-netsec audit

# 4. Inspect a self-contained live demo stream (or pass --pcap capture.pcap / --iface eth0)
tt-neuro-netsec inspect --demo --format table

# 5. Run compiled Rust orchestrator (3.20M pkts/s memory-safe fuzzer + Prometheus /metrics)
tt-neuro-ctl telemetry
tt-neuro-ctl fuzz --count 25000
tt-neuro-ctl serve-metrics --port 9199
```

---

## Interactive Rust Ratatui TUI (`tt-neuro-tui`)

`tt-neuro-tui` is a real-time, zero-bloat terminal Security Operations Center (SOC) dashboard built with **[Ratatui](https://ratatui.rs/) (`v0.30.2`)** + `crossterm`, wired directly via our C99 FFI ABI (`libtt_neuro_capi.so` / `libtt_neuro_capi_tt.so`) to both portable CPU AVX2 and physical **Dual-Card Tenstorrent Grayskull 196-Core silicon**.

![tt-neuro-tui Overview Dashboard on Live Dual Grayskull](screenshots/01-overview-tenstorrent.svg)

### 6 Purpose-Built Operational Views & 5 Switchable Themes (`[t]`)

- **`[1]` Overview (`Tenstorrent` theme):** 6 live KPI cards (throughput, flows/packets inspected, anomaly rate, CUSUM homeostasis guard, Tenstorrent silicon power/temp/AER, and **live NIC Wire I/O**), throughput sparkline, 5-expert mean firing gauges, 10-class cyber-attack attribution bar chart, and live alert feed.
- **`[2]` Alerts & Forensics (`Cyberpunk` theme):** Scrollable, live-filterable (`[/]`) flow/alert table with instant Anomalies-Only vs All-Flows toggle (`[a]`), right-side per-flow forensics panel showing calibrated probabilities from all 5 neuromorphic experts (`S/L/A/H/D`), top-3 feature provenance drivers, and one-key JSONL export (`[e]`).
- **`[3]` Neuromorphic Experts (`Dracula` theme):** Live activation sparklines for all 5 heterogeneous experts (`SNN-LIF`, `LSM-Reservoir`, `Neuro-AE`, `HDC-VSA`, `DPI-Spectral`), empirical benchmarks for all 4 bare-metal RISC-V Tensix Fused L1 kernels, and live Meta-Arbiter consensus & CUSUM state.
- **`[4]` Grayskull Silicon (`Phosphor` theme):** Live sysfs/hwmon telemetry for **Device 0 (`e150` 12×9 = 108 cores, 1202 MHz)** and **Device 1 (`e75` 11×8 = 88 cores, 1000 MHz)** — AICLK, power/TDP gauges, ASIC temperature gauges, PCIe AER counters, thermal sparklines, live **2D Tensix Worker Mesh**, and an Intel X540-T2 PCIe fabric summary strip.
- **`[5]` NIC Telemetry & PCIe Inspector (`Tenstorrent` theme):** Selectable (`↑`/`↓` or `j`/`k`) inventory of all physical PCIe NICs (prioritizing Intel X540-T2 10GbE ports), deep port hardware inspector (driver, firmware, PCIe BDF, negotiated vs max link width & advisory, Tenstorrent switch locality, MAC/IPv4/MTU/duplex, HW timestamping, RX/TX rings, Toeplitz RSS hash key symmetry audit, Flow Director & missed/CRC/AER counters), live wire RX/TX throughput sparklines, and a **16-queue hardware RSS distribution bar chart** (`ethtool -S`).
- **`[6]` Live Audit & Controls (`Nord` theme):** Full 4-cycle adversarial red-team scorecard paired with live interactive stress-testing triggers (`[x]` inject 10-class attack wave, `[b]` inject 40 OOD benign 4K/CDN burst flows to prove `0.0%` FPR live!).

<details>
<summary><strong>Click to expand all 5 additional live Dual-Grayskull TUI screenshots (Alerts, Experts, Silicon, NICs, Audit)</strong></summary>

#### `[2]` Alerts & Forensics (`Cyberpunk`)
![Alerts & Forensics](screenshots/02-alerts-forensics-cyberpunk.svg)

#### `[3]` Neuromorphic Experts & RISC-V Kernels (`Dracula`)
![Neuromorphic Experts](screenshots/03-experts-dracula.svg)

#### `[4]` Dual-Card Grayskull Silicon & 2D Tensix Mesh (`Phosphor`)
![Grayskull Silicon](screenshots/04-grayskull-silicon-phosphor.svg)

#### `[5]` Live NIC Telemetry, PCIe Fabric & 16-Queue RSS (`Tenstorrent`)
![NIC Telemetry](screenshots/05-nic-telemetry-tenstorrent.svg)

#### `[6]` Adversarial Red-Team Scorecard & Live Controls (`Nord`)
![Audit & Controls](screenshots/06-audit-controls-nord.svg)

</details>

### TUI Launch Modes & Keybindings

```sh
# Live interactive wire-simulator stream on CPU AVX2 (or --no-sim-attacks for benign-only baseline)
tt-neuro-tui
tt-neuro-tui --no-sim-attacks

# Live Dual-Card Tenstorrent Grayskull 196-Core hardware TUI (choose card 0 e150, card 1 e75, or both!)
export TT_METAL_HOME="/path/to/tt-metal" ARCH_NAME="grayskull"
./bin/tt-neuro-tui-tt --cards both --theme phosphor --tab silicon
./bin/tt-neuro-tui-tt --cards e150     # Card 0 solo (108 cores)
./bin/tt-neuro-tui-tt --cards e75      # Card 1 solo (88 cores, 26W efficiency champion)
sudo -E ./bin/tt-neuro-tui-tt --cards both --iface enp12s0f0 --fanout 4 --tab silicon

# Inspect a real PCAP capture interactively
tt-neuro-tui --pcap capture.pcap --tab alerts --theme cyberpunk

# Headless CI verification & vector SVG screenshot export
tt-neuro-tui --check-render
tt-neuro-tui --export-svg screenshots/
```

| Key | Action |
|---|---|
| `1`..`6` / `Tab` / `Shift+Tab` | Switch between Overview, Alerts, Experts, Silicon, **NICs** (live wire rates, PCIe locality, RSS hash audit, 16-queue RSS bars), and Audit views |
| `j`/`k`, `↑`/`↓`, `PgUp`/`PgDn` | Navigate alerts & forensics table (Tab 2) or select physical NIC port (Tab 5) |
| `/` (`Enter` / `Esc`) | Filter alerts live by IP, protocol, attack class, or feature driver |
| `a` | Toggle **Anomalies-Only** vs **All Flows** in Inspector |
| `x` | Inject live 10-class cyber-attack wave (triggers CUSUM homeostasis freeze) |
| `b` | Inject 40 OOD benign 4K/CDN burst flows (verify `0.0%` FPR live) |
| `s` | Cycle simulator mode: **Sim:All** → **Sim:Benign** → **Sim:Idle** (also `--no-sim-attacks` / `--sim-idle`) |
| `[` / `]` | Lower / raise live anomaly threshold `θ` (`0.10` .. `0.95`, ±`0.02` steps) |
| `c` | Quick live LAN / baseline recalibration (`4s` `TPACKET_V3` on `--iface`, uploads to Grayskull & saves `models/lan_calibrated.ttneuro`) |
| `d` | Switch active scanning card(s) live: **Both (196c)** / **Card 0 (`e150` 108c)** / **Card 1 (`e75` 88c)** / **CPU** (also `--cards <both\|0\|e150\|1\|e75\|cpu>`) |
| `e` | Export currently filtered alerts to JSONL (`--export-jsonl`) |
| `t` | Cycle color theme (`Tenstorrent` / `Cyberpunk` / `Phosphor` / `Dracula` / `Nord`) |
| `+` / `-` | Increase / decrease live update speed (`50 ms` .. `3000 ms`, `20.0 Hz` .. `0.3 Hz`) |
| `Space` / `r` / `?` / `q` | Pause stream / Reset counters / Help overlay / Clean exit |

---

## Headline Verified Silicon Results (`spinoza`: Grayskull `e150` + `e75`, 196 Cores)

| Metric | Measured Result | Hardware / Verification Basis |
|---|---|---|
| **Peak Ensemble Throughput** | **`123,249 flows/s`** (`32.44 ms` / 4,000 flows) | Dual Grayskull `e150` (108c) + `e75` (88c), **11.36× vs CPU** |
| **Energy Efficiency Champion** | **`2,665 mJ / 10k flows`** (**`3,753 flows/J`**) | Grayskull `e75` Solo @ **`26.0 W`**, `37.8°C`, `97.6k flows/s` |
| **Custom RISC-V Fused L1 LIF Kernel** | **`38.0 µs`** (`e150`) / **`45.6 µs`** (`e75`) | **`2.31×`** / **`2.20×`** vs 6 unfused `ttnn` DRAM ops (`PCC=0.998`) |
| **Custom RISC-V Fused L1 LSM Kernel** | **`34.5 µs`** (`e150`) / **`42.7 µs`** (`e75`) | **`2.75×`** / **`2.48×`** vs 6 unfused `ttnn` DRAM ops (`PCC=0.998`) |
| **Custom RISC-V Fused L1 HDC-Bipolar** | **`140.0 µs`** (`e150`) / **`167.9 µs`** (`e75`) | **`2.04×`** / **`2.08×`** vs 3 unfused `ttnn` DRAM ops (**`PCC=1.000000` bit-exact**) |
| **Custom RISC-V Fused L1 AE-SqErr** | **`26.0 µs`** (`e150`) / **`31.9 µs`** (`e75`) | **`1.89×`** / **`1.84×`** vs 3 unfused `ttnn` DRAM ops (`PCC=0.999624`) |
| **50,000-Flow Sustained Streaming** | **`114,770 flows/s`** (`p50=17.36ms`, `p99=17.67ms`) | Dual 196-core `jitter_CV=0.74%`, `+0.2°C` thermal delta, `0` AER |
| **Rust -> C99 FFI -> Dual Grayskull** | **`269.1 kPkts/s` Rust DPI -> 196-Core Silicon** | `tt-neuro-ctl-tt` linked to `libtt_neuro_capi_tt.so` (`0` unsafe DPI) |
| **Edge-Batch Silicon Audit (`B=1..129`)** | **`10 / 10 PASS`** (`98.4%–100.0%` agreement) | Zero tile-padding bleed across `B >= 64` Dual-Card threshold |
| **Unsupervised Detection Quality** | **`AUROC = 1.0000`**, **`Recall = 100.0%`**, **`F1 = 0.9988`** | Trained **strictly on benign flows**; `FPR = 0.17%–0.83%` |
| **10-Class Attack Family Attribution** | **`100.0%` (`400 / 400`)** | Exact classification across all 10 cyber-attack families |
| **Silicon vs CPU Numerical Parity** | **`PCC = 0.99947`**, **`99.93%` agreement** | HiFi4 Tensix matmuls + 4 custom BF16 L1 kernels vs FP32 golden |
| **Hard Adversarial Red-Team Suite** | **`10 / 10 PASS`** (`100%` NDSS'21 pad+jitter, `0.0%` OOD FPR) | Jittered C2, Type-A DNS, 16-bot scan, 443 bypass, IPv6+VLAN, NDSS'21 traffic-space evasion, ICE Conformal + Elastic Sketch |
| **Research-Distilled Upgrades (v1.4)** | **10 Landmark Papers Integrated** ([Synthesis](docs/LITERATURE_SYNTHESIS_10_PAPERS.md)) | TRANSCENDENT ICE conformal p-values, DeepAID benign-ref counterfactuals (`±σ`), OnlineHD sharpening, Whisper DFT, Kitsune AfterImage, HorusEye fast-path, Elastic Sketch |
| **Compiled Hot-Path DPI Speed** | **`3.20 M pkts/s`** (Rust fuzz) / **`421 kPkts/s`** (C++20 flow ingest) | `#![forbid(unsafe_code)]` Rust crate + ASan/UBSan clean C++20 |
| **Hardware Stability** | **`0` PCIe AER errors**, `DEVICES_FREE` verified | `flock()` single-process UMD guard + clean RAII `CloseDevices` |
| **Intel X540-T2 Wire-to-Silicon** | **`16,404 / 16,404` (`100%`)** @ `942.7 Mbps` peak, **`0` drops** | `TPACKET_V3` + 16q RSS -> Dual Grayskull (`FPR=0.17%`, `100%` Family-ID, **`+0.34%`** shared-switch delta) |

---

## Intel X540-T2 10GbE <-> Dual-Grayskull Hardware Integration

`tt-neuro-netsec` includes a zero-subprocess, kernel-native **Intel X540-AT2 (`8086:1528`, `ixgbe`)** capture and telemetry subsystem (`include/x540_nic.hpp`, `src/x540_integration_suite.cpp`) that pairs **Linux `AF_PACKET` `TPACKET_V3` zero-copy mmap rings + `PACKET_FANOUT_HASH`** with live `SIOCETHTOOL` hardware counter & PCIe fabric locality auditing.

![Intel X540-T2 to Dual Grayskull PCIe Pipeline](diagrams/05_x540_grayskull_pcie_pipeline.png)

### Empirical 6-Stage Physical Wire Integration Results (`spinoza`)

Verified end-to-end across **physical Intel X540-T2 Port 0 (`enp12s0f0`, `0000:0c:00.0`) -> copper switch -> Port 1 (`enp12s0f1`, `0000:0c:00.1`) -> `TPACKET_V3` -> Dual-Card Tenstorrent Grayskull (`e150` 108c + `e75` 88c = 196 cores)** (raw CSV: [`data/x540_grayskull_integration.csv`](data/x540_grayskull_integration.csv)):

![Intel X540-T2 <-> Dual Grayskull Integration Plot](plots/06_x540_grayskull_wire_integration.png)

| Stage | Physical Hardware Test | Measured Result | Kernel Drops / NIC Missed / AER | Status |
|---|---|---|---|---|
| **Stage 1** | PCIe Fabric & X540/Grayskull Audit | Both X540 ports UP `1000Mbps`, `fw 0x8000052f`, `16q` RSS, `PCIe Gen2 x2`; detected **Shared PCIe Switch `[0000:0a:00.0]` with Grayskull `e75`** | `0` / `0` / **`0`** | **PASS** |
| **Stage 2** | Passive Live LAN (`enp12s0f0`, 4w `FANOUT_HASH`) | Zero-copy `TPACKET_V3` mmap capture straight into Dual-Grayskull | `0` / `0` / **`0`** | **PASS** |
| **Stage 3** | Closed-Loop Physical Wire 10-Class Cyber Detection (`f0 -> f1 -> 196c Silicon`) | **`16,404 / 16,404` (`100.00%`)** delivery @ `458.3 Mbps` (`16/16` RSS queues); **`97,422 flows/s`** (`10.26 ms`); **`AUROC = 1.0000`**, **`Recall = 1.0000`**, **`FPR = 0.17%`**, **`100.00%` (`400/400`) Family-ID**, `99.90%` Silicon-CPU parity | `0` / `0` / **`0`** | **PASS** |
| **Stage 4** | Multi-Queue `TPACKET_V3` `PACKET_FANOUT_HASH` Stress (`1, 2, 4, 8` workers) | **`16,000 / 16,000` (`100.0%`)** on all 4 runs, peaking at **`923.7–942.7 Mbps`** (`80.1–81.7 kPkts/s`, ~99% 1GbE payload ceiling), all `16/16` X540 RSS queues active | `0` / `0` / **`0`** | **PASS** |
| **Stage 5** | Native IPv6 TCP SYN Wire Path (`f0 -> f1`) | **`400 / 400` (`100.0%`)** native IPv6 frames parsed cleanly | `0` / `0` / **`0`** | **PASS** |
| **Stage 6** | **Shared-PCIe-Switch Contention Stress** (`X540 [0c:00.{0,1}]` Wire Blast \|\| `Dual Grayskull [01:00.0 + 10:00.0]`) | Dual-Grayskull `p50`: **`17.05 ms` -> `17.11 ms` (`+0.34%` delta, `116,735 flows/s`)** while simultaneously blasting **`878.3 Mbps`** (`30,912` wire frames) across shared switch `[0000:0a:00.0]` | `0` / `0` / **`0` (all 4 PCIe devices)** | **PASS** |

### Real-Wire Hardware Findings Caught & Solved
1. **IEEE 802.3 60-Byte Minimum Ethernet MAC Padding (`include/packet_dpi.hpp`):** Physical X540 wire transmission pads 54-byte TCP SYN/ACK frames to 60 bytes; stripping trailing MAC zero-padding via IPv4 `tot_len` / IPv6 `pay_len` reduced real-wire parser drift to **0/556 field diffs** (`100.00%` software-vs-wire parity).
2. **Asymmetric 16-Queue Toeplitz RSS Detection (`ETHTOOL_GRSSH`):** Default `ixgbe` Toeplitz keys (`db:5e:37:19...`) produced `3,161` cross-queue `A->B` vs `B->A` inversions across 16 CPU NAPI softirqs; `hw-info` now automatically audits Toeplitz symmetry and advises symmetric key programming (`sudo ethtool -X enp12s0f1 hkey 6d:5a:6d:5a:...`).
3. **Cross-UID `fs.protected_regular=2` UMD Lock Fix (`include/tt_grayskull_backend.hpp`):** Opening `/tmp/grayskull_tt_metal_umd.lock` with `O_RDONLY` first allows seamless `sudo CAP_NET_RAW` + non-root `flock()` interoperability on hardened Linux kernels.

```sh
# Build & run the full 6-stage Intel X540-T2 <-> Dual-Grayskull hardware suite
make x540-suite x540-suite-tt
sudo -E ./bin/x540_integration_suite_tt --tx enp12s0f0 --rx enp12s0f1

# Live zero-copy TPACKET_V3 inspection & TUI directly on X540-T2
sudo -E ./bin/tt-neuro-netsec-tt inspect --iface enp12s0f0 --fanout 4 --duration 10 --backend tt-dual
sudo -E ./bin/tt-neuro-tui-tt --tt --iface enp12s0f0 --fanout 4 --tab silicon
```

---

## Polyglot Modular Architecture

![Polyglot Compiled Architecture](diagrams/01_system_polyglot_architecture.png)

Rather than a single monolithic script or header dump, `tt-neuro-netsec` is decomposed into cleanly separated compiled libraries, Rust crates, and bare-metal RISC-V Tensix kernels:

```text
tt-neuro-netsec/
├── kernels/                      # 4 Bare-metal Tenstorrent Grayskull RISC-V Tensix C++ kernel suites (12 files)
│   ├── lif_step_{reader,compute,writer}.cpp      # Fused L1 Leaky Integrate-and-Fire (CB0..CB7)
│   ├── lsm_step_{reader,compute,writer}.cpp      # Fused L1 Spiking Liquid State Machine
│   ├── hdc_bipolar_{reader,compute,writer}.cpp   # Fused L1 2048-D Bipolar Sign Quantizer
│   └── ae_sqerr_{reader,compute,writer}.cpp      # Fused L1 Autoencoder Standardized Squared Error
├── libs/                         # Modular C++20 compiled static/shared libraries
│   ├── netsec-dpi/               # -> lib/libnetsec_dpi.a     (L2–L7 DPI, PCAP I/O, AF_PACKET)
│   ├── netsec-flow/              # -> lib/libnetsec_flow.a    (LRU flow table, sketches, traffic gen)
│   ├── netsec-neuro/             # -> lib/libnetsec_neuro.a   (5-expert ensemble, CUSUM, formatters)
│   ├── netsec-tt/                # -> lib/libnetsec_tt.a      (Dual-Grayskull 196c backend + sysfs)
│   └── netsec-capi/              # -> lib/libtt_neuro_capi.so (Pure C99 FFI ABI for Rust/Go/C)
├── rust/                         # Compiled Rust Workspace (DPI + Orchestrator + Ratatui TUI)
│   └── crates/
│       ├── tt-neuro-dpi/         # #![forbid(unsafe_code)] zero-copy L2–L7 DPI & PCAP reader
│       ├── tt-neuro-orchestrator/# -> bin/tt-neuro-ctl (streaming orchestrator + Prometheus /metrics)
│       └── tt-neuro-tui/         # -> bin/tt-neuro-tui (Ratatui v0.30.2 interactive SOC dashboard)
├── screenshots/                  # Crisp vector SVG screenshots captured on live Dual Grayskull
├── include/                      # Public C++20 headers + include/tt_neuro_capi.h (C99 ABI)
├── src/                          # CLI entrypoint (main.cpp) & Red-Team audit (redteam_audit.cpp)
├── tests/                        # ASan/UBSan C++20 unit & integration suite (test_suite.cpp)
├── diagrams/                     # Editable Mermaid (.mmd) sources + rendered dark-theme PNGs
├── plots/                        # Empirical silicon scaling, kernel, energy & audit plots
├── data/                         # Raw measured silicon CSV benchmark artifacts
├── docs/session/                 # Full session charter, HW inventory, math spec & audit log
├── scripts/                      # Offline-only matplotlib diagram/plot generators
├── install.sh                    # Validated POSIX single-line curl | sh installer
└── Makefile                      # Modular polyglot build targets (libs, cpu, tt, rust, test, test-asan)
```

---

## 5-Expert Heterogeneous Neuromorphic Security Ensemble

![5-Expert Neuromorphic Ensemble on Dual Grayskull](diagrams/02_dual_grayskull_5expert_ensemble.png)

Every network flow is transformed into a **tile-aligned 64-dimensional feature vector** $\mathbf{x} \in \mathbb{R}^{64}$ plus an **8-step temporal frame sequence** $\mathbf{X}^{(1..8)} \in \mathbb{R}^{8 \times 64}$ capturing packet/byte rates, bidirectional ratios, inter-arrival statistics, autocorrelation periodicity, Fano burstiness, TCP flag distributions, bounded 256-bit per-source port/IP fan-out sketches, payload Shannon entropy & chi-square uniformity, nibble bigram entropy, DNS label entropy/depth/QTYPE, TLS ClientHello SNI entropy & JA3 rarity, HTTP Slowloris/injection markers, and ICMP/VLAN/fragmentation indicators.

Micro-batches of $B$ flows (padded to Grayskull's native `32×32` tile geometry) are sharded proportionally **`58%` → Grayskull `e150` (108 cores)** and **`42%` → Grayskull `e75` (88 cores)** with **zero duplicate PCIe uploads**, executing all 5 complementary experts:

1. **Expert 1 — Multi-Timescale Spiking Neural Network (`SNN-LIF`, On-Silicon):**
   - Two spiking layers (`64 → 128 → 64`, $T=8$ steps) with three biologically inspired membrane decay banks: **Fast** ($\beta=0.50$, floods/scans), **Medium** ($\beta=0.80$, brute-force/exfil), and **Slow** ($\beta=0.95$, C2 beaconing/Slowloris).
   - Executes synaptic projections on Tensix FPU matrix engines (`HiFi4`) and membrane leak + Heaviside firing + soft reset directly in L1 SRAM via our custom bare-metal RISC-V kernel (`kernels/lif_step_*.cpp`).
2. **Expert 2 — Spiking Liquid State Machine Reservoir (`LSM-Reservoir`, On-Silicon):**
   - `256`-neuron sparse recurrent liquid ($15\%$ density, **Dale's Law** $80\%$ excitatory / $20\%$ inhibitory, spectral radius normalized via power iteration to $\rho(\mathbf{W}_{\text{res}}) = 0.88 < 1$ guaranteeing the Echo State Property).
   - Runs custom RISC-V Fused L1 leaky-`tanh` graded spiking updates (`kernels/lsm_step_*.cpp`) + closed-form Ridge Regression readout predicting self-consistent benign temporal dynamics.
3. **Expert 3 — Tile-Aligned Denoising Autoencoder (`Neuro-AE`, On-Silicon):**
   - Symmetric bottleneck (`64 → 128 → 32 → 128 → 64`, every dimension an exact multiple of `32`) trained strictly on benign traffic using mini-batch Adam with Gaussian denoising ($\sigma=0.05$) and SiLU activations.
   - Scores $E_{\text{AE}} = \sqrt{0.65\,\text{MSE} + 0.35\,\max_d r_d^2/8}$ to catch localized zero-day protocol/payload anomalies.
4. **Expert 4 — 2048-D Hyperdimensional Computing / VSA (`HDC-VSA`, On-Silicon):**
   - Projects normalized flow vectors into `2048`-dimensional bipolar hypervectors via orthogonal random matrix `[64 × 2048]` (exact multiple of `512` for Grayskull's 8 DRAM banks!), quantized via our custom RISC-V Fused L1 Bipolar Sign kernel (`kernels/hdc_bipolar_*.cpp`, **`PCC = 1.000000`**), and matched by cosine similarity against `16` K-means benign traffic prototypes.
5. **Expert 5 — Protocol & Spectral DPI Expert (`DPI-Spectral`, Host Overlap):**
   - Runs concurrently on the host CPU while both Grayskull ASICs execute, evaluating deterministic threat evidence (malformed TCP Xmas/Null/SYN+FIN flags, source scan fan-out, IAT periodicity peaks, DNS tunneling entropy/QTYPE, UDP amplification ratios, Slowloris partial headers, and oversized high-entropy ICMP payloads).
6. **Adaptive Meta-Arbiter + Dual-Timescale CUSUM Homeostasis:**
   - Reliability-weighted log-odds fusion + high-precision specialist Noisy-OR floor + verified bulk-inbound-TCP scale prior (eliminating OOD benign CDN burst false positives) + **Dual-Timescale CUSUM Anti-Poisoning Guard** that freezes threshold adaptation under both sudden floods (`>12%`) and sustained slow-drift poisoning (`>5%` for 3 batches).

---

## Custom Bare-Metal RISC-V Tensix Kernels (`kernels/`)

![Bare-Metal RISC-V Tensix Fused L1 Kernels](diagrams/03_riscv_tensix_fused_l1_kernels.png)

Each custom kernel suite uses **contiguous Circular Buffers (`c_0..c_7`)** with **zero intermediate DRAM round-trips**, **zero CB race conditions**, and **cached `Program` objects** (updating only `SetRuntimeArgs` per temporal step):

- **`Fused-L1-LIF`** (`kernels/lif_step_{reader,compute,writer}.cpp`): Fuses `V_decay = beta * V_prev` → `V_tilde = V_decay + I_syn` → dual-DST SFPU `S_out = gez(V_tilde - theta)` + `Reset = theta * S_out` → `V_next = V_tilde - Reset` into **1 single L1 pass** (replacing 6 unfused DRAM ops).
- **`Fused-L1-LSM`** (`kernels/lsm_step_{reader,compute,writer}.cpp`): Fuses `(1-λ)U_prev` + `λ·tanh(Drive)` → `U_next` (packed simultaneously to writer `CB6` and compute-private `CB5`) → `S_out = U_next · gez(U_next - θ_r)` into **1 single L1 pass**.
- **`Fused-L1-HDC-Bipolar`** (`kernels/hdc_bipolar_{reader,compute,writer}.cpp`): Fuses `2·gez(x) - 1` directly inside one SFPU DST pass over `[B × 2048]` hypervectors (replacing 3 unfused DRAM passes with **bit-exact `PCC = 1.000000`**).
- **`Fused-L1-AE-SqErr`** (`kernels/ae_sqerr_{reader,compute,writer}.cpp`): Fuses `((X - X_hat) * inv_sd)^2` directly in Tensix L1 SRAM across `[B × 64]` autoencoder outputs (replacing 3 unfused DRAM passes with **`1.89×` speedup** and **`PCC = 0.999624`**).

---

## Verified Dual-Grayskull Silicon Benchmarks

All measurements were collected directly on physical **Grayskull `e150`** (`/dev/tenstorrent/0`, `12×9 = 108` cores, PCIe Gen4×16, `1202 MHz`) and **Grayskull `e75`** (`/dev/tenstorrent/1`, `11×8 = 88` cores, PCIe Gen3×4, `1000 MHz`) running `tt-kmd 1.33`, `fw 80.17.0.0`, and `tt-metal v0.55.0` (raw CSVs in [`data/`](data/)).

### 1. End-to-End Batch Scaling (CPU vs `e150` vs `e75` vs Dual 196-Core)

![Throughput and Scaling Plot](plots/01_throughput_and_scaling.png)

| Batch Size | Backend Mode | Latency (ms) | Throughput (flows/s) | Speedup vs CPU | Precision | Recall | F1 | AUROC | FPR | PCC vs CPU | Agreement | Board Power | Energy (mJ / 10k) | AER Δ |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|
| **1,000** | `cpu_fp32` (AVX2) | `85.37` | `11,714` | `1.00×` | `0.9950` | `1.0000` | `0.9975` | `1.0000` | `0.33%` | `1.000000` | `100.0%` | — | — | `0` |
| **1,000** | `grayskull_e150_solo` (108c) | `10.57` | `94,609` | `8.08×` | `0.9975` | `1.0000` | `0.9988` | `1.0000` | `0.17%` | `0.999467` | `99.90%` | `43 W` (`27.4°C`) | `4,545` | `0` |
| **1,000** | `grayskull_e75_solo` (88c) | `11.17` | `89,503` | `7.64×` | `0.9975` | `1.0000` | `0.9988` | `1.0000` | `0.17%` | `0.999467` | `99.90%` | **`26 W`** (`36.0°C`) | **`2,905`** | `0` |
| **1,000** | **`grayskull_dual_196c`** | **`9.93`** | **`100,689`** | **`8.60×`** | `0.9975` | `1.0000` | `0.9988` | `1.0000` | `0.17%` | `0.999467` | `99.90%` | `43+26 W` | `6,853` | `0` |
| **1,998** | `cpu_fp32` (AVX2) | `184.06` | `10,855` | `1.00×` | `0.9938` | `1.0000` | `0.9969` | `1.0000` | `0.42%` | `1.000000` | `100.0%` | — | — | `0` |
| **1,998** | `grayskull_e150_solo` (108c) | `18.77` | `106,439` | `9.81×` | `0.9963` | `1.0000` | `0.9981` | `1.0000` | `0.25%` | `0.999472` | `99.90%` | `43 W` (`29.7°C`) | `4,040` | `0` |
| **1,998** | `grayskull_e75_solo` (88c) | `20.48` | `97,575` | `8.99×` | `0.9963` | `1.0000` | `0.9981` | `1.0000` | `0.25%` | `0.999472` | `99.90%` | **`26 W`** (`37.8°C`) | **`2,665`** | `0` |
| **1,998** | **`grayskull_dual_196c`** | **`18.21`** | **`109,731`** | **`10.11×`** | `0.9963` | `1.0000` | `0.9981` | `1.0000` | `0.25%` | `0.999472` | `99.90%` | `44+27 W` | `6,470` | `0` |
| **3,998** | `cpu_fp32` (AVX2) | `368.41` | `10,852` | `1.00×` | `0.9864` | `1.0000` | `0.9932` | `1.0000` | `0.92%` | `1.000000` | `100.0%` | — | — | `0` |
| **3,998** | `grayskull_e150_solo` (108c) | `36.68` | `108,996` | `10.04×` | `0.9852` | `1.0000` | `0.9925` | `1.0000` | `1.00%` | `0.998161` | `99.85%` | `44 W` (`30.1°C`) | `4,037` | `0` |
| **3,998** | `grayskull_e75_solo` (88c) | `40.46` | `98,811` | `9.11×` | `0.9852` | `1.0000` | `0.9925` | `1.0000` | `1.00%` | `0.998161` | `99.85%` | **`27 W`** (`38.5°C`) | **`2,732`** | `0` |
| **3,998** | **`grayskull_dual_196c`** | **`32.44`** | **`123,249`** | **`11.36×`** | `0.9852` | `1.0000` | `0.9925` | `1.0000` | `1.00%` | `0.998161` | `99.85%` | `45+27 W` | `5,842` | `0` |

### 2. Bare-Metal RISC-V Tensix Fused L1 Kernel Micro-Benchmarks

![Custom RISC-V Kernel Speedups](plots/02_custom_riscv_kernel_speedups.png)

| Custom RISC-V Kernel | Card | Tensor Shape | Worker Cores | Unfused `ttnn` (µs) | **Fused L1 RISC-V (µs)** | **Speedup** | PCC Output 1 | PCC Output 2 |
|---|---|---|---:|---:|---:|---:|---:|---:|
| **`Fused-L1-LIF`** | Grayskull `e150` | `512 × 256` | `108 / 108` | `88.0` | **`38.0`** | **`2.31×`** | `0.997080` | `0.997997` |
| **`Fused-L1-LSM`** | Grayskull `e150` | `512 × 256` | `108 / 108` | `94.7` | **`34.5`** | **`2.75×`** | `0.997774` | `0.988858` |
| **`Fused-L1-HDC-Bipolar`** | Grayskull `e150` | `512 × 2048` | `108 / 108` | `285.8` | **`140.0`** | **`2.04×`** | **`1.000000`** | **`1.000000`** |
| **`Fused-L1-AE-SqErr`** | Grayskull `e150` | `512 × 256` | `108 / 108` | `49.2` | **`26.0`** | **`1.89×`** | `0.999624` | `0.999624` |
| **`Fused-L1-LIF`** | Grayskull `e75` | `512 × 256` | `88 / 88` | `100.3` | **`45.6`** | **`2.20×`** | `0.997080` | `0.997997` |
| **`Fused-L1-LSM`** | Grayskull `e75` | `512 × 256` | `88 / 88` | `105.9` | **`42.7`** | **`2.48×`** | `0.997774` | `0.988858` |
| **`Fused-L1-HDC-Bipolar`** | Grayskull `e75` | `512 × 2048` | `88 / 88` | `349.4` | **`167.9`** | **`2.08×`** | **`1.000000`** | **`1.000000`** |
| **`Fused-L1-AE-SqErr`** | Grayskull `e75` | `512 × 256` | `88 / 88` | `58.6` | **`31.9`** | **`1.84×`** | `0.999624` | `0.999624` |

### 3. Sustained 50,000-Flow Streaming Stability & Tail Latency (`stream-bench`)

![50k Flow Sustained Streaming Tail Latency](plots/05_streaming_tail_latency.png)

Continuous 25-batch × 2,000-flow (`50,000` flows) streaming on Dual Grayskull `e150 + e75` (196 cores): **`114,770.2 sustained flows/s`**, **`p50 = 17.36 ms`**, **`p95 = 17.59 ms`**, **`p99 = 17.67 ms`**, **`max = 17.70 ms`** (**`0.74%` jitter CV**), thermal delta `e150: 30.8°C→31.0°C (45 W)` / `e75: 38.8°C→38.7°C (27 W)`, **`0` PCIe AER errors**, and `HomeostasisFrozen = YES` under 40% attack stream!

### 4. Power & Energy Efficiency Pareto Frontier

![Power and Energy Telemetry](plots/03_energy_efficiency_pareto.png)

---

## Recursive Self-Improving Adversarial Audit (Cycles 0→3)

![Adversarial Audit Loop](diagrams/04_recursive_adversarial_audit_loop.png)
![Adversarial Audit Progression](plots/04_adversarial_audit_progression.png)

Full technical forensics are documented in [`docs/session/04_adversarial_audit_log.md`](docs/session/04_adversarial_audit_log.md). Summary of real bugs and vulnerabilities discovered and eliminated across 3 recursive red-team cycles:

1. **Cycle 0 → 1 (Hardware Bring-Up & Silicon Optimization):**
   - Fixed `tt-metal v0.55.0` dual-chip open (`CreateDevices({0, 1})` instead of sequential `open_device`), eliminated a latent CB16 read/write race in `lsm_step_compute.cpp`, re-indexed all custom kernels to contiguous `c_0..c_7`, introduced persistent per-shape device scratch pools + immutable zero-state `t=0` tensors + cached RISC-V `Program` objects + `HiFi4` matmuls + 3rd custom kernel (`Fused-L1-HDC-Bipolar`).
   - **Result:** `e150` throughput surged `27.8k → 99.2k flows/s` (`3.57×`), energy fell `15.5 → 4.3 J/10k flows`, and CPU parity jumped `PCC 0.9844 → 0.9994`.
2. **Cycle 2 (Red-Team Evasion, False-Positive Storm & Latent Bug Discovery):**
   - **Real Latent Bug Caught:** `FlowEngine::ingest()` decoded `bool ack = (fl & 0x10u) != 0` but omitted `if (ack) ++f.ack_cnt;`, silently zeroing `ack_ratio` across all TCP flows!
   - **OOD Benign 4K/CDN Download Burst Storm (`Probe 5`):** Dropped from **`100/100 FP (100% FPR)` → `0/100 FP (0.0% FPR)`** via verified bulk-inbound-TCP scale calibration.
   - **10-Class Family-ID Attribution (`Probe 1`):** Jumped from **`77.5%` (`310/400`; `C2=0%`, `SYN=20%`) → `100.0%` (`400/400`)** across all 10 cyber-attack classes.
   - **Sub-Threshold 13% Slow-Drift Poisoning (`Probe 6`):** Upgraded `BoundedHomeostasis` with Dual-Timescale CUSUM freeze (`drift +0.0400 → +0.0000`, `frozen = YES`).
3. **Cycle 3 (Counter-Audit, 196-Core Dual-Card Sharding & Polyglot Polish):**
   - **Guard-Bypass Counter-Audit (`Probe 7`):** Hardened bulk-TCP guard against tiny-packet inbound port-443 covert channels (`40/40 = 100.0%` detected).
   - **Heterogeneous 58/42 Dual-Card Data Parallelism:** Scaled peak throughput to **`123,249 flows/s` (`11.36×` vs CPU)** with zero duplicate PCIe transfers.
   - Fixed Rust `BrokenPipe` panic when piping JSONL to `head`, fixed sticky table alignment in `print_alert_table()`, and achieved **zero compiler warnings** across C++20 and Rust.

---

## CLI & Orchestrator Reference

### `tt-neuro-netsec` (C++20 Portable) / `tt-neuro-netsec-tt` (Tenstorrent Grayskull Hardware)

```sh
# Generate a labeled synthetic Ethernet/IPv4/TCP/UDP/ICMP/DNS/TLS/HTTP .pcap
tt-neuro-netsec gen-pcap --pcap data/sample.pcap --benign 500 --attacks 30

# Train the 5-expert neuromorphic ensemble on benign traffic (writes FNV-64 signed .ttneuro)
tt-neuro-netsec train --benign 600 --epochs 40 --model models/default.ttneuro

# Inspect a .pcap file in TUI table, JSONL, CEF, or SARIF 2.1.0 format
tt-neuro-netsec inspect --pcap data/sample.pcap --model models/default.ttneuro --format table
tt-neuro-netsec inspect --pcap data/sample.pcap --model models/default.ttneuro --format jsonl
tt-neuro-netsec inspect --pcap data/sample.pcap --model models/default.ttneuro --format cef
tt-neuro-netsec inspect --pcap data/sample.pcap --model models/default.ttneuro --format sarif > report.sarif

# Live Linux AF_PACKET interface inspection with BPF-style filtering (requires CAP_NET_RAW / sudo)
sudo tt-neuro-netsec inspect --iface enp12s0f1 --filter "tcp port 443" --duration 15 --format jsonl

# Run Dual-Card Grayskull 196-Core silicon benchmark, 50K-flow streaming & edge-batch audit
export TT_METAL_HOME="/path/to/tt-metal" ARCH_NAME="grayskull"
tt-neuro-netsec-tt benchmark --backend tt-dual --benign 2400 --attacks 160 --csv data/bench.csv --kcsv data/kernels.csv
tt-neuro-netsec-tt stream-bench --backend tt-dual --benign 1200 --attacks 80 --batches 25
tt-neuro-netsec-tt edge-verify --backend tt-dual
```

### `tt-neuro-ctl` / `tt-neuro-ctl-tt` (Compiled Rust Orchestrator + `#![forbid(unsafe_code)]` DPI)

```sh
# Inspect PCAP via memory-safe Rust DPI + C99 FFI bridge (CPU or live Dual-Grayskull silicon!)
tt-neuro-ctl inspect-pcap data/sample.pcap --model models/default.ttneuro --jsonl
make rust-tt && ./bin/tt-neuro-ctl-tt inspect-pcap data/sample.pcap --model models/default.ttneuro --tt

# Live Prometheus /metrics endpoint (Tenstorrent Temp, Watts, AICLK, PCIe AER, Host Load)
tt-neuro-ctl serve-metrics --port 9199
curl -s http://127.0.0.1:9199/metrics

# Stress-fuzz the zero-unsafe Rust wire parser
tt-neuro-ctl fuzz --count 100000
```

---

## Building from Source & Testing

```sh
# 1. Build all modular C++20 static libs, libtt_neuro_capi.so, portable CLI, and Rust workspace
make all

# 2. (Optional, on Tenstorrent Grayskull hosts with tt-metal v0.55.0 + clang++-17)
export TT_METAL_HOME="/path/to/tt-metal" ARCH_NAME="grayskull"
make tt

# 3. Run full C++20 + Rust unit, integration, fuzzing & security audit tests
make test

# 4. Run AddressSanitizer + UndefinedBehaviorSanitizer suite (14/14 PASS, 0 leaks/UB)
make test-asan

# 5. Run the 7-Probe Adversarial Red-Team & Evasion Harness
g++ -std=c++20 -O3 -Iinclude -o bin/redteam_audit src/redteam_audit.cpp -lpthread && ./bin/redteam_audit

# 6. Regenerate diagrams & plots offline (only place Python/matplotlib is used)
python3 scripts/generate_diagrams.py && python3 scripts/generate_plots.py
```

---

## Session Documentation & Architecture Artifacts

- [`docs/session/01_session_charter.md`](docs/session/01_session_charter.md) — Mission charter & polyglot compiled architecture addendum
- [`docs/session/02_hardware_and_environment.md`](docs/session/02_hardware_and_environment.md) — Dual Grayskull `e150` + `e75` hardware & UMD safety inventory
- [`docs/session/03_architecture_and_math.md`](docs/session/03_architecture_and_math.md) — Complete mathematical specification of all 5 experts & CUSUM homeostasis
- [`docs/session/04_adversarial_audit_log.md`](docs/session/04_adversarial_audit_log.md) — Detailed Cycle 0→3 recursive adversarial audit & bug-fix log
- [`docs/session/05_verification_and_benchmarks.md`](docs/session/05_verification_and_benchmarks.md) — Full verified silicon benchmark tables
- [`diagrams/README.md`](diagrams/README.md) — Mermaid (`.mmd`) & rendered `.png` diagram index

---

## License

Released under the [MIT License](LICENSE).
