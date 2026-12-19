# Session Charter — `tt-neuro-netsec_spinoza_1797716504`

| Field | Value |
|---|---|
| **Session Directory** | `tt-neuro-netsec_spinoza_1797716504` |
| **Topic** | Tenstorrent Grayskull Neuromorphic Packet/Network Inspection & Security Anomaly Detection Ensemble (`tt-neuro-netsec`) |
| **Host System** | `spinoza` (`Ubuntu 22.04.5 LTS`, Linux `6.8.0-149-generic`, `x86_64`, 16 CPU cores, 64 GiB RAM) |
| **Session Start (Unix)** | `1797716504` (`2026-12-19T15:41:44-06:00`) |
| **Planned Engineering Window** | ~3 hours (deep build + real Dual-Grayskull silicon execution + multi-round recursive adversarial audit + publication & validated single-line curl install) |
| **Target Public Repository** | `https://github.com/danindiana/tt-neuro-netsec` |
| **Accelerators** | Dual Tenstorrent Grayskull: **e150** (`/dev/tenstorrent/0`, `12×9 = 108` Tensix cores, PCIe Gen4×16) + **e75** (`/dev/tenstorrent/1`, `11×8 = 88` Tensix cores, PCIe Gen3×4) |
| **Software Stack** | Polyglot Compiled Architecture: C++20 Modular Libraries (`libnetsec_dpi`, `libnetsec_flow`, `libnetsec_neuro`, `libnetsec_tt`) + Custom RISC-V Tensix C++ Compute/Dataflow Kernels (`tt-metal v0.55.0`, `clang++-17`, `libc++`) + Rust Workspace (`tt-neuro-dpi`, `tt-neuro-orchestrator`) + Python reserved strictly for offline plotting/validation |

---

## Goal Addendum (`2026-12-19T15:54:45-06:00`)

Incorporate the following architectural mandates across all build & recursive improvement cycles:
1. **Custom Tenstorrent Grayskull RISC-V Tensix Kernels in C++:** Author and silicon-verify bare-metal RISC-V Tensix compute & dataflow kernels (`kernels/lif_step_*.cpp`, `kernels/lsm_step_*.cpp`, and `kernels/hdc_bipolar_*.cpp`) executing directly in Grayskull L1 SRAM across multi-core grids.
2. **Modular Component/Crate/Library Decomposition:** Decompose monolithic headers/code into cleanly separated compiled libraries and crates:
   - **C++20 Modular Static Libraries (`libs/`):** `netsec-dpi` (`libnetsec_dpi.a`), `netsec-flow` (`libnetsec_flow.a`), `netsec-neuro` (`libnetsec_neuro.a`), `netsec-tt` (`libnetsec_tt.a`), plus C-ABI shared library (`libtt_neuro_capi.so`).
   - **Rust Workspace (`rust/`):** `crates/tt-neuro-dpi` (memory-safe hot-path L2/L3/L4/L7 DPI + PCAP parser + 64-D feature extraction), `crates/tt-neuro-orchestrator` (`tt-neuro-ctl` compiled Rust streaming pipeline, Prometheus `/metrics` server, alert router, and live FFI/IPC bridge to the C++20 Grayskull engine).
3. **Zero Python Monoliths on Hot Paths:** All packet inspection, feature extraction, neuromorphic inference, kernel dispatch, and streaming orchestration execute in compiled C++20 & Rust. Python is reserved exclusively for offline diagram/plot generation (`scripts/generate_diagrams.py`, `scripts/generate_plots.py`) and independent offline statistical verification.

---

## Mission Objectives

1. **Zero-Dependency Packet/Flow Inspection Core:**
   - Full wire-format Ethernet II, 802.1Q/802.1ad VLAN, IPv4, IPv6 (loop-safe extension header walking), TCP, UDP, ICMP/ICMPv6 parser.
   - Layer-7 Deep Packet Inspection dissectors: DNS (compression-pointer cycle-safe QNAME & subdomain entropy), TLS ClientHello (SNI & JA3-style cipher/extension fingerprinting), HTTP/1.x (Slowloris & injection heuristics), and raw payload Shannon entropy + chi-square uniformity.
   - Native `.pcap` reader/writer + live Linux `AF_PACKET` interface sniffer with BPF-style expression filtering + DoS-resistant bounded LRU flow table.
2. **5-Expert Heterogeneous Neuromorphic & Tensor Security Ensemble:**
   - **Expert 1 (`SNN-LIF`)**: Multi-timescale Leaky Integrate-and-Fire Spiking Neural Network (fast/medium/slow membrane leak $\beta \in \{0.50, 0.80, 0.95\}$) executing on physical Grayskull silicon via **custom RISC-V Tensix LIF compute/reader/writer kernels** in L1 SRAM + Tensix FPU synaptic matmuls.
   - **Expert 2 (`LSM-Reservoir`)**: Spiking Liquid State Machine / Neuromorphic Reservoir Computer (`256` Dale's-law balanced spiking neurons, spectral radius $\rho = 0.88$) with Ridge-trained temporal readout — offloaded to **Grayskull e75 (`device_id=1`)** in Dual-Card heterogeneous mode!
   - **Expert 3 (`Neuro-AE`)**: Tile-aligned (`64→128→32→128→64`) Denoising Autoencoder scoring both global reconstruction MSE and max-feature Mahalanobis residual on Tensix matrix engines.
   - **Expert 4 (`HDC-VSA`)**: `2048`-dimensional Hyperdimensional Computing / Vector Symbolic Architecture encoder binding continuous + protocol/port/flag/JA3/DNS tokens into bipolar hypervectors for fast cosine-distance prototype matching on Grayskull.
   - **Expert 5 (`DPI-Spectral`)**: Deterministic protocol, spectral periodicity (C2 beaconing autocorrelation), port-scan fan-out sketch, amplification asymmetry, and malformed header expert.
   - **Adaptive Meta-Arbiter**: Calibrated log-odds fusion with attack-family attribution, explainable top-K feature provenance, and bounded neuromorphic homeostatic threshold control.
3. **Live Silicon Verification & Benchmarking:**
   - Verify bit-accurate/PCC numerical parity between CPU FP32 reference and Grayskull BF16/BFP8 silicon execution (`PCC > 0.995`, decision agreement `> 99%`).
   - Measure real throughput (packets/sec, flows/sec), latency (p50/p95/p99), detection accuracy (Precision, Recall, F1, AUROC across 10 attack families), and lock-free hardware telemetry (Watts, °C, AICLK MHz, mJ per 10,000 flows, `0` PCIe AER errors).
4. **Recursive Self-Improving Adversarial Audit Cycles (≥ 3 Rounds):**
   - Red-team the parser (fuzzing, truncation, IPv6 extension loops, DNS pointer loops, hash-table flood), kernel/runtime (NaN/Inf/subnormal injection, L1 CB safety, `flock` UMD concurrency), and ML/neuromorphic ensemble (mimicry evasion, jittered C2 beaconing, polymorphic DNS tunneling, slow-drift threshold poisoning, benign burst false-positive storms).
   - Quantify failures, engineer targeted fixes & architectural upgrades, re-verify on silicon, and document every before/after improvement.
5. **Publication-Grade Deliverables:**
   - Verbose, evidence-backed `README.md` with rendered architecture/dataflow/benchmark diagrams in `diagrams/` (`.mmd` + `.png` + `.svg`) and plots in `plots/`.
   - Validated single-line `curl -fsSL https://raw.githubusercontent.com/danindiana/tt-neuro-netsec/main/install.sh | sh` installer tested end-to-end against the live public GitHub repository and release artifacts!
