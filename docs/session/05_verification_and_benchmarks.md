# Verification & Live Silicon Benchmarks (`spinoza`)

All measurements below were captured directly on physical **Tenstorrent Grayskull e150** (`/dev/tenstorrent/0`, `12×9 = 108` cores, PCIe Gen4×16) and **Grayskull e75** (`/dev/tenstorrent/1`, `11×8 = 88` cores, PCIe Gen3×4) after Cycle 3 optimizations (`data/bench_final_{1k,2k,4k}.csv`, `data/kernels_final.csv`).

---

## 1. End-to-End 5-Expert Ensemble Batch Scaling (CPU vs e150 vs e75 vs Dual 196-Core)

| Batch Size | Backend Mode | Latency (ms) | Throughput (flows/s) | Speedup vs CPU | Precision | Recall | F1 | AUROC | FPR | PCC vs CPU | Agreement | Board Power | Energy (mJ / 10k flows) | PCIe AER Δ |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|
| **1,000** | `cpu_fp32` (AVX2) | `85.37` | `11,714` | `1.00×` | `0.9950` | `1.0000` | `0.9975` | `1.0000` | `0.33%` | `1.000000` | `100.0%` | — | — | `0` |
| **1,000** | `grayskull_e150_solo` (108c) | `10.57` | `94,609` | `8.08×` | `0.9975` | `1.0000` | `0.9988` | `1.0000` | `0.17%` | `0.999467` | `99.90%` | `43.0 W` (`27.4°C`) | `4,545` | `0` |
| **1,000** | `grayskull_e75_solo` (88c) | `11.17` | `89,503` | `7.64×` | `0.9975` | `1.0000` | `0.9988` | `1.0000` | `0.17%` | `0.999467` | `99.90%` | **`26.0 W`** (`36.0°C`) | **`2,905`** | `0` |
| **1,000** | **`grayskull_dual_196c`** (58/42) | **`9.93`** | **`100,689`** | **`8.60×`** | `0.9975` | `1.0000` | `0.9988` | `1.0000` | `0.17%` | `0.999467` | `99.90%` | `43+26 W` | `6,853` | `0` |
| **1,998** | `cpu_fp32` (AVX2) | `184.06` | `10,855` | `1.00×` | `0.9938` | `1.0000` | `0.9969` | `1.0000` | `0.42%` | `1.000000` | `100.0%` | — | — | `0` |
| **1,998** | `grayskull_e150_solo` (108c) | `18.77` | `106,439` | `9.81×` | `0.9963` | `1.0000` | `0.9981` | `1.0000` | `0.25%` | `0.999472` | `99.90%` | `43.0 W` (`29.7°C`) | `4,040` | `0` |
| **1,998** | `grayskull_e75_solo` (88c) | `20.48` | `97,575` | `8.99×` | `0.9963` | `1.0000` | `0.9981` | `1.0000` | `0.25%` | `0.999472` | `99.90%` | **`26.0 W`** (`37.8°C`) | **`2,665`** | `0` |
| **1,998** | **`grayskull_dual_196c`** (58/42) | **`18.21`** | **`109,731`** | **`10.11×`** | `0.9963` | `1.0000` | `0.9981` | `1.0000` | `0.25%` | `0.999472` | `99.90%` | `44+27 W` | `6,470` | `0` |
| **3,998** | `cpu_fp32` (AVX2) | `368.41` | `10,852` | `1.00×` | `0.9864` | `1.0000` | `0.9932` | `1.0000` | `0.92%` | `1.000000` | `100.0%` | — | — | `0` |
| **3,998** | `grayskull_e150_solo` (108c) | `36.68` | `108,996` | `10.04×` | `0.9852` | `1.0000` | `0.9925` | `1.0000` | `1.00%` | `0.998161` | `99.85%` | `44.0 W` (`30.1°C`) | `4,037` | `0` |
| **3,998** | `grayskull_e75_solo` (88c) | `40.46` | `98,811` | `9.11×` | `0.9852` | `1.0000` | `0.9925` | `1.0000` | `1.00%` | `0.998161` | `99.85%` | **`27.0 W`** (`38.5°C`) | **`2,732`** | `0` |
| **3,998** | **`grayskull_dual_196c`** (58/42) | **`32.44`** | **`123,249`** | **`11.36×`** | `0.9852` | `1.0000` | `0.9925` | `1.0000` | `1.00%` | `0.998161` | `99.85%` | `45+27 W` | `5,842` | `0` |

---

## 2. Custom Bare-Metal RISC-V Tensix Fused L1 Kernel Micro-Benchmarks

| Custom RISC-V Kernel | Card | Tensor Shape | Cores | Unfused `ttnn` (µs) | **Fused L1 RISC-V (µs)** | **Speedup** | PCC Output 1 | PCC Output 2 |
|---|---|---|---:|---:|---:|---:|---:|---:|
| **`Fused-L1-LIF`** | Grayskull `e150` | `512 × 256` | `108 / 108` | `87.0` | **`38.5`** | **`2.26×`** | `0.997080` | `0.997997` |
| **`Fused-L1-LSM`** | Grayskull `e150` | `512 × 256` | `108 / 108` | `94.8` | **`34.5`** | **`2.75×`** | `0.997774` | `0.988858` |
| **`Fused-L1-HDC-Bipolar`** | Grayskull `e150` | `512 × 2048` | `108 / 108` | `287.2` | **`138.6`** | **`2.07×`** | **`1.000000`** | **`1.000000`** |
| **`Fused-L1-LIF`** | Grayskull `e75` | `512 × 256` | `88 / 88` | `96.5` | **`45.7`** | **`2.11×`** | `0.997080` | `0.997997` |
| **`Fused-L1-LSM`** | Grayskull `e75` | `512 × 256` | `88 / 88` | `100.5` | **`42.4`** | **`2.37×`** | `0.997774` | `0.988858` |
| **`Fused-L1-HDC-Bipolar`** | Grayskull `e75` | `512 × 2048` | `88 / 88` | `350.8` | **`169.1`** | **`2.07×`** | **`1.000000`** | **`1.000000`** |

---

## 3. Compiled Hot-Path DPI, Sanitizer & Security Verification Summary
- **C++20 Wire-Format DPI + Flow Ingestion:** `420.8 kPkts/s` (single-threaded)
- **Rust (`#![forbid(unsafe_code)]`) Wire-Frame Fuzzer (`tt-neuro-ctl fuzz`):** `25,000` hostile frames in `7.82 ms` (**`3.20 M pkts/s`**, `0` panics, `0` unsafe)
- **ASan + UBSan Unit & Integration Suite (`make test-asan`):** `14/14 PASS`, `0` leaks, `0` undefined behavior
- **Rust Cargo Workspace Tests (`cargo test`):** `3/3 PASS`, `0` compiler warnings
- **Built-in Security & Fuzzing Audit (`tt-neuro-netsec audit`):** `7/7 PASS`
- **Adversarial Red-Team 8-Probe Suite (`redteam_audit`):** `100.0%` (400/400) 10-class Family-ID, `100.0%` detection on all hard evasion probes (jittered C2, stealth Type-A DNS tunnel, distributed 16-bot scan, tiny-packet 443 covert channel, native IPv6 + 802.1Q VLAN SYN6/ICMPv6 attacks), `0.0%` FPR on OOD benign 4K/CDN burst storm, `+0.0000` drift on 13% slow-drift poisoning.
- **Non-Tile-Aligned Edge-Batch Silicon Audit (`edge-verify`, `B = 1..129`):** `10/10 PASS` across the Dual-Card `B >= 64` threshold (`98.4%–100.0%` agreement).
- **Sustained 50,000-Flow Dual-Grayskull Streaming (`stream-bench`, 25 × 2,000 flows):** `114,770.2 sustained flows/s`, `p50 = 17.36 ms`, `p99 = 17.67 ms`, `max = 17.70 ms` (`jitter_CV = 0.74%`), `e150: 30.8→31.0°C (45W)`, `e75: 38.8→38.7°C (27W)`, `PCIe AER Delta = 0`.
- **Rust -> C99 FFI -> Dual-Grayskull Silicon (`tt-neuro-ctl-tt`):** `11,768` packets parsed in `#![forbid(unsafe_code)]` Rust at `269.1 kPkts/s` and inferred directly on Dual-Card 196-Core silicon (`DEVICES_FREE` verified).

- **Interactive Rust Ratatui TUI on Live Dual-Grayskull Silicon (`tt-neuro-tui-tt --tt`):**
  - Passed 20-layout headless multi-resolution verification (`80x24`, `100x30`, `120x36`, `160x45` × 5 tabs, `0` panics) directly against `Grayskull dev0 (12x9=108c) + dev1 (11x8=88c) [DUAL-CARD 196-CORE BALANCED 58/42]` with `DEVICES_FREE` post-run.
  - Exported 5 XML-validated, pixel-inspected vector SVG screenshots into [`screenshots/`](../../screenshots/) with live Dual-Grayskull telemetry (`e150 1202 MHz 43.0W 28.3C`, `e75 1000 MHz 24.0W 35.5C`, `AER=0`) and `0/40 (0.0% FPR)` on OOD benign 4K/CDN burst injection.
  - Verified Rust unit suite (`6/6` tests including hostile terminal sizes `24x8..220x60`, Unicode/empty filters, JSONL export, and XML escaping) + live VT100 PTY 11-keystroke smoke test (`exit_code=0`, `alt_enter=True`, `alt_leave=True`) + `--pcap` replay.

- **Deep Intel X540-T2 10GbE (`ixgbe`) <-> Dual-Card Grayskull 196-Core Integration Suite (`v1.3.0`):**
  - `9/9` live hardware stages PASSED (`data/x540_grayskull_integration.csv`), `0` kernel drops, `0` NIC `rx_missed_errors`, `0` PCIe AER across all 4 PCIe endpoints (`0c:00.0`, `0c:00.1`, `01:00.0`, `10:00.0`).
  - Stage 3 physical copper-wire closed-loop (`enp12s0f0 -> switch -> enp12s0f1 -> Dual Grayskull`): `16,404/16,404` (`100.00%`) frames delivered @ `458.28 Mbps`, `16/16` RSS queues active, `97,422 flows/s` (`10.26 ms`), `AUROC=1.0000`, `Recall=1.0000`, `FPR=0.17%`, `100.00%` (`400/400`) 10-class Family-ID.
  - Stage 4 `TPACKET_V3` `PACKET_FANOUT_HASH` scaling (`1, 2, 4, 8` workers): `16,000/16,000` (`100.0%`) on all 4 runs, `897.1–923.7 Mbps` (peaking `942.7 Mbps` / `81.7 kPkts/s`), `0` drops.
  - Stage 6 simultaneous shared-PCIe-switch contention stress (`X540` `878.3 Mbps` || `Dual Grayskull 196c`): `p50 = 17.05 ms -> 17.11 ms` (`+0.34%` delta, `116,735 flows/s`), `0` AER.
  - Integrated live X540 telemetry + `--iface` `TPACKET_V3` capture directly into `tt-neuro-netsec`, Rust `tt-neuro-ctl` (CLI + Prometheus `/metrics`), and Rust Ratatui `tt-neuro-tui` / `tt-neuro-tui-tt`.
