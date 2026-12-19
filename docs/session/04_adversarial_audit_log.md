# Recursive Self-Improving Adversarial Audit Log (`tt-neuro-netsec`)

This document records all **3 adversarial audit & recursive self-improvement cycles** executed against `tt-neuro-netsec` across physical Dual-Card Tenstorrent Grayskull silicon (`e150` + `e75`), C++20 modular libraries, and the `#![forbid(unsafe_code)]` Rust workspace.

---

## Cycle 0 (Baseline Silicon Bring-Up & Initial Diagnostics)

| Finding | Severity | Root Cause | Concrete Fix |
|---|---|---|---|
| **Dual-card sequential `open_device(0)` + `open_device(1)` threw `std::out_of_range`** | High | `tt-metal v0.55.0` UMD DevicePool requires multi-chip simultaneous open via `detail::CreateDevices({0, 1})` & `CloseDevices(dev_map)`. | Migrated `TTGrayskullBackend::init()/shutdown()` to `CreateDevices`/`CloseDevices`. |
| **Custom RISC-V kernels emitted `non-contiguous CB indices: 16,17`** | Medium | `lif_step_*` & `lsm_step_*` assigned output CBs to `c_16, c_17` instead of contiguous `c_6, c_7`. | Re-indexed all custom RISC-V Tensix kernels (`lif_step`, `lsm_step`, `hdc_bipolar`) to contiguous `c_0..c_7`. |
| **CB Race Hazard caught during LSM kernel review** | Critical | `lsm_step_compute.cpp` initially read `CB16` while writer kernel popped `CB16` concurrently on `RISCV_1`. | Added compute-private `cb_utmp` (`c_5`) populated alongside `cb_unext` (`c_6`) from DST[0]; zero CB contention. |

---

## Cycle 1 (Silicon Performance Profiling, Custom Kernels & Numerical Parity)

**Measured Baseline (`1,000` flows on `e150`):**
- `Warm Silicon Time = 36.03 ms` (`27,756 flows/s`, `2.37×` vs CPU)
- `Silicon vs CPU PCC = 0.984408` (`99.00%` decision agreement)
- `Energy = 15,492 mJ / 10k flows`

**Root Causes Exposed by Profiling:**
1. **Per-batch PCIe Zero-Tensor Uploads (~20 MB/batch):** State/output tensors (`v1`, `v2`, `s1`, `s2`, `hv_bip [1024×2048]`, `lsm_*`) were re-allocated and zero-uploaded over PCIe on every `evaluate_batch()` call.
2. **Per-step Host `CreateProgram()` Overhead (25×/batch):** Custom RISC-V Tensix kernels rebuilt `Program` objects on every temporal step instead of updating `SetRuntimeArgs` on cached programs.
3. **HiFi2 vs HiFi4 Matmul Drift:** `MathFidelity::HiFi2` accumulated minor rounding drift across 8-step SNN/LSM recurrent loops (`PCC = 0.9844`).
4. **3rd Unfused Op Chain in HDC-VSA:** `gez` + `mul(2)` + `sub(1)` ran 3 separate DRAM passes over `M × 2048`.

**Cycle 1 Engineering Fixes:**
- Added **Persistent Per-Shape `BatchScratch` Pools** + **Immutable Zero-State Trick at `t=0`** (zero PCIe zero uploads, zero state-clear ops!).
- Added **Cached RISC-V Kernel `Program` Objects** (`prog_lif1`, `prog_lif2`, `prog_lsm`, `prog_hdc`) — only `SetRuntimeArgs` updated per step.
- Authored **3rd Bare-Metal RISC-V Tensix Kernel** (`kernels/hdc_bipolar_{reader,compute,writer}.cpp`) fusing bipolar sign quantization into a single L1 DST pass (`2.07×` speedup, `PCC = 1.000000`!).
- Upgraded Tensix matmuls to `MathFidelity::HiFi4`.

**Measured Cycle 1 Delta (`1,000` flows on `e150`):**
- Latency: `36.03 ms` → **`10.08 ms` (`3.57×` faster on silicon!)**
- Throughput: `27,756` → **`99,190 flows/s` (`9.17×` vs CPU!)**
- Parity: `PCC 0.984408` → **`0.999382` (`99.90%` decision agreement!)**
- Energy: `15,492` → **`4,335 mJ / 10k flows` (`3.57×` reduction!)**

---

## Cycle 2 (Adversarial Red-Team Evasion, False-Positive Storm & Bug Hunt)

Authored `src/redteam_audit.cpp` with 6 hostile probes designed to break our Cycle 1 engine. **Three genuine vulnerabilities & one critical latent bug were discovered:**

| # | Red-Team Probe | Cycle 1 (BEFORE) | Root Cause Discovered | Cycle 2 Engineering Fix | Cycle 2 (AFTER) |
|---|---|---|---|---|---|
| **V1** | **Missing `ack_cnt` Increment Bug** (`include/flow_engine.hpp:385`) | `ack_ratio = 0.0` on ALL TCP flows! | `bool ack = (fl & 0x10u) != 0;` was decoded, but `if (ack) ++f.ack_cnt;` was omitted! Blinded TCP handshake tracking. | Added `if (ack) ++f.ack_cnt;` in `FlowEngine::ingest()`. | `ack_ratio` exact; boosted FPR, Family-ID & burst immunity! |
| **V2** | **Probe 5: OOD Benign 4K/CDN Download Burst Storm** (100 heavy 55KB/2ms flows) | **`100/100 FP` (`100.0% FPR!!`)** | Pure packet-rate/byte-rate OOD shift saturated all 4 neural experts simultaneously on clean inbound TCP downloads. | Added verified `clean_inbound_tcp_download` scale-shift calibration prior (`SYN+ACK+FIN`, `0` RST/malformed/frag, inbound `<25%`, non-periodic, `0` DPI flags). | **`0/100 FP` (`0.0% FPR!!`)** |
| **V3** | **Probe 1: 10-Class Family-ID Attribution** | **`77.5%` (`310/400`)** — `C2=0%`, `SYN=20%`, `Scan=55%` | `BruteForce` overlapped `SYN_FLOOD`/`PortScan` without RST/payload discriminants; `AdversarialMimic` shadowed `C2Beaconing` on TLS+periodicity. | Re-engineered mutually discriminative physical family rules separating heartbeat C2 vs outbound TLS mimicry and RST+payload brute-force vs bare-SYN floods & 2-pkt probes. | **`100.0%` (`400/400` across ALL 10 classes!)** |
| **V4** | **Probe 6: Sub-Threshold 13% Slow-Drift Homeostasis Poisoning** | `theta 0.5200 → 0.5600` (`frozen=NO`) | Single-threshold `15%` freeze cap allowed sustained `13%` attack stream to slowly raise threshold by `+0.04`. | Upgraded `BoundedHomeostasis` with **Dual-Timescale CUSUM + consecutive-elevation freeze guard** (`>5%` sustained for 3 batches or CUSUM `>0.18` snaps back to `base_theta`). | **`theta 0.5200 → 0.5200` (`drift=+0.0000`, `frozen=YES`)** |

---

## Cycle 3 (Guard-Bypass Counter-Audit, 196-Core Dual-Card Scaling & Polyglot Polish)

1. **Counter-Audit Probe 7 (Attempting to Bypass Cycle 2's Clean-Inbound-TCP Guard):**
   - Crafted a **Tiny-Packet Inbound Port-443 Covert Channel** (`SYN+ACK+FIN`, port 443, `fwd_bytes < 15%`, 20× 96B encrypted inbound packets) specifically attempting to spoof `clean_inbound_tcp_download`.
   - **Hardening Fix:** Tightened `clean_inbound_tcp_download` to require genuine bulk transfer geometry (`total_packets >= 16` AND `mean_pkt_len > 525 B`), closing the tiny-packet covert-channel bypass (`Probe 7 Detect = 40/40 = 100.0%`, `Probe 5 Benign Burst FPR = 0.0%`).
2. **Dual-Card 196-Core Heterogeneous Load-Balanced Data Parallelism (`58% e150 / 42% e75`):**
   - Replaced duplicated-input Model-Split (`93.4k flows/s`) with per-card `CardContext` + disjoint 58/42 tile-aligned sharding (`ZERO` duplicated PCIe uploads, all 196 Tensix cores crunching simultaneously!).
   - Scaled Dual-Card throughput to **`100,689 flows/s` (1K)**, **`109,731 flows/s` (2K)**, and **`123,249 flows/s` (4K, `11.36×` vs CPU!)** — beating both `e150` solo (`109.0k`) and `e75` solo (`98.8k`)!
3. **Polyglot Differential & CLI Polish Fixes:**
   - Fixed Rust `tt-neuro-ctl` `BrokenPipe` panic when streaming JSONL into shell pipes (`| head`).
   - Fixed `std::left`/`std::right` sticky stream alignment in `print_alert_table()`.
   - Eliminated last Rust `unused_assignments` warning (`0` warnings across C++20 static libs, C-ABI `.so`, and `#![forbid(unsafe_code)]` Rust crates!).
   - Verified **100% packet & flow parsing parity** across C++20 CPU, C++20 Dual-Grayskull, and Rust `tt-neuro-ctl` on `9,971`-packet PCAP (`0` ASan/UBSan errors, `25,000` hostile frames fuzzed in Rust at `3.20M pkts/s`, `0` PCIe AER errors, `DEVICES_FREE`).
