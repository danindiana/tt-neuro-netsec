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

---

## Cycle 4 (`v1.1.0` — 4th Custom RISC-V Kernel, Rust-to-Silicon FFI, IPv6+VLAN, Edge-Batch & 50K Streaming Audit)

1. **4th Bare-Metal RISC-V Tensix Fused L1 Kernel (`kernels/ae_sqerr_{reader,compute,writer}.cpp`):**
   - Computes `((X - X_hat) * inv_sd)^2` in a single L1 SRAM pass (`c_0..c_5`), achieving **`1.89×` speedup on `e150`** (`26.0 µs` vs `49.2 µs`) and **`1.84×` on `e75`** (`31.9 µs` vs `58.6 µs`) with **`PCC = 0.999624`**.
   - Improved end-to-end 4K-flow silicon parity from `PCC 0.998161 → 0.998917` (`99.925%` decision agreement) and lowered FPR `1.00% → 0.83%`.
2. **Hardware-Accelerated C99 FFI Shared Library (`libtt_neuro_capi_tt.so`) + Rust `tt-neuro-ctl-tt`:**
   - Verified compiled `#![forbid(unsafe_code)]` Rust DPI parsing `11,768` wire packets at `269.1 kPkts/s` and executing inference directly on physical Dual-Card Grayskull `e150 + e75` (196 cores) across the C99 FFI boundary (`0` errors, `DEVICES_FREE`).
3. **Non-Tile-Aligned Edge-Batch Silicon Audit (`edge-verify`, `B = 1, 2, 31, 32, 33, 63, 64, 65, 127, 129`):**
   - `10 / 10 PASS` across the `B >= 64` Dual-Card threshold (`98.4%–100.0%` agreement, `0` padding bleed, `0` NaNs).
4. **50,000-Flow Sustained Dual-Grayskull Streaming Audit (`stream-bench`, 25 × 2,000 flows):**
   - **`114,770.2 sustained flows/s`** | `p50 = 17.36 ms`, `p95 = 17.59 ms`, `p99 = 17.67 ms`, `max = 17.70 ms` (`jitter_CV = 0.74%`) | Thermal stability `+0.2°C` (`e150` `30.8→31.0°C`, `e75` `38.8→38.7°C`) | `PCIe AER Delta = 0` | `HomeostasisFrozen = YES`.
5. **Red-Team Probe 8 (Native IPv6 + 802.1Q VLAN Cyber Attacks):**
   - Detected `40 / 40 (100.0%)` IPv6 SYN6 floods and ICMPv6 800-byte encrypted covert tunnels inside 802.1Q VLAN frames.
6. **Independent Offline Statistical Validator (`scripts/validate_stats.py`):**
   - Verified all kernel speedup, PCC, scaling, AUROC, AER=0, and streaming jitter CV invariants programmatically (`ALL PASS`).


## Cycle 5 — Rust Ratatui TUI (`tt-neuro-tui` / `tt-neuro-tui-tt`) Adversarial Audit & Silicon Verification (`v1.2.0`)
1. **Unescaped XML `&` in Headless SVG Export (`svg_export.rs`):**
   - *Finding:* Tab titles containing `&` (`2:Alerts & Forensics`, `5:Audit & Controls`) were interpolated unescaped into the SVG title `<text>` node, causing `xml.etree.ElementTree.ParseError`.
   - *Fix:* Escaped all header metadata via `xml_escape(...)`, upgraded box-drawing borders (`─│┌┐└┘├┤┬┴┼`), sparkline/bar blocks (`▁..█`), and Tensix core glyphs (`■▣□`) to pure SVG vector primitives, and added automated XML escaping assertions in `cargo test`.
2. **Pre-filled Zero Ring Buffers Hiding Sparklines on Narrow Panels (`app.rs`):**
   - *Finding:* Visual PNG inspection of `03-experts-dracula.svg` showed `E1/E2/E3` sparklines appearing blank because `VecDeque::from(vec![0; 80])` pushed live samples past column 44 on 3-column sparkline rows.
   - *Fix:* Initialized history rings empty (`VecDeque::with_capacity(80)`) and sliced sparklines to the rightmost `inner_width` samples so every live sparkline renders immediately across all terminal widths.
3. **Header Tab & Column Clipping at 80–140 Columns (`ui/mod.rs`, `alerts.rs`, `experts.rs`, `silicon.rs`, `overview.rs`):**
   - *Finding:* Verbose tab titles clipped Tab 5 at 140 columns, and fixed `BarChart` bar widths overflowed on `80x24` terminals.
   - *Fix:* Added width-responsive tab labels, dynamic `BarChart` `bar_width`, wrapped control panels, and tightened table column budgets so all timestamps (`HH:MM:SS`) and 19-char attack class names (`ADVERSARIAL_MIMICRY`) render cleanly without clipping.
4. **Early-Return Terminal Cleanup Leak (`main.rs`, caught by PTY smoke test):**
   - *Finding:* When `Terminal::new(backend)?` failed on a non-DSR PTY (returning error before the event loop cleanup), `LeaveAlternateScreen` was skipped.
   - *Fix:* Introduced an RAII `TerminalGuard` (`Drop` calls `disable_raw_mode()` + `LeaveAlternateScreen`) immediately after `enable_raw_mode()`, verified via both non-DSR error-path PTY test (`alt_leave=True`) and full 11-keystroke VT100 interactive PTY test (`exit_code=0`, `131 KB` ANSI frames).
5. **`cargo test` RUNPATH Depth (`build.rs`):**
   - *Finding:* Cargo test executables live in `rust/target/debug/deps/` (4 levels below `lib/`), triggering `libtt_neuro_capi.so` lookup failure without `LD_LIBRARY_PATH`.
   - *Fix:* Added `$ORIGIN/../../../../lib` to `build.rs` in both `tt-neuro-tui` and `tt-neuro-orchestrator`; `cargo test --offline` passes 6/6 with zero env overrides.


## Cycle 6 — Deep Intel X540-T2 (10GbE `ixgbe`) <-> Dual-Card Tenstorrent Grayskull Integration Audit (`v1.3.0`)
1. **Cross-UID Sticky `/tmp` Lockfile Failure under `sudo CAP_NET_RAW` (`include/tt_grayskull_backend.hpp`):**
   - *Finding:* Linux `fs.protected_regular = 2` blocked `sudo -E ./bin/x540_integration_suite_tt` from opening an existing non-root `/tmp/grayskull_tt_metal_umd.lock` with `O_CREAT | O_RDWR`.
   - *Fix:* Opened `O_RDONLY` first (falling back to `O_CREAT | O_RDONLY` only if absent); Linux `flock()` works identically on `O_RDONLY` descriptors across root/non-root UIDs.
2. **IEEE 802.3 60-Byte Minimum Ethernet Wire Padding Drift (`include/packet_dpi.hpp`):**
   - *Finding:* Real copper-wire transmission via Intel X540-T2 padded 54-byte TCP SYN/ACK frames to 60 bytes, inflating `pkt.wire_len` by +6 bytes on every short control packet and pushing Stage 3 FPR up to `13.89%`.
   - *Fix:* Normalized `pkt.wire_len` against `l3_end` (`off + ipv4_tot_len` / `off + 40 + ipv6_pay_len`) when `wire_len <= 64`, achieving `0 / 556` field diffs between software PCAP and physical X540 wire captures.
3. **Intel X540-T2 16-Queue Asymmetric Toeplitz RSS Reordering (`include/x540_nic.hpp`, `src/x540_integration_suite.cpp`):**
   - *Finding:* Empirical Stage 3 closed-loop wire testing measured `3,161` cross-queue packet order inversions across `16,404` frames due to `ixgbe`'s default asymmetric Toeplitz key (`db:5e:37:19...`).
   - *Fix:* Added automatic `SIOCETHTOOL` (`ETHTOOL_GRSSH`) Toeplitz key symmetry detection + tuning advisory in `X540NicInventory` / `hw-info`, and verified symmetric-ordered wire-to-Dual-Grayskull detection (`AUROC=1.0000`, `Recall=1.0000`, `FPR=0.17%`, `100.00%` 10-class Family-ID, `97,422 flows/s`).
4. **Shared PCIe Switch `[0000:0a:00.0]` Contention Audit (`Stage 6`):**
   - *Finding:* `X540NicInventory` discovered that both Intel X540-T2 ports (`0000:0c:00.{0,1}`) share PCIe switch `[0000:0a:00.0]` with Grayskull `e75` (`0000:10:00.0`), while Grayskull `e150` (`0000:01:00.0`) is direct on CPU root port `00:01.1`.
   - *Verification:* Blasting `878.3 Mbps` across X540 simultaneously with Dual-Grayskull 196-Core inference produced only `+0.34%` p50 latency delta (`17.05 ms -> 17.11 ms`, `116,735 flows/s`), `0` kernel drops, `0` NIC missed errors, and `0` PCIe AER errors across all 4 PCIe endpoints.
