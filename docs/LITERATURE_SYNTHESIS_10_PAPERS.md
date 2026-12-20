# Literature Synthesis: 10 Landmark Papers Distilled into `tt-neuro-netsec`

This document distills **10 peer-reviewed papers** across online streaming intrusion detection, frequency-domain traffic analysis, conformal drift quantification, explainable anomaly detection, hardware-accelerated two-stage screening, hyperdimensional computing, adversarial traffic-space robustness, encrypted traffic analysis, sub-linear streaming sketches, and temporal-coded spiking neural networks — mapping each paper's core insight directly into compiled C++20 / Rust / Tenstorrent Grayskull primitives in `tt-neuro-netsec`.

---

## Summary Matrix of 10 Researched Papers

| # | Paper (Authors, Venue, Year) | Core Algorithmic Insight | Adopted Element in `tt-neuro-netsec` | Target Module(s) |
|---|---|---|---|---|
| **1** | **Kitsune** — Mirsky, Doitshman, Elovici, Shabtai (*NDSS 2018*) | `AfterImage` $O(1)$ multi-timescale **damped incremental statistics** ($\lambda \in \{0.1\text{s}, 1\text{s}, 10\text{s}\}$) + unsupervised autoencoder ensemble | 3-horizon exponentially damped packet/byte accumulators (`AfterImageStats`) in `ActiveFlow` feeding burst-ratio features | `include/flow_engine.hpp` |
| **2** | **Whisper** — Fu, Li, Shen, Xu (*ACM CCS 2021*) | **Frequency-domain (DFT) spectral transformation** of packet sequences gives bounded information loss, high throughput, and evasion resilience | 16-point DFT high-frequency spectral concentration energy (`whisper_hf_energy`) over packet size/IAT sequences into `DPI-Spectral` | `include/flow_engine.hpp`, `include/neuro_ensemble.hpp` |
| **3** | **TRANSCENDENT** — Barbero, Pendlebury, Pierazzi, Cavallaro (*IEEE S&P 2022*) | **Inductive Conformal Evaluation (ICE)** computes statistically rigorous **credibility p-values** & **confidence** for concept-drift rejection | Calibrated benign nonconformity table (`cal_scores`) -> exact per-flow `conformal_p_val`, `conformal_conf`, and `drift_uncertain` rejection flag | `include/neuro_ensemble.hpp`, `include/tt_neuro_capi.h`, `ui/alerts.rs`, `ui/experts.rs` |
| **4** | **DeepAID** — Han, Wang, Chen, Zhong, Wang, Zhang, Yang, Shi, Yin (*ACM CCS 2021*) | Explain unsupervised anomalies via **nearest benign reference prototypes** ($\Delta \mathbf{x} = \mathbf{x} - \mathbf{x}_{\text{ref}}$) rather than raw feature magnitudes | Store `K=16` benign feature centroids (`benign_ref_centroids`); compute signed counterfactual $\sigma$-deltas (`+5.2σ vs ref#k`) per alert | `include/neuro_ensemble.hpp`, `include/tt_neuro_capi.h`, `ui/alerts.rs` |
| **5** | **HorusEye** — Dong et al. (*USENIX Security 2023*) | **Two-stage fast-path screening + deep inspection** offloads verified benign flows while escalating suspicious bursts to deep autoencoders | Stage-1 fast-path benign screening counters (`fast_path_screened` vs `deep_escalated`) + burst-level telemetry | `include/neuro_ensemble.hpp`, `ui/experts.rs` |
| **6** | **OnlineHD** — Hernández-Cano, Matsumoto, Ping, Imani (*IEEE/ACM DATE 2021*) | **Similarity-weighted adaptive HDC updates** ($\eta(1 - \cos(\mathbf{h}, \mathbf{P}_k))\,\mathbf{h}$) prevent prototype saturation without retraining overhead | Similarity-weighted bipolar prototype sharpening in `fit_hdc_prototypes()` (retaining `[2048 × 32]` Grayskull tile geometry) | `include/neuro_ensemble.hpp` |
| **7** | **Traffic-Space NIDS Robustness** — Han, Wang, Zhong, Chen, Yang, Lu, Shi, Yin (*NDSS 2021*) | Gray/black-box **traffic-space packet padding + IAT jitter** evades >97% of naive ML NIDS while preserving attack functionality | Added **Red-Team Probe 9** (functional traffic-space packet padding + IAT jitter + dummy packets) and hardened spectral/DPI invariance | `src/redteam_audit.cpp`, `include/neuro_ensemble.hpp` |
| **8** | **Encrypted Malware Traffic (ETA)** — Anderson & McGrew (*ACM SIGKDD 2017*) | **SPLT** (Sequence of Packet Lengths & Times) + TLS handshake metadata defeat encryption without decryption; non-stationarity must be tracked | Combined SPLT length/IAT transitions with JA3/SNI metadata and TRANSCENDENT drift tracking | `include/flow_engine.hpp`, `include/neuro_ensemble.hpp` |
| **9** | **Elastic Sketch** — Yang, Jiang, Liu, Huang, Shi, Li, Li (*ACM SIGCOMM 2018*) | Separate **Heavy Part** (elephant buckets with `vote+ / vote-` ostracism) from **Light Part** (Count-Min sketch) for tight bounds under DDoS | Embedded fixed-memory `ElasticSketch` (`256` heavy buckets + `4×512` Count-Min light part) in `FlowEngine` with live TUI telemetry | `include/flow_engine.hpp`, `include/tt_neuro_capi.h`, `ui/experts.rs` |
| **10** | **Temporal-Coded SNN-IDS** — Zhou & Li (*IEEE ICPR 2021*) | **Single-spike / Time-to-First-Spike (TTFS)** latency coding captures sharp micro-temporal attack onset alongside rate-coded LIF firing | Preserved bit-exact Silicon-vs-CPU `Fused-L1-LIF` rate readout and documented latency-coding alignment across the 3-timescale LIF banks ($\beta=\{0.50, 0.80, 0.95\}$) | `include/neuro_ensemble.hpp`, `kernels/lif_step_*.cpp` |

---

## Detailed Paper Distillations & Architectural Rationale

### 1. Kitsune (Mirsky et al., NDSS 2018)
- **Key Takeaway:** Maintaining raw sliding packet histories per host/flow collapses memory at line rate. `AfterImage` solves this via **damped incremental statistics**: on each packet arriving after $\Delta t$, decaying existing weights by $2^{-\lambda \Delta t}$ updates running counts, linear sums, and squared sums in $O(1)$ time and $O(1)$ memory across multiple decay timescales.
- **How We Adopt It:** Added `AfterImageStats` inside `ActiveFlow` tracking 3 exponential decay horizons ($\lambda = 10.0, 1.0, 0.1\text{ s}^{-1}$, i.e., $100\text{ ms}$, $1\text{ s}$, and $10\text{ s}$ windows) so instantaneous burst-to-baseline packet ratios (`damped_burst_ratio`) are computed in $O(1)$ per packet with zero dynamic allocation.

### 2. Whisper (Fu et al., ACM CCS 2021)
- **Key Takeaway:** Per-packet sequential models are too slow for 10GbE+, while coarse flow-level means lose sequence structure and are trivial to evade. Transforming packet length & inter-arrival sequences into the **frequency domain via DFT** compresses sequential dynamics with bounded information loss while resisting timing/size perturbations.
- **How We Adopt It:** Added an exact `16`-point real DFT spectral concentration estimator (`whisper_hf_energy` and `whisper_spectral_flatness`) over each flow's normalized packet-length and IAT sequences inside `FlowEngine`, feeding frequency-domain anomalies into `DPI-Spectral` and `FlowFeatureRecord`.

### 3. TRANSCENDENT (Barbero et al., IEEE S&P 2022)
- **Key Takeaway:** Thresholding raw anomaly scores cannot distinguish a confident threat from a novel/drifting sample outside the calibration manifold. **Inductive Conformal Evaluation (ICE)** computes exact distribution-free **credibility p-values** ($p_{\text{cred}} = \frac{1 + |\{i : \alpha_i \ge \alpha_{\text{test}}\}|}{N_{\text{cal}} + 1}$) against a held-out/benign nonconformity table, plus **confidence** and **drift-rejection** indicators.
- **How We Adopt It:** Added a 256-quantile calibrated benign nonconformity distribution to `NeuroEnsembleWeights` (serialized in `.ttneuro` v3 with full v2 backward compatibility). Every `FlowVerdict` now reports exact `conformal_p_val`, `conformal_conf`, and `drift_uncertain` — exposed in C99 FFI, JSONL/SARIF exports, and `tt-neuro-tui` Tab `[2]` & Tab `[3]`.

### 4. DeepAID (Han et al., ACM CCS 2021)
- **Key Takeaway:** Raw z-scores tell operators *which* feature is large, not *how* an alert deviates from the closest normal behavioral cluster (e.g., DNS traffic vs HTTPS bulk download). DeepAID explains anomalies via their **nearest benign reference object** ($\Delta \mathbf{x} = \mathbf{x} - \mathbf{x}_{\text{ref}}$).
- **How We Adopt It:** During `train_on_benign()`, we persist the `K = 16` benign feature-space reference centroids (`benign_ref_centroids[16 × 64]`) aligned with the HDC clusters. On every flow, we locate the nearest benign prototype `ref_proto_id` and compute the top-3 **signed counterfactual $\sigma$-deltas** (`+6.4σ`, `-2.1σ` vs `ref#k`), rendered directly in `tt-neuro-tui` Tab `[2] Alerts & Forensics`.

### 5. HorusEye (Dong et al., USENIX Security 2023)
- **Key Takeaway:** Running deep neural networks on every packet wastes compute on clearly benign flows. Splitting screening into an $O(1)$ fast-path benign allowlist + deep anomaly magnifier offloads the majority of clean traffic while preserving ~99%+ recall.
- **How We Adopt It:** Our verified benign-invariant fast-path screening now tracks live `fast_path_screened` vs `deep_escalated` counters alongside our 5-expert Grayskull ensemble, surfacing the real-time offload efficiency right in Tab `[3]`.

### 6. OnlineHD (Hernández-Cano et al., DATE 2021)
- **Key Takeaway:** Simple unweighted bundling of hypervectors saturates prototype vectors with frequent traffic modes, degrading sensitivity to subtle minority benign clusters. Weighting each update by $(1 - \cos(\mathbf{h}, \mathbf{P}_k))$ keeps prototypes sharp and discriminative.
- **How We Adopt It:** Upgraded `fit_hdc_prototypes()` to perform **OnlineHD similarity-weighted prototype refinement** over the `2048`-D bipolar hypervectors after K-means seeding — sharpening Expert 4 (`HDC-VSA`) with zero change to our bit-exact `Fused-L1-HDC-Bipolar` Grayskull kernel!

### 7. Traffic-Space Adversarial NIDS Robustness (Han et al., NDSS 2021)
- **Key Takeaway:** Feature-space perturbations often violate protocol physics, whereas practical black-box attackers inject benign-looking padding bytes, jitter inter-arrival times, and interleave dummy packets — evading >97% of naive detectors.
- **How We Adopt It:** Implemented **Red-Team Probe 9** in `src/redteam_audit.cpp` simulating functional traffic-space packet padding (+40–220B random pad), ±25% IAT jitter, and dummy benign-port packets on C2 Beacons and Data Exfiltration flows, verifying our multi-expert + Whisper spectral + DeepAID ensemble defeats it cleanly.

### 8. Encrypted Malware Traffic Analysis / ETA (Anderson & McGrew, SIGKDD 2017)
- **Key Takeaway:** Even when TLS payloads are opaque, **SPLT (Sequence of Packet Lengths & Times)** + TLS ClientHello metadata (JA3, SNI entropy) separate malware from benign HTTPS — and continuous non-stationarity monitoring is mandatory in production.
- **How We Adopt It:** Paired our existing SPLT packet-length/IAT + TLS JA3/SNI extractors with Whisper DFT over SPLT transitions and TRANSCENDENT conformal drift monitoring.

### 9. Elastic Sketch (Yang et al., SIGCOMM 2018)
- **Key Takeaway:** Under DDoS floods, hash collisions from millions of mice flows pollute Count-Min sketches and exhaust flow tables. Separating a fixed-size **Heavy Part** (elephant buckets with `vote+ / vote-` ostracism ratio $\lambda=8$) from a **Light Part** (Count-Min sketch) keeps elephant estimates tight in $O(1)$ memory and $O(1)$ time.
- **How We Adopt It:** Embedded a deterministic `ElasticSketch` (`256` heavy elephant buckets + `4 × 512` Count-Min light part, `< 16 KiB` total) directly inside `FlowEngine::ingest()`, exposing live elephant/mice/ostracism counters through `tt_neuro_get_sketch_stats()` to `tt-neuro-tui` Tab `[3]`.

### 10. Single-Spike Temporal-Coded SNN-IDS (Zhou & Li, IEEE ICPR 2021)
- **Key Takeaway:** Time-to-First-Spike (TTFS) temporal coding complements firing-rate coding by capturing immediate onset latency of bursts and scans within minimal timesteps.
- **How We Adopt It:** Preserved exact numerical parity between CPU and Grayskull's bare-metal `Fused-L1-LIF` kernel across the fast/medium/slow membrane banks ($\beta = \{0.50, 0.80, 0.95\}$) while measuring and validating multi-timescale temporal separation across all 10 attack classes.
