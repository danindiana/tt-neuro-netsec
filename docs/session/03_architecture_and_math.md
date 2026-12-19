# Architecture & Mathematical Specification — `tt-neuro-netsec`

## 1. End-to-End Pipeline Overview

```
Raw Wire / PCAP / AF_PACKET
       │
       ▼  [Zero-Copy L2/L3/L4/L7 DPI Parser]
          Ethernet II / VLAN 802.1Q / IPv4 / IPv6 (bounded ext) / TCP / UDP / ICMP
          L7: DNS (loop-safe QNAME), TLS (SNI + JA3), HTTP/1.x, Shannon Entropy + Chi²
       │
       ▼  [DoS-Resistant Bounded LRU Flow Table + Per-Source Fan-Out Sketch]
          Extracts 64-D tile-aligned feature vector x ∈ R^64 + 8-step temporal window X ∈ R^{8×64}
          Micro-batched into B ∈ {32, 64, 128, 256, 512, 1024} rows (exact 32×32 Grayskull tiles!)
       │
       ├─────────────────────────────────────────────────────────────┐
       ▼  Device 0: Grayskull e150 (108 Cores, Gen4×16)              ▼  Device 1: Grayskull e75 (88 Cores, 32-56W)
       ├─ Expert 1: SNN-LIF (Custom RISC-V Tensix LIF Kernel)        ├─ Expert 2: LSM-Reservoir (256-Neuron Spiking Liquid)
       ├─ Expert 3: Neuro-AE (64→128→32→128→64 Autoencoder)          └─ Shadow Cross-Check & Drift Telemetry
       └─ Expert 4: HDC-VSA (2048-D Hypervector Prototype Match)
       │                                                             │
       ├────────────── Host Expert 5: DPI-Spectral ──────────────────┤
       ▼
  [Adaptive Meta-Ensemble Arbiter + Homeostatic Threshold Control]
       ├─ Calibrated Anomaly Probability p_anom ∈ [0, 1]
       ├─ Attack Family Classification (10 Cyber Attack Classes + Benign)
       ├─ Top-K Feature Attribution + Per-Expert Vote Breakdown
       └─ Output: TUI / JSONL / CEF / SARIF + Live Sysfs Hardware Telemetry
```

## 2. Mathematical Formulation of the 5 Experts

### Expert 1: Multi-Timescale Leaky Integrate-and-Fire Spiking Neural Network (`SNN-LIF`)
For a batch of $B$ flows (multiple of 32) across $T = 8$ discrete temporal frames $\mathbf{X}^{(t)} \in \mathbb{R}^{B \times 64}$:

1. **Synaptic Projection (Tensix Matrix Engine, BF16/BFP8):**
   $$\mathbf{I}_1^{(t)} = \mathbf{X}^{(t)} \mathbf{W}_1 + \mathbf{b}_1 \in \mathbb{R}^{B \times 128}$$
2. **Custom RISC-V Tensix LIF Compute Kernel (`kernels/lif_step_compute.cpp`) in L1 SRAM:**
   Each hidden neuron $j \in \{0,\dots,127\}$ belongs to one of three biologically inspired timescale banks:
   - Fast bank ($j \in [0, 42]$): $\beta_j = 0.50$ (transient bursts: SYN flood, UDP amp, scans)
   - Medium bank ($j \in [43, 85]$): $\beta_j = 0.80$ (sustained sessions: brute-force, exfil, DNS tunnel)
   - Slow bank ($j \in [86, 127]$): $\beta_j = 0.95$ (long-horizon periodicity: C2 beaconing, Slowloris)

   Update equations executed per tile in Tensix L1 SRAM:
   $$\tilde{\mathbf{V}}_1^{(t)} = \boldsymbol{\beta} \odot \mathbf{V}_1^{(t-1)} + \mathbf{I}_1^{(t)}$$
   $$\mathbf{S}_1^{(t)} = \mathbb{I}\!\left(\tilde{\mathbf{V}}_1^{(t)} \ge \theta\right)$$
   $$\mathbf{V}_1^{(t)} = \tilde{\mathbf{V}}_1^{(t)} - \theta \mathbf{S}_1^{(t)} \quad \text{(soft reset preserving excess charge)}$$
3. **Second Spiking Layer + Spike-Rate & Membrane Readout:**
   $$\mathbf{I}_2^{(t)} = \mathbf{S}_1^{(t)} \mathbf{W}_2 + \mathbf{b}_2 \in \mathbb{R}^{B \times 64}, \qquad \bar{\mathbf{S}}_2 = \frac{1}{T}\sum_{t=1}^T \mathbf{S}_2^{(t)}$$
   Anomaly energy combines trained spiking readout logit $\sigma(\bar{\mathbf{S}}_2 \mathbf{w}_{\text{out}} + b_{\text{out}})$ with firing-rate surprise (deviation from benign population spike rate $\boldsymbol{\mu}_S$):
   $$E_{\text{SNN}}(i) = \alpha_1 \sigma(\mathbf{z}_i) + \alpha_2 \frac{\|\bar{\mathbf{S}}_{2,i} - \boldsymbol{\mu}_S\|_2}{\sqrt{64} \cdot \sigma_S}$$

### Expert 2: Spiking Liquid State Machine / Neuromorphic Reservoir (`LSM-Reservoir`)
- Reservoir size $N_R = 256$ (8 tiles wide — fits natively in Grayskull L1 SRAM!).
- Sparse recurrent matrix $\mathbf{W}_{\text{res}} \in \mathbb{R}^{256 \times 256}$ ($15\%$ density, Dale's law: $80\%$ excitatory, $20\%$ inhibitory), normalized to spectral radius $\rho(\mathbf{W}_{\text{res}}) = 0.88 < 1$ to guarantee the **Echo State Property**.
- Input projection $\mathbf{W}_{\text{in}} \in \mathbb{R}^{64 \times 256}$.
- Liquid dynamics over $T=8$ steps:
  $$\mathbf{u}^{(t)} = (1 - \lambda)\mathbf{u}^{(t-1)} + \lambda \tanh\!\left(\mathbf{X}^{(t)}\mathbf{W}_{\text{in}} + \mathbf{s}^{(t-1)}\mathbf{W}_{\text{res}}\right), \qquad \mathbf{s}^{(t)} = \mathbb{I}(\mathbf{u}^{(t)} > \theta_R) \cdot \mathbf{u}^{(t)}$$
- Trained **Ridge Regression readout** predicts expected next-step / self-consistent benign state $\hat{\mathbf{x}}_{\text{res}} = [\bar{\mathbf{u}}, \bar{\mathbf{s}}]\mathbf{W}_{\text{ridge}}$; residual $\|\hat{\mathbf{x}}_{\text{res}} - \mathbf{x}_{\text{last}}\|_2$ detects unseen temporal anomalies (C2 jitter, Slowloris, covert channels) without needing attack labels!

### Expert 3: Tile-Aligned Denoising Autoencoder (`Neuro-AE`)
- Dimensions: `64 -> 128 -> 32 -> 128 -> 64` (every weight matrix is an exact multiple of Grayskull's `32×32` tile size!).
- Trained strictly on benign traffic with Gaussian input denoising ($\sigma = 0.05$) and SiLU activations (natively fused on Grayskull!).
- Scoring combines standardized L2 MSE and top-3 max-feature residual:
  $$E_{\text{AE}}(i) = 0.65 \cdot \frac{1}{64}\sum_{d=1}^{64} r_{i,d}^2 + 0.35 \cdot \max_{d} r_{i,d}^2, \qquad r_{i,d} = \frac{x_{i,d} - \hat{x}_{i,d}}{\sigma_{\text{res},d} + \epsilon}$$

### Expert 4: Hyperdimensional Computing / Vector Symbolic Architecture (`HDC-VSA`)
- Dimension $D = 2048$ (exact multiple of `512` for Grayskull 8-bank DRAM width-sharding!).
- Continuous projection $\mathbf{h}_{\text{cont}} = \text{sign}(\mathbf{x}\mathbf{P})$ with orthogonal random Gaussian $\mathbf{P} \in \mathbb{R}^{64 \times 2048}$, bundled with discrete symbolic item-memory hypervectors for `(L4_proto ⊗ dst_port_bucket ⊗ tcp_flag_mask ⊗ l7_proto)`.
- Prototype bank $\mathbf{M} \in \mathbb{R}^{2048 \times 32}$ (up to $K \le 32$ benign traffic cluster centroids padded to 1 tile width):
  $$\mathbf{c} = \frac{\mathbf{H}\mathbf{M}}{D} \in \mathbb{R}^{B \times 32}, \qquad E_{\text{HDC}}(i) = 1 - \max_{k \in \{1..K\}} c_{i,k}$$

### Expert 5: Protocol & Spectral DPI Expert (`DPI-Spectral`)
- Deterministic, mathematically interpretable threat evidence:
  - Inter-arrival autocorrelation periodicity peak (detects C2 beaconing even at 1 packet every 30s!)
  - Per-source unique destination port / IP fan-out sketch (detects horizontal/vertical stealth scans)
  - Malformed TCP flags (`SYN+FIN`, `FIN+PSH+URG` Xmas, `0x00` Null, invalid `SYN+RST`)
  - DNS label Shannon entropy & query length / TXT ratio (detects DNS tunneling)
  - Amplification response/request byte ratio (>10× on UDP/53, 123, 11211, 1900)
  - Slowloris partial HTTP header stall & high-entropy ICMP covert payloads

### Meta-Ensemble Fusion & Bounded Homeostatic Plasticity
- Each expert $e \in \{1..5\}$ outputs a calibrated Z-score $z_e = (E_e - \mu_e) / (\sigma_e + \epsilon)$ mapped via sigmoid to $p_e \in (0, 1)$.
- Reliability-weighted log-odds fusion with disagreement boost (if any high-precision specialist fires strongly while others are blind to its modality, e.g., periodic C2 or malformed flags, a noisy-OR floor guarantees zero silent suppression!):
  $$p_{\text{ens}} = \max\!\left(\sigma\!\left(\sum_{e=1}^{5} w_e \operatorname{logit}(p_e) + b_0\right),\; 1 - \prod_{e=1}^{5}(1 - \gamma_e p_e)\right)$$
- **Homeostatic Plasticity Guard (Anti-Poisoning):** Threshold $\theta_{\text{adapt}}$ may adapt only within a strict clamped security envelope $[\theta_{\text{base}} - 0.05,\; \theta_{\text{base}} + 0.05]$ and freezes automatically if recent alert rate exceeds $15\%$, defeating slow-drift threshold-poisoning attacks!
