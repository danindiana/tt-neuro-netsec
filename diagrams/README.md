# Architecture & Dataflow Diagrams (`diagrams/`)

All diagrams include both editable Mermaid sources (`.mmd`) and high-resolution rendered `.png` graphics generated offline via [`scripts/generate_diagrams.py`](../scripts/generate_diagrams.py).

| Diagram | Description | Mermaid Source | Rendered PNG |
|---|---|---|---|
| **01 — Polyglot System Architecture** | Rust `#![forbid(unsafe_code)]` DPI/Orchestrator + C99 FFI Bridge + Modular C++20 Static Libs + Dual Grayskull 196-Core Engine | [`01_system_polyglot_architecture.mmd`](01_system_polyglot_architecture.mmd) | [`01_system_polyglot_architecture.png`](01_system_polyglot_architecture.png) |
| **02 — 5-Expert Neuromorphic Ensemble** | Multi-timescale SNN-LIF, Spiking LSM Reservoir, Denoising Neuro-AE, 2048-D HDC-VSA, Host DPI-Spectral & CUSUM Meta-Arbiter | [`02_dual_grayskull_5expert_ensemble.mmd`](02_dual_grayskull_5expert_ensemble.mmd) | [`02_dual_grayskull_5expert_ensemble.png`](02_dual_grayskull_5expert_ensemble.png) |
| **03 — Custom RISC-V Tensix L1 Kernels** | Contiguous CB0..CB7 zero-DRAM-spill pipelines for `Fused-L1-LIF`, `Fused-L1-LSM`, and `Fused-L1-HDC-Bipolar` | [`03_riscv_tensix_fused_l1_kernels.mmd`](03_riscv_tensix_fused_l1_kernels.mmd) | [`03_riscv_tensix_fused_l1_kernels.png`](03_riscv_tensix_fused_l1_kernels.png) |
| **04 — Recursive Adversarial Audit Loop** | Quantitative progression across Cycles 0→3 (bugs caught, evasion resistance, and Dual-Card 196-core scaling) | [`04_recursive_adversarial_audit_loop.mmd`](04_recursive_adversarial_audit_loop.mmd) | [`04_recursive_adversarial_audit_loop.png`](04_recursive_adversarial_audit_loop.png) |
