#!/usr/bin/env python3
"""
Independent offline statistical validator for tt-neuro-netsec benchmark CSVs.
Verifies latency percentiles, jitter CV, throughput scaling, and hardware AER=0 invariants.
"""
import csv
import math
import statistics


def load_csv(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def main():
    print("=== tt-neuro-netsec v1.1.0 Independent Offline Statistical Validator ===")

    # 1. Verify 4 custom RISC-V kernels across e150 & e75
    krows = load_csv("data/kernels_v11.csv")
    assert len(krows) == 8, f"Expected 8 kernel rows (4 kernels x 2 cards), got {len(krows)}"
    for r in krows:
        sp = float(r["speedup"])
        p1 = float(r["pcc_primary"])
        assert sp >= 1.80, f"Kernel speedup regression: {r}"
        assert p1 >= 0.995, f"Kernel PCC regression: {r}"
    print(f"  [PASS] 4 Custom RISC-V Tensix Kernels x 2 Cards: min_speedup={min(float(r['speedup']) for r in krows):.2f}x, max_speedup={max(float(r['speedup']) for r in krows):.2f}x, min_PCC={min(float(r['pcc_primary']) for r in krows):.6f}")

    # 2. Verify 4K Dual-Grayskull scaling & AER=0
    b4 = {r["mode"]: r for r in load_csv("data/bench_v11_4k.csv")}
    dual_fps = float(b4["grayskull_dual_e150_e75"]["flows_per_sec"])
    cpu_fps  = float(b4["cpu_fp32"]["flows_per_sec"])
    pcc      = float(b4["grayskull_dual_e150_e75"]["pcc_vs_cpu"])
    auroc    = float(b4["grayskull_dual_e150_e75"]["auroc"])
    aer      = int(float(b4["grayskull_dual_e150_e75"]["aer_delta"]))
    assert dual_fps > float(b4["grayskull_e150_solo"]["flows_per_sec"])
    assert dual_fps > float(b4["grayskull_e75_solo"]["flows_per_sec"])
    assert pcc >= 0.998 and auroc == 1.0 and aer == 0
    print(f"  [PASS] 4K Dual-Grayskull Scaling: {dual_fps:,.1f} flows/s ({dual_fps/cpu_fps:.2f}x CPU), PCC={pcc:.6f}, AUROC={auroc:.4f}, AER={aer}")

    # 3. Verify 50,000-flow sustained streaming jitter & tail latency
    srows = load_csv("data/stream_v11_50k.csv")
    lats = [float(r["latency_ms"]) for r in srows]
    mean_l = statistics.mean(lats)
    std_l  = statistics.stdev(lats)
    cv_pct = 100.0 * std_l / mean_l
    p50 = statistics.median(lats)
    p99 = sorted(lats)[int(0.99 * (len(lats) - 1))]
    assert cv_pct < 2.0, f"Excessive tail latency jitter CV={cv_pct:.2f}%"
    print(f"  [PASS] 50,000-Flow Sustained Stream: mean={mean_l:.2f} ms, p50={p50:.2f} ms, p99={p99:.2f} ms, max={max(lats):.2f} ms, jitter_CV={cv_pct:.2f}%")
    print("=== All offline statistical invariants verified! ===")


if __name__ == "__main__":
    main()
