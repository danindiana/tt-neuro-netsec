// ============================================================================
// tt-neuro-netsec — Custom RISC-V Reader Kernel (BRISC / NoC 0):
//   Single-Pass Fused L1 D2H-AD / SNN-HDC Bipolar Binding + Density-Distance
//   Anomaly Scorer (arXiv:2606.13754, arXiv:2511.08558, arXiv:2601.20061)
//
// Fuses 9 separate operations + 64x DRAM write compression into ONE launch:
//   Score_i = (1/D) * sum_{j=0}^{D-1} W_dens[j] * (1 - sign(X[i,j]) * P[j])
//
// Contiguous CB0..CB5 (6 CBs):
//   CB0 = X stream [16] (2xBLOCK=8 via BRISC NoC 0)
//   CB1 = P persistent centroid prototype [Kt] (loaded ONCE via NCRISC NoC 1)
//   CB2 = W_dens persistent density weights [Kt] (loaded ONCE via BRISC NoC 0)
//   CB3 = scaler (1/D) [1] (synthesized in L1 — ZERO DRAM read!)
//   CB4 = Dist row scratch [Kt]
//   CB5 = Score output [2] (1 tile per 32 flows -> DRAM via NCRISC NoC 1!)
// ============================================================================
#include <stdint.h>
#include "dataflow_api.h"

void kernel_main() {
    const uint32_t x_addr      = get_arg_val<uint32_t>(0);
    const uint32_t wdens_addr  = get_arg_val<uint32_t>(1);
    const uint32_t start_mt    = get_arg_val<uint32_t>(2);
    const uint32_t num_mt_core = get_arg_val<uint32_t>(3);
    const uint32_t Kt          = get_arg_val<uint32_t>(4);
    const uint32_t inv_d_bf16  = get_arg_val<uint32_t>(5);

    if (num_mt_core == 0u || Kt == 0u) return;

    constexpr uint32_t cb_x      = tt::CBIndex::c_0;
    constexpr uint32_t cb_wdens  = tt::CBIndex::c_2;
    constexpr uint32_t cb_scaler = tt::CBIndex::c_3;
    constexpr uint32_t BLOCK     = 8u;

    const uint32_t tile_bytes = get_tile_size(cb_x);
    const DataFormat df       = get_dataformat(cb_x);

    // 1. Synthesize 1/D reduction scaler tile directly in L1 CB3 (ZERO DRAM read!)
    cb_reserve_back(cb_scaler, 1);
    uint32_t* sc_w = reinterpret_cast<uint32_t*>(get_write_ptr(cb_scaler));
    const uint32_t packed_sc = (inv_d_bf16 & 0xFFFFu) | ((inv_d_bf16 & 0xFFFFu) << 16);
    for (uint32_t i = 0; i < 512u; ++i) sc_w[i] = packed_sc;
    cb_push_back(cb_scaler, 1);

    const InterleavedAddrGenFast<true> s_x = {x_addr, tile_bytes, df};
    const InterleavedAddrGenFast<true> s_w = {wdens_addr, tile_bytes, df};

    // 2. Load persistent density weights W_dens [0..Kt-1] ONCE into L1 CB2!
    cb_reserve_back(cb_wdens, Kt);
    uint32_t l1_w = get_write_ptr(cb_wdens);
    for (uint32_t kt = 0; kt < Kt; ++kt) {
        noc_async_read_tile(kt, s_w, l1_w);
        l1_w += tile_bytes;
    }
    noc_async_read_barrier();
    cb_push_back(cb_wdens, Kt);

    // 3. Stream flow hypervector tiles X [m, 0..Kt-1] into CB0 (constant BLOCK stride!)
    for (uint32_t m = 0; m < num_mt_core; ++m) {
        const uint32_t row_base = (start_mt + m) * Kt;
        for (uint32_t kt = 0; kt < Kt; kt += BLOCK) {
            const uint32_t b = (Kt - kt < BLOCK) ? (Kt - kt) : BLOCK;
            cb_reserve_back(cb_x, BLOCK);
            uint32_t l1_x = get_write_ptr(cb_x);
            for (uint32_t j = 0; j < b; ++j) {
                noc_async_read_tile(row_base + kt + j, s_x, l1_x);
                l1_x += tile_bytes;
            }
            noc_async_read_barrier();
            cb_push_back(cb_x, BLOCK);
        }
    }
}
