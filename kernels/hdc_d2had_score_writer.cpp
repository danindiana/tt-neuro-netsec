// ============================================================================
// tt-neuro-netsec — Custom RISC-V Writer Kernel (NCRISC / NoC 1):
//   Peer for Fused L1 D2H-AD / SNN-HDC Bipolar Binding + Density-Distance Scorer
//   - NoC 1 RX: loads persistent centroid prototype P [0..Kt-1] ONCE into L1 CB1!
//   - NoC 1 TX: writes 1 reduced anomaly-score tile per 32 flows (64x write redux!)
// ============================================================================
#include <stdint.h>
#include "dataflow_api.h"

void kernel_main() {
    const uint32_t p_addr      = get_arg_val<uint32_t>(0);
    const uint32_t out_addr    = get_arg_val<uint32_t>(1);
    const uint32_t start_mt    = get_arg_val<uint32_t>(2);
    const uint32_t num_mt_core = get_arg_val<uint32_t>(3);
    const uint32_t Kt          = get_arg_val<uint32_t>(4);

    if (num_mt_core == 0u || Kt == 0u) return;

    constexpr uint32_t cb_p   = tt::CBIndex::c_1;
    constexpr uint32_t cb_out = tt::CBIndex::c_5;

    const uint32_t tile_bytes = get_tile_size(cb_p);
    const DataFormat df       = get_dataformat(cb_p);

    const InterleavedAddrGenFast<true> s_p   = {p_addr,   tile_bytes, df};
    const InterleavedAddrGenFast<true> s_out = {out_addr, tile_bytes, df};

    // 1. Load persistent normal-traffic prototype P [0..Kt-1] ONCE into L1 CB1!
    cb_reserve_back(cb_p, Kt);
    uint32_t l1_p = get_write_ptr(cb_p);
    for (uint32_t kt = 0; kt < Kt; ++kt) {
        noc_async_read_tile(kt, s_p, l1_p);
        l1_p += tile_bytes;
    }
    noc_async_read_barrier();
    cb_push_back(cb_p, Kt);

    // 2. Drain 1 reduced score tile per row-block of 32 flows to DRAM!
    for (uint32_t m = 0; m < num_mt_core; ++m) {
        cb_wait_front(cb_out, 1);
        noc_async_write_tile(start_mt + m, s_out, get_read_ptr(cb_out));
        noc_async_writes_flushed();
        cb_pop_front(cb_out, 1);
    }
    noc_async_write_barrier();
}
