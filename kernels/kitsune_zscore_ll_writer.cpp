// ============================================================================
// tt-neuro-netsec — Kernel #7: Single-Pass Fused L1 Kitsune/AfterImage
//   NCRISC Dataflow (RISCV_1 / NOC_1): Streams Var -> CB2, writes Var_next
//   from CB6 -> DRAM and reduced Chi-Squared anomaly scores from CB7 -> DRAM!
// ============================================================================
#include <cstdint>
#include "dataflow_api.h"

void kernel_main() {
    const uint32_t var_addr     = get_arg_val<uint32_t>(0);
    const uint32_t var_out_addr = get_arg_val<uint32_t>(1);
    const uint32_t score_addr   = get_arg_val<uint32_t>(2);
    const uint32_t start_mt     = get_arg_val<uint32_t>(3);
    const uint32_t num_mt       = get_arg_val<uint32_t>(4);
    const uint32_t Kt           = get_arg_val<uint32_t>(5);
    if (num_mt == 0u || Kt == 0u) return;

    constexpr uint32_t cb_var     = tt::CBIndex::c_2;
    constexpr uint32_t cb_var_out = tt::CBIndex::c_6;
    constexpr uint32_t cb_score   = tt::CBIndex::c_7;

    const uint32_t tile_bytes = get_tile_size(cb_var);
    const DataFormat df = get_dataformat(cb_var);

    const InterleavedAddrGenFast<true> s_var  = {.bank_base_address = var_addr,     .page_size = tile_bytes, .data_format = df};
    const InterleavedAddrGenFast<true> s_varo = {.bank_base_address = var_out_addr, .page_size = tile_bytes, .data_format = df};
    const InterleavedAddrGenFast<true> s_sc   = {.bank_base_address = score_addr,   .page_size = tile_bytes, .data_format = df};

    uint32_t tile_base = 0u;
    for (uint32_t m = 0u; m < start_mt; ++m) tile_base += Kt;

    for (uint32_t m = 0u; m < num_mt; ++m) {
        cb_reserve_back(cb_var, Kt);
        const uint32_t dst = get_write_ptr(cb_var);
        for (uint32_t k = 0u; k < Kt; ++k) {
            noc_async_read_tile(tile_base + k, s_var, dst + k * tile_bytes);
        }
        if (m > 0u) {
            cb_wait_front(cb_var_out, Kt);
            cb_wait_front(cb_score,   1u);
            const uint32_t vsrc = get_read_ptr(cb_var_out);
            for (uint32_t k = 0u; k < Kt; ++k) {
                noc_async_write_tile(tile_base - Kt + k, s_varo, vsrc + k * tile_bytes);
            }
            noc_async_write_tile(start_mt + m - 1u, s_sc, get_read_ptr(cb_score));
            noc_async_write_barrier();
            cb_pop_front(cb_var_out, Kt);
            cb_pop_front(cb_score,   1u);
        }
        noc_async_read_barrier();
        cb_push_back(cb_var, Kt);
        tile_base += Kt;
    }

    cb_wait_front(cb_var_out, Kt);
    cb_wait_front(cb_score,   1u);
    const uint32_t vsrc = get_read_ptr(cb_var_out);
    for (uint32_t k = 0u; k < Kt; ++k) {
        noc_async_write_tile(tile_base - Kt + k, s_varo, vsrc + k * tile_bytes);
    }
    noc_async_write_tile(start_mt + num_mt - 1u, s_sc, get_read_ptr(cb_score));
    noc_async_write_barrier();
    cb_pop_front(cb_var_out, Kt);
    cb_pop_front(cb_score,   1u);
}
