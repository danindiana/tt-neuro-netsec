// ============================================================================
// Custom RISC-V Tensix Reader Kernel v2: Batched Multi-Timescale LIF Reader
// ============================================================================
#include <stdint.h>
#include "dataflow_api.h"

void kernel_main() {
    const uint32_t v_prev_addr = get_arg_val<uint32_t>(0);
    const uint32_t i_syn_addr  = get_arg_val<uint32_t>(1);
    const uint32_t beta_addr   = get_arg_val<uint32_t>(2);
    const uint32_t start_tile  = get_arg_val<uint32_t>(3);
    const uint32_t num_tiles   = get_arg_val<uint32_t>(4);
    const uint32_t col_tiles   = get_arg_val<uint32_t>(5);

    constexpr uint32_t cb_v    = tt::CBIndex::c_0;
    constexpr uint32_t cb_i    = tt::CBIndex::c_1;
    constexpr uint32_t cb_beta = tt::CBIndex::c_2;
    constexpr uint32_t BLOCK   = 4u;

    const uint32_t tile_bytes = get_tile_size(cb_v);
    const DataFormat df       = get_dataformat(cb_v);

    const InterleavedAddrGenFast<true> s_v    = {.bank_base_address = v_prev_addr, .page_size = tile_bytes, .data_format = df};
    const InterleavedAddrGenFast<true> s_i    = {.bank_base_address = i_syn_addr,  .page_size = tile_bytes, .data_format = df};
    const InterleavedAddrGenFast<true> s_beta = {.bank_base_address = beta_addr,   .page_size = tile_bytes, .data_format = df};

    for (uint32_t t = 0; t < num_tiles; t += BLOCK) {
        const uint32_t b = (num_tiles - t < BLOCK) ? (num_tiles - t) : BLOCK;
        cb_reserve_back(cb_v,    b);
        cb_reserve_back(cb_i,    b);
        cb_reserve_back(cb_beta, b);
        uint32_t l1_v    = get_write_ptr(cb_v);
        uint32_t l1_i    = get_write_ptr(cb_i);
        uint32_t l1_beta = get_write_ptr(cb_beta);
        for (uint32_t j = 0; j < b; ++j) {
            const uint32_t tid      = start_tile + t + j;
            const uint32_t beta_tid = (col_tiles > 0u) ? (tid % col_tiles) : 0u;
            noc_async_read_tile(tid,      s_v,    l1_v);
            noc_async_read_tile(tid,      s_i,    l1_i);
            noc_async_read_tile(beta_tid, s_beta, l1_beta);
            l1_v    += tile_bytes;
            l1_i    += tile_bytes;
            l1_beta += tile_bytes;
        }
        noc_async_read_barrier();
        cb_push_back(cb_v,    b);
        cb_push_back(cb_i,    b);
        cb_push_back(cb_beta, b);
    }
}
