// ============================================================================
// Custom RISC-V Tensix Reader Kernel v2: Batched AE Standardized MSE Reader
// ============================================================================
#include <stdint.h>
#include "dataflow_api.h"

void kernel_main() {
    const uint32_t x_addr     = get_arg_val<uint32_t>(0);
    const uint32_t xhat_addr  = get_arg_val<uint32_t>(1);
    const uint32_t invsd_addr = get_arg_val<uint32_t>(2);
    const uint32_t start_tile = get_arg_val<uint32_t>(3);
    const uint32_t num_tiles  = get_arg_val<uint32_t>(4);
    const uint32_t col_tiles  = get_arg_val<uint32_t>(5);

    constexpr uint32_t cb_x    = tt::CBIndex::c_0;
    constexpr uint32_t cb_xhat = tt::CBIndex::c_1;
    constexpr uint32_t cb_inv  = tt::CBIndex::c_2;
    constexpr uint32_t BLOCK   = 8u;

    const uint32_t tile_bytes = get_tile_size(cb_x);
    const DataFormat df       = get_dataformat(cb_x);

    const InterleavedAddrGenFast<true> s_x    = {.bank_base_address = x_addr,     .page_size = tile_bytes, .data_format = df};
    const InterleavedAddrGenFast<true> s_xhat = {.bank_base_address = xhat_addr,  .page_size = tile_bytes, .data_format = df};
    const InterleavedAddrGenFast<true> s_inv  = {.bank_base_address = invsd_addr, .page_size = tile_bytes, .data_format = df};

    for (uint32_t t = 0; t < num_tiles; t += BLOCK) {
        const uint32_t b = (num_tiles - t < BLOCK) ? (num_tiles - t) : BLOCK;
        cb_reserve_back(cb_x,    b);
        cb_reserve_back(cb_xhat, b);
        cb_reserve_back(cb_inv,  b);
        uint32_t l1_x    = get_write_ptr(cb_x);
        uint32_t l1_xhat = get_write_ptr(cb_xhat);
        uint32_t l1_inv  = get_write_ptr(cb_inv);
        for (uint32_t j = 0; j < b; ++j) {
            const uint32_t tid = start_tile + t + j;
            const uint32_t inv_tid = (col_tiles > 0u) ? (tid % col_tiles) : 0u;
            noc_async_read_tile(tid,     s_x,    l1_x);
            noc_async_read_tile(tid,     s_xhat, l1_xhat);
            noc_async_read_tile(inv_tid, s_inv,  l1_inv);
            l1_x    += tile_bytes;
            l1_xhat += tile_bytes;
            l1_inv  += tile_bytes;
        }
        noc_async_read_barrier();
        cb_push_back(cb_x,    b);
        cb_push_back(cb_xhat, b);
        cb_push_back(cb_inv,  b);
    }
}
