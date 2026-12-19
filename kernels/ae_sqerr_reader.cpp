// ============================================================================
// Custom RISC-V Tensix Reader Kernel: Single-Pass Fused L1 AE Standardized MSE
// Reads X_in (CB0), X_hat (CB1), and per-feature InvSd row (CB2) into L1 SRAM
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

    const uint32_t tile_bytes = get_tile_size(cb_x);
    const DataFormat df       = get_dataformat(cb_x);

    const InterleavedAddrGenFast<true> s_x = {
        .bank_base_address = x_addr, .page_size = tile_bytes, .data_format = df
    };
    const InterleavedAddrGenFast<true> s_xhat = {
        .bank_base_address = xhat_addr, .page_size = tile_bytes, .data_format = df
    };
    const InterleavedAddrGenFast<true> s_inv = {
        .bank_base_address = invsd_addr, .page_size = tile_bytes, .data_format = df
    };

    for (uint32_t i = 0; i < num_tiles; ++i) {
        const uint32_t tid     = start_tile + i;
        const uint32_t inv_tid = tid % col_tiles;

        cb_reserve_back(cb_x, 1);
        cb_reserve_back(cb_xhat, 1);
        cb_reserve_back(cb_inv, 1);

        noc_async_read_tile(tid,     s_x,    get_write_ptr(cb_x));
        noc_async_read_tile(tid,     s_xhat, get_write_ptr(cb_xhat));
        noc_async_read_tile(inv_tid, s_inv,  get_write_ptr(cb_inv));
        noc_async_read_barrier();

        cb_push_back(cb_x, 1);
        cb_push_back(cb_xhat, 1);
        cb_push_back(cb_inv, 1);
    }
}
