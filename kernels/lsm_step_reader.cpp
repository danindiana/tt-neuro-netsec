// ============================================================================
// Custom RISC-V Tensix Reader Kernel: Fused L1 Spiking Liquid State Machine
// Reads U_prev (CB0) and Drive (CB1 = X*W_in + S_prev*W_res) into L1 SRAM
// ============================================================================
#include <stdint.h>
#include "dataflow_api.h"

void kernel_main() {
    const uint32_t u_prev_addr = get_arg_val<uint32_t>(0);
    const uint32_t drive_addr  = get_arg_val<uint32_t>(1);
    const uint32_t start_tile  = get_arg_val<uint32_t>(2);
    const uint32_t num_tiles   = get_arg_val<uint32_t>(3);

    constexpr uint32_t cb_u = tt::CBIndex::c_0;
    constexpr uint32_t cb_d = tt::CBIndex::c_1;

    const uint32_t tile_bytes = get_tile_size(cb_u);
    const DataFormat df       = get_dataformat(cb_u);

    const InterleavedAddrGenFast<true> s_u = {
        .bank_base_address = u_prev_addr,
        .page_size = tile_bytes,
        .data_format = df
    };
    const InterleavedAddrGenFast<true> s_d = {
        .bank_base_address = drive_addr,
        .page_size = tile_bytes,
        .data_format = df
    };

    for (uint32_t i = 0; i < num_tiles; ++i) {
        const uint32_t tid = start_tile + i;
        cb_reserve_back(cb_u, 1);
        cb_reserve_back(cb_d, 1);
        noc_async_read_tile(tid, s_u, get_write_ptr(cb_u));
        noc_async_read_tile(tid, s_d, get_write_ptr(cb_d));
        noc_async_read_barrier();
        cb_push_back(cb_u, 1);
        cb_push_back(cb_d, 1);
    }
}
