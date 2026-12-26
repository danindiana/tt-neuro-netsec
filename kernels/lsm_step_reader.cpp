// ============================================================================
// Custom RISC-V Tensix Reader Kernel v2: Batched Spiking LSM Reader
// ============================================================================
#include <stdint.h>
#include "dataflow_api.h"

void kernel_main() {
    const uint32_t u_addr     = get_arg_val<uint32_t>(0);
    const uint32_t d_addr     = get_arg_val<uint32_t>(1);
    const uint32_t start_tile = get_arg_val<uint32_t>(2);
    const uint32_t num_tiles  = get_arg_val<uint32_t>(3);

    constexpr uint32_t cb_u  = tt::CBIndex::c_0;
    constexpr uint32_t cb_d  = tt::CBIndex::c_1;
    constexpr uint32_t BLOCK = 8u;

    const uint32_t tile_bytes = get_tile_size(cb_u);
    const DataFormat df       = get_dataformat(cb_u);

    const InterleavedAddrGenFast<true> s_u = {.bank_base_address = u_addr, .page_size = tile_bytes, .data_format = df};
    const InterleavedAddrGenFast<true> s_d = {.bank_base_address = d_addr, .page_size = tile_bytes, .data_format = df};

    for (uint32_t t = 0; t < num_tiles; t += BLOCK) {
        const uint32_t b = (num_tiles - t < BLOCK) ? (num_tiles - t) : BLOCK;
        cb_reserve_back(cb_u, b);
        cb_reserve_back(cb_d, b);
        uint32_t l1_u = get_write_ptr(cb_u);
        uint32_t l1_d = get_write_ptr(cb_d);
        for (uint32_t j = 0; j < b; ++j) {
            const uint32_t tid = start_tile + t + j;
            noc_async_read_tile(tid, s_u, l1_u);
            noc_async_read_tile(tid, s_d, l1_d);
            l1_u += tile_bytes;
            l1_d += tile_bytes;
        }
        noc_async_read_barrier();
        cb_push_back(cb_u, b);
        cb_push_back(cb_d, b);
    }
}
