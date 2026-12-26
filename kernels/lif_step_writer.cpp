// ============================================================================
// Custom RISC-V Tensix Writer Kernel v2: Pipelined LIF Writer (CB4 & CB5)
// ============================================================================
#include <stdint.h>
#include "dataflow_api.h"

void kernel_main() {
    const uint32_t spike_addr = get_arg_val<uint32_t>(0);
    const uint32_t vnext_addr = get_arg_val<uint32_t>(1);
    const uint32_t start_tile = get_arg_val<uint32_t>(2);
    const uint32_t num_tiles  = get_arg_val<uint32_t>(3);

    constexpr uint32_t cb_spike = tt::CBIndex::c_4;
    constexpr uint32_t cb_vnext = tt::CBIndex::c_5;
    constexpr uint32_t BLOCK    = 4u;

    const uint32_t tile_bytes = get_tile_size(cb_spike);
    const DataFormat df       = get_dataformat(cb_spike);

    const InterleavedAddrGenFast<true> s_spike = {.bank_base_address = spike_addr, .page_size = tile_bytes, .data_format = df};
    const InterleavedAddrGenFast<true> s_vnext = {.bank_base_address = vnext_addr, .page_size = tile_bytes, .data_format = df};

    for (uint32_t t = 0; t < num_tiles; t += BLOCK) {
        const uint32_t b = (num_tiles - t < BLOCK) ? (num_tiles - t) : BLOCK;
        cb_wait_front(cb_spike, b);
        cb_wait_front(cb_vnext, b);
        uint32_t l1_sp = get_read_ptr(cb_spike);
        uint32_t l1_vn = get_read_ptr(cb_vnext);
        for (uint32_t j = 0; j < b; ++j) {
            const uint32_t tid = start_tile + t + j;
            noc_async_write_tile(tid, s_spike, l1_sp);
            noc_async_write_tile(tid, s_vnext, l1_vn);
            l1_sp += tile_bytes;
            l1_vn += tile_bytes;
        }
        noc_async_writes_flushed();
        cb_pop_front(cb_spike, b);
        cb_pop_front(cb_vnext, b);
    }
    noc_async_write_barrier();
}
