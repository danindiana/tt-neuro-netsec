// ============================================================================
// Custom RISC-V Tensix Writer Kernel v2: Pipelined Spiking LSM Writer (CB4 & CB5)
// ============================================================================
#include <stdint.h>
#include "dataflow_api.h"

void kernel_main() {
    const uint32_t unext_addr = get_arg_val<uint32_t>(0);
    const uint32_t sout_addr  = get_arg_val<uint32_t>(1);
    const uint32_t start_tile = get_arg_val<uint32_t>(2);
    const uint32_t num_tiles  = get_arg_val<uint32_t>(3);

    constexpr uint32_t cb_unext = tt::CBIndex::c_4;
    constexpr uint32_t cb_sout  = tt::CBIndex::c_5;
    constexpr uint32_t BLOCK    = 8u;

    const uint32_t tile_bytes = get_tile_size(cb_unext);
    const DataFormat df       = get_dataformat(cb_unext);

    const InterleavedAddrGenFast<true> s_unext = {.bank_base_address = unext_addr, .page_size = tile_bytes, .data_format = df};
    const InterleavedAddrGenFast<true> s_sout  = {.bank_base_address = sout_addr,  .page_size = tile_bytes, .data_format = df};

    for (uint32_t t = 0; t < num_tiles; t += BLOCK) {
        const uint32_t b = (num_tiles - t < BLOCK) ? (num_tiles - t) : BLOCK;
        cb_wait_front(cb_unext, b);
        cb_wait_front(cb_sout,  b);
        uint32_t l1_un = get_read_ptr(cb_unext);
        uint32_t l1_so = get_read_ptr(cb_sout);
        for (uint32_t j = 0; j < b; ++j) {
            const uint32_t tid = start_tile + t + j;
            noc_async_write_tile(tid, s_unext, l1_un);
            noc_async_write_tile(tid, s_sout,  l1_so);
            l1_un += tile_bytes;
            l1_so += tile_bytes;
        }
        noc_async_writes_flushed();
        cb_pop_front(cb_unext, b);
        cb_pop_front(cb_sout,  b);
    }
    noc_async_write_barrier();
}
