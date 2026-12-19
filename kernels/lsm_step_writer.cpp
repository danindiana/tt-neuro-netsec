// ============================================================================
// Custom RISC-V Tensix Writer Kernel: Fused L1 Spiking Liquid State Machine
// Writes U_next (CB6) and S_out (CB7) back to DRAM (contiguous CB indices!)
// ============================================================================
#include <stdint.h>
#include "dataflow_api.h"

void kernel_main() {
    const uint32_t unext_addr = get_arg_val<uint32_t>(0);
    const uint32_t sout_addr  = get_arg_val<uint32_t>(1);
    const uint32_t start_tile = get_arg_val<uint32_t>(2);
    const uint32_t num_tiles  = get_arg_val<uint32_t>(3);

    constexpr uint32_t cb_unext = tt::CBIndex::c_6;
    constexpr uint32_t cb_sout  = tt::CBIndex::c_7;

    const uint32_t tile_bytes = get_tile_size(cb_unext);
    const DataFormat df       = get_dataformat(cb_unext);

    const InterleavedAddrGenFast<true> s_unext = {
        .bank_base_address = unext_addr,
        .page_size = tile_bytes,
        .data_format = df
    };
    const InterleavedAddrGenFast<true> s_sout = {
        .bank_base_address = sout_addr,
        .page_size = tile_bytes,
        .data_format = df
    };

    for (uint32_t i = 0; i < num_tiles; ++i) {
        const uint32_t tid = start_tile + i;
        cb_wait_front(cb_unext, 1);
        cb_wait_front(cb_sout, 1);
        noc_async_write_tile(tid, s_unext, get_read_ptr(cb_unext));
        noc_async_write_tile(tid, s_sout,  get_read_ptr(cb_sout));
        noc_async_write_barrier();
        cb_pop_front(cb_unext, 1);
        cb_pop_front(cb_sout, 1);
    }
}
