// ============================================================================
// Custom RISC-V Tensix Writer Kernel: Multi-Timescale Fused L1 LIF Neuron
// Writes S_out (CB6) and V_next (CB7) back to DRAM (contiguous CB indices!)
// ============================================================================
#include <stdint.h>
#include "dataflow_api.h"

void kernel_main() {
    const uint32_t spike_addr = get_arg_val<uint32_t>(0);
    const uint32_t vnext_addr = get_arg_val<uint32_t>(1);
    const uint32_t start_tile = get_arg_val<uint32_t>(2);
    const uint32_t num_tiles  = get_arg_val<uint32_t>(3);

    constexpr uint32_t cb_spike = tt::CBIndex::c_6;
    constexpr uint32_t cb_vnext = tt::CBIndex::c_7;

    const uint32_t tile_bytes = get_tile_size(cb_spike);
    const DataFormat df       = get_dataformat(cb_spike);

    const InterleavedAddrGenFast<true> s_spike = {
        .bank_base_address = spike_addr,
        .page_size = tile_bytes,
        .data_format = df
    };
    const InterleavedAddrGenFast<true> s_vnext = {
        .bank_base_address = vnext_addr,
        .page_size = tile_bytes,
        .data_format = df
    };

    for (uint32_t i = 0; i < num_tiles; ++i) {
        const uint32_t tid = start_tile + i;
        cb_wait_front(cb_spike, 1);
        cb_wait_front(cb_vnext, 1);

        noc_async_write_tile(tid, s_spike, get_read_ptr(cb_spike));
        noc_async_write_tile(tid, s_vnext, get_read_ptr(cb_vnext));
        noc_async_write_barrier();

        cb_pop_front(cb_spike, 1);
        cb_pop_front(cb_vnext, 1);
    }
}
