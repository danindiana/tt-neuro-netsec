// ============================================================================
// tt-neuro-netsec — Kernel #7: Single-Pass Fused L1 Kitsune/AfterImage
//   Online Damped-Stats Update + Standardized Chi-Squared Anomaly Scorer
//   BRISC Dataflow (RISCV_0 / NOC_0): Synthesizes (1/D) reduction scaler ONCE
//   in L1 (CB3), streams X -> CB0 & Mu -> CB1, writes Mu_next from CB5 -> DRAM!
// ============================================================================
#include <cstdint>
#include "dataflow_api.h"

void kernel_main() {
    const uint32_t x_addr       = get_arg_val<uint32_t>(0);
    const uint32_t mu_addr      = get_arg_val<uint32_t>(1);
    const uint32_t mu_out_addr  = get_arg_val<uint32_t>(2);
    const uint32_t start_mt     = get_arg_val<uint32_t>(3);
    const uint32_t num_mt       = get_arg_val<uint32_t>(4);
    const uint32_t Kt           = get_arg_val<uint32_t>(5);
    const uint32_t inv_d_bf16_u = get_arg_val<uint32_t>(6); // packed (bf16 << 16) | bf16 of (1/D)
    if (num_mt == 0u || Kt == 0u) return;

    constexpr uint32_t cb_x      = tt::CBIndex::c_0;
    constexpr uint32_t cb_mu     = tt::CBIndex::c_1;
    constexpr uint32_t cb_scaler = tt::CBIndex::c_3;
    constexpr uint32_t cb_mu_out = tt::CBIndex::c_5;

    const uint32_t tile_bytes = get_tile_size(cb_x);
    const DataFormat df = get_dataformat(cb_x);

    const InterleavedAddrGenFast<true> s_x   = {.bank_base_address = x_addr,      .page_size = tile_bytes, .data_format = df};
    const InterleavedAddrGenFast<true> s_mu  = {.bank_base_address = mu_addr,     .page_size = tile_bytes, .data_format = df};
    const InterleavedAddrGenFast<true> s_muo = {.bank_base_address = mu_out_addr, .page_size = tile_bytes, .data_format = df};

    // Synthesize constant (1/D) reduction scaler ONCE in L1 (ZERO DRAM read!)
    cb_reserve_back(cb_scaler, 1u);
    uint32_t* sc = reinterpret_cast<uint32_t*>(get_write_ptr(cb_scaler));
    for (uint32_t i = 0u; i < 512u; ++i) sc[i] = inv_d_bf16_u;
    asm volatile("" ::: "memory");
    cb_push_back(cb_scaler, 1u);

    uint32_t tile_base = 0u;
    for (uint32_t m = 0u; m < start_mt; ++m) tile_base += Kt;

    for (uint32_t m = 0u; m < num_mt; ++m) {
        cb_reserve_back(cb_x,  Kt);
        cb_reserve_back(cb_mu, Kt);
        const uint32_t x_dst  = get_write_ptr(cb_x);
        const uint32_t mu_dst = get_write_ptr(cb_mu);
        for (uint32_t k = 0u; k < Kt; ++k) {
            noc_async_read_tile(tile_base + k, s_x,  x_dst  + k * tile_bytes);
            noc_async_read_tile(tile_base + k, s_mu, mu_dst + k * tile_bytes);
        }
        if (m > 0u) {
            cb_wait_front(cb_mu_out, Kt);
            const uint32_t src = get_read_ptr(cb_mu_out);
            for (uint32_t k = 0u; k < Kt; ++k) {
                noc_async_write_tile(tile_base - Kt + k, s_muo, src + k * tile_bytes);
            }
            noc_async_write_barrier();
            cb_pop_front(cb_mu_out, Kt);
        }
        noc_async_read_barrier();
        cb_push_back(cb_x,  Kt);
        cb_push_back(cb_mu, Kt);
        tile_base += Kt;
    }

    cb_wait_front(cb_mu_out, Kt);
    const uint32_t src = get_read_ptr(cb_mu_out);
    for (uint32_t k = 0u; k < Kt; ++k) {
        noc_async_write_tile(tile_base - Kt + k, s_muo, src + k * tile_bytes);
    }
    noc_async_write_barrier();
    cb_pop_front(cb_mu_out, Kt);
}
