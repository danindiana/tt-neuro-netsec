// ============================================================================
// Custom RISC-V Tensix Compute Kernel: Single-Pass Fused L1 AE Standardized MSE
// Computes E_sq = ((X - X_hat) * inv_sd)^2 in Tensix L1 SRAM (zero DRAM spill!)
// Contiguous CB0..CB5:
//   CB0=X_in, CB1=X_hat, CB2=InvSd, CB3=Diff(scratch), CB4=Scaled(scratch), CB5=E_sq(out)
// ============================================================================
#include <cstdint>
#include "compute_kernel_api.h"
#include "compute_kernel_api/eltwise_binary.h"

namespace NAMESPACE {
void MAIN {
    const uint32_t num_tiles = get_arg_val<uint32_t>(0);

    constexpr uint32_t cb_x      = tt::CBIndex::c_0;
    constexpr uint32_t cb_xhat   = tt::CBIndex::c_1;
    constexpr uint32_t cb_inv    = tt::CBIndex::c_2;
    constexpr uint32_t cb_diff   = tt::CBIndex::c_3;
    constexpr uint32_t cb_scaled = tt::CBIndex::c_4;
    constexpr uint32_t cb_out    = tt::CBIndex::c_5;

    binary_op_init_common(cb_x, cb_xhat, cb_out);

    for (uint32_t t = 0; t < num_tiles; ++t) {
        // Stage 1: Diff = X - X_hat -> CB3
        cb_wait_front(cb_x, 1);
        cb_wait_front(cb_xhat, 1);
        cb_reserve_back(cb_diff, 1);

        sub_tiles_init(cb_x, cb_xhat);
        tile_regs_acquire();
        sub_tiles(cb_x, cb_xhat, 0, 0, 0);
        tile_regs_commit();

        tile_regs_wait();
        pack_tile(0, cb_diff);
        tile_regs_release();

        cb_pop_front(cb_x, 1);
        cb_pop_front(cb_xhat, 1);
        cb_push_back(cb_diff, 1);

        // Stage 2: Scaled = Diff * InvSd -> CB4
        cb_wait_front(cb_diff, 1);
        cb_wait_front(cb_inv, 1);
        cb_reserve_back(cb_scaled, 1);

        mul_tiles_init(cb_diff, cb_inv);
        tile_regs_acquire();
        mul_tiles(cb_diff, cb_inv, 0, 0, 0);
        tile_regs_commit();

        tile_regs_wait();
        pack_tile(0, cb_scaled);
        tile_regs_release();

        cb_pop_front(cb_diff, 1);
        cb_pop_front(cb_inv, 1);
        cb_push_back(cb_scaled, 1);

        // Stage 3: E_sq = Scaled * Scaled -> CB5
        cb_wait_front(cb_scaled, 1);
        cb_reserve_back(cb_out, 1);

        mul_tiles_init(cb_scaled, cb_scaled);
        tile_regs_acquire();
        mul_tiles(cb_scaled, cb_scaled, 0, 0, 0);
        tile_regs_commit();

        tile_regs_wait();
        pack_tile(0, cb_out);
        tile_regs_release();

        cb_pop_front(cb_scaled, 1);
        cb_push_back(cb_out, 1);
    }
}
} // namespace NAMESPACE
