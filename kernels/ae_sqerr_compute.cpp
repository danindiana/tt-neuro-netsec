// ============================================================================
// Custom RISC-V Tensix Compute Kernel v2: SINGLE-PASS ZERO-SPILL AE Std MSE
// Computes E_sq = ((X - X_hat) * inv_sd)^2 in ONE SINGLE DST PASS!!
//   - Collapses 3 stages / 2 scratch CBs -> 1 stage / 0 scratch CBs (CB0..CB3)!
//   - Uses sub_tiles -> DEST_TO_SRCA ELWMUL(InvSd) -> square_tile (BLOCK=8)!
// ============================================================================
#include <cstdint>
#include "compute_kernel_api.h"
#include "compute_kernel_api/eltwise_binary.h"
#include "compute_kernel_api/eltwise_unary/eltwise_unary.h"

namespace NAMESPACE {
void MAIN {
    const uint32_t num_tiles = get_arg_val<uint32_t>(0);

    constexpr uint32_t cb_x    = tt::CBIndex::c_0;
    constexpr uint32_t cb_xhat = tt::CBIndex::c_1;
    constexpr uint32_t cb_inv  = tt::CBIndex::c_2;
    constexpr uint32_t cb_out  = tt::CBIndex::c_3; // Contiguous CB0..CB3, ZERO scratch!
    constexpr uint32_t BLOCK   = 8u;

    binary_op_init_common(cb_x, cb_xhat, cb_out);

    for (uint32_t t = 0; t < num_tiles; t += BLOCK) {
        const uint32_t b = (num_tiles - t < BLOCK) ? (num_tiles - t) : BLOCK;
        cb_wait_front(cb_x,    b);
        cb_wait_front(cb_xhat, b);
        cb_wait_front(cb_inv,  b);
        cb_reserve_back(cb_out, b);

        tile_regs_acquire();
        sub_tiles_init(cb_x, cb_xhat);
        for (uint32_t j = 0; j < b; ++j) sub_tiles(cb_x, cb_xhat, j, j, j);
        binary_dest_reuse_tiles_init<ELWMUL, EltwiseBinaryReuseDestType::DEST_TO_SRCA>(cb_inv);
        for (uint32_t j = 0; j < b; ++j) {
            binary_dest_reuse_tiles<ELWMUL, EltwiseBinaryReuseDestType::DEST_TO_SRCA>(cb_inv, j, j);
        }
        square_tile_init();
        for (uint32_t j = 0; j < b; ++j) square_tile(j);
        tile_regs_commit();

        tile_regs_wait();
        for (uint32_t j = 0; j < b; ++j) pack_tile(j, cb_out);
        tile_regs_release();

        cb_pop_front(cb_x,    b);
        cb_pop_front(cb_xhat, b);
        cb_pop_front(cb_inv,  b);
        cb_push_back(cb_out,  b);
    }
}
} // namespace NAMESPACE
