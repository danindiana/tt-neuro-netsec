// ============================================================================
// Custom RISC-V Tensix Compute Kernel v2: Batched Hoisted-Init HDC Bipolar Sign
// Computes sign_bipolar(x) = 2.0 * Heaviside(x) - 1.0 in BLOCK=8 DST batches!
// ============================================================================
#include <cstdint>
#include "compute_kernel_api.h"
#include "compute_kernel_api/tile_move_copy.h"
#include "compute_kernel_api/eltwise_unary/eltwise_unary.h"
#include "compute_kernel_api/eltwise_unary/binop_with_scalar.h"

namespace NAMESPACE {
void MAIN {
    const uint32_t num_tiles = get_arg_val<uint32_t>(0);
    constexpr uint32_t TWO_BITS = 0x40000000u; // 2.0f IEEE-754
    constexpr uint32_t ONE_BITS = 0x3F800000u; // 1.0f IEEE-754

    constexpr uint32_t cb_in  = tt::CBIndex::c_0;
    constexpr uint32_t cb_out = tt::CBIndex::c_1;
    constexpr uint32_t BLOCK  = 8u;

    unary_op_init_common(cb_in, cb_out);
    copy_tile_to_dst_init_short(cb_in);

    for (uint32_t t = 0; t < num_tiles; t += BLOCK) {
        const uint32_t b = (num_tiles - t < BLOCK) ? (num_tiles - t) : BLOCK;
        cb_wait_front(cb_in, b);
        cb_reserve_back(cb_out, b);

        tile_regs_acquire();
        for (uint32_t j = 0; j < b; ++j) copy_tile(cb_in, j, j);
        gez_tile_init();
        for (uint32_t j = 0; j < b; ++j) gez_tile(j);
        binop_with_scalar_tile_init();
        for (uint32_t j = 0; j < b; ++j) {
            mul_unary_tile(j, TWO_BITS);
            sub_unary_tile(j, ONE_BITS);
        }
        tile_regs_commit();

        tile_regs_wait();
        for (uint32_t j = 0; j < b; ++j) pack_tile(j, cb_out);
        tile_regs_release();

        cb_pop_front(cb_in, b);
        cb_push_back(cb_out, b);
    }
}
} // namespace NAMESPACE
