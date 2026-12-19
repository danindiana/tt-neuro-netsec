// ============================================================================
// Custom RISC-V Tensix Compute Kernel: Single-Pass Fused L1 HDC Bipolar Sign
// Computes sign_bipolar(x) = 2.0 * Heaviside(x) - 1.0 in a single DST pass!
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

    unary_op_init_common(cb_in, cb_out);

    for (uint32_t t = 0; t < num_tiles; ++t) {
        cb_wait_front(cb_in, 1);
        cb_reserve_back(cb_out, 1);

        copy_tile_to_dst_init_short(cb_in);
        gez_tile_init();
        binop_with_scalar_tile_init();

        tile_regs_acquire();
        copy_tile(cb_in, 0, 0);
        gez_tile(0);
        mul_unary_tile(0, TWO_BITS);
        sub_unary_tile(0, ONE_BITS);
        tile_regs_commit();

        tile_regs_wait();
        pack_tile(0, cb_out);
        tile_regs_release();

        cb_pop_front(cb_in, 1);
        cb_push_back(cb_out, 1);
    }
}
} // namespace NAMESPACE
