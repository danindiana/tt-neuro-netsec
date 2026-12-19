// ============================================================================
// Custom RISC-V Tensix Compute Kernel: Fused L1 Spiking Liquid State Machine
// Contiguous CB indices c_0..c_7 for peak dispatch performance!
// ============================================================================
#include <cstdint>
#include "compute_kernel_api.h"
#include "compute_kernel_api/tile_move_copy.h"
#include "compute_kernel_api/eltwise_binary.h"
#include "compute_kernel_api/eltwise_unary/eltwise_unary.h"
#include "compute_kernel_api/eltwise_unary/binop_with_scalar.h"

namespace NAMESPACE {
void MAIN {
    const uint32_t num_tiles        = get_arg_val<uint32_t>(0);
    const uint32_t one_minus_l_bits = get_arg_val<uint32_t>(1);
    const uint32_t lambda_bits      = get_arg_val<uint32_t>(2);
    const uint32_t theta_r_bits     = get_arg_val<uint32_t>(3);

    constexpr uint32_t cb_u     = tt::CBIndex::c_0;
    constexpr uint32_t cb_d     = tt::CBIndex::c_1;
    constexpr uint32_t cb_uleak = tt::CBIndex::c_2;
    constexpr uint32_t cb_dact  = tt::CBIndex::c_3;
    constexpr uint32_t cb_mask  = tt::CBIndex::c_4;
    constexpr uint32_t cb_utmp  = tt::CBIndex::c_5;
    constexpr uint32_t cb_unext = tt::CBIndex::c_6;
    constexpr uint32_t cb_sout  = tt::CBIndex::c_7;

    binary_op_init_common(cb_u, cb_d, cb_unext);

    for (uint32_t t = 0; t < num_tiles; ++t) {
        // Stage 1: U_leak = (1 - lambda) * U_prev -> CB2
        cb_wait_front(cb_u, 1);
        cb_reserve_back(cb_uleak, 1);

        copy_tile_to_dst_init_short(cb_u);
        binop_with_scalar_tile_init();
        tile_regs_acquire();
        copy_tile(cb_u, 0, 0);
        mul_unary_tile(0, one_minus_l_bits);
        tile_regs_commit();

        tile_regs_wait();
        pack_tile(0, cb_uleak);
        tile_regs_release();

        cb_pop_front(cb_u, 1);
        cb_push_back(cb_uleak, 1);

        // Stage 2: D_act = lambda * tanh(Drive) -> CB3
        cb_wait_front(cb_d, 1);
        cb_reserve_back(cb_dact, 1);

        copy_tile_to_dst_init_short(cb_d);
        tanh_tile_init();
        binop_with_scalar_tile_init();
        tile_regs_acquire();
        copy_tile(cb_d, 0, 0);
        tanh_tile(0);
        mul_unary_tile(0, lambda_bits);
        tile_regs_commit();

        tile_regs_wait();
        pack_tile(0, cb_dact);
        tile_regs_release();

        cb_pop_front(cb_d, 1);
        cb_push_back(cb_dact, 1);

        // Stage 3: U_next = U_leak + D_act -> CB6 (writer) & CB5 (local copy)
        cb_wait_front(cb_uleak, 1);
        cb_wait_front(cb_dact, 1);
        cb_reserve_back(cb_unext, 1);
        cb_reserve_back(cb_utmp, 1);

        add_tiles_init(cb_uleak, cb_dact);
        tile_regs_acquire();
        add_tiles(cb_uleak, cb_dact, 0, 0, 0);
        tile_regs_commit();

        tile_regs_wait();
        pack_tile(0, cb_unext);
        pack_tile(0, cb_utmp);
        tile_regs_release();

        cb_pop_front(cb_uleak, 1);
        cb_pop_front(cb_dact, 1);
        cb_push_back(cb_unext, 1);
        cb_push_back(cb_utmp, 1);

        // Stage 4: Mask = Heaviside(U_next - theta_r) -> CB4, S_out = U_next * Mask -> CB7
        cb_wait_front(cb_utmp, 1);
        cb_reserve_back(cb_mask, 1);

        copy_tile_to_dst_init_short(cb_utmp);
        binop_with_scalar_tile_init();
        gez_tile_init();
        tile_regs_acquire();
        copy_tile(cb_utmp, 0, 0);
        sub_unary_tile(0, theta_r_bits);
        gez_tile(0);
        tile_regs_commit();

        tile_regs_wait();
        pack_tile(0, cb_mask);
        tile_regs_release();
        cb_push_back(cb_mask, 1);

        cb_wait_front(cb_mask, 1);
        cb_reserve_back(cb_sout, 1);

        mul_tiles_init(cb_utmp, cb_mask);
        tile_regs_acquire();
        mul_tiles(cb_utmp, cb_mask, 0, 0, 0);
        tile_regs_commit();

        tile_regs_wait();
        pack_tile(0, cb_sout);
        tile_regs_release();

        cb_pop_front(cb_utmp, 1);
        cb_pop_front(cb_mask, 1);
        cb_push_back(cb_sout, 1);
    }
}
} // namespace NAMESPACE
