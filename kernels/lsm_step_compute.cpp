// ============================================================================
// Custom RISC-V Tensix Compute Kernel v2: DEST_TO_SRCA Fused L1 Spiking LSM
// Collapses 5 stages / 4 scratch CBs -> 3 stages / 2 scratch CBs (CB0..CB5)!
//   Pass 1 (BLOCK=8): D_act = lambda * tanh(Drive) -> CB2
//   Pass 2 (BLOCK=8): U_next = (1-lambda)*U_prev + D_act (DEST_TO_SRCA!) -> CB4 (DRAM) & CB3 (L1)
//   Pass 3 (BLOCK=8): S_out  = Heaviside(U_next - theta_r) * U_next (DEST_TO_SRCA!) -> CB5 (DRAM)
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
    constexpr uint32_t cb_dact  = tt::CBIndex::c_2; // Scratch 1: lambda * tanh(Drive)
    constexpr uint32_t cb_utmp  = tt::CBIndex::c_3; // Scratch 2: L1 copy of U_next
    constexpr uint32_t cb_unext = tt::CBIndex::c_4; // Output U_next
    constexpr uint32_t cb_sout  = tt::CBIndex::c_5; // Output S_out (contiguous CB0..CB5!)
    constexpr uint32_t BLOCK    = 8u;

    unary_op_init_common(cb_d, cb_unext);

    for (uint32_t t = 0; t < num_tiles; t += BLOCK) {
        const uint32_t b = (num_tiles - t < BLOCK) ? (num_tiles - t) : BLOCK;

        // Pass 1: D_act = lambda * tanh(Drive) -> CB2
        cb_wait_front(cb_d, b);
        cb_reserve_back(cb_dact, b);

        tile_regs_acquire();
        copy_tile_to_dst_init_short(cb_d);
        for (uint32_t j = 0; j < b; ++j) copy_tile(cb_d, j, j);
        tanh_tile_init();
        for (uint32_t j = 0; j < b; ++j) tanh_tile(j);
        binop_with_scalar_tile_init();
        for (uint32_t j = 0; j < b; ++j) mul_unary_tile(j, lambda_bits);
        tile_regs_commit();

        tile_regs_wait();
        for (uint32_t j = 0; j < b; ++j) pack_tile(j, cb_dact);
        tile_regs_release();

        cb_pop_front(cb_d, b);
        cb_push_back(cb_dact, b);

        // Pass 2: U_next = (1-lambda)*U_prev + D_act -> CB4 (DRAM) & CB3 (L1)
        cb_wait_front(cb_u,    b);
        cb_wait_front(cb_dact, b);
        cb_reserve_back(cb_unext, b);
        cb_reserve_back(cb_utmp,  b);

        tile_regs_acquire();
        copy_tile_to_dst_init_short(cb_u);
        for (uint32_t j = 0; j < b; ++j) copy_tile(cb_u, j, j);
        binop_with_scalar_tile_init();
        for (uint32_t j = 0; j < b; ++j) mul_unary_tile(j, one_minus_l_bits);
        binary_dest_reuse_tiles_init<ELWADD, EltwiseBinaryReuseDestType::DEST_TO_SRCA>(cb_dact);
        for (uint32_t j = 0; j < b; ++j) {
            binary_dest_reuse_tiles<ELWADD, EltwiseBinaryReuseDestType::DEST_TO_SRCA>(cb_dact, j, j);
        }
        tile_regs_commit();

        tile_regs_wait();
        for (uint32_t j = 0; j < b; ++j) {
            pack_tile(j, cb_unext);
            pack_tile(j, cb_utmp);
        }
        tile_regs_release();

        cb_pop_front(cb_u,    b);
        cb_pop_front(cb_dact, b);
        cb_push_back(cb_unext, b);
        cb_push_back(cb_utmp,  b);

        // Pass 3: S_out = Heaviside(U_next - theta_r) * U_next -> CB5 (zero CB_mask spill!)
        cb_wait_front(cb_utmp, b);
        cb_reserve_back(cb_sout, b);

        tile_regs_acquire();
        copy_tile_to_dst_init_short(cb_utmp);
        for (uint32_t j = 0; j < b; ++j) copy_tile(cb_utmp, j, j);
        binop_with_scalar_tile_init();
        for (uint32_t j = 0; j < b; ++j) sub_unary_tile(j, theta_r_bits);
        gez_tile_init();
        for (uint32_t j = 0; j < b; ++j) gez_tile(j);
        binary_dest_reuse_tiles_init<ELWMUL, EltwiseBinaryReuseDestType::DEST_TO_SRCA>(cb_utmp);
        for (uint32_t j = 0; j < b; ++j) {
            binary_dest_reuse_tiles<ELWMUL, EltwiseBinaryReuseDestType::DEST_TO_SRCA>(cb_utmp, j, j);
        }
        tile_regs_commit();

        tile_regs_wait();
        for (uint32_t j = 0; j < b; ++j) pack_tile(j, cb_sout);
        tile_regs_release();

        cb_pop_front(cb_utmp, b);
        cb_push_back(cb_sout, b);
    }
}
} // namespace NAMESPACE
