// ============================================================================
// Custom RISC-V Tensix Compute Kernel v2: DEST_TO_SRCA Fused L1 LIF Neuron
// Collapses 4 stages / 3 scratch CBs -> 2 stages / 1 scratch CB (CB0..CB5)!
//   Pass 1 (BLOCK=4): V_tilde = V_prev * Beta + I_syn (DEST_TO_SRCA!) -> CB3
//   Pass 2 (BLOCK=4):
//     DST[0..b-1]   = S_out  = Heaviside(V_tilde - theta) -> CB4
//     DST[b..2b-1]  = V_next = (-theta * S_out) + V_tilde (DEST_TO_SRCA!) -> CB5
// Eliminates CB_vdec and CB_reset completely (8x fewer sync barriers!)
// ============================================================================
#include <cstdint>
#include "compute_kernel_api.h"
#include "compute_kernel_api/tile_move_copy.h"
#include "compute_kernel_api/eltwise_binary.h"
#include "compute_kernel_api/eltwise_unary/eltwise_unary.h"
#include "compute_kernel_api/eltwise_unary/binop_with_scalar.h"

namespace NAMESPACE {
void MAIN {
    const uint32_t num_tiles      = get_arg_val<uint32_t>(0);
    const uint32_t theta_bits     = get_arg_val<uint32_t>(1);
    const uint32_t neg_theta_bits = theta_bits ^ 0x80000000u;

    constexpr uint32_t cb_v      = tt::CBIndex::c_0;
    constexpr uint32_t cb_i      = tt::CBIndex::c_1;
    constexpr uint32_t cb_beta   = tt::CBIndex::c_2;
    constexpr uint32_t cb_vtilde = tt::CBIndex::c_3; // Single L1 scratch CB
    constexpr uint32_t cb_spike  = tt::CBIndex::c_4; // Output S_out
    constexpr uint32_t cb_vnext  = tt::CBIndex::c_5; // Output V_next (contiguous CB0..CB5!)
    constexpr uint32_t BLOCK     = 4u;               // Uses 2*BLOCK=8 DST regs in Pass 2!

    binary_op_init_common(cb_v, cb_beta, cb_vtilde);

    for (uint32_t t = 0; t < num_tiles; t += BLOCK) {
        const uint32_t b = (num_tiles - t < BLOCK) ? (num_tiles - t) : BLOCK;

        // Pass 1: V_tilde = V_prev * Beta + I_syn -> CB3 (zero V_decay spill!)
        cb_wait_front(cb_v,    b);
        cb_wait_front(cb_beta, b);
        cb_wait_front(cb_i,    b);
        cb_reserve_back(cb_vtilde, b);

        tile_regs_acquire();
        mul_tiles_init(cb_v, cb_beta);
        for (uint32_t j = 0; j < b; ++j) mul_tiles(cb_v, cb_beta, j, j, j);
        binary_dest_reuse_tiles_init<ELWADD, EltwiseBinaryReuseDestType::DEST_TO_SRCA>(cb_i);
        for (uint32_t j = 0; j < b; ++j) {
            binary_dest_reuse_tiles<ELWADD, EltwiseBinaryReuseDestType::DEST_TO_SRCA>(cb_i, j, j);
        }
        tile_regs_commit();

        tile_regs_wait();
        for (uint32_t j = 0; j < b; ++j) pack_tile(j, cb_vtilde);
        tile_regs_release();

        cb_pop_front(cb_v,    b);
        cb_pop_front(cb_beta, b);
        cb_pop_front(cb_i,    b);
        cb_push_back(cb_vtilde, b);

        // Pass 2: Compute BOTH S_out (DST[0..b-1]) AND V_next (DST[b..2b-1]) in ONE pass!
        cb_wait_front(cb_vtilde, b);
        cb_reserve_back(cb_spike, b);
        cb_reserve_back(cb_vnext, b);

        tile_regs_acquire();
        copy_tile_to_dst_init_short(cb_vtilde);
        for (uint32_t j = 0; j < b; ++j) {
            copy_tile(cb_vtilde, j, j);
            copy_tile(cb_vtilde, j, b + j);
        }
        binop_with_scalar_tile_init();
        for (uint32_t j = 0; j < 2u * b; ++j) sub_unary_tile(j, theta_bits);
        gez_tile_init();
        for (uint32_t j = 0; j < 2u * b; ++j) gez_tile(j);
        binop_with_scalar_tile_init();
        for (uint32_t j = 0; j < b; ++j) mul_unary_tile(b + j, neg_theta_bits);
        binary_dest_reuse_tiles_init<ELWADD, EltwiseBinaryReuseDestType::DEST_TO_SRCA>(cb_vtilde);
        for (uint32_t j = 0; j < b; ++j) {
            binary_dest_reuse_tiles<ELWADD, EltwiseBinaryReuseDestType::DEST_TO_SRCA>(cb_vtilde, j, b + j);
        }
        tile_regs_commit();

        tile_regs_wait();
        for (uint32_t j = 0; j < b; ++j) {
            pack_tile(j,     cb_spike);
            pack_tile(b + j, cb_vnext);
        }
        tile_regs_release();

        cb_pop_front(cb_vtilde, b);
        cb_push_back(cb_spike,  b);
        cb_push_back(cb_vnext,  b);
    }
}
} // namespace NAMESPACE
