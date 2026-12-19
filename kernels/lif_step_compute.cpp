// ============================================================================
// Custom RISC-V Tensix Compute Kernel: Single-Pass Fused L1 LIF Spiking Neuron
// Uses contiguous CB indices c_0..c_7 for peak tt-metal dispatch efficiency!
//   CB0=V_prev, CB1=I_syn, CB2=Beta, CB3=V_decay, CB4=V_tilde, CB5=Reset
//   CB6=S_out (binary spikes {0,1}), CB7=V_next (soft-reset membrane potential)
// ============================================================================
#include <cstdint>
#include "compute_kernel_api.h"
#include "compute_kernel_api/tile_move_copy.h"
#include "compute_kernel_api/eltwise_binary.h"
#include "compute_kernel_api/eltwise_unary/eltwise_unary.h"
#include "compute_kernel_api/eltwise_unary/binop_with_scalar.h"

namespace NAMESPACE {
void MAIN {
    const uint32_t num_tiles  = get_arg_val<uint32_t>(0);
    const uint32_t theta_bits = get_arg_val<uint32_t>(1);

    constexpr uint32_t cb_v      = tt::CBIndex::c_0;
    constexpr uint32_t cb_i      = tt::CBIndex::c_1;
    constexpr uint32_t cb_beta   = tt::CBIndex::c_2;
    constexpr uint32_t cb_vdec   = tt::CBIndex::c_3;
    constexpr uint32_t cb_vtilde = tt::CBIndex::c_4;
    constexpr uint32_t cb_reset  = tt::CBIndex::c_5;
    constexpr uint32_t cb_spike  = tt::CBIndex::c_6;
    constexpr uint32_t cb_vnext  = tt::CBIndex::c_7;

    binary_op_init_common(cb_v, cb_beta, cb_vdec);

    for (uint32_t t = 0; t < num_tiles; ++t) {
        // Stage 1: V_decay = V_prev * Beta -> CB3
        cb_wait_front(cb_v, 1);
        cb_wait_front(cb_beta, 1);
        cb_reserve_back(cb_vdec, 1);

        mul_tiles_init(cb_v, cb_beta);
        tile_regs_acquire();
        mul_tiles(cb_v, cb_beta, 0, 0, 0);
        tile_regs_commit();

        tile_regs_wait();
        pack_tile(0, cb_vdec);
        tile_regs_release();

        cb_pop_front(cb_v, 1);
        cb_pop_front(cb_beta, 1);
        cb_push_back(cb_vdec, 1);

        // Stage 2: V_tilde = V_decay + I_syn -> CB4
        cb_wait_front(cb_vdec, 1);
        cb_wait_front(cb_i, 1);
        cb_reserve_back(cb_vtilde, 1);

        add_tiles_init(cb_vdec, cb_i);
        tile_regs_acquire();
        add_tiles(cb_vdec, cb_i, 0, 0, 0);
        tile_regs_commit();

        tile_regs_wait();
        pack_tile(0, cb_vtilde);
        tile_regs_release();

        cb_pop_front(cb_vdec, 1);
        cb_pop_front(cb_i, 1);
        cb_push_back(cb_vtilde, 1);

        // Stage 3: S_out = Heaviside(V_tilde - theta) -> CB6 AND (theta * S_out) -> CB5
        cb_wait_front(cb_vtilde, 1);
        cb_reserve_back(cb_spike, 1);
        cb_reserve_back(cb_reset, 1);

        copy_tile_to_dst_init_short(cb_vtilde);
        binop_with_scalar_tile_init();
        gez_tile_init();

        tile_regs_acquire();
        copy_tile(cb_vtilde, 0, 0);
        sub_unary_tile(0, theta_bits);
        gez_tile(0);

        copy_tile(cb_vtilde, 0, 1);
        sub_unary_tile(1, theta_bits);
        gez_tile(1);
        mul_unary_tile(1, theta_bits);
        tile_regs_commit();

        tile_regs_wait();
        pack_tile(0, cb_spike);
        pack_tile(1, cb_reset);
        tile_regs_release();

        cb_push_back(cb_spike, 1);
        cb_push_back(cb_reset, 1);

        // Stage 4: V_next = V_tilde - (theta * S_out) -> CB7 (Soft Reset)
        cb_wait_front(cb_reset, 1);
        cb_reserve_back(cb_vnext, 1);

        sub_tiles_init(cb_vtilde, cb_reset);
        tile_regs_acquire();
        sub_tiles(cb_vtilde, cb_reset, 0, 0, 0);
        tile_regs_commit();

        tile_regs_wait();
        pack_tile(0, cb_vnext);
        tile_regs_release();

        cb_pop_front(cb_vtilde, 1);
        cb_pop_front(cb_reset, 1);
        cb_push_back(cb_vnext, 1);
    }
}
} // namespace NAMESPACE
