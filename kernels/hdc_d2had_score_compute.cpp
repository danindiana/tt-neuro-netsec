// ============================================================================
// tt-neuro-netsec — Custom RISC-V Compute Kernel (TRISC):
//   Single-Pass Fused L1 D2H-AD / SNN-HDC Bipolar Binding + Density-Distance
//   Anomaly Scorer (arXiv:2606.13754, arXiv:2511.08558, arXiv:2601.20061)
//
// Fuses 8 back-to-back in-DST ops (ZERO L1 spills!) + L1 row-sum reduction:
//   Stage 1 (BLOCK=8, 8-op in-DST chain):
//     H      = 2 * gez(X) - 1              (bipolar sign in {-1, +1})
//     Agree  = H * P                       (DEST_TO_SRCA binding!)
//     Dist   = W_dens * (1 - Agree)        (neg -> +1 -> DEST_TO_SRCA * W_dens!)
//     -> pack Dist to L1 CB4 [Kt]
//   Stage 2 (single DST[0] row reduction):
//     Score  = sum_{kt=0..Kt-1} row_sum(Dist_kt * (1/D)) -> CB5 [1]
// ============================================================================
#include <cstdint>
#include "compute_kernel_api.h"
#include "compute_kernel_api/tile_move_copy.h"
#include "compute_kernel_api/eltwise_binary.h"
#define REDUCE_OP PoolType::SUM
#define REDUCE_DIM ReduceDim::REDUCE_ROW
#include "compute_kernel_api/reduce.h"
#include "compute_kernel_api/eltwise_unary/eltwise_unary.h"
#include "compute_kernel_api/eltwise_unary/negative.h"
#include "compute_kernel_api/eltwise_unary/binop_with_scalar.h"

namespace NAMESPACE {
void MAIN {
    const uint32_t num_mt_core = get_arg_val<uint32_t>(0);
    const uint32_t Kt          = get_arg_val<uint32_t>(1);

    if (num_mt_core == 0u || Kt == 0u) return;

    constexpr uint32_t cb_x      = tt::CBIndex::c_0; // X stream [16]
    constexpr uint32_t cb_p      = tt::CBIndex::c_1; // Persistent prototype P [Kt]
    constexpr uint32_t cb_wdens  = tt::CBIndex::c_2; // Persistent density weight W_dens [Kt]
    constexpr uint32_t cb_scaler = tt::CBIndex::c_3; // Constant 1/D tile [1]
    constexpr uint32_t cb_dist   = tt::CBIndex::c_4; // L1 row distance scratch [Kt]
    constexpr uint32_t cb_out    = tt::CBIndex::c_5; // Reduced score output [2]
    constexpr uint32_t BLOCK     = 8u;

    constexpr uint32_t TWO_BITS = 0x40000000u; // 2.0f
    constexpr uint32_t ONE_BITS = 0x3F800000u; // 1.0f

    // Wait ONCE for persistent scaler (1/D), prototype P, and density weights W_dens!
    cb_wait_front(cb_scaler, 1);
    cb_wait_front(cb_p,      Kt);
    cb_wait_front(cb_wdens,  Kt);

    for (uint32_t m = 0; m < num_mt_core; ++m) {
        // ====================================================================
        // Stage 1: 8-Op Zero-Spill In-DST Chain -> CB4 [Kt]
        //   Dist = W_dens * (1 - (2*gez(X) - 1) * P)
        // ====================================================================
        unary_op_init_common(cb_x, cb_dist);
        for (uint32_t kt = 0; kt < Kt; kt += BLOCK) {
            const uint32_t b = (Kt - kt < BLOCK) ? (Kt - kt) : BLOCK;
            cb_wait_front(cb_x, BLOCK);
            cb_reserve_back(cb_dist, b);

            tile_regs_acquire();
            copy_tile_to_dst_init_short(cb_x);
            for (uint32_t j = 0; j < b; ++j) {
                copy_tile(cb_x, j, j);
            }
            gez_tile_init();
            for (uint32_t j = 0; j < b; ++j) {
                gez_tile(j);
            }
            binop_with_scalar_tile_init();
            for (uint32_t j = 0; j < b; ++j) {
                mul_unary_tile(j, TWO_BITS);
                sub_unary_tile(j, ONE_BITS);
            }
            binary_dest_reuse_tiles_init<ELWMUL, EltwiseBinaryReuseDestType::DEST_TO_SRCA>(cb_p);
            for (uint32_t j = 0; j < b; ++j) {
                binary_dest_reuse_tiles<ELWMUL, EltwiseBinaryReuseDestType::DEST_TO_SRCA>(cb_p, kt + j, j);
            }
            negative_tile_init();
            for (uint32_t j = 0; j < b; ++j) {
                negative_tile(j);
            }
            binop_with_scalar_tile_init();
            for (uint32_t j = 0; j < b; ++j) {
                add_unary_tile(j, ONE_BITS);
            }
            binary_dest_reuse_tiles_init<ELWMUL, EltwiseBinaryReuseDestType::DEST_TO_SRCA>(cb_wdens);
            for (uint32_t j = 0; j < b; ++j) {
                binary_dest_reuse_tiles<ELWMUL, EltwiseBinaryReuseDestType::DEST_TO_SRCA>(cb_wdens, kt + j, j);
            }
            tile_regs_commit();

            tile_regs_wait();
            for (uint32_t j = 0; j < b; ++j) {
                pack_tile(j, cb_dist);
            }
            tile_regs_release();

            cb_pop_front(cb_x, BLOCK);
            cb_push_back(cb_dist, b);
        }

        // ====================================================================
        // Stage 2: L1 Row-Wise Mean Reduction -> 1 output tile per 32 flows!
        // ====================================================================
        cb_wait_front(cb_dist, Kt);
        reduce_init<true, PoolType::SUM, ReduceDim::REDUCE_ROW>(cb_dist, cb_scaler, cb_out);

        tile_regs_acquire();
        for (uint32_t kt = 0; kt < Kt; ++kt) {
            reduce_tile<PoolType::SUM, ReduceDim::REDUCE_ROW>(cb_dist, cb_scaler, kt, 0, 0);
        }
        tile_regs_commit();

        cb_pop_front(cb_dist, Kt);
        cb_reserve_back(cb_out, 1);

        tile_regs_wait();
        pack_tile(0, cb_out);
        tile_regs_release();

        reduce_revert_delta<ReduceDim::REDUCE_ROW>(cb_out);
        cb_push_back(cb_out, 1);
    }

    cb_pop_front(cb_wdens,  Kt);
    cb_pop_front(cb_p,      Kt);
    cb_pop_front(cb_scaler, 1);
}
} // namespace NAMESPACE
