// ============================================================================
// tt-neuro-netsec — Kernel #7: Single-Pass Fused L1 Kitsune/AfterImage
//   Online Damped-Stats Update + Standardized Chi-Squared Anomaly Scorer
//   TRISC Compute Kernel (HiFi4, 8 Contiguous CBs CB0..CB7, 14 Fused Ops!)
//
// Per flow row [Kt] (e.g. D=256 -> Kt=8, fits completely in DST[0..7]!):
//   1. Delta    = X - Mu
//   2. Mu_next  = Mu + (1 - lambda) * Delta                    -> CB5 (DRAM)
//   3. Delta^2  = Delta * Delta                                -> CB4 (L1 scratch)
//   4. Var_next = lambda * Var + (1 - lambda) * Delta^2        -> CB6 (DRAM)
//   5. Z2       = Delta^2 * recip(Var + eps)                   -> reuse CB4 (L1 scratch)
//   6. Score    = (1/D) * sum_j Z2[j]  (Chi-squared anomaly!)  -> CB7 (DRAM, Kt x compressed!)
//
// Notice algebraic identity: lambda*Mu + (1-lambda)*X == Mu + (1-lambda)*(X - Mu)
// eliminates extra scalar multiplies & spills completely inside DST!
// ============================================================================
#include <cstdint>
#include "compute_kernel_api.h"
#include "compute_kernel_api/tile_move_copy.h"
#include "compute_kernel_api/eltwise_binary.h"
#include "compute_kernel_api/eltwise_unary/eltwise_unary.h"
#include "compute_kernel_api/eltwise_unary/recip.h"
#include "compute_kernel_api/eltwise_unary/binop_with_scalar.h"
#define REDUCE_OP PoolType::SUM
#define REDUCE_DIM ReduceDim::REDUCE_ROW
#include "compute_kernel_api/reduce.h"

namespace NAMESPACE {
void MAIN {
    const uint32_t num_mt          = get_arg_val<uint32_t>(0);
    const uint32_t Kt              = get_arg_val<uint32_t>(1); // <= 8 (D <= 256)
    const uint32_t lam_bits        = get_arg_val<uint32_t>(2); // lambda (e.g. 0.90f)
    const uint32_t one_m_lam_bits  = get_arg_val<uint32_t>(3); // 1.0f - lambda (e.g. 0.10f)
    const uint32_t ratio_lam_bits  = get_arg_val<uint32_t>(4); // (1.0f - lambda) / lambda
    const uint32_t eps_bits        = get_arg_val<uint32_t>(5); // variance floor (e.g. 1e-3f)
    if (num_mt == 0u || Kt == 0u || Kt > 8u) return;

    constexpr uint32_t cb_x       = tt::CBIndex::c_0; // Flow features X [2*Kt]
    constexpr uint32_t cb_mu      = tt::CBIndex::c_1; // Running mean Mu [2*Kt]
    constexpr uint32_t cb_var     = tt::CBIndex::c_2; // Running var Var [2*Kt]
    constexpr uint32_t cb_scaler  = tt::CBIndex::c_3; // Persistent (1/D) scaler [1]
    constexpr uint32_t cb_scr     = tt::CBIndex::c_4; // Reused L1 scratch: Delta -> Delta^2 -> Z^2 [2*Kt]
    constexpr uint32_t cb_mu_out  = tt::CBIndex::c_5; // Output Mu_next [2*Kt]
    constexpr uint32_t cb_var_out = tt::CBIndex::c_6; // Output Var_next [2*Kt]
    constexpr uint32_t cb_score   = tt::CBIndex::c_7; // Output reduced Chi-squared score [2]

    cb_wait_front(cb_scaler, 1u);
    binary_op_init_common(cb_x, cb_mu, cb_mu_out);

    for (uint32_t m = 0u; m < num_mt; ++m) {
        cb_wait_front(cb_x,   Kt);
        cb_wait_front(cb_mu,  Kt);
        cb_wait_front(cb_var, Kt);

        // Pass 1: Delta = X - Mu -> CB4
        cb_reserve_back(cb_scr, Kt);
        sub_tiles_init(cb_x, cb_mu);
        tile_regs_acquire();
        for (uint32_t j = 0u; j < Kt; ++j) sub_tiles(cb_x, cb_mu, j, j, j);
        tile_regs_commit();
        tile_regs_wait();
        for (uint32_t j = 0u; j < Kt; ++j) pack_tile(j, cb_scr);
        tile_regs_release();
        cb_pop_front(cb_x, Kt);
        cb_push_back(cb_scr, Kt);

        // Pass 2: Mu_next = Mu + (1 - lam) * Delta -> CB5 (DRAM!)
        cb_wait_front(cb_scr, Kt);
        cb_reserve_back(cb_mu_out, Kt);
        copy_tile_to_dst_init_short(cb_scr);
        tile_regs_acquire();
        for (uint32_t j = 0u; j < Kt; ++j) copy_tile(cb_scr, j, j);
        binop_with_scalar_tile_init();
        for (uint32_t j = 0u; j < Kt; ++j) mul_unary_tile(j, one_m_lam_bits);
        binary_dest_reuse_tiles_init<ELWADD, EltwiseBinaryReuseDestType::DEST_TO_SRCA>(cb_mu);
        for (uint32_t j = 0u; j < Kt; ++j) {
            binary_dest_reuse_tiles<ELWADD, EltwiseBinaryReuseDestType::DEST_TO_SRCA>(cb_mu, j, j);
        }
        tile_regs_commit();
        tile_regs_wait();
        for (uint32_t j = 0u; j < Kt; ++j) pack_tile(j, cb_mu_out);
        tile_regs_release();
        cb_pop_front(cb_mu, Kt);
        cb_push_back(cb_mu_out, Kt);

        // Pass 3: Delta^2 = Delta * Delta -> reuse CB4!
        mul_tiles_init(cb_scr, cb_scr);
        tile_regs_acquire();
        for (uint32_t j = 0u; j < Kt; ++j) mul_tiles(cb_scr, cb_scr, j, j, j);
        tile_regs_commit();
        cb_pop_front(cb_scr, Kt);
        cb_reserve_back(cb_scr, Kt);
        tile_regs_wait();
        for (uint32_t j = 0u; j < Kt; ++j) pack_tile(j, cb_scr);
        tile_regs_release();
        cb_push_back(cb_scr, Kt);

        // Pass 4: Var_next = lam * (Var + ((1-lam)/lam) * Delta^2) -> CB6 (DRAM!)
        cb_wait_front(cb_scr, Kt);
        cb_reserve_back(cb_var_out, Kt);
        copy_tile_to_dst_init_short(cb_scr);
        tile_regs_acquire();
        for (uint32_t j = 0u; j < Kt; ++j) copy_tile(cb_scr, j, j);
        binop_with_scalar_tile_init();
        for (uint32_t j = 0u; j < Kt; ++j) mul_unary_tile(j, ratio_lam_bits);
        binary_dest_reuse_tiles_init<ELWADD, EltwiseBinaryReuseDestType::DEST_TO_SRCA>(cb_var);
        for (uint32_t j = 0u; j < Kt; ++j) {
            binary_dest_reuse_tiles<ELWADD, EltwiseBinaryReuseDestType::DEST_TO_SRCA>(cb_var, j, j);
        }
        binop_with_scalar_tile_init();
        for (uint32_t j = 0u; j < Kt; ++j) mul_unary_tile(j, lam_bits);
        tile_regs_commit();
        tile_regs_wait();
        for (uint32_t j = 0u; j < Kt; ++j) pack_tile(j, cb_var_out);
        tile_regs_release();
        cb_push_back(cb_var_out, Kt);

        // Pass 5: Z2 = recip(Var + eps) * Delta^2 -> reuse CB4!
        copy_tile_to_dst_init_short(cb_var);
        tile_regs_acquire();
        for (uint32_t j = 0u; j < Kt; ++j) copy_tile(cb_var, j, j);
        binop_with_scalar_tile_init();
        for (uint32_t j = 0u; j < Kt; ++j) add_unary_tile(j, eps_bits);
        recip_tile_init();
        for (uint32_t j = 0u; j < Kt; ++j) recip_tile(j);
        binary_dest_reuse_tiles_init<ELWMUL, EltwiseBinaryReuseDestType::DEST_TO_SRCA>(cb_scr);
        for (uint32_t j = 0u; j < Kt; ++j) {
            binary_dest_reuse_tiles<ELWMUL, EltwiseBinaryReuseDestType::DEST_TO_SRCA>(cb_scr, j, j);
        }
        tile_regs_commit();
        cb_pop_front(cb_var, Kt);
        cb_pop_front(cb_scr, Kt);
        cb_reserve_back(cb_scr, Kt);
        tile_regs_wait();
        for (uint32_t j = 0u; j < Kt; ++j) pack_tile(j, cb_scr);
        tile_regs_release();
        cb_push_back(cb_scr, Kt);

        // Pass 6: Chi-Squared Anomaly Score = (1/D) * row_sum(Z2) -> CB7 (DRAM!)
        cb_wait_front(cb_scr, Kt);
        cb_reserve_back(cb_score, 1u);
        reduce_init_delta<false, PoolType::SUM, ReduceDim::REDUCE_ROW>(cb_score, cb_scr, cb_scaler);
        tile_regs_acquire();
        for (uint32_t j = 0u; j < Kt; ++j) {
            reduce_tile<PoolType::SUM, ReduceDim::REDUCE_ROW>(cb_scr, cb_scaler, j, 0, 0);
        }
        tile_regs_commit();
        tile_regs_wait();
        pack_tile(0, cb_score);
        tile_regs_release();
        reduce_revert_delta<ReduceDim::REDUCE_ROW>(cb_score);
        cb_pop_front(cb_scr, Kt);
        cb_push_back(cb_score, 1u);
    }

    cb_pop_front(cb_scaler, 1u);
}
} // namespace NAMESPACE
