// SPDX-FileCopyrightText: © 2026 tt-neuro-netsec Contributors
// SPDX-License-Identifier: MIT
//
// tt-neuro-netsec — Kernel #6: 392-RV32I 1-Bit Binary HDC (2048-dim) Hamming IDS Classifier
// Refactors:
//   - Ascend-RaBitQ (arXiv:2605.16007): 1-bit binary quantized vector similarity
//   - D2H-AD (arXiv:2606.13754) & SNN-HDC (arXiv:2511.08558): Bipolar HDC intrusion detection
//
// Hardware Architecture (Dual Grayskull e150 + e75 = 392 physical RV32I cores):
//   - Runs simultaneously on BOTH BRISC (RISCV_0, NOC_0) and NCRISC (RISCV_1, NOC_1) per Tensix core!
//   - Each 2048-dim bipolar flow HV packs into 64 x uint32_t = 256 B (16x compression vs BF16,
//     32x vs FP32), packing 16 flows per 4096 B DRAM page with double-buffered ping-pong prefetch.
//   - 16 class prototypes (class 0 = benign, classes 1..15 = attack signatures) fit in ONE 4 KB L1 page.
//   - Pure RV32I 2-level Carry-Save Adder (CSA) + 4-bit nibble SWAR 512-bit block popcount x 4:
//     * ZERO __mulsi3 multiplies, ZERO branches in inner Hamming kernel, ZERO large stack arrays!
//   - Output packs (best_cls << 24) | (best_dist << 12) | benign_dist into 1 uint32_t/flow
//     (64x output compression; 100% BIT-EXACT match against bipolar inner product <h, p> = 2048 - 2*d).

#include <cstdint>
#include "dataflow_api.h"

#ifndef FORCE_INLINE
#define FORCE_INLINE __attribute__((always_inline)) inline
#endif

static constexpr uint32_t PAGE_BYTES      = 4096u;
static constexpr uint32_t FLOWS_PER_PAGE  = 16u;  // 16 flows x 256 B = 4096 B
static constexpr uint32_t WORDS_PER_FLOW  = 64u;  // 64 x 32 = 2048 bits
static constexpr uint32_t NUM_CLASSES     = 16u;  // 16 prototypes x 256 B = 4096 B

#define CSA32(ones, twos, a, b, c)         \
    do {                                   \
        uint32_t _u = (a) ^ (b);           \
        (ones) = _u ^ (c);                 \
        (twos) = ((a) & (b)) | (_u & (c)); \
    } while (0)

FORCE_INLINE uint32_t nibble_pop32(uint32_t v) {
    v = v - ((v >> 1) & 0x55555555u);
    return (v & 0x33333333u) + ((v >> 2) & 0x33333333u);
}

// 100% Exact 512-bit (16 x uint32_t) Hamming distance via 2-level CSA + nibble SWAR
// Reduces 16 XOR words to just 6 nibble_pop32 calls! Max per byte = 16 + 16 + 96 = 128 <= 255.
FORCE_INLINE uint32_t hamming_512_csa_rv32i(
    const uint32_t* __restrict__ a,
    const uint32_t* __restrict__ b)
{
    uint32_t o0, t0, o1, t1, o2, t2;
    CSA32(o0, t0, a[0] ^ b[0], a[1] ^ b[1], a[2] ^ b[2]);
    CSA32(o1, t1, a[3] ^ b[3], a[4] ^ b[4], a[5] ^ b[5]);
    CSA32(o2, t2, a[6] ^ b[6], a[7] ^ b[7], a[8] ^ b[8]);
    uint32_t oo0, ot0, to0, f0;
    CSA32(oo0, ot0, o0, o1, o2);
    CSA32(to0, f0,  t0, t1, t2);

    uint32_t o3, t3, o4, t4;
    CSA32(o3, t3, a[9]  ^ b[9],  a[10] ^ b[10], a[11] ^ b[11]);
    CSA32(o4, t4, a[12] ^ b[12], a[13] ^ b[13], a[14] ^ b[14]);
    const uint32_t x15 = a[15] ^ b[15];

    uint32_t oo1, ot1, to1, f1, t_fin, f2;
    CSA32(oo1, ot1, o3, o4, x15);
    CSA32(to1, f1,  t3, t4, ot0);
    CSA32(t_fin, f2, to0, to1, ot1);

    const uint32_t n1 = nibble_pop32(oo0) + nibble_pop32(oo1);                  // nibble 0..8
    const uint32_t n2 = nibble_pop32(t_fin);                                    // nibble 0..4
    const uint32_t n4 = nibble_pop32(f0) + nibble_pop32(f1) + nibble_pop32(f2); // nibble 0..12

    constexpr uint32_t M4 = 0x0F0F0F0Fu;
    const uint32_t b1 = (n1 & M4) + ((n1 >> 4) & M4); // byte 0..16
    const uint32_t b2 = (n2 & M4) + ((n2 >> 4) & M4); // byte 0..8
    const uint32_t b4 = (n4 & M4) + ((n4 >> 4) & M4); // byte 0..24

    const uint32_t acc = b1 + (b2 << 1) + (b4 << 2);  // byte 0..128 (ZERO carry!)
    const uint32_t lo  = (acc & 0x00FF00FFu) + ((acc >> 8) & 0x00FF00FFu); // 16-bit lane 0..256
    return (lo + (lo >> 16)) & 0x3FFu;                // exact 0..512
}

FORCE_INLINE uint32_t hamming_2048_csa_rv32i(
    const uint32_t* __restrict__ a,
    const uint32_t* __restrict__ b)
{
    return hamming_512_csa_rv32i(a,      b)
         + hamming_512_csa_rv32i(a + 16, b + 16)
         + hamming_512_csa_rv32i(a + 32, b + 32)
         + hamming_512_csa_rv32i(a + 48, b + 48);
}

void kernel_main() {
    constexpr uint32_t cb_proto = get_compile_time_arg_val(0); // 1 page: 16 class prototypes (4 KB)
    constexpr uint32_t cb_flows = get_compile_time_arg_val(1); // 2 pages: ping-pong flow pages (8 KB)
    constexpr uint32_t cb_out   = get_compile_time_arg_val(2); // 1 page: packed verdicts (up to 1024 flows)

    const uint32_t proto_addr  = get_arg_val<uint32_t>(0);
    const uint32_t flows_addr  = get_arg_val<uint32_t>(1);
    const uint32_t out_addr    = get_arg_val<uint32_t>(2);
    const uint32_t start_page  = get_arg_val<uint32_t>(3);
    const uint32_t num_pages   = get_arg_val<uint32_t>(4); // max 64 pages/worker -> 1024 flows/output page
    const uint32_t out_page_id = get_arg_val<uint32_t>(5);
    const uint32_t num_classes = get_arg_val<uint32_t>(6);
    if (num_pages == 0u || num_classes == 0u) return;

    const uint32_t C = (num_classes <= NUM_CLASSES) ? num_classes : NUM_CLASSES;

    const InterleavedAddrGen<true> s_proto = {.bank_base_address = proto_addr, .page_size = PAGE_BYTES};
    const InterleavedAddrGen<true> s_flows = {.bank_base_address = flows_addr, .page_size = PAGE_BYTES};
    const InterleavedAddrGen<true> s_out   = {.bank_base_address = out_addr,   .page_size = PAGE_BYTES};

    const uint32_t proto_l1 = get_write_ptr(cb_proto);
    const uint32_t ping_l1  = get_write_ptr(cb_flows);
    const uint32_t pong_l1  = ping_l1 + PAGE_BYTES;
    const uint32_t out_l1   = get_write_ptr(cb_out);

    // 1. Async read class prototypes + first flow page concurrently
    noc_async_read_page(0u, s_proto, proto_l1);
    noc_async_read_page(start_page, s_flows, ping_l1);
    noc_async_read_barrier();
    asm volatile("" ::: "memory");

    const uint32_t* proto_base = reinterpret_cast<const uint32_t*>(proto_l1);
    uint32_t* out_base = reinterpret_cast<uint32_t*>(out_l1);
    uint32_t out_idx = 0u;

    // 2. Double-buffered ping-pong classification across assigned flow pages
    for (uint32_t p = 0u; p < num_pages; ++p) {
        const uint32_t cur_l1 = (p & 1u) ? pong_l1 : ping_l1;
        const uint32_t nxt_l1 = (p & 1u) ? ping_l1 : pong_l1;

        if (p + 1u < num_pages) {
            noc_async_read_page(start_page + p + 1u, s_flows, nxt_l1);
        }

        const uint32_t* flow_page = reinterpret_cast<const uint32_t*>(cur_l1);
        for (uint32_t f = 0u; f < FLOWS_PER_PAGE; ++f) {
            const uint32_t* fp = flow_page + (f << 6); // f * 64 words

            const uint32_t benign_d = hamming_2048_csa_rv32i(fp, proto_base);
            uint32_t best_d   = benign_d;
            uint32_t best_cls = 0u;

            for (uint32_t c = 1u; c < C; ++c) {
                const uint32_t d = hamming_2048_csa_rv32i(fp, proto_base + (c << 6));
                if (d < best_d) {
                    best_d   = d;
                    best_cls = c;
                }
            }
            out_base[out_idx++] = (best_cls << 24) | ((best_d & 0xFFFu) << 12) | (benign_d & 0xFFFu);
        }

        if (p + 1u < num_pages) {
            noc_async_read_barrier();
            asm volatile("" ::: "memory");
        }
    }

    asm volatile("" ::: "memory");
    noc_async_write(out_l1, get_noc_addr(out_page_id, s_out), PAGE_BYTES);
    noc_async_write_barrier();
}
