// ============================================================================
// libs/netsec-capi/tt_neuro_capi.cpp — Clean C99 FFI Shared Library Bridge
// Exposes the C++20 + Grayskull Neuromorphic Ensemble to Rust / Go / C callers
// ============================================================================
#include "tt_neuro_capi.h"
#include "flow_engine.hpp"
#include "neuro_ensemble.hpp"
#include "packet_dpi.hpp"
#include "traffic_gen.hpp"
#include "tt_grayskull_backend.hpp"
#include "tt_telemetry.hpp"

#include <algorithm>
#include <cstring>
#include <memory>

struct tt_neuro_ctx {
    netsec::FlowEngine          flow_engine;
    netsec::NeuroEnsembleEngine ensemble;
    netsec::TTGrayskullBackend  tt_backend;
    bool                        use_tt = false;
};

static void copy_verdict(const netsec::FlowVerdict& src, tt_neuro_verdict_c& dst) {
    dst.flow_id         = src.flow_id;
    dst.ip_version      = src.key.ip_version;
    dst.proto           = src.key.proto;
    dst.src_port        = src.key.src_port;
    dst.dst_port        = src.key.dst_port;
    std::memcpy(dst.src_ip, src.key.src_ip.data(), 16);
    std::memcpy(dst.dst_ip, src.key.dst_ip.data(), 16);
    dst.is_anomaly      = src.is_anomaly ? 1 : 0;
    dst.predicted_class = static_cast<uint8_t>(src.predicted_class);
    dst.anomaly_prob    = src.anomaly_prob;
    dst.p_snn           = src.experts.p_snn;
    dst.p_lsm           = src.experts.p_lsm;
    dst.p_ae            = src.experts.p_ae;
    dst.p_hdc           = src.experts.p_hdc;
    dst.p_dpi           = src.experts.p_dpi;
    dst.top_feat_idx[0] = src.top_feature_idx[0];
    dst.top_feat_idx[1] = src.top_feature_idx[1];
    dst.top_feat_idx[2] = src.top_feature_idx[2];
}

extern "C" {

tt_neuro_ctx_t* tt_neuro_create(void) {
    try { return new tt_neuro_ctx(); } catch (...) { return nullptr; }
}

void tt_neuro_destroy(tt_neuro_ctx_t* ctx) {
    if (!ctx) return;
    ctx->tt_backend.shutdown();
    delete ctx;
}

int tt_neuro_load_model(tt_neuro_ctx_t* ctx, const char* model_path) {
    if (!ctx || !model_path) return -1;
    try { ctx->ensemble.load_model(model_path); return 0; } catch (...) { return -2; }
}

int tt_neuro_train_synthetic(tt_neuro_ctx_t* ctx, uint32_t benign_flows, uint32_t epochs, uint64_t seed) {
    if (!ctx) return -1;
    try {
        netsec::SyntheticTrafficGenerator gen(seed);
        auto pkts  = gen.generate_dataset(benign_flows, 0, false);
        auto flows = netsec::SyntheticTrafficGenerator::packets_to_flows(pkts);
        ctx->ensemble.train_on_benign(flows, epochs, seed, false);
        return 0;
    } catch (...) { return -2; }
}

int tt_neuro_save_model(tt_neuro_ctx_t* ctx, const char* model_path) {
    if (!ctx || !model_path) return -1;
    try { ctx->ensemble.save_model(model_path); return 0; } catch (...) { return -2; }
}

int tt_neuro_enable_grayskull(tt_neuro_ctx_t* ctx, int primary_dev, int enable_dual, const char* kernel_dir) {
    if (!ctx) return -1;
    try {
        std::string kd = kernel_dir ? kernel_dir : "kernels";
        ctx->use_tt = ctx->tt_backend.init(ctx->ensemble.weights(), primary_dev, enable_dual != 0, kd);
        return ctx->use_tt ? 0 : 1;
    } catch (...) {
        ctx->use_tt = false;
        return -2;
    }
}

int tt_neuro_ingest_ethernet(tt_neuro_ctx_t* ctx, const uint8_t* frame, size_t len, double ts_sec) {
    if (!ctx || !frame || len == 0) return -1;
    auto pp = netsec::parse_ethernet_packet(frame, len, static_cast<uint32_t>(len), ts_sec);
    return ctx->flow_engine.ingest(pp) ? 0 : 1;
}

size_t tt_neuro_flush_and_evaluate(tt_neuro_ctx_t* ctx, tt_neuro_verdict_c* out_buf, size_t max_out) {
    if (!ctx || !out_buf || max_out == 0) return 0;
    auto flows = ctx->flow_engine.flush_all();
    ctx->flow_engine.reset();
    auto verdicts = ctx->use_tt
        ? ctx->tt_backend.evaluate_batch(ctx->ensemble, flows, nullptr, true)
        : ctx->ensemble.evaluate_batch_cpu(flows, false, true);
    size_t n = std::min(verdicts.size(), max_out);
    for (size_t i = 0; i < n; ++i) copy_verdict(verdicts[i], out_buf[i]);
    return n;
}

size_t tt_neuro_evaluate_features(tt_neuro_ctx_t* ctx, const float* features_bx64, size_t batch_size,
                                  tt_neuro_verdict_c* out_buf, size_t max_out) {
    if (!ctx || !features_bx64 || !out_buf || batch_size == 0 || max_out == 0) return 0;
    std::vector<netsec::FlowFeatureRecord> batch(batch_size);
    for (size_t b = 0; b < batch_size; ++b) {
        batch[b].flow_id = b + 1;
        std::memcpy(batch[b].features.data(), features_bx64 + b * netsec::FEATURE_DIM,
                    netsec::FEATURE_DIM * sizeof(float));
        for (uint32_t t = 0; t < netsec::TEMPORAL_STEPS; ++t) batch[b].temporal[t] = batch[b].features;
    }
    auto verdicts = ctx->use_tt
        ? ctx->tt_backend.evaluate_batch(ctx->ensemble, batch, nullptr, false)
        : ctx->ensemble.evaluate_batch_cpu(batch, false, false);
    size_t n = std::min(verdicts.size(), max_out);
    for (size_t i = 0; i < n; ++i) copy_verdict(verdicts[i], out_buf[i]);
    return n;
}

int tt_neuro_read_telemetry(int dev_id, tt_neuro_telemetry_c* out) {
    if (!out) return -1;
    auto t = netsec::read_tt_card_telemetry(dev_id);
    if (!t.present) return 1;
    out->dev_id    = t.dev_id;
    out->temp_c    = t.temp_c;
    out->power_w   = t.power_w;
    out->aiclk_mhz = t.aiclk_mhz;
    out->aer_total = t.aer_total;
    std::snprintf(out->board_type, sizeof(out->board_type), "%s", t.board_type.c_str());
    return 0;
}

const char* tt_neuro_class_name(uint8_t cls_id) {
    return netsec::attack_class_name(static_cast<netsec::AttackClass>(cls_id));
}

const char* tt_neuro_feature_name(uint32_t feat_idx) {
    return netsec::feature_name(feat_idx);
}

const char* tt_neuro_version(void) {
    return netsec::TT_NEURO_VERSION;
}

} // extern "C"
