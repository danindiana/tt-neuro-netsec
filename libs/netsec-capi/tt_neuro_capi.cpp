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
#include "x540_nic.hpp"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <memory>
#include <mutex>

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
    dst.top_feat_idx[0]    = src.top_feature_idx[0];
    dst.top_feat_idx[1]    = src.top_feature_idx[1];
    dst.top_feat_idx[2]    = src.top_feature_idx[2];
    dst.top_feat_delta[0]  = src.top_feature_delta[0];
    dst.top_feat_delta[1]  = src.top_feature_delta[1];
    dst.top_feat_delta[2]  = src.top_feature_delta[2];
    dst.conformal_p_val    = src.conformal_p_val;
    dst.conformal_conf     = src.conformal_conf;
    dst.drift_uncertain    = src.drift_uncertain ? 1 : 0;
    dst.deepaid_ref_proto  = src.deepaid_ref_proto;
    dst.fast_path_screened = src.fast_path_screened ? 1 : 0;
    dst._pad0              = 0;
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

uint64_t tt_neuro_ingest_demo_wave(tt_neuro_ctx_t* ctx, uint32_t benign_flows, uint32_t attacks_per_class, uint64_t seed) {
    if (!ctx) return 0;
    try {
        netsec::SyntheticTrafficGenerator gen(seed);
        auto pkts = gen.generate_dataset(benign_flows, attacks_per_class, true);
        for (const auto& wp : pkts) {
            auto pp = netsec::parse_ethernet_packet(
                wp.frame.data(), wp.frame.size(),
                static_cast<uint32_t>(wp.frame.size()), wp.ts_sec);
            ctx->flow_engine.ingest(pp, wp.label);
        }
        return static_cast<uint64_t>(pkts.size());
    } catch (...) {
        return 0;
    }
}

uint64_t tt_neuro_ingest_benign_burst(tt_neuro_ctx_t* ctx, uint32_t burst_flows, uint64_t seed) {
    if (!ctx) return 0;
    try {
        std::mt19937_64 rng(seed);
        auto mk_tcp = [&](std::array<uint8_t, 4> sip, std::array<uint8_t, 4> dip,
                          uint16_t sp, uint16_t dp, uint8_t fl, size_t plen) {
            std::vector<uint8_t> f(54 + plen, 0);
            f[12] = 0x08; f[13] = 0x00;
            f[14] = 0x45;
            uint16_t tot = static_cast<uint16_t>(40 + plen);
            f[16] = static_cast<uint8_t>(tot >> 8); f[17] = static_cast<uint8_t>(tot & 0xFF);
            f[22] = 64; f[23] = 6;
            std::memcpy(&f[26], sip.data(), 4); std::memcpy(&f[30], dip.data(), 4);
            f[34] = static_cast<uint8_t>(sp >> 8); f[35] = static_cast<uint8_t>(sp & 0xFF);
            f[36] = static_cast<uint8_t>(dp >> 8); f[37] = static_cast<uint8_t>(dp & 0xFF);
            f[46] = 0x50; f[47] = fl; f[48] = 0xFA; f[49] = 0xF0;
            for (size_t i = 0; i < plen; ++i) f[54 + i] = static_cast<uint8_t>(rng() & 0xFF);
            return f;
        };
        uint64_t pkts_ingested = 0;
        double t = 1797723000.0 + static_cast<double>(seed % 10000);
        for (uint32_t f = 0; f < burst_flows; ++f) {
            std::array<uint8_t, 4> cli = {10, 20, 4, static_cast<uint8_t>(10 + (f % 200))};
            std::array<uint8_t, 4> cdn = {104, 18, 22, static_cast<uint8_t>(1 + (f % 20))};
            uint16_t sp = static_cast<uint16_t>(50000 + ((seed + f) % 14000));
            auto send_p = [&](const std::vector<uint8_t>& frm, double ts) {
                auto pp = netsec::parse_ethernet_packet(frm.data(), frm.size(), static_cast<uint32_t>(frm.size()), ts);
                ctx->flow_engine.ingest(pp, netsec::AttackClass::Benign);
                ++pkts_ingested;
            };
            send_p(mk_tcp(cli, cdn, sp, 443, 0x02, 0), t);
            send_p(mk_tcp(cdn, cli, 443, sp, 0x12, 0), t + 0.008);
            send_p(mk_tcp(cli, cdn, sp, 443, 0x10, 0), t + 0.012);
            for (int k = 0; k < 28; ++k) {
                t += 0.002;
                send_p(mk_tcp(cdn, cli, 443, sp, 0x18, 1400), t);
                if (k % 3 == 0) send_p(mk_tcp(cli, cdn, sp, 443, 0x10, 0), t + 0.001);
            }
            send_p(mk_tcp(cli, cdn, sp, 443, 0x11, 0), t + 0.01);
            t += 0.03;
        }
        return pkts_ingested;
    } catch (...) {
        return 0;
    }
}

int tt_neuro_get_homeostasis(tt_neuro_ctx_t* ctx, float* theta_out, int* frozen_out) {
    if (!ctx) return -1;
    if (theta_out)  *theta_out  = ctx->ensemble.homeostasis().threshold();
    if (frozen_out) *frozen_out = ctx->ensemble.homeostasis().is_frozen() ? 1 : 0;
    return 0;
}

int tt_neuro_get_sketch_stats(tt_neuro_ctx_t* ctx, tt_neuro_sketch_stats_c* out) {
    if (!ctx || !out) return -1;
    auto st = ctx->flow_engine.sketch_stats();
    out->total_pkts        = st.total_pkts;
    out->heavy_pkts        = st.heavy_pkts;
    out->light_pkts        = st.light_pkts;
    out->ostracisms        = st.ostracisms;
    out->active_elephants  = st.active_elephants;
    out->top_elephant_pkts = st.top_elephant_pkts;
    return 0;
}

int tt_neuro_set_threshold(tt_neuro_ctx_t* ctx, float theta) {
    if (!ctx) return -1;
    ctx->ensemble.set_threshold(theta);
    return 0;
}

int tt_neuro_calibrate_live(tt_neuro_ctx_t* ctx, const char* iface, double duration_sec,
                            uint32_t workers, const char* save_path,
                            uint32_t* out_flows, float* out_theta) {
    if (!ctx) return -1;
    try {
        std::vector<netsec::FlowFeatureRecord> flows;
        if (iface && *iface) {
            netsec::TPacketV3Config cfg;
            cfg.iface         = iface;
            cfg.num_workers   = std::clamp(workers, 1u, 16u);
            cfg.retire_tov_ms = 15;
            cfg.rx_only       = true;
            netsec::FlowEngine cal_fe;
            std::mutex mu;
            std::atomic<bool> stop{false};
            auto st = netsec::TPacketV3Capture::capture(
                cfg, std::clamp(duration_sec, 0.5, 30.0), 16000, stop,
                [&](uint32_t, double ts, const uint8_t* frame, uint32_t cap, uint32_t wire) {
                    auto pp = netsec::parse_ethernet_packet(frame, cap, wire, ts);
                    std::lock_guard<std::mutex> lk(mu);
                    cal_fe.ingest(pp, netsec::AttackClass::Benign);
                });
            if (!st.error_msg.empty()) return st.permission_error ? -2 : -3;
            flows = cal_fe.flush_all();
            if (out_flows) *out_flows = static_cast<uint32_t>(flows.size());
            if (flows.size() < 8) return 1; // Not enough real LAN flows captured in window
            // Bootstrap small live LAN captures up to >= 48 flows for stable 5-expert calibration
            size_t orig_n = flows.size();
            while (flows.size() < 48) {
                flows.push_back(flows[flows.size() % orig_n]);
            }
        } else {
            netsec::SyntheticTrafficGenerator gen(2026);
            auto pkts = gen.generate_dataset(600, 0, false);
            flows = netsec::SyntheticTrafficGenerator::packets_to_flows(pkts);
            if (out_flows) *out_flows = static_cast<uint32_t>(flows.size());
        }

        ctx->ensemble.train_on_benign(flows, 40, 2026, false);
        if (ctx->use_tt && ctx->tt_backend.is_ready()) {
            ctx->tt_backend.upload_weights(ctx->ensemble.weights());
        }
        if (save_path && *save_path) {
            std::filesystem::path sp(save_path);
            if (sp.has_parent_path()) std::filesystem::create_directories(sp.parent_path());
            ctx->ensemble.save_model(save_path);
        }
        ctx->flow_engine.reset();
        if (out_theta) *out_theta = ctx->ensemble.homeostasis().threshold();
        return 0;
    } catch (...) {
        return -4;
    }
}

int tt_neuro_is_grayskull_active(tt_neuro_ctx_t* ctx) {
    if (!ctx) return 0;
    return (ctx->use_tt && ctx->tt_backend.is_ready() &&
            ctx->tt_backend.active_mode() != netsec::CardSelectMode::CpuOnly) ? 1 : 0;
}

int tt_neuro_set_card_mode(tt_neuro_ctx_t* ctx, int mode) {
    if (!ctx) return -1;
    if (mode < 0 || mode > 3) return -2;
    auto m = static_cast<netsec::CardSelectMode>(mode);
    if (!ctx->use_tt || !ctx->tt_backend.is_ready()) {
        return (m == netsec::CardSelectMode::CpuOnly) ? 0 : 1;
    }
    return ctx->tt_backend.set_active_mode(m) ? 0 : 1;
}

int tt_neuro_get_card_mode(tt_neuro_ctx_t* ctx) {
    if (!ctx || !ctx->use_tt || !ctx->tt_backend.is_ready()) return 0;
    return static_cast<int>(ctx->tt_backend.active_mode());
}

int tt_neuro_get_available_card_mask(tt_neuro_ctx_t* ctx) {
    if (!ctx || !ctx->use_tt || !ctx->tt_backend.is_ready()) return 0;
    return ctx->tt_backend.available_card_mask();
}

int tt_neuro_backend_describe(tt_neuro_ctx_t* ctx, char* buf, size_t buf_len) {
    if (!ctx || !buf || buf_len == 0) return -1;
    std::string desc = (ctx->use_tt && ctx->tt_backend.is_ready())
        ? ctx->tt_backend.describe()
        : "Portable CPU AVX2 (5-Expert Reference)";
    std::snprintf(buf, buf_len, "%s", desc.c_str());
    return 0;
}

size_t tt_neuro_flush_and_evaluate(tt_neuro_ctx_t* ctx, tt_neuro_verdict_c* out_buf, size_t max_out) {
    if (!ctx || !out_buf || max_out == 0) return 0;
    auto flows = ctx->flow_engine.flush_all();
    ctx->flow_engine.flush_flows_only();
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

static void copy_nic_telemetry(const netsec::X540NicInfo& s, tt_neuro_nic_telemetry_c& d) {
    std::memset(&d, 0, sizeof(d));
    std::snprintf(d.ifname, sizeof(d.ifname), "%s", s.ifname.c_str());
    std::snprintf(d.driver, sizeof(d.driver), "%s", s.driver.c_str());
    std::snprintf(d.fw_version, sizeof(d.fw_version), "%s", s.fw_version.c_str());
    std::snprintf(d.pci_bdf, sizeof(d.pci_bdf), "%s", s.pci_bdf.c_str());
    std::snprintf(d.mac_addr, sizeof(d.mac_addr), "%s", s.mac_addr.c_str());
    std::snprintf(d.ipv4_addr, sizeof(d.ipv4_addr), "%s", s.ipv4_addr.c_str());
    std::snprintf(d.operstate, sizeof(d.operstate), "%s", s.operstate.c_str());
    std::snprintf(d.duplex, sizeof(d.duplex), "%s", s.duplex.c_str());
    std::snprintf(d.pcie_speed, sizeof(d.pcie_speed), "%s", s.link_speed_pcie.c_str());
    std::snprintf(d.pcie_max_speed, sizeof(d.pcie_max_speed), "%s", s.max_speed_pcie.c_str());
    std::snprintf(d.rss_key_prefix, sizeof(d.rss_key_prefix), "%s", s.rss_key_prefix.c_str());
    std::snprintf(d.tt_locality, sizeof(d.tt_locality), "%s", s.tt_locality_summary.c_str());
    std::snprintf(d.pcie_advisory, sizeof(d.pcie_advisory), "%s", s.pcie_advisory.c_str());
    d.mtu               = s.mtu;
    d.numa_node         = s.numa_node;
    d.pcie_width        = s.pcie_width;
    d.pcie_max_width    = s.pcie_max_width;
    d.link_mbps         = s.link_mbps;
    d.rss_queues        = s.rss_queues_cur;
    d.rss_queues_max    = s.rss_queues_max;
    d.rx_ring_cur       = s.rx_ring_cur;
    d.rx_ring_max       = s.rx_ring_max;
    d.tx_ring_cur       = s.tx_ring_cur;
    d.tx_ring_max       = s.tx_ring_max;
    d.is_x540           = s.is_x540 ? 1 : 0;
    d.link_up           = s.link_up ? 1 : 0;
    d.hw_timestamping   = s.hw_timestamping ? 1 : 0;
    d.rss_symmetric     = s.rss_symmetric ? 1 : 0;
    d.shares_tt1_switch = s.shares_switch_with_tt1 ? 1 : 0;
    d.rx_packets        = s.rx_packets;
    d.tx_packets        = s.tx_packets;
    d.rx_bytes          = s.rx_bytes;
    d.tx_bytes          = s.tx_bytes;
    d.rx_errors         = s.rx_errors;
    d.rx_dropped        = s.rx_dropped;
    d.rx_missed_errors  = s.rx_missed_errors;
    d.rx_crc_errors     = s.rx_crc_errors;
    d.fdir_match        = s.fdir_match;
    d.fdir_miss         = s.fdir_miss;
    d.fdir_overflow     = s.fdir_overflow;
    d.aer_total         = s.aer_total;
    for (size_t q = 0; q < 16; ++q) d.rx_queue_pkts[q] = s.rx_queue_pkts[q];
}

size_t tt_neuro_read_x540_telemetry(tt_neuro_nic_telemetry_c* out_arr, size_t max_out) {
    if (!out_arr || max_out == 0) return 0;
    auto nics = netsec::X540NicInventory::discover(true);
    size_t n = std::min(nics.size(), max_out);
    for (size_t i = 0; i < n; ++i) copy_nic_telemetry(nics[i], out_arr[i]);
    return n;
}

size_t tt_neuro_read_all_nics_telemetry(tt_neuro_nic_telemetry_c* out_arr, size_t max_out) {
    if (!out_arr || max_out == 0) return 0;
    auto nics = netsec::X540NicInventory::discover(false);
    std::stable_sort(nics.begin(), nics.end(), [](const netsec::X540NicInfo& a, const netsec::X540NicInfo& b) {
        if (a.is_x540 != b.is_x540) return a.is_x540 > b.is_x540;
        if (a.link_up != b.link_up) return a.link_up > b.link_up;
        return a.ifname < b.ifname;
    });
    size_t n = std::min(nics.size(), max_out);
    for (size_t i = 0; i < n; ++i) copy_nic_telemetry(nics[i], out_arr[i]);
    return n;
}

int tt_neuro_capture_tpacket_v3(tt_neuro_ctx_t* ctx, const char* iface, double duration_sec,
                                uint32_t workers, uint64_t max_pkts,
                                uint64_t* out_pkts, uint64_t* out_drops) {
    if (!ctx || !iface || !*iface) return -1;
    netsec::TPacketV3Config cfg;
    cfg.iface         = iface;
    cfg.num_workers   = std::clamp(workers, 1u, 16u);
    cfg.retire_tov_ms = 10;
    cfg.rx_only       = true;
    std::atomic<bool> stop{false};
    std::mutex mu;
    auto st = netsec::TPacketV3Capture::capture(
        cfg, duration_sec, max_pkts, stop,
        [&](uint32_t, double ts, const uint8_t* frame, uint32_t cap_len, uint32_t wire_len) {
            auto pp = netsec::parse_ethernet_packet(frame, cap_len, wire_len, ts);
            std::lock_guard<std::mutex> lk(mu);
            ctx->flow_engine.ingest(pp);
        });
    if (out_pkts)  *out_pkts  = st.packets_captured;
    if (out_drops) *out_drops = st.kernel_drops;
    if (!st.error_msg.empty()) return st.permission_error ? -2 : -3;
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
