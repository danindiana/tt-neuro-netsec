#pragma once
// ============================================================================
// tt-neuro-netsec — Core Types, Taxonomy, Tile-Aligned Constants & Math Utils
// ============================================================================
#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <numeric>
#include <string>
#include <vector>

namespace netsec {

constexpr uint32_t TILE_SZ        = 32;
constexpr uint32_t FEATURE_DIM    = 64;   // 2 tiles wide
constexpr uint32_t TEMPORAL_STEPS = 8;    // 8 discrete temporal windows per flow
constexpr uint32_t SNN_HIDDEN_1   = 128;  // 4 tiles
constexpr uint32_t SNN_HIDDEN_2   = 64;   // 2 tiles
constexpr uint32_t LSM_RESERVOIR  = 256;  // 8 tiles
constexpr uint32_t AE_HIDDEN      = 128;  // 4 tiles
constexpr uint32_t AE_LATENT      = 32;   // 1 tile
constexpr uint32_t HDC_DIM        = 2048; // 64 tiles (exact multiple of 512 for 8-bank DRAM!)
constexpr uint32_t HDC_MAX_PROTOS = 32;   // 1 tile wide

constexpr const char* TT_NEURO_VERSION = "1.4.0";

enum class AttackClass : uint8_t {
    Benign            = 0,
    SynFlood          = 1,
    StealthPortScan   = 2,
    DnsTunneling      = 3,
    C2Beaconing       = 4,
    Slowloris         = 5,
    DataExfiltration  = 6,
    UdpAmplification  = 7,
    IcmpCovertTunnel  = 8,
    BruteForce        = 9,
    AdversarialMimic  = 10,
    Count             = 11
};

inline const char* attack_class_name(AttackClass c) {
    switch (c) {
        case AttackClass::Benign:           return "BENIGN";
        case AttackClass::SynFlood:         return "SYN_FLOOD";
        case AttackClass::StealthPortScan:  return "STEALTH_PORT_SCAN";
        case AttackClass::DnsTunneling:     return "DNS_TUNNELING";
        case AttackClass::C2Beaconing:      return "C2_BEACONING";
        case AttackClass::Slowloris:        return "SLOWLORIS";
        case AttackClass::DataExfiltration: return "DATA_EXFILTRATION";
        case AttackClass::UdpAmplification: return "UDP_AMPLIFICATION";
        case AttackClass::IcmpCovertTunnel: return "ICMP_COVERT_TUNNEL";
        case AttackClass::BruteForce:       return "BRUTE_FORCE";
        case AttackClass::AdversarialMimic: return "ADVERSARIAL_MIMICRY";
        default:                            return "UNKNOWN";
    }
}

inline const char* feature_name(uint32_t idx) {
    static constexpr const char* NAMES[FEATURE_DIM] = {
        "log_pkt_count", "log_byte_count", "log_duration_ms", "log_pkt_rate",
        "log_byte_rate", "mean_pkt_len", "std_pkt_len", "min_pkt_len",
        "max_pkt_len", "fwd_bwd_pkt_ratio", "fwd_bwd_byte_ratio", "log_bwd_to_fwd_ratio",
        "mean_iat_ms", "std_iat_ms", "min_iat_ms", "max_iat_ms",
        "iat_cv", "iat_periodicity_peak", "iat_fano_burstiness", "is_tcp",
        "is_udp", "is_icmp", "is_ipv6", "syn_ratio",
        "ack_ratio", "rst_ratio", "fin_ratio", "psh_ratio",
        "urg_ratio", "malformed_flag_ratio", "syn_without_ack_ratio", "small_pkt_ratio",
        "large_pkt_ratio", "zero_payload_ratio", "mean_ttl_norm", "std_ttl_norm",
        "mean_win_norm", "zero_win_ratio", "dst_port_wellknown", "dst_port_ephemeral",
        "dst_port_norm", "src_port_norm", "src_unique_dst_ports", "src_unique_dst_ips",
        "src_syn_flood_rate", "payload_entropy_mean", "payload_entropy_max", "payload_chi2_uniform",
        "payload_printable_ratio", "payload_bigram_entropy", "dns_query_ratio", "dns_label_entropy",
        "dns_max_label_len", "dns_txt_any_ratio", "dns_subdomain_depth", "tls_client_hello",
        "tls_sni_entropy", "tls_ja3_rarity", "http_present", "http_uri_len_norm",
        "http_suspect_tokens", "http_slow_partial", "icmp_payload_len_norm", "vlan_or_frag_anomaly"
    };
    return (idx < FEATURE_DIM) ? NAMES[idx] : "unknown";
}

struct FlowKey {
    uint8_t  ip_version = 4; // 4 or 6
    uint8_t  proto      = 0; // IPPROTO_TCP=6, UDP=17, ICMP=1, ICMPv6=58
    uint16_t src_port   = 0;
    uint16_t dst_port   = 0;
    std::array<uint8_t, 16> src_ip{};
    std::array<uint8_t, 16> dst_ip{};

    bool operator==(const FlowKey& o) const {
        return ip_version == o.ip_version && proto == o.proto &&
               src_port == o.src_port && dst_port == o.dst_port &&
               src_ip == o.src_ip && dst_ip == o.dst_ip;
    }
};

struct FlowFeatureRecord {
    FlowKey key;
    uint64_t flow_id        = 0;
    double   first_ts_sec   = 0.0;
    double   last_ts_sec    = 0.0;
    uint32_t total_packets  = 0;
    uint64_t total_bytes    = 0;
    uint32_t ja3_hash       = 0;
    std::string sni_or_qname;

    // 64-D aggregate feature vector (tile-aligned)
    std::array<float, FEATURE_DIM> features{};
    // 8-step temporal window for SNN-LIF and LSM-Reservoir
    std::array<std::array<float, FEATURE_DIM>, TEMPORAL_STEPS> temporal{};

    // Research-derived streaming descriptors (Whisper CCS'21 DFT & Kitsune NDSS'18 AfterImage)
    float whisper_hf_energy      = 0.0f; // 16-pt DFT high-frequency spectral concentration [0, 1]
    float afterimage_burst_ratio = 1.0f; // Damped 100ms / 10s incremental packet-rate burst ratio

    // Ground truth label (for training / evaluation benchmarks)
    AttackClass ground_truth = AttackClass::Benign;
};

struct ElasticSketchStats {
    uint64_t total_pkts        = 0;
    uint64_t heavy_pkts        = 0;
    uint64_t light_pkts        = 0;
    uint64_t ostracisms        = 0;
    uint32_t active_elephants  = 0;
    uint32_t top_elephant_pkts = 0;
};

struct ExpertScores {
    float snn_lif      = 0.0f; // Expert 1: Multi-timescale LIF SNN
    float lsm_res      = 0.0f; // Expert 2: Spiking Liquid State Machine Reservoir
    float neuro_ae     = 0.0f; // Expert 3: Tile-aligned Denoising Autoencoder
    float hdc_vsa      = 0.0f; // Expert 4: 2048-D Hyperdimensional VSA
    float dpi_spectral = 0.0f; // Expert 5: Protocol/Spectral DPI Expert

    // Calibrated probabilities [0, 1]
    float p_snn = 0.0f;
    float p_lsm = 0.0f;
    float p_ae  = 0.0f;
    float p_hdc = 0.0f;
    float p_dpi = 0.0f;
};

struct FlowVerdict {
    uint64_t    flow_id         = 0;
    FlowKey     key;
    double      timestamp_sec   = 0.0;
    bool        is_anomaly      = false;
    float       anomaly_prob    = 0.0f;
    float       threshold_used  = 0.5f;
    AttackClass predicted_class = AttackClass::Benign;
    AttackClass ground_truth    = AttackClass::Benign;
    ExpertScores experts;
    std::array<uint32_t, 3> top_feature_idx{0, 0, 0};
    std::array<float, 3>    top_feature_val{0.0f, 0.0f, 0.0f};
    std::array<float, 3>    top_feature_delta{0.0f, 0.0f, 0.0f}; // DeepAID CCS'21 signed sigma delta vs benign ref
    uint8_t                 deepaid_ref_proto  = 0;              // Nearest benign reference prototype [0..15]
    float                   conformal_p_val    = 1.0f;           // TRANSCENDENT S&P'22 ICE credibility p-value
    float                   conformal_conf     = 1.0f;           // TRANSCENDENT ICE confidence [0, 1]
    bool                    drift_uncertain    = false;          // TRANSCENDENT drift/boundary rejection flag
    bool                    fast_path_screened = false;          // HorusEye USENIX'23 Stage-1 fast-path offload
    std::string explanation;
};

struct EvalMetrics {
    uint64_t tp = 0, fp = 0, tn = 0, fn = 0;
    double precision = 0.0;
    double recall    = 0.0;
    double f1        = 0.0;
    double fpr       = 0.0;
    double accuracy  = 0.0;
    double auroc     = 0.0;
};

// ============================================================================
// Safe Numerics, BF16 Emulation, PCC & AUROC Utilities
// ============================================================================
inline float sanitize_f32(float x, float clip = 20.0f) {
    if (!std::isfinite(x)) return 0.0f;
    if (x > clip) return clip;
    if (x < -clip) return -clip;
    return x;
}

inline float sigmoid_safe(float x) {
    if (!std::isfinite(x)) return 0.5f;
    if (x >= 20.0f) return 1.0f - 1e-7f;
    if (x <= -20.0f) return 1e-7f;
    return 1.0f / (1.0f + std::exp(-x));
}

inline float logit_safe(float p) {
    float c = std::clamp(p, 1e-5f, 1.0f - 1e-5f);
    return std::log(c / (1.0f - c));
}

inline float bf16_round_f32(float f) {
    if (!std::isfinite(f)) return 0.0f;
    uint32_t u;
    std::memcpy(&u, &f, sizeof(float));
    uint32_t rounding = 0x7FFFu + ((u >> 16) & 1u);
    u = (u + rounding) & 0xFFFF0000u;
    float out;
    std::memcpy(&out, &u, sizeof(float));
    return out;
}

inline double compute_pcc(const std::vector<float>& a, const std::vector<float>& b) {
    size_t n = std::min(a.size(), b.size());
    if (n == 0) return 0.0;
    double ma = 0.0, mb = 0.0;
    for (size_t i = 0; i < n; ++i) { ma += a[i]; mb += b[i]; }
    ma /= static_cast<double>(n);
    mb /= static_cast<double>(n);
    double num = 0.0, da = 0.0, db = 0.0;
    for (size_t i = 0; i < n; ++i) {
        double xa = a[i] - ma;
        double xb = b[i] - mb;
        num += xa * xb;
        da  += xa * xa;
        db  += xb * xb;
    }
    if (da <= 1e-20 || db <= 1e-20) return (std::abs(ma - mb) < 1e-4) ? 1.0 : 0.0;
    return num / std::sqrt(da * db);
}

inline double compute_auroc(const std::vector<std::pair<float, bool>>& score_label) {
    if (score_label.empty()) return 0.0;
    std::vector<std::pair<float, bool>> sorted = score_label;
    std::sort(sorted.begin(), sorted.end(), [](const auto& a, const auto& b) {
        return a.first > b.first;
    });
    uint64_t pos = 0, neg = 0;
    for (const auto& kv : sorted) {
        if (kv.second) ++pos; else ++neg;
    }
    if (pos == 0 || neg == 0) return 1.0;

    // Exact trapezoidal ROC-AUC handling score ties cleanly
    double auc = 0.0;
    double tp_prev = 0.0, fp_prev = 0.0;
    double tp_cur = 0.0, fp_cur = 0.0;
    size_t i = 0;
    while (i < sorted.size()) {
        size_t j = i;
        while (j < sorted.size() && sorted[j].first == sorted[i].first) {
            if (sorted[j].second) tp_cur += 1.0;
            else fp_cur += 1.0;
            ++j;
        }
        auc += (fp_cur - fp_prev) * (tp_cur + tp_prev) * 0.5;
        tp_prev = tp_cur;
        fp_prev = fp_cur;
        i = j;
    }
    return auc / (static_cast<double>(pos) * static_cast<double>(neg));
}

inline EvalMetrics compute_eval_metrics(const std::vector<FlowVerdict>& verdicts) {
    EvalMetrics m;
    std::vector<std::pair<float, bool>> pairs;
    pairs.reserve(verdicts.size());
    for (const auto& v : verdicts) {
        bool truth = (v.ground_truth != AttackClass::Benign);
        bool pred  = v.is_anomaly;
        if (truth && pred) ++m.tp;
        else if (!truth && pred) ++m.fp;
        else if (!truth && !pred) ++m.tn;
        else ++m.fn;
        pairs.emplace_back(v.anomaly_prob, truth);
    }
    m.precision = (m.tp + m.fp) ? static_cast<double>(m.tp) / (m.tp + m.fp) : 1.0;
    m.recall    = (m.tp + m.fn) ? static_cast<double>(m.tp) / (m.tp + m.fn) : 1.0;
    m.f1        = (m.precision + m.recall > 0.0) ? 2.0 * m.precision * m.recall / (m.precision + m.recall) : 0.0;
    m.fpr       = (m.fp + m.tn) ? static_cast<double>(m.fp) / (m.fp + m.tn) : 0.0;
    m.accuracy  = verdicts.empty() ? 0.0 : static_cast<double>(m.tp + m.tn) / verdicts.size();
    m.auroc     = compute_auroc(pairs);
    return m;
}

inline std::string format_ip(const std::array<uint8_t, 16>& ip, uint8_t ver) {
    char buf[64];
    if (ver == 4) {
        std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
        return std::string(buf);
    }
    std::snprintf(buf, sizeof(buf),
        "%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x",
        ip[0], ip[1], ip[2], ip[3], ip[4], ip[5], ip[6], ip[7],
        ip[8], ip[9], ip[10], ip[11], ip[12], ip[13], ip[14], ip[15]);
    return std::string(buf);
}

} // namespace netsec
