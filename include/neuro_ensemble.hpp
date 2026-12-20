#pragma once
// ============================================================================
// tt-neuro-netsec — 5-Expert Heterogeneous Neuromorphic Security Ensemble
//   Expert 1: Multi-Timescale SNN-LIF (64 -> 128 -> 64, beta={0.50,0.80,0.95})
//   Expert 2: Spiking Liquid State Machine Reservoir (256 neurons, rho=0.88)
//   Expert 3: Tile-Aligned Denoising Autoencoder (64 -> 128 -> 32 -> 128 -> 64)
//   Expert 4: 2048-D Hyperdimensional Computing / VSA Multi-Prototype Matcher
//   Expert 5: Deterministic Protocol / Spectral / DPI Behavioral Expert
//   Arbiter : Reliability-Weighted Log-Odds + Noisy-OR Floor + Bounded Homeostasis
// ============================================================================
#include "netsec_types.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <numeric>
#include <random>
#include <stdexcept>
#include <string>
#include <vector>

namespace netsec {

struct NeuroEnsembleWeights {
    static constexpr uint32_t MAGIC   = 0x54544E53u; // "TTNS"
    static constexpr uint32_t VERSION = 3; // v3 adds TRANSCENDENT ICE cal_scores + DeepAID benign_ref_centroids (loads v2 cleanly)

    // 1. Feature Standardizer (fitted on benign baseline)
    std::array<float, FEATURE_DIM> feat_mean{};
    std::array<float, FEATURE_DIM> feat_inv_std{};

    // 2. Expert 1: Multi-Timescale SNN-LIF (64 -> 128 -> 64)
    std::vector<float> snn_w1;      // [64 x 128]
    std::vector<float> snn_b1;      // [128]
    std::vector<float> snn_beta1;   // [128] multi-timescale {0.50, 0.80, 0.95}
    std::vector<float> snn_w2;      // [128 x 64]
    std::vector<float> snn_b2;      // [64]
    std::vector<float> snn_beta2;   // [64]
    std::vector<float> snn_mu_rate; // [64] benign mean firing rate per output neuron
    std::vector<float> snn_inv_sd;  // [64] benign inv std firing rate
    float snn_theta = 0.85f;

    // 3. Expert 2: Spiking Liquid State Machine Reservoir (256 neurons)
    std::vector<float> lsm_w_in;    // [64 x 256]
    std::vector<float> lsm_w_res;   // [256 x 256] sparse Dale's-law, spectral radius = 0.88
    std::vector<float> lsm_w_read;  // [256 x 64] Ridge regression readout predicting x_last
    std::array<float, FEATURE_DIM> lsm_res_inv_sd{};
    float lsm_lambda  = 0.45f;
    float lsm_theta_r = 0.12f;

    // 4. Expert 3: Tile-Aligned Denoising Autoencoder (64 -> 128 -> 32 -> 128 -> 64)
    std::vector<float> ae_w1; // [64 x 128]
    std::vector<float> ae_b1; // [128]
    std::vector<float> ae_w2; // [128 x 32]
    std::vector<float> ae_b2; // [32]
    std::vector<float> ae_w3; // [32 x 128]
    std::vector<float> ae_b3; // [128]
    std::vector<float> ae_w4; // [128 x 64]
    std::vector<float> ae_b4; // [64]
    std::array<float, FEATURE_DIM> ae_err_inv_sd{};

    // 5. Expert 4: 2048-D Hyperdimensional Computing / VSA
    std::vector<float> hdc_proj;   // [64 x 2048] orthogonal random projection
    std::vector<float> hdc_protos; // [2048 x 32] K benign cluster centroids (padded to 32)
    uint32_t hdc_num_protos = 16;

    // 6. Calibration Statistics (benign score mean & std for each of the 5 experts)
    std::array<float, 5> exp_mean{};
    std::array<float, 5> exp_std{1.0f, 1.0f, 1.0f, 1.0f, 1.0f};
    std::array<float, 5> exp_p99{1.0f, 1.0f, 1.0f, 1.0f, 1.0f};
    std::array<float, 5> meta_weights{0.22f, 0.22f, 0.24f, 0.14f, 0.35f};
    float meta_bias      = -0.35f;
    float base_threshold = 0.52f;

    // 7. Research-Derived Calibration & Counterfactual Tables (v3)
    //    - TRANSCENDENT (IEEE S&P 2022): sorted benign nonconformity scores (max 512 quantiles)
    //    - DeepAID (ACM CCS 2021): K benign feature-space reference centroids [K x 64]
    std::vector<float> cal_scores;
    std::vector<float> benign_ref_centroids;

    bool trained = false;

    void allocate_defaults(uint64_t seed = 42) {
        std::mt19937_64 rng(seed);
        std::normal_distribution<float> nd(0.0f, 1.0f);

        feat_mean.fill(0.0f);
        feat_inv_std.fill(1.0f);
        lsm_res_inv_sd.fill(1.0f);
        ae_err_inv_sd.fill(1.0f);

        // SNN-LIF weights
        snn_w1.resize(FEATURE_DIM * SNN_HIDDEN_1);
        snn_b1.assign(SNN_HIDDEN_1, 0.12f);
        snn_beta1.resize(SNN_HIDDEN_1);
        float s1 = std::sqrt(2.0f / FEATURE_DIM);
        for (auto& w : snn_w1) w = nd(rng) * s1;
        for (uint32_t j = 0; j < SNN_HIDDEN_1; ++j) {
            if (j < 43)      snn_beta1[j] = 0.50f; // Fast burst bank
            else if (j < 86) snn_beta1[j] = 0.80f; // Medium session bank
            else             snn_beta1[j] = 0.95f; // Slow C2/Slowloris bank
        }

        snn_w2.resize(SNN_HIDDEN_1 * SNN_HIDDEN_2);
        snn_b2.assign(SNN_HIDDEN_2, 0.08f);
        snn_beta2.resize(SNN_HIDDEN_2);
        float s2 = std::sqrt(2.0f / SNN_HIDDEN_1);
        for (auto& w : snn_w2) w = nd(rng) * s2;
        for (uint32_t j = 0; j < SNN_HIDDEN_2; ++j) {
            if (j < 21)      snn_beta2[j] = 0.50f;
            else if (j < 42) snn_beta2[j] = 0.80f;
            else             snn_beta2[j] = 0.95f;
        }
        snn_mu_rate.assign(SNN_HIDDEN_2, 0.0f);
        snn_inv_sd.assign(SNN_HIDDEN_2, 1.0f);

        // LSM Reservoir (256 neurons, 15% sparse, Dale's law 80% E / 20% I, rho=0.88)
        lsm_w_in.resize(FEATURE_DIM * LSM_RESERVOIR);
        float s_in = 0.65f / std::sqrt(static_cast<float>(FEATURE_DIM));
        for (auto& w : lsm_w_in) w = nd(rng) * s_in;

        lsm_w_res.assign(LSM_RESERVOIR * LSM_RESERVOIR, 0.0f);
        std::uniform_real_distribution<float> ud(0.0f, 1.0f);
        for (uint32_t r = 0; r < LSM_RESERVOIR; ++r) {
            float sign = (r < (LSM_RESERVOIR * 4) / 5) ? 1.0f : -1.0f; // Dale's law
            for (uint32_t c = 0; c < LSM_RESERVOIR; ++c) {
                if (ud(rng) < 0.15f) {
                    lsm_w_res[r * LSM_RESERVOIR + c] = sign * std::abs(nd(rng));
                }
            }
        }
        // Power iteration to normalize spectral radius exactly to 0.88
        std::vector<float> v(LSM_RESERVOIR, 1.0f / std::sqrt(static_cast<float>(LSM_RESERVOIR)));
        float rho = 1.0f;
        for (int it = 0; it < 25; ++it) {
            std::vector<float> nxt(LSM_RESERVOIR, 0.0f);
            for (uint32_t r = 0; r < LSM_RESERVOIR; ++r) {
                float acc = 0.0f;
                for (uint32_t c = 0; c < LSM_RESERVOIR; ++c) {
                    acc += lsm_w_res[r * LSM_RESERVOIR + c] * v[c];
                }
                nxt[r] = acc;
            }
            double nrm = 0.0;
            for (float x : nxt) nrm += static_cast<double>(x) * x;
            rho = static_cast<float>(std::sqrt(std::max(nrm, 1e-12)));
            for (uint32_t r = 0; r < LSM_RESERVOIR; ++r) v[r] = nxt[r] / rho;
        }
        float scale = 0.88f / std::max(rho, 1e-4f);
        for (auto& w : lsm_w_res) w *= scale;
        lsm_w_read.assign(LSM_RESERVOIR * FEATURE_DIM, 0.0f);

        // Denoising Autoencoder (64 -> 128 -> 32 -> 128 -> 64)
        auto xavier = [&](std::vector<float>& w, uint32_t fin, uint32_t fout) {
            w.resize(fin * fout);
            float sc = std::sqrt(2.0f / static_cast<float>(fin + fout));
            for (auto& x : w) x = nd(rng) * sc;
        };
        xavier(ae_w1, FEATURE_DIM, AE_HIDDEN);  ae_b1.assign(AE_HIDDEN, 0.0f);
        xavier(ae_w2, AE_HIDDEN, AE_LATENT);    ae_b2.assign(AE_LATENT, 0.0f);
        xavier(ae_w3, AE_LATENT, AE_HIDDEN);    ae_b3.assign(AE_HIDDEN, 0.0f);
        xavier(ae_w4, AE_HIDDEN, FEATURE_DIM);  ae_b4.assign(FEATURE_DIM, 0.0f);

        // HDC-VSA projection [64 x 2048]
        hdc_proj.resize(FEATURE_DIM * HDC_DIM);
        float sh = 1.0f / std::sqrt(static_cast<float>(FEATURE_DIM));
        for (auto& w : hdc_proj) w = nd(rng) * sh;
        hdc_protos.assign(HDC_DIM * HDC_MAX_PROTOS, 0.0f);
        cal_scores.clear();
        benign_ref_centroids.clear();
    }

    // Save binary .ttneuro model with FNV-64 integrity checksum
    void save(const std::string& path) const {
        std::vector<uint8_t> blob;
        auto push_pod = [&](const auto& v) {
            const uint8_t* p = reinterpret_cast<const uint8_t*>(&v);
            blob.insert(blob.end(), p, p + sizeof(v));
        };
        auto push_vec = [&](const std::vector<float>& v) {
            uint32_t n = static_cast<uint32_t>(v.size());
            push_pod(n);
            const uint8_t* p = reinterpret_cast<const uint8_t*>(v.data());
            blob.insert(blob.end(), p, p + v.size() * sizeof(float));
        };

        push_pod(MAGIC);
        push_pod(VERSION);
        push_pod(feat_mean);
        push_pod(feat_inv_std);
        push_vec(snn_w1); push_vec(snn_b1); push_vec(snn_beta1);
        push_vec(snn_w2); push_vec(snn_b2); push_vec(snn_beta2);
        push_vec(snn_mu_rate); push_vec(snn_inv_sd);
        push_pod(snn_theta);
        push_vec(lsm_w_in); push_vec(lsm_w_res); push_vec(lsm_w_read);
        push_pod(lsm_res_inv_sd);
        push_pod(lsm_lambda); push_pod(lsm_theta_r);
        push_vec(ae_w1); push_vec(ae_b1);
        push_vec(ae_w2); push_vec(ae_b2);
        push_vec(ae_w3); push_vec(ae_b3);
        push_vec(ae_w4); push_vec(ae_b4);
        push_pod(ae_err_inv_sd);
        push_vec(hdc_proj); push_vec(hdc_protos);
        push_pod(hdc_num_protos);
        push_pod(exp_mean); push_pod(exp_std); push_pod(exp_p99);
        push_pod(meta_weights); push_pod(meta_bias); push_pod(base_threshold);
        push_vec(cal_scores);
        push_vec(benign_ref_centroids);

        uint64_t h = 14695981039346656037ULL;
        for (uint8_t b : blob) { h ^= b; h *= 1099511628211ULL; }
        push_pod(h);

        std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
        if (!ofs) throw std::runtime_error("Cannot write model file: " + path);
        ofs.write(reinterpret_cast<const char*>(blob.data()), static_cast<std::streamsize>(blob.size()));
    }

    void load(const std::string& path) {
        std::ifstream ifs(path, std::ios::binary | std::ios::ate);
        if (!ifs) throw std::runtime_error("Cannot open model file: " + path);
        std::streamsize sz = ifs.tellg();
        if (sz < 64 || sz > 128 * 1024 * 1024) throw std::runtime_error("Invalid .ttneuro model size");
        ifs.seekg(0);
        std::vector<uint8_t> blob(static_cast<size_t>(sz));
        ifs.read(reinterpret_cast<char*>(blob.data()), sz);

        uint64_t expected_h = 0;
        std::memcpy(&expected_h, blob.data() + blob.size() - 8, 8);
        uint64_t calc_h = 14695981039346656037ULL;
        for (size_t i = 0; i + 8 < blob.size(); ++i) { calc_h ^= blob[i]; calc_h *= 1099511628211ULL; }
        if (calc_h != expected_h) {
            throw std::runtime_error("Corrupted or tampered .ttneuro model checksum!");
        }

        size_t off = 0;
        const size_t body_end = blob.size() - 8;
        auto rd_pod = [&](auto& v) {
            if (off + sizeof(v) > body_end) throw std::runtime_error("Truncated .ttneuro model");
            std::memcpy(&v, blob.data() + off, sizeof(v));
            off += sizeof(v);
        };
        auto rd_vec = [&](std::vector<float>& v, size_t max_elems) {
            uint32_t n = 0;
            rd_pod(n);
            if (n > max_elems || off + static_cast<size_t>(n) * sizeof(float) > body_end) {
                throw std::runtime_error("Invalid vector length in .ttneuro model");
            }
            v.resize(n);
            std::memcpy(v.data(), blob.data() + off, static_cast<size_t>(n) * sizeof(float));
            off += static_cast<size_t>(n) * sizeof(float);
        };

        uint32_t magic = 0, ver = 0;
        rd_pod(magic); rd_pod(ver);
        if (magic != MAGIC || (ver != 2 && ver != VERSION)) {
            throw std::runtime_error("Unsupported .ttneuro magic/version");
        }

        rd_pod(feat_mean); rd_pod(feat_inv_std);
        rd_vec(snn_w1, FEATURE_DIM * SNN_HIDDEN_1);
        rd_vec(snn_b1, SNN_HIDDEN_1);
        rd_vec(snn_beta1, SNN_HIDDEN_1);
        rd_vec(snn_w2, SNN_HIDDEN_1 * SNN_HIDDEN_2);
        rd_vec(snn_b2, SNN_HIDDEN_2);
        rd_vec(snn_beta2, SNN_HIDDEN_2);
        rd_vec(snn_mu_rate, SNN_HIDDEN_2);
        rd_vec(snn_inv_sd, SNN_HIDDEN_2);
        rd_pod(snn_theta);
        rd_vec(lsm_w_in, FEATURE_DIM * LSM_RESERVOIR);
        rd_vec(lsm_w_res, LSM_RESERVOIR * LSM_RESERVOIR);
        rd_vec(lsm_w_read, LSM_RESERVOIR * FEATURE_DIM);
        rd_pod(lsm_res_inv_sd);
        rd_pod(lsm_lambda); rd_pod(lsm_theta_r);
        rd_vec(ae_w1, FEATURE_DIM * AE_HIDDEN); rd_vec(ae_b1, AE_HIDDEN);
        rd_vec(ae_w2, AE_HIDDEN * AE_LATENT);   rd_vec(ae_b2, AE_LATENT);
        rd_vec(ae_w3, AE_LATENT * AE_HIDDEN);   rd_vec(ae_b3, AE_HIDDEN);
        rd_vec(ae_w4, AE_HIDDEN * FEATURE_DIM); rd_vec(ae_b4, FEATURE_DIM);
        rd_pod(ae_err_inv_sd);
        rd_vec(hdc_proj, FEATURE_DIM * HDC_DIM);
        rd_vec(hdc_protos, HDC_DIM * HDC_MAX_PROTOS);
        rd_pod(hdc_num_protos);
        rd_pod(exp_mean); rd_pod(exp_std); rd_pod(exp_p99);
        rd_pod(meta_weights); rd_pod(meta_bias); rd_pod(base_threshold);
        if (ver >= 3) {
            rd_vec(cal_scores, 4096);
            rd_vec(benign_ref_centroids, HDC_MAX_PROTOS * FEATURE_DIM);
        } else {
            cal_scores.clear();
            benign_ref_centroids.clear();
        }
        trained = true;
    }
};

// ============================================================================
// Expert 5: Deterministic Protocol / Spectral / Behavioral DPI Scorer
// ============================================================================
inline float evaluate_dpi_spectral_expert(const FlowFeatureRecord& rec) {
    const auto& x = rec.features;
    float score = 0.0f;

    // 1. Malformed TCP flags (Xmas, Null, SYN+FIN, FIN-only)
    if (x[29] > 0.05f) score += 3.8f * std::min(1.0f, x[29] * 2.5f);

    // 2. SYN flood (bare SYN without ACK + high source SYN rate + high pkt rate)
    if (x[30] > 0.65f && x[24] < 0.15f && x[0] > std::log1p(4.0f)) {
        score += 3.2f * x[30];
    }
    if (x[44] > std::log1p(25.0f) && x[30] > 0.45f) score += 1.6f;

    // 3. Port / host scan fan-out from source sketch (log1p(unique_ports) > log1p(12))
    if (x[42] > std::log1p(10.0f)) {
        score += 2.6f * std::min(1.5f, (x[42] - std::log1p(10.0f)) / 1.5f);
    }

    // 4. DNS tunneling (high subdomain entropy + long labels + deep subdomains or TXT/NULL)
    if (x[50] > 0.25f) {
        if (x[51] > 0.62f && x[52] > 0.40f) score += 3.4f;
        if (x[53] > 0.30f && x[54] > 0.35f) score += 2.2f;
    }

    // 5. C2 Beaconing (strong IAT periodicity peak + non-trivial interval + small/moderate payloads)
    if (x[17] > 0.60f && x[12] > std::log1p(180.0f) && x[5] < 0.45f) {
        score += 2.9f * x[17];
    }
    // Rare JA3 + high SNI entropy boosts C2 / Mimicry detection
    if (x[55] > 0.5f && x[56] > 0.62f && x[57] > 0.70f) {
        score += 2.1f;
    }

    // 6. Slowloris (partial unclosed HTTP headers + long duration)
    if (x[58] > 0.5f && x[61] > 0.35f) {
        score += 3.5f * x[61];
    }
    if (x[60] > 0.20f) score += 2.0f * x[60]; // SQLi/XSS/Slowloris suspect tokens

    // 7. Data exfiltration (heavy outbound high-entropy payload ratio fwd_bytes > 85%, large pkts)
    if (x[10] > 0.82f && x[45] > 0.85f && x[1] > std::log1p(6000.0f) && x[5] > 0.45f) {
        score += 2.8f;
    }

    // 8. UDP Amplification (massive response-to-request asymmetry log_bwd_to_fwd_ratio > log1p(15))
    if (x[20] > 0.5f && x[11] > std::log1p(15.0f) && x[1] > std::log1p(4000.0f)) {
        score += 3.4f;
    }

    // 9. ICMP Covert Tunneling (large high-entropy ICMP payloads > 200B)
    if (x[21] > 0.5f && x[62] > 0.25f && x[45] > 0.75f) {
        score += 3.8f;
    }

    // 10. Brute force / credential stuffing (high RST ratio + high SYN churn + fast rate on 22/3389/443)
    if (x[25] > 0.18f && x[23] > 0.18f && x[0] > std::log1p(10.0f) && x[3] > std::log1p(25.0f)) {
        score += 2.8f;
    }

    // 11. Fragmentation / VLAN stacking / malformed framing
    if (x[63] > 0.05f) {
        score += 1.6f * std::min(1.5f, x[63] * 4.0f);
    }

    // 12. Whisper (ACM CCS 2021) DFT frequency-domain + Kitsune AfterImage (NDSS 2018) reinforcement:
    //     Catches traffic-space padded/jittered C2 beacons & covert outbound channels whose
    //     high-frequency packet-size spectral oscillations persist despite random padding/jitter.
    if (rec.whisper_hf_energy > 0.62f && x[12] > std::log1p(150.0f) && x[10] > 0.35f && x[45] > 0.72f) {
        score += 1.4f * rec.whisper_hf_energy;
    }
    if (rec.afterimage_burst_ratio > 6.5f && (x[30] > 0.45f || (x[20] > 0.5f && x[11] > std::log1p(10.0f)))) {
        score += 1.1f;
    }

    return sanitize_f32(score, 12.0f);
}

// ============================================================================
// Attack-Family Classifier & Explainability Engine
// ============================================================================
inline AttackClass classify_attack_family(const FlowFeatureRecord& rec, bool is_anomaly) {
    if (!is_anomaly) return AttackClass::Benign;
    const auto& x = rec.features;

    // Physically grounded, mutually discriminative 10-class attack family scoring
    std::array<float, static_cast<size_t>(AttackClass::Count)> cs{};

    // 1. SYN Flood: bare SYN without ACK, negligible RST/ACK, zero payload, high rate
    cs[static_cast<size_t>(AttackClass::SynFlood)] =
        5.0f * x[30] + 2.5f * (1.0f - x[24]) + 1.5f * x[33] + 0.5f * x[44]
        - 4.5f * x[25] - 5.0f * x[29] - 2.0f * (x[0] < std::log1p(4.0f) ? 1.0f : 0.0f);

    // 2. Stealth Port Scan: malformed TCP flags (Xmas/Null/FIN) OR tiny 1-3 pkt probe + RST + high fan-out
    cs[static_cast<size_t>(AttackClass::StealthPortScan)] =
        6.0f * x[29] + 2.2f * std::max(0.0f, x[42] - 1.5f)
        + (x[0] <= std::log1p(3.5f) && x[33] > 0.85f ? 4.5f : 0.0f)
        + 1.5f * x[25] - 3.0f * (x[0] > std::log1p(12.0f) ? 1.0f : 0.0f);

    // 3. DNS Tunneling: UDP/53 DNS queries + high label entropy / long labels / deep subdomains / TXT
    cs[static_cast<size_t>(AttackClass::DnsTunneling)] =
        (x[50] > 0.20f ? 4.0f : -4.0f) + 3.5f * x[51] + 2.5f * x[52] + 2.0f * x[53] + 1.5f * x[54];

    // 4. C2 Beaconing: strong periodicity + balanced small/medium heartbeat packets + long IAT + no frag/RST
    bool balanced_small = (x[10] >= 0.25f && x[10] <= 0.72f && x[5] < 0.30f);
    cs[static_cast<size_t>(AttackClass::C2Beaconing)] =
        5.0f * x[17] + (x[12] > std::log1p(400.0f) ? 2.5f : 0.0f)
        + (balanced_small ? 3.5f : -2.0f) + 1.2f * x[56] + 0.8f * x[57]
        - 4.5f * x[63] - 6.0f * x[25] - 3.0f * (x[10] > 0.78f ? 1.0f : 0.0f);

    // 5. Slowloris: HTTP partial unclosed headers + suspect slow tokens
    cs[static_cast<size_t>(AttackClass::Slowloris)] =
        (x[58] > 0.5f ? 3.5f : -4.0f) + 6.0f * x[61] + 3.0f * x[60];

    // 6. Data Exfiltration: heavy outbound high-entropy large packets, non-TLS or rare high dst port, zero RST
    cs[static_cast<size_t>(AttackClass::DataExfiltration)] =
        4.2f * x[10] + 2.2f * x[45] + 2.5f * x[32]
        + (x[40] > 0.12f ? 2.5f : 0.0f) - 3.5f * x[55] - 3.5f * x[63] - 6.0f * x[25];

    // 7. UDP Amplification: UDP + huge response/request byte asymmetry + large packets, not DNS tunneling
    cs[static_cast<size_t>(AttackClass::UdpAmplification)] =
        (x[20] > 0.5f ? 3.5f : -4.0f) + 2.2f * x[11] + 2.0f * x[32] - 4.0f * x[51];

    // 8. ICMP Covert Tunneling: ICMP + oversized high-entropy payloads
    cs[static_cast<size_t>(AttackClass::IcmpCovertTunnel)] =
        (x[21] > 0.5f ? 6.0f : -5.0f) + 4.5f * x[62] + 2.5f * x[45];

    // 9. Brute Force: multi-attempt (>8 pkts) TCP session with BOTH RST churn AND SYN+ACK AND payload
    cs[static_cast<size_t>(AttackClass::BruteForce)] =
        6.5f * x[25] + 3.0f * x[23] + 2.5f * x[24]
        + (x[0] > std::log1p(10.0f) && x[33] < 0.85f ? 3.2f : -3.5f)
        - 5.0f * x[29] - 5.0f * (x[30] > 0.65f ? 1.0f : 0.0f);

    // 10. Adversarial Mimicry: TLS/443 camouflage + heavy outbound covert upload (fwd>0.75) + periodicity/frag
    cs[static_cast<size_t>(AttackClass::AdversarialMimic)] =
        (x[55] > 0.5f ? 2.5f : -2.0f) + 3.8f * (x[10] > 0.72f ? x[10] : 0.0f)
        + 2.5f * x[17] + 3.5f * x[63] + (x[5] >= 0.30f ? 2.0f : -2.0f);

    AttackClass best = AttackClass::AdversarialMimic;
    float best_s = -1e9f;
    for (size_t c = 1; c < static_cast<size_t>(AttackClass::Count); ++c) {
        if (cs[c] > best_s) {
            best_s = cs[c];
            best = static_cast<AttackClass>(c);
        }
    }
    return best;
}

// ============================================================================
// Bounded Homeostatic Threshold Controller (CUSUM Anti-Poisoning Plasticity)
// Adapts gently to benign traffic drift while strictly immune to BOTH
// burst floods (>12%) AND sub-threshold slow-drift poisoning (>5% sustained)!
// ============================================================================
class BoundedHomeostasis {
    float    base_theta_   = 0.52f;
    float    cur_theta_    = 0.52f;
    float    ewma_alert_   = 0.01f;
    float    cusum_excess_ = 0.0f;
    uint32_t consec_elev_  = 0;
    bool     frozen_       = false;

public:
    explicit BoundedHomeostasis(float base = 0.52f) : base_theta_(base), cur_theta_(base) {}

    void reset(float base) {
        base_theta_   = base;
        cur_theta_    = base;
        ewma_alert_   = 0.01f;
        cusum_excess_ = 0.0f;
        consec_elev_  = 0;
        frozen_       = false;
    }

    float threshold() const { return cur_theta_; }
    float base_threshold() const { return base_theta_; }
    bool  is_frozen() const { return frozen_; }

    void set_manual_threshold(float th) {
        float c = std::clamp(th, 0.10f, 0.95f);
        base_theta_   = c;
        cur_theta_    = c;
        cusum_excess_ = 0.0f;
        consec_elev_  = 0;
        frozen_       = false;
    }

    // Dual-timescale security invariant: freezes on burst (>12%) OR sustained elevation (>5% CUSUM)
    void observe_batch(float batch_alert_rate) {
        ewma_alert_ = 0.85f * ewma_alert_ + 0.15f * batch_alert_rate;
        cusum_excess_ = std::max(0.0f, cusum_excess_ + (batch_alert_rate - 0.045f));
        if (batch_alert_rate > 0.05f) ++consec_elev_;
        else consec_elev_ = 0;

        if (ewma_alert_ > 0.12f || batch_alert_rate > 0.15f || cusum_excess_ > 0.18f || consec_elev_ >= 3) {
            // Security invariant: NEVER drift threshold upward under flood or slow-drift poisoning!
            frozen_ = true;
            cur_theta_ = base_theta_;
            return;
        }
        frozen_ = false;
        float target = 0.015f;
        cur_theta_ += 0.008f * (ewma_alert_ - target);
        cur_theta_ = std::clamp(cur_theta_, base_theta_ - 0.025f, base_theta_ + 0.025f);
    }
};

// ============================================================================
// Full Neuromorphic Ensemble Engine (Training + CPU Reference + Meta-Arbiter)
// ============================================================================
class NeuroEnsembleEngine {
    NeuroEnsembleWeights w_;
    BoundedHomeostasis   homeostasis_;

    static inline float silu_f(float x) {
        float s = sigmoid_safe(x);
        return x * s;
    }
    static inline float dsilu_f(float x) {
        float s = sigmoid_safe(x);
        return s * (1.0f + x * (1.0f - s));
    }

    // Small dense GEMM: C[M x N] = A[M x K] * B[K x N] (+ optional bias[N])
    static void gemm_f32(const float* A, const float* B, const float* bias, float* C,
                         uint32_t M, uint32_t K, uint32_t N, bool sim_bf16 = false) {
        for (uint32_t m = 0; m < M; ++m) {
            float* c_row = C + static_cast<size_t>(m) * N;
            if (bias) {
                std::memcpy(c_row, bias, N * sizeof(float));
            } else {
                std::memset(c_row, 0, N * sizeof(float));
            }
            const float* a_row = A + static_cast<size_t>(m) * K;
            for (uint32_t k = 0; k < K; ++k) {
                float a_val = sim_bf16 ? bf16_round_f32(a_row[k]) : a_row[k];
                const float* b_row = B + static_cast<size_t>(k) * N;
                for (uint32_t n = 0; n < N; ++n) {
                    float b_val = sim_bf16 ? bf16_round_f32(b_row[n]) : b_row[n];
                    c_row[n] += a_val * b_val;
                }
            }
            if (sim_bf16) {
                for (uint32_t n = 0; n < N; ++n) c_row[n] = bf16_round_f32(c_row[n]);
            }
        }
    }

    // Solve symmetric positive-definite (A * X = B) via Gauss-Jordan for Ridge Regression
    static bool solve_linear_system(std::vector<double>& A, std::vector<double>& B, uint32_t N, uint32_t M) {
        for (uint32_t i = 0; i < N; ++i) {
            uint32_t piv = i;
            double maxv = std::abs(A[i * N + i]);
            for (uint32_t r = i + 1; r < N; ++r) {
                double v = std::abs(A[r * N + i]);
                if (v > maxv) { maxv = v; piv = r; }
            }
            if (maxv < 1e-12) return false;
            if (piv != i) {
                for (uint32_t c = 0; c < N; ++c) std::swap(A[i * N + c], A[piv * N + c]);
                for (uint32_t c = 0; c < M; ++c) std::swap(B[i * M + c], B[piv * M + c]);
            }
            double inv_d = 1.0 / A[i * N + i];
            for (uint32_t c = i; c < N; ++c) A[i * N + c] *= inv_d;
            for (uint32_t c = 0; c < M; ++c) B[i * M + c] *= inv_d;
            for (uint32_t r = 0; r < N; ++r) {
                if (r == i) continue;
                double f = A[r * N + i];
                if (std::abs(f) < 1e-15) continue;
                for (uint32_t c = i; c < N; ++c) A[r * N + c] -= f * A[i * N + c];
                for (uint32_t c = 0; c < M; ++c) B[r * M + c] -= f * B[i * M + c];
            }
        }
        return true;
    }

public:
    NeuroEnsembleEngine() = default;

    const NeuroEnsembleWeights& weights() const { return w_; }
    NeuroEnsembleWeights& weights_mut() { return w_; }
    const BoundedHomeostasis& homeostasis() const { return homeostasis_; }
    void set_threshold(float th) {
        homeostasis_.set_manual_threshold(th);
        w_.base_threshold = homeostasis_.base_threshold();
    }

    void load_model(const std::string& path) {
        w_.load(path);
        homeostasis_.reset(w_.base_threshold);
    }
    void save_model(const std::string& path) const { w_.save(path); }

    // Normalize a single 64-D feature vector using fitted benign standardizer
    void normalize_vec(const std::array<float, FEATURE_DIM>& src, float* dst) const {
        for (uint32_t d = 0; d < FEATURE_DIM; ++d) {
            float z = (sanitize_f32(src[d]) - w_.feat_mean[d]) * w_.feat_inv_std[d];
            dst[d] = std::clamp(z, -6.0f, 6.0f);
        }
    }

    // ========================================================================
    // Pure CPU Evaluation of Experts 1..4 for a batch (also golden reference!)
    // ========================================================================
    void run_snn_cpu(const std::vector<FlowFeatureRecord>& batch, std::vector<float>& scores_out,
                     std::vector<float>* avg_rates_out = nullptr, bool sim_bf16 = false) const {
        const uint32_t B = static_cast<uint32_t>(batch.size());
        std::vector<float> x_t(B * FEATURE_DIM);
        std::vector<float> i1(B * SNN_HIDDEN_1), v1(B * SNN_HIDDEN_1, 0.0f), s1(B * SNN_HIDDEN_1, 0.0f);
        std::vector<float> i2(B * SNN_HIDDEN_2), v2(B * SNN_HIDDEN_2, 0.0f), s2(B * SNN_HIDDEN_2, 0.0f);
        std::vector<float> sum_s2(B * SNN_HIDDEN_2, 0.0f);

        for (uint32_t t = 0; t < TEMPORAL_STEPS; ++t) {
            for (uint32_t b = 0; b < B; ++b) {
                normalize_vec(batch[b].temporal[t], &x_t[b * FEATURE_DIM]);
            }
            gemm_f32(x_t.data(), w_.snn_w1.data(), w_.snn_b1.data(), i1.data(), B, FEATURE_DIM, SNN_HIDDEN_1, sim_bf16);
            for (uint32_t b = 0; b < B; ++b) {
                for (uint32_t j = 0; j < SNN_HIDDEN_1; ++j) {
                    size_t idx = static_cast<size_t>(b) * SNN_HIDDEN_1 + j;
                    float vt = w_.snn_beta1[j] * v1[idx] + i1[idx];
                    if (sim_bf16) vt = bf16_round_f32(vt);
                    float sp = (vt >= w_.snn_theta) ? 1.0f : 0.0f;
                    s1[idx] = sp;
                    v1[idx] = vt - w_.snn_theta * sp;
                }
            }
            gemm_f32(s1.data(), w_.snn_w2.data(), w_.snn_b2.data(), i2.data(), B, SNN_HIDDEN_1, SNN_HIDDEN_2, sim_bf16);
            for (uint32_t b = 0; b < B; ++b) {
                for (uint32_t j = 0; j < SNN_HIDDEN_2; ++j) {
                    size_t idx = static_cast<size_t>(b) * SNN_HIDDEN_2 + j;
                    float vt = w_.snn_beta2[j] * v2[idx] + i2[idx];
                    if (sim_bf16) vt = bf16_round_f32(vt);
                    float sp = (vt >= w_.snn_theta) ? 1.0f : 0.0f;
                    s2[idx] = sp;
                    v2[idx] = vt - w_.snn_theta * sp;
                    sum_s2[idx] += sp;
                }
            }
        }

        const float inv_T = 1.0f / static_cast<float>(TEMPORAL_STEPS);
        for (auto& v : sum_s2) v *= inv_T;
        if (avg_rates_out) *avg_rates_out = sum_s2;

        scores_out.resize(B);
        for (uint32_t b = 0; b < B; ++b) {
            double mse = 0.0;
            double max_z = 0.0;
            for (uint32_t j = 0; j < SNN_HIDDEN_2; ++j) {
                float r = sum_s2[static_cast<size_t>(b) * SNN_HIDDEN_2 + j];
                double z = static_cast<double>(r - w_.snn_mu_rate[j]) * w_.snn_inv_sd[j];
                double z2 = z * z;
                mse += z2;
                max_z = std::max(max_z, z2);
            }
            scores_out[b] = static_cast<float>(std::sqrt(0.70 * (mse / SNN_HIDDEN_2) + 0.30 * (max_z / 6.0)));
        }
    }

    void run_lsm_cpu(const std::vector<FlowFeatureRecord>& batch, std::vector<float>& scores_out,
                     std::vector<float>* final_states_out = nullptr, bool sim_bf16 = false) const {
        const uint32_t B = static_cast<uint32_t>(batch.size());
        std::vector<float> x_t(B * FEATURE_DIM), x_last(B * FEATURE_DIM);
        std::vector<float> u(B * LSM_RESERVOIR, 0.0f), s(B * LSM_RESERVOIR, 0.0f);
        std::vector<float> drive_in(B * LSM_RESERVOIR), drive_rec(B * LSM_RESERVOIR);
        std::vector<float> mean_s(B * LSM_RESERVOIR, 0.0f);

        for (uint32_t t = 0; t < TEMPORAL_STEPS; ++t) {
            for (uint32_t b = 0; b < B; ++b) {
                normalize_vec(batch[b].temporal[t], &x_t[b * FEATURE_DIM]);
            }
            if (t + 1 == TEMPORAL_STEPS) x_last = x_t;

            gemm_f32(x_t.data(), w_.lsm_w_in.data(), nullptr, drive_in.data(), B, FEATURE_DIM, LSM_RESERVOIR, sim_bf16);
            gemm_f32(s.data(), w_.lsm_w_res.data(), nullptr, drive_rec.data(), B, LSM_RESERVOIR, LSM_RESERVOIR, sim_bf16);

            const float one_m_l = 1.0f - w_.lsm_lambda;
            for (size_t idx = 0; idx < u.size(); ++idx) {
                float d = drive_in[idx] + drive_rec[idx];
                float un = one_m_l * u[idx] + w_.lsm_lambda * std::tanh(d);
                if (sim_bf16) un = bf16_round_f32(un);
                float sp = (un >= w_.lsm_theta_r) ? un : 0.0f;
                u[idx] = un;
                s[idx] = sp;
                mean_s[idx] += sp;
            }
        }

        const float inv_T = 1.0f / static_cast<float>(TEMPORAL_STEPS);
        for (auto& v : mean_s) v *= inv_T;
        if (final_states_out) *final_states_out = mean_s;

        std::vector<float> x_pred(B * FEATURE_DIM);
        gemm_f32(mean_s.data(), w_.lsm_w_read.data(), nullptr, x_pred.data(), B, LSM_RESERVOIR, FEATURE_DIM, sim_bf16);

        scores_out.resize(B);
        for (uint32_t b = 0; b < B; ++b) {
            double mse = 0.0, max_r = 0.0;
            for (uint32_t d = 0; d < FEATURE_DIM; ++d) {
                float diff = (x_last[b * FEATURE_DIM + d] - x_pred[b * FEATURE_DIM + d]) * w_.lsm_res_inv_sd[d];
                double r2 = static_cast<double>(diff) * diff;
                mse += r2;
                max_r = std::max(max_r, r2);
            }
            scores_out[b] = static_cast<float>(std::sqrt(0.65 * (mse / FEATURE_DIM) + 0.35 * (max_r / 8.0)));
        }
    }

    void run_ae_cpu(const std::vector<FlowFeatureRecord>& batch, std::vector<float>& scores_out,
                    std::vector<float>* per_feat_err = nullptr, bool sim_bf16 = false) const {
        const uint32_t B = static_cast<uint32_t>(batch.size());
        std::vector<float> x(B * FEATURE_DIM);
        for (uint32_t b = 0; b < B; ++b) normalize_vec(batch[b].features, &x[b * FEATURE_DIM]);

        std::vector<float> h1(B * AE_HIDDEN), z(B * AE_LATENT), h2(B * AE_HIDDEN), xhat(B * FEATURE_DIM);
        gemm_f32(x.data(), w_.ae_w1.data(), w_.ae_b1.data(), h1.data(), B, FEATURE_DIM, AE_HIDDEN, sim_bf16);
        for (auto& v : h1) v = silu_f(v);
        gemm_f32(h1.data(), w_.ae_w2.data(), w_.ae_b2.data(), z.data(), B, AE_HIDDEN, AE_LATENT, sim_bf16);
        for (auto& v : z) v = silu_f(v);
        gemm_f32(z.data(), w_.ae_w3.data(), w_.ae_b3.data(), h2.data(), B, AE_LATENT, AE_HIDDEN, sim_bf16);
        for (auto& v : h2) v = silu_f(v);
        gemm_f32(h2.data(), w_.ae_w4.data(), w_.ae_b4.data(), xhat.data(), B, AE_HIDDEN, FEATURE_DIM, sim_bf16);

        scores_out.resize(B);
        if (per_feat_err) per_feat_err->resize(B * FEATURE_DIM);
        for (uint32_t b = 0; b < B; ++b) {
            double mse = 0.0, max_r = 0.0;
            for (uint32_t d = 0; d < FEATURE_DIM; ++d) {
                float e = std::abs(x[b * FEATURE_DIM + d] - xhat[b * FEATURE_DIM + d]) * w_.ae_err_inv_sd[d];
                if (per_feat_err) (*per_feat_err)[b * FEATURE_DIM + d] = e;
                double r2 = static_cast<double>(e) * e;
                mse += r2;
                max_r = std::max(max_r, r2);
            }
            scores_out[b] = static_cast<float>(std::sqrt(0.65 * (mse / FEATURE_DIM) + 0.35 * (max_r / 8.0)));
        }
    }

    void run_hdc_cpu(const std::vector<FlowFeatureRecord>& batch, std::vector<float>& scores_out,
                     bool sim_bf16 = false) const {
        const uint32_t B = static_cast<uint32_t>(batch.size());
        std::vector<float> x(B * FEATURE_DIM);
        for (uint32_t b = 0; b < B; ++b) normalize_vec(batch[b].features, &x[b * FEATURE_DIM]);

        std::vector<float> hv(B * HDC_DIM);
        gemm_f32(x.data(), w_.hdc_proj.data(), nullptr, hv.data(), B, FEATURE_DIM, HDC_DIM, sim_bf16);
        // Bipolar quantization sign(x * P)
        for (auto& v : hv) v = (v >= 0.0f) ? 1.0f : -1.0f;

        std::vector<float> sims(B * HDC_MAX_PROTOS);
        gemm_f32(hv.data(), w_.hdc_protos.data(), nullptr, sims.data(), B, HDC_DIM, HDC_MAX_PROTOS, sim_bf16);

        scores_out.resize(B);
        const float inv_d = 1.0f / static_cast<float>(HDC_DIM);
        for (uint32_t b = 0; b < B; ++b) {
            float max_cos = -1.0f;
            for (uint32_t k = 0; k < w_.hdc_num_protos; ++k) {
                max_cos = std::max(max_cos, sims[b * HDC_MAX_PROTOS + k] * inv_d);
            }
            scores_out[b] = std::clamp(1.0f - max_cos, 0.0f, 2.0f);
        }
    }

    // ========================================================================
    // Unsupervised Benign Training & Calibration of All 5 Experts
    // ========================================================================
    void train_on_benign(const std::vector<FlowFeatureRecord>& benign_flows, uint32_t ae_epochs = 45,
                         uint64_t seed = 42, bool verbose = true) {
        if (benign_flows.size() < 32) {
            throw std::runtime_error("Need at least 32 benign flows for training");
        }
        w_.allocate_defaults(seed);
        const uint32_t N = static_cast<uint32_t>(benign_flows.size());

        // 1. Fit feature mean & std (with floor 0.08 to avoid blowing up near-constant benign features)
        std::array<double, FEATURE_DIM> sum{}, sum2{};
        for (const auto& f : benign_flows) {
            for (uint32_t d = 0; d < FEATURE_DIM; ++d) {
                double v = sanitize_f32(f.features[d]);
                sum[d]  += v;
                sum2[d] += v * v;
            }
        }
        for (uint32_t d = 0; d < FEATURE_DIM; ++d) {
            double mu = sum[d] / N;
            double vr = std::max(0.0, sum2[d] / N - mu * mu);
            double sd = std::max(0.08, std::sqrt(vr));
            w_.feat_mean[d]    = static_cast<float>(mu);
            w_.feat_inv_std[d] = static_cast<float>(1.0 / sd);
        }

        // Precompute normalized benign matrix X [N x 64]
        std::vector<float> X(N * FEATURE_DIM);
        for (uint32_t i = 0; i < N; ++i) normalize_vec(benign_flows[i].features, &X[i * FEATURE_DIM]);

        // 2. Fit Expert 1 (SNN-LIF) benign firing-rate centroid & variance
        std::vector<float> dummy_s, snn_rates;
        run_snn_cpu(benign_flows, dummy_s, &snn_rates);
        for (uint32_t j = 0; j < SNN_HIDDEN_2; ++j) {
            double m = 0.0, m2 = 0.0;
            for (uint32_t i = 0; i < N; ++i) {
                double r = snn_rates[i * SNN_HIDDEN_2 + j];
                m  += r;
                m2 += r * r;
            }
            m /= N;
            double sd = std::max(0.10, std::sqrt(std::max(0.0, m2 / N - m * m)));
            w_.snn_mu_rate[j] = static_cast<float>(m);
            w_.snn_inv_sd[j]  = static_cast<float>(1.0 / sd);
        }

        // 3. Fit Expert 2 (LSM-Reservoir) Ridge Regression Readout W_read = (S^T S + lam I)^-1 S^T X_last
        std::vector<float> lsm_states;
        run_lsm_cpu(benign_flows, dummy_s, &lsm_states);
        std::vector<float> X_last(N * FEATURE_DIM);
        for (uint32_t i = 0; i < N; ++i) normalize_vec(benign_flows[i].temporal[TEMPORAL_STEPS - 1], &X_last[i * FEATURE_DIM]);

        std::vector<double> StS(LSM_RESERVOIR * LSM_RESERVOIR, 0.0);
        std::vector<double> StX(LSM_RESERVOIR * FEATURE_DIM, 0.0);
        for (uint32_t i = 0; i < N; ++i) {
            const float* sr = &lsm_states[i * LSM_RESERVOIR];
            const float* xr = &X_last[i * FEATURE_DIM];
            for (uint32_t r = 0; r < LSM_RESERVOIR; ++r) {
                double srv = sr[r];
                if (srv == 0.0) continue;
                for (uint32_t c = r; c < LSM_RESERVOIR; ++c) StS[r * LSM_RESERVOIR + c] += srv * sr[c];
                for (uint32_t d = 0; d < FEATURE_DIM; ++d) StX[r * FEATURE_DIM + d] += srv * xr[d];
            }
        }
        const double ridge_lam = 2.0 + 0.01 * N;
        for (uint32_t r = 0; r < LSM_RESERVOIR; ++r) {
            for (uint32_t c = 0; c < r; ++c) StS[r * LSM_RESERVOIR + c] = StS[c * LSM_RESERVOIR + r];
            StS[r * LSM_RESERVOIR + r] += ridge_lam;
        }
        solve_linear_system(StS, StX, LSM_RESERVOIR, FEATURE_DIM);
        for (uint32_t r = 0; r < LSM_RESERVOIR; ++r) {
            for (uint32_t d = 0; d < FEATURE_DIM; ++d) {
                w_.lsm_w_read[r * FEATURE_DIM + d] = sanitize_f32(static_cast<float>(StX[r * FEATURE_DIM + d]), 5.0f);
            }
        }
        // Calibrate per-feature LSM residual scale
        std::vector<float> x_pred(N * FEATURE_DIM);
        gemm_f32(lsm_states.data(), w_.lsm_w_read.data(), nullptr, x_pred.data(), N, LSM_RESERVOIR, FEATURE_DIM);
        for (uint32_t d = 0; d < FEATURE_DIM; ++d) {
            double s2 = 0.0;
            for (uint32_t i = 0; i < N; ++i) {
                double e = X_last[i * FEATURE_DIM + d] - x_pred[i * FEATURE_DIM + d];
                s2 += e * e;
            }
            w_.lsm_res_inv_sd[d] = static_cast<float>(1.0 / std::max(0.25, std::sqrt(s2 / N)));
        }

        // 4. Train Expert 3 (Neuro-AE) via Mini-Batch Adam with Denoising Noise
        train_autoencoder_adam(X, N, ae_epochs, seed + 7);

        // Calibrate per-feature AE reconstruction error scale
        std::vector<float> ae_s, ae_pf;
        run_ae_cpu(benign_flows, ae_s, &ae_pf);
        for (uint32_t d = 0; d < FEATURE_DIM; ++d) {
            double s2 = 0.0;
            for (uint32_t i = 0; i < N; ++i) {
                double e = ae_pf[i * FEATURE_DIM + d];
                s2 += e * e;
            }
            w_.ae_err_inv_sd[d] = static_cast<float>(1.0 / std::max(0.22, std::sqrt(s2 / N)));
        }

        // 5. Fit Expert 4 (HDC-VSA) K-Means Bipolar Benign Prototypes (K = 16)
        fit_hdc_prototypes(X, N, seed + 19);

        // 6. Calibrate Benign Score Distributions across All 5 Experts
        std::vector<float> s_snn, s_lsm, s_ae, s_hdc;
        run_snn_cpu(benign_flows, s_snn);
        run_lsm_cpu(benign_flows, s_lsm);
        run_ae_cpu(benign_flows, s_ae);
        run_hdc_cpu(benign_flows, s_hdc);
        std::vector<float> s_dpi(N);
        for (uint32_t i = 0; i < N; ++i) s_dpi[i] = evaluate_dpi_spectral_expert(benign_flows[i]);

        const std::vector<float>* all_s[5] = {&s_snn, &s_lsm, &s_ae, &s_hdc, &s_dpi};
        for (int e = 0; e < 5; ++e) {
            const auto& v = *all_s[e];
            double m = 0.0, m2 = 0.0;
            for (float x : v) { m += x; m2 += static_cast<double>(x) * x; }
            m /= N;
            double sd = std::sqrt(std::max(0.0, m2 / N - m * m));
            std::vector<float> sorted = v;
            std::sort(sorted.begin(), sorted.end());
            float p99 = sorted[std::min<size_t>(sorted.size() - 1, static_cast<size_t>(0.99 * N))];
            w_.exp_mean[e] = static_cast<float>(m);
            w_.exp_std[e]  = static_cast<float>(std::max(sd, (e == 4) ? 0.35 : 0.08));
            w_.exp_p99[e]  = std::max(p99, w_.exp_mean[e] + 2.0f * w_.exp_std[e]);
        }

        // 6b. TRANSCENDENT (IEEE S&P 2022) Inductive Conformal Evaluator (ICE) calibration:
        //     Compute fused benign nonconformity scores on the training manifold and store
        //     up to 256 sorted quantiles for distribution-free O(log N) credibility p-values!
        w_.cal_scores.clear();
        w_.trained = true;
        homeostasis_.reset(w_.base_threshold);
        {
            auto cal_v = fuse_expert_scores(benign_flows, s_snn, s_lsm, s_ae, s_hdc, s_dpi, nullptr, false);
            std::vector<float> alphas;
            alphas.reserve(cal_v.size());
            for (const auto& cv : cal_v) alphas.push_back(cv.anomaly_prob);
            std::sort(alphas.begin(), alphas.end());
            const size_t M = std::min<size_t>(256, alphas.size());
            w_.cal_scores.resize(M);
            for (size_t i = 0; i < M; ++i) {
                size_t src_i = (M <= 1) ? 0 : (i * (alphas.size() - 1)) / (M - 1);
                w_.cal_scores[i] = alphas[src_i];
            }
        }

        if (verbose) {
            std::cout << "[train] Fitted 5-Expert Neuromorphic Ensemble on " << N << " benign flows.\n"
                      << "        Benign p99 thresholds: SNN=" << w_.exp_p99[0]
                      << " LSM=" << w_.exp_p99[1] << " AE=" << w_.exp_p99[2]
                      << " HDC=" << w_.exp_p99[3] << " DPI=" << w_.exp_p99[4]
                      << " | ICE cal=" << w_.cal_scores.size()
                      << " | DeepAID refs=" << w_.hdc_num_protos << "\n";
        }
    }

    // Fuse 5 raw expert scores (whether computed on Grayskull silicon or CPU!) into FlowVerdicts
    std::vector<FlowVerdict> fuse_expert_scores(
        const std::vector<FlowFeatureRecord>& batch,
        const std::vector<float>& s_snn,
        const std::vector<float>& s_lsm,
        const std::vector<float>& s_ae,
        const std::vector<float>& s_hdc,
        const std::vector<float>& s_dpi,
        const std::vector<float>* ae_per_feat = nullptr,
        bool update_homeostasis = false)
    {
        const uint32_t B = static_cast<uint32_t>(batch.size());
        std::vector<FlowVerdict> verdicts(B);
        float theta = homeostasis_.threshold();
        uint32_t alert_cnt = 0;

        for (uint32_t b = 0; b < B; ++b) {
            FlowVerdict& v = verdicts[b];
            v.flow_id        = batch[b].flow_id;
            v.key            = batch[b].key;
            v.timestamp_sec  = batch[b].last_ts_sec;
            v.ground_truth   = batch[b].ground_truth;
            v.threshold_used = theta;

            v.experts.snn_lif      = s_snn[b];
            v.experts.lsm_res      = s_lsm[b];
            v.experts.neuro_ae     = s_ae[b];
            v.experts.hdc_vsa      = s_hdc[b];
            v.experts.dpi_spectral = s_dpi[b];

            // Calibrate each expert relative to benign p99 & std: p = sigmoid(1.35 * (raw - p99) / std)
            auto cal_p = [&](int e, float raw, float steep) {
                float ref = w_.exp_p99[e];
                float sd  = std::max(w_.exp_std[e], 0.08f);
                float z   = (raw - ref) / sd;
                return sigmoid_safe(steep * z);
            };
            v.experts.p_snn = cal_p(0, s_snn[b], 1.25f);
            v.experts.p_lsm = cal_p(1, s_lsm[b], 1.20f);
            v.experts.p_ae  = cal_p(2, s_ae[b],  1.15f);
            v.experts.p_hdc = cal_p(3, s_hdc[b], 1.40f);
            // DPI expert has crisp domain threshold around 1.8
            v.experts.p_dpi = sigmoid_safe(2.0f * (s_dpi[b] - std::max(1.75f, w_.exp_p99[4] + 0.35f)));

            // Reliability-weighted log-odds fusion + Noisy-OR specialist floor
            float probs[5] = {v.experts.p_snn, v.experts.p_lsm, v.experts.p_ae, v.experts.p_hdc, v.experts.p_dpi};
            float log_odds = w_.meta_bias;
            for (int e = 0; e < 5; ++e) log_odds += w_.meta_weights[e] * logit_safe(probs[e]);

            // Benign-Burst Scale-Shift Calibration Prior (discovered in Adversarial Audit Cycle 2!):
            // A well-formed inbound TCP download (SYN+ACK+FIN, 0 RST, 0 malformed, 0 frag,
            // non-periodic, fwd_bytes < 25%, well-known service port, 0 DPI flags) should NOT
            // trigger a false-positive storm solely because its throughput/packet-count exceeds
            // training median! All 10 attack classes violate at least 2 of these invariants.
            const auto& xf = batch[b].features;
            bool clean_inbound_tcp_download =
                (xf[19] > 0.5f) &&       // TCP
                (xf[38] > 0.5f) &&       // Well-known service port (e.g. 443/80)
                (xf[0]  > std::log1p(15.0f)) && // Genuine multi-packet bulk transfer (>=16 pkts)
                (xf[5]  > 0.35f) &&      // Large bulk payload packets (>525 B avg; blocks tiny-pkt covert channels!)
                (xf[23] > 0.0f && xf[24] > 0.25f && xf[26] > 0.0f) && // Clean SYN + ACK + FIN lifecycle
                (xf[25] < 0.01f) &&      // Zero RST
                (xf[29] < 0.01f) &&      // Zero malformed flags
                (xf[63] < 0.01f) &&      // Zero fragmentation/malformed framing
                (xf[10] < 0.25f) &&      // Inbound-dominated download (NOT outbound exfil!)
                (xf[17] < 0.45f) &&      // Non-periodic (NOT C2 beacon!)
                (xf[60] < 0.05f && xf[61] < 0.05f) && // Clean HTTP/TLS (NOT Slowloris/injection!)
                (s_dpi[b] < 0.25f);      // Zero deterministic DPI threat evidence

            if (clean_inbound_tcp_download) {
                // Dampen pure volume/rate OOD saturation on verified clean inbound TCP downloads
                log_odds = 0.25f * log_odds - 1.85f;
            }
            float p_log = sigmoid_safe(log_odds);

            // Specialist Noisy-OR floor prevents a single crystal-clear modality (e.g. ICMP covert or C2 beacon)
            // from being diluted, while suppressing lone marginal single-expert neural blips (e.g. '··A··' at 0.53)
            // unless either >=2 experts corroborate or a neural expert is overwhelmingly anomalous (>0.96).
            float gamma[5] = {0.58f, 0.58f, 0.65f, 0.45f, 0.96f};
            int neural_votes = (probs[0] >= 0.50f) + (probs[1] >= 0.50f) +
                               (probs[2] >= 0.50f) + (probs[3] >= 0.50f);
            float prod = 1.0f;
            if (!clean_inbound_tcp_download) {
                for (int e = 0; e < 4; ++e) {
                    bool allow = (neural_votes >= 2 && probs[e] > 0.72f) || (probs[e] > 0.96f);
                    float p_eff = allow ? (probs[e] * gamma[e]) : 0.0f;
                    prod *= (1.0f - p_eff);
                }
                if (probs[4] > 0.72f) prod *= (1.0f - probs[4] * gamma[4]);
            } else {
                // On verified clean inbound TCP downloads, only DPI specialist can override
                if (probs[4] > 0.72f) prod *= (1.0f - probs[4] * gamma[4]);
            }
            float p_or = 1.0f - prod;

            v.anomaly_prob       = std::max(p_log, p_or);
            v.is_anomaly         = (v.anomaly_prob >= theta);
            v.predicted_class    = classify_attack_family(batch[b], v.is_anomaly);
            v.fast_path_screened = clean_inbound_tcp_download && !v.is_anomaly;
            if (v.is_anomaly) ++alert_cnt;

            // TRANSCENDENT (IEEE S&P 2022) Inductive Conformal Evaluator (ICE):
            //   p_cred = (1 + #{alpha_i >= alpha_test}) / (N_cal + 1) in (0, 1]
            //   Low p_cred -> test flow is statistically atypical of benign traffic!
            if (!w_.cal_scores.empty()) {
                auto it_ge = std::lower_bound(w_.cal_scores.begin(), w_.cal_scores.end(), v.anomaly_prob);
                size_t n_ge = static_cast<size_t>(std::distance(it_ge, w_.cal_scores.end()));
                v.conformal_p_val = static_cast<float>(n_ge + 1) / static_cast<float>(w_.cal_scores.size() + 1);
            } else {
                // Analytical fallback when evaluating a legacy v2 .ttneuro file
                v.conformal_p_val = std::clamp(1.0f - v.anomaly_prob, 0.002f, 1.0f);
            }
            // Conformal confidence: 1 - min(p_benign, p_alt_anomaly); high when unambiguous!
            float p_alt_anom = std::clamp(1.0f - v.anomaly_prob, 0.0f, 1.0f);
            v.conformal_conf = std::clamp(1.0f - std::min(v.conformal_p_val, p_alt_anom), 0.0f, 1.0f);
            // Drift / boundary rejection indicator: near-threshold or low-credibility ambiguous verdict
            bool near_boundary = (std::abs(v.anomaly_prob - theta) <= 0.10f);
            v.drift_uncertain = (near_boundary && v.conformal_p_val <= 0.08f) ||
                                (!v.is_anomaly && neural_votes == 1 && v.anomaly_prob >= 0.35f);

            // DeepAID (ACM CCS 2021) Counterfactual Benign-Reference Explanations:
            //   Find nearest standardized benign cluster centroid ref_k and compute exact signed
            //   deviations (x_norm - ref_k) so operators see "+5.4s vs benign ref#3"!
            std::array<float, FEATURE_DIM> x_norm{};
            normalize_vec(batch[b].features, x_norm.data());

            uint32_t ref_k = 0;
            bool has_refs = (w_.hdc_num_protos > 0 &&
                             w_.benign_ref_centroids.size() >= static_cast<size_t>(w_.hdc_num_protos) * FEATURE_DIM);
            if (has_refs) {
                float best_d2 = 1e30f;
                for (uint32_t k = 0; k < w_.hdc_num_protos; ++k) {
                    const float* c = &w_.benign_ref_centroids[k * FEATURE_DIM];
                    float d2 = 0.0f;
                    for (uint32_t d = 0; d < FEATURE_DIM; ++d) {
                        float df = x_norm[d] - c[d];
                        d2 += df * df;
                    }
                    if (d2 < best_d2) { best_d2 = d2; ref_k = k; }
                }
            }
            v.deepaid_ref_proto = static_cast<uint8_t>(ref_k);

            std::array<std::pair<float, uint32_t>, FEATURE_DIM> contrib;
            std::array<float, FEATURE_DIM> signed_delta{};
            for (uint32_t d = 0; d < FEATURE_DIM; ++d) {
                float delta = has_refs
                    ? (x_norm[d] - w_.benign_ref_centroids[ref_k * FEATURE_DIM + d])
                    : x_norm[d];
                signed_delta[d] = sanitize_f32(delta, 25.0f);
                float mag = std::abs(signed_delta[d]);
                if (ae_per_feat) mag = 0.55f * mag + 0.45f * (*ae_per_feat)[b * FEATURE_DIM + d];
                contrib[d] = {mag, d};
            }
            std::partial_sort(contrib.begin(), contrib.begin() + 3, contrib.end(),
                [](const auto& a, const auto& b) { return a.first > b.first; });
            for (int k = 0; k < 3; ++k) {
                uint32_t d = contrib[k].second;
                v.top_feature_idx[k]   = d;
                v.top_feature_val[k]   = contrib[k].first;
                v.top_feature_delta[k] = signed_delta[d];
            }
            v.explanation = std::string(feature_name(v.top_feature_idx[0])) + ", " +
                            feature_name(v.top_feature_idx[1]) + ", " +
                            feature_name(v.top_feature_idx[2]);
        }

        if (update_homeostasis && B > 0) {
            homeostasis_.observe_batch(static_cast<float>(alert_cnt) / static_cast<float>(B));
        }
        return verdicts;
    }

    // Complete CPU inference for a batch
    std::vector<FlowVerdict> evaluate_batch_cpu(const std::vector<FlowFeatureRecord>& batch,
                                                bool sim_bf16 = false,
                                                bool update_homeostasis = false) {
        if (batch.empty()) return {};
        std::vector<float> s_snn, s_lsm, s_ae, s_hdc, ae_pf;
        run_snn_cpu(batch, s_snn, nullptr, sim_bf16);
        run_lsm_cpu(batch, s_lsm, nullptr, sim_bf16);
        run_ae_cpu(batch, s_ae, &ae_pf, sim_bf16);
        run_hdc_cpu(batch, s_hdc, sim_bf16);
        std::vector<float> s_dpi(batch.size());
        for (size_t i = 0; i < batch.size(); ++i) s_dpi[i] = evaluate_dpi_spectral_expert(batch[i]);
        return fuse_expert_scores(batch, s_snn, s_lsm, s_ae, s_hdc, s_dpi, &ae_pf, update_homeostasis);
    }

private:
    void train_autoencoder_adam(const std::vector<float>& X, uint32_t N, uint32_t epochs, uint64_t seed) {
        std::mt19937_64 rng(seed);
        std::normal_distribution<float> noise(0.0f, 0.05f);

        struct AdamBuf {
            std::vector<float> m, v;
            explicit AdamBuf(size_t n) : m(n, 0.0f), v(n, 0.0f) {}
            void step(std::vector<float>& p, const std::vector<float>& g, float lr, uint32_t t, float wd = 1e-4f) {
                const float b1 = 0.9f, b2 = 0.999f, eps = 1e-8f;
                const float c1 = 1.0f - std::pow(b1, static_cast<float>(t));
                const float c2 = 1.0f - std::pow(b2, static_cast<float>(t));
                for (size_t i = 0; i < p.size(); ++i) {
                    float gi = g[i] + wd * p[i];
                    m[i] = b1 * m[i] + (1.0f - b1) * gi;
                    v[i] = b2 * v[i] + (1.0f - b2) * gi * gi;
                    float mh = m[i] / c1;
                    float vh = v[i] / c2;
                    p[i] -= lr * mh / (std::sqrt(vh) + eps);
                }
            }
        };

        AdamBuf aw1(w_.ae_w1.size()), ab1(w_.ae_b1.size());
        AdamBuf aw2(w_.ae_w2.size()), ab2(w_.ae_b2.size());
        AdamBuf aw3(w_.ae_w3.size()), ab3(w_.ae_b3.size());
        AdamBuf aw4(w_.ae_w4.size()), ab4(w_.ae_b4.size());

        std::vector<uint32_t> order(N);
        std::iota(order.begin(), order.end(), 0);
        const uint32_t bs = std::min<uint32_t>(64, N);
        uint32_t step_t = 0;

        std::vector<float> gw1(w_.ae_w1.size()), gb1(w_.ae_b1.size());
        std::vector<float> gw2(w_.ae_w2.size()), gb2(w_.ae_b2.size());
        std::vector<float> gw3(w_.ae_w3.size()), gb3(w_.ae_b3.size());
        std::vector<float> gw4(w_.ae_w4.size()), gb4(w_.ae_b4.size());

        for (uint32_t ep = 0; ep < epochs; ++ep) {
            std::shuffle(order.begin(), order.end(), rng);
            float lr = 0.008f * (0.25f + 0.75f * 0.5f * (1.0f + std::cos(3.14159265f * ep / std::max(1u, epochs))));

            for (uint32_t start = 0; start < N; start += bs) {
                uint32_t cur_b = std::min(bs, N - start);
                std::fill(gw1.begin(), gw1.end(), 0.0f); std::fill(gb1.begin(), gb1.end(), 0.0f);
                std::fill(gw2.begin(), gw2.end(), 0.0f); std::fill(gb2.begin(), gb2.end(), 0.0f);
                std::fill(gw3.begin(), gw3.end(), 0.0f); std::fill(gb3.begin(), gb3.end(), 0.0f);
                std::fill(gw4.begin(), gw4.end(), 0.0f); std::fill(gb4.begin(), gb4.end(), 0.0f);

                const float inv_b = 1.0f / static_cast<float>(cur_b);
                for (uint32_t bi = 0; bi < cur_b; ++bi) {
                    const float* x_clean = &X[order[start + bi] * FEATURE_DIM];
                    float xn[FEATURE_DIM];
                    for (uint32_t d = 0; d < FEATURE_DIM; ++d) xn[d] = x_clean[d] + noise(rng);

                    // Forward
                    float a1[AE_HIDDEN], h1[AE_HIDDEN];
                    for (uint32_t j = 0; j < AE_HIDDEN; ++j) {
                        float acc = w_.ae_b1[j];
                        for (uint32_t i = 0; i < FEATURE_DIM; ++i) acc += xn[i] * w_.ae_w1[i * AE_HIDDEN + j];
                        a1[j] = acc; h1[j] = silu_f(acc);
                    }
                    float a2[AE_LATENT], z[AE_LATENT];
                    for (uint32_t j = 0; j < AE_LATENT; ++j) {
                        float acc = w_.ae_b2[j];
                        for (uint32_t i = 0; i < AE_HIDDEN; ++i) acc += h1[i] * w_.ae_w2[i * AE_LATENT + j];
                        a2[j] = acc; z[j] = silu_f(acc);
                    }
                    float a3[AE_HIDDEN], h2[AE_HIDDEN];
                    for (uint32_t j = 0; j < AE_HIDDEN; ++j) {
                        float acc = w_.ae_b3[j];
                        for (uint32_t i = 0; i < AE_LATENT; ++i) acc += z[i] * w_.ae_w3[i * AE_HIDDEN + j];
                        a3[j] = acc; h2[j] = silu_f(acc);
                    }
                    float dx[FEATURE_DIM];
                    for (uint32_t j = 0; j < FEATURE_DIM; ++j) {
                        float acc = w_.ae_b4[j];
                        for (uint32_t i = 0; i < AE_HIDDEN; ++i) acc += h2[i] * w_.ae_w4[i * FEATURE_DIM + j];
                        dx[j] = (2.0f / FEATURE_DIM) * (acc - x_clean[j]) * inv_b;
                        gb4[j] += dx[j];
                    }

                    // Backward
                    float dh2[AE_HIDDEN]{};
                    for (uint32_t i = 0; i < AE_HIDDEN; ++i) {
                        float acc = 0.0f;
                        for (uint32_t j = 0; j < FEATURE_DIM; ++j) {
                            gw4[i * FEATURE_DIM + j] += h2[i] * dx[j];
                            acc += dx[j] * w_.ae_w4[i * FEATURE_DIM + j];
                        }
                        dh2[i] = acc * dsilu_f(a3[i]);
                        gb3[i] += dh2[i];
                    }
                    float dz[AE_LATENT]{};
                    for (uint32_t i = 0; i < AE_LATENT; ++i) {
                        float acc = 0.0f;
                        for (uint32_t j = 0; j < AE_HIDDEN; ++j) {
                            gw3[i * AE_HIDDEN + j] += z[i] * dh2[j];
                            acc += dh2[j] * w_.ae_w3[i * AE_HIDDEN + j];
                        }
                        dz[i] = acc * dsilu_f(a2[i]);
                        gb2[i] += dz[i];
                    }
                    float dh1[AE_HIDDEN]{};
                    for (uint32_t i = 0; i < AE_HIDDEN; ++i) {
                        float acc = 0.0f;
                        for (uint32_t j = 0; j < AE_LATENT; ++j) {
                            gw2[i * AE_LATENT + j] += h1[i] * dz[j];
                            acc += dz[j] * w_.ae_w2[i * AE_LATENT + j];
                        }
                        dh1[i] = acc * dsilu_f(a1[i]);
                        gb1[i] += dh1[i];
                    }
                    for (uint32_t i = 0; i < FEATURE_DIM; ++i) {
                        for (uint32_t j = 0; j < AE_HIDDEN; ++j) {
                            gw1[i * AE_HIDDEN + j] += xn[i] * dh1[j];
                        }
                    }
                }

                ++step_t;
                aw1.step(w_.ae_w1, gw1, lr, step_t); ab1.step(w_.ae_b1, gb1, lr, step_t, 0.0f);
                aw2.step(w_.ae_w2, gw2, lr, step_t); ab2.step(w_.ae_b2, gb2, lr, step_t, 0.0f);
                aw3.step(w_.ae_w3, gw3, lr, step_t); ab3.step(w_.ae_b3, gb3, lr, step_t, 0.0f);
                aw4.step(w_.ae_w4, gw4, lr, step_t); ab4.step(w_.ae_b4, gb4, lr, step_t, 0.0f);
            }
        }
    }

    void fit_hdc_prototypes(const std::vector<float>& X, uint32_t N, uint64_t seed) {
        std::vector<float> H(N * HDC_DIM);
        gemm_f32(X.data(), w_.hdc_proj.data(), nullptr, H.data(), N, FEATURE_DIM, HDC_DIM);
        for (auto& v : H) v = (v >= 0.0f) ? 1.0f : -1.0f;

        const uint32_t K = std::min<uint32_t>(16, N);
        w_.hdc_num_protos = K;
        std::mt19937_64 rng(seed);
        std::vector<uint32_t> idx(N);
        std::iota(idx.begin(), idx.end(), 0);
        std::shuffle(idx.begin(), idx.end(), rng);

        std::vector<std::vector<float>> cents(K, std::vector<float>(HDC_DIM, 0.0f));
        for (uint32_t k = 0; k < K; ++k) {
            std::memcpy(cents[k].data(), &H[idx[k] * HDC_DIM], HDC_DIM * sizeof(float));
        }

        // 8 iterations of spherical/bipolar K-means
        std::vector<uint32_t> assign(N, 0);
        for (int it = 0; it < 8; ++it) {
            for (uint32_t i = 0; i < N; ++i) {
                const float* hi = &H[i * HDC_DIM];
                float best_dot = -1e9f;
                uint32_t bk = 0;
                for (uint32_t k = 0; k < K; ++k) {
                    float dot = 0.0f;
                    for (uint32_t d = 0; d < HDC_DIM; ++d) dot += hi[d] * cents[k][d];
                    if (dot > best_dot) { best_dot = dot; bk = k; }
                }
                assign[i] = bk;
            }
            for (uint32_t k = 0; k < K; ++k) std::fill(cents[k].begin(), cents[k].end(), 0.0f);
            std::vector<uint32_t> cnt(K, 0);
            for (uint32_t i = 0; i < N; ++i) {
                uint32_t k = assign[i];
                ++cnt[k];
                const float* hi = &H[i * HDC_DIM];
                for (uint32_t d = 0; d < HDC_DIM; ++d) cents[k][d] += hi[d];
            }
            for (uint32_t k = 0; k < K; ++k) {
                if (cnt[k] == 0) {
                    std::memcpy(cents[k].data(), &H[(rng() % N) * HDC_DIM], HDC_DIM * sizeof(float));
                } else {
                    for (uint32_t d = 0; d < HDC_DIM; ++d) cents[k][d] = (cents[k][d] >= 0.0f) ? 1.0f : -1.0f;
                }
            }
        }

        // OnlineHD (Hernandez-Cano et al., DATE 2021) similarity-weighted prototype sharpening:
        // Weight each benign hypervector update by (1 - cos(h, P_k)) so boundary/minority benign
        // modes sharpen cluster prototypes without saturating on frequent traffic!
        std::vector<std::vector<float>> acc_cents(K, std::vector<float>(HDC_DIM, 0.0f));
        for (uint32_t k = 0; k < K; ++k) acc_cents[k] = cents[k];
        const float inv_hdc = 1.0f / static_cast<float>(HDC_DIM);
        for (int ep = 0; ep < 3; ++ep) {
            for (uint32_t i = 0; i < N; ++i) {
                uint32_t k = assign[i];
                const float* hi = &H[i * HDC_DIM];
                float dot = 0.0f;
                for (uint32_t d = 0; d < HDC_DIM; ++d) dot += hi[d] * cents[k][d];
                float cos_sim = std::clamp(dot * inv_hdc, -1.0f, 1.0f);
                float alpha_w = 0.25f * (1.0f - cos_sim); // OnlineHD adaptive weight
                for (uint32_t d = 0; d < HDC_DIM; ++d) acc_cents[k][d] += alpha_w * hi[d];
            }
            for (uint32_t k = 0; k < K; ++k) {
                for (uint32_t d = 0; d < HDC_DIM; ++d) {
                    cents[k][d] = (acc_cents[k][d] >= 0.0f) ? 1.0f : -1.0f;
                }
            }
        }

        // DeepAID (Han et al., ACM CCS 2021): persist K benign feature-space reference centroids [K x 64]
        w_.benign_ref_centroids.assign(static_cast<size_t>(K) * FEATURE_DIM, 0.0f);
        std::vector<uint32_t> ref_cnt(K, 0);
        for (uint32_t i = 0; i < N; ++i) {
            uint32_t k = assign[i];
            ++ref_cnt[k];
            const float* xi = &X[i * FEATURE_DIM];
            float* rc = &w_.benign_ref_centroids[k * FEATURE_DIM];
            for (uint32_t d = 0; d < FEATURE_DIM; ++d) rc[d] += xi[d];
        }
        for (uint32_t k = 0; k < K; ++k) {
            float* rc = &w_.benign_ref_centroids[k * FEATURE_DIM];
            if (ref_cnt[k] > 0) {
                float inv_c = 1.0f / static_cast<float>(ref_cnt[k]);
                for (uint32_t d = 0; d < FEATURE_DIM; ++d) rc[d] *= inv_c;
            }
        }

        // Pack into column-major [HDC_DIM x HDC_MAX_PROTOS] (padded with zeros to 32!)
        w_.hdc_protos.assign(HDC_DIM * HDC_MAX_PROTOS, 0.0f);
        for (uint32_t k = 0; k < K; ++k) {
            for (uint32_t d = 0; d < HDC_DIM; ++d) {
                w_.hdc_protos[d * HDC_MAX_PROTOS + k] = cents[k][d];
            }
        }
    }
};

} // namespace netsec
